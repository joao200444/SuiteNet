import functools
import os
import re
import traceback

from .. import NAME, VERSION
from ..core.history import TOOL_SOURCES, load_project, save_project
from ..http.codec import decompress
from ..http.message import Response
from ..paths import EXTENSIONS, PROJECTS
from ..tools import comparer, decoder, engagement, keyscan, scanner, sequencer, sitemap
from ..tools.active import CHECKS, DEFAULT_CHECKS, ActiveScan
from ..tools.crawler import Crawler
from ..tools.discover import Discovery
from ..tools.intruder import AttackError
from ..tools.siteinfo import SiteInfo
from . import browser, trust

SAFE_PROJECT = re.compile(r"[^A-Za-z0-9_-]")
TRAFFIC_LIMIT = 2000
RESPONSE_SCAN_BYTES = 300_000


def guarded(method):
    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        try:
            result = method(self, *args, **kwargs)
        except (ValueError, AttackError, decoder.DecodeError, trust.TrustError, OSError) as exc:
            return {"ok": False, "error": str(exc)}
        except Exception as exc:
            self._core.events.push("error", f"{method.__name__}: {exc!r}")
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "trace": traceback.format_exc()}
        if isinstance(result, dict) and "ok" not in result:
            result["ok"] = True
        return result

    return wrapper


class Api:
    def __init__(self, core):
        self._core = core

    @guarded
    def state(self):
        core = self._core
        host, port = core.proxy.address()
        return {
            "name": NAME,
            "version": VERSION,
            "proxy": {"running": core.proxy.running, "host": host, "port": port},
            "intercept": {
                "requests": core.settings.get("intercept_requests"),
                "responses": core.settings.get("intercept_responses"),
                "pending": core.intercept.count(),
            },
            "history": core.history.count(),
            "mitm": core.settings.get("mitm"),
        }

    @guarded
    def proxy_toggle(self, enable):
        if enable:
            self._core.start_proxy()
        else:
            self._core.stop_proxy()
        return self.state()

    @guarded
    def settings_get(self):
        return {"settings": self._core.settings.snapshot()}

    @guarded
    def settings_set(self, values):
        before = self._core.settings.snapshot()
        updated = self._core.settings.update(values)
        moved = (before["listen_host"], before["listen_port"]) != (
            updated["listen_host"],
            updated["listen_port"],
        )
        if moved and self._core.proxy.running:
            self._core.stop_proxy()
            self._core.start_proxy()
        return {"settings": updated}

    @guarded
    def intercept_set(self, requests=None, responses=None):
        values = {}
        if requests is not None:
            values["intercept_requests"] = bool(requests)
        if responses is not None:
            values["intercept_responses"] = bool(responses)
        if values:
            self._core.settings.update(values)
        if not self._core.settings.get("intercept_requests") and not self._core.settings.get(
            "intercept_responses"
        ):
            self._core.intercept.release_all("forward")
        return self.state()

    @guarded
    def intercept_list(self):
        return {"items": self._core.intercept.snapshot()}

    @guarded
    def intercept_get(self, item_id):
        item = self._core.intercept.get(int(item_id))
        if item is None:
            raise ValueError("Item nao esta mais retido")
        return item

    @guarded
    def intercept_release_all(self):
        self._core.intercept.release_all("forward")
        return {}

    @guarded
    def intercept_decide(self, item_id, action, text="", enc="utf-8"):
        if action not in ("forward", "drop"):
            raise ValueError("Acao invalida")
        found = self._core.intercept.decide(int(item_id), action, text, enc)
        return {"found": found}

    @guarded
    def history_rows(self, since=0, filters=None):
        rows = self._core.history.rows(int(since), filters or {})
        return {"rows": rows, "total": self._core.history.count()}

    @guarded
    def history_detail(self, entry_id):
        detail = self._core.history.detail(int(entry_id))
        if detail is None:
            raise ValueError("Item nao encontrado")
        return {"detail": detail}

    @guarded
    def history_clear(self):
        self._core.history.clear()
        return {}

    @guarded
    def history_delete(self, ids):
        self._core.history.delete([int(item) for item in ids])
        return {}

    @guarded
    def history_comment(self, entry_id, text):
        return {"found": self._core.history.comment(int(entry_id), str(text))}

    @guarded
    def events_since(self, last=0):
        items, newest = self._core.events.since(int(last))
        return {"items": items, "last": newest}

    @guarded
    def events_clear(self):
        self._core.events.clear()
        return {}

    @guarded
    def repeater_send(self, text, enc, host, port, tls):
        if not host:
            raise ValueError("Informe o host")
        result = self._core.runtime.run(
            self._core.repeater.send(text, enc, host, int(port), bool(tls)), 120
        )
        result.pop("ok", None)
        return result

    @guarded
    def intruder_start(self, config):
        if not config.get("host"):
            raise ValueError("Informe o host")
        attack = self._core.intruder.start(config)
        return {"id": attack.id, "total": attack.total}

    @guarded
    def intruder_status(self, attack_id, since=0):
        attack = self._core.intruder.get(int(attack_id))
        if attack is None:
            raise ValueError("Ataque nao encontrado")
        return attack.snapshot(int(since))

    @guarded
    def intruder_stop(self, attack_id):
        attack = self._core.intruder.get(int(attack_id))
        if attack is None:
            raise ValueError("Ataque nao encontrado")
        attack.stop()
        return {}

    @guarded
    def intruder_detail(self, attack_id, number):
        attack = self._core.intruder.get(int(attack_id))
        detail = attack.detail(int(number)) if attack else None
        if detail is None:
            raise ValueError("Resultado nao guardado")
        return {"detail": detail}

    @guarded
    def intruder_list(self):
        return {"items": self._core.intruder.listing()}

    @guarded
    def decoder_catalog(self):
        return decoder.catalog()

    @guarded
    def decoder_run(self, text, steps):
        return decoder.run_chain(text, steps)

    @guarded
    def decoder_smart(self, text):
        return {"found": decoder.smart_decode(text)}

    @guarded
    def decoder_jwt(self, token):
        return decoder.jwt_parts(token)

    @guarded
    def compare(self, left, right, mode="lines"):
        if mode not in ("lines", "words", "bytes"):
            raise ValueError("Modo invalido")
        return comparer.compare(left, right, mode)

    @guarded
    def scanner_run(self):
        entries = [entry for entry in self._core.history.all_entries() if entry.source in ("proxy", "repeater")]
        issues = scanner.scan_all(entries) + self._core.extensions.scan(entries)
        return {"issues": issues}

    @guarded
    def history_hosts(self):
        counts = {}
        for entry in self._core.history.all_entries():
            if entry.source in ("proxy", "repeater", "crawler"):
                counts[entry.host] = counts.get(entry.host, 0) + 1
        items = [{"host": host, "count": count} for host, count in sorted(counts.items(), key=lambda item: -item[1])]
        return {"items": items}

    @guarded
    def active_start(self, config):
        if not config.get("authorized"):
            raise ValueError("Confirme que voce tem autorizacao para testar estes hosts")
        known = {item["host"] for item in self.history_hosts()["items"]}
        hosts = [host for host in config.get("hosts", []) if host in known]
        if not hosts:
            raise ValueError("Escolha ao menos um host do historico")
        scan = ActiveScan(
            self._core.settings,
            self._core.history,
            self._core.collab,
            {**config, "hosts": hosts},
        )
        job = self._core.jobs.start("active", f"Scan ativo em {', '.join(hosts)[:60]}", scan.run)
        return {"id": job.id}

    @guarded
    def active_checks(self):
        return {"checks": [{"id": key, "label": label, "default": key in DEFAULT_CHECKS} for key, label in CHECKS.items()]}

    @guarded
    def crawl_start(self, config):
        crawler = Crawler(self._core.settings, self._core.history, config)
        job = self._core.jobs.start("crawl", f"Crawler em {crawler.host}", crawler.run)
        return {"id": job.id}

    @guarded
    def discover_start(self, config):
        discovery = Discovery(self._core.settings, self._core.history, config)
        job = self._core.jobs.start("discover", f"Descoberta em {discovery.base}", discovery.run)
        return {"id": job.id}

    @guarded
    def job_status(self, job_id, since=0):
        job = self._core.jobs.get(int(job_id))
        if job is None:
            raise ValueError("Tarefa nao encontrada")
        return job.snapshot(int(since))

    @guarded
    def job_stop(self, job_id):
        job = self._core.jobs.get(int(job_id))
        if job is None:
            raise ValueError("Tarefa nao encontrada")
        job.stop()
        return {}

    @guarded
    def job_list(self, kind=None):
        return {"items": self._core.jobs.listing(kind)}

    @guarded
    def collab_state(self):
        return {"state": self._core.collab.state()}

    @guarded
    def collab_start(self, bind="127.0.0.1", port=0, public=""):
        self._core.collab.start(str(bind), int(port or 0), str(public))
        return self.collab_state()

    @guarded
    def collab_stop(self):
        self._core.collab.stop()
        return self.collab_state()

    @guarded
    def collab_payload(self):
        collab = self._core.collab
        if not collab.running:
            raise ValueError("Inicie o Collaborator primeiro")
        token = collab.new_token()
        return {"token": token, "url": collab.url_for(token)}

    @guarded
    def collab_since(self, last=0):
        items, newest = self._core.collab.since(int(last))
        return {"items": items, "last": newest}

    @guarded
    def collab_clear(self):
        self._core.collab.clear()
        return {}

    @guarded
    def search_run(self, options):
        return {"rows": engagement.search(self._core.history.all_entries(), options)}

    @guarded
    def comments_run(self):
        return {"rows": engagement.find_comments(self._core.history.all_entries())}

    @guarded
    def scripts_run(self):
        return {"rows": engagement.find_scripts(self._core.history.all_entries())}

    @guarded
    def params_run(self):
        return {"rows": engagement.parameters(self._core.history.all_entries())}

    @guarded
    def analyze_run(self):
        return {"rows": engagement.analyze(self._core.history.all_entries())}

    def _entry(self, entry_id):
        entry = self._core.history.get(int(entry_id))
        if entry is None:
            raise ValueError("Item nao encontrado")
        return entry

    @guarded
    def export_as(self, entry_id, kind):
        entry = self._entry(entry_id)
        if kind == "csrf":
            return engagement.csrf_poc(entry)
        if kind == "curl":
            return {"text": engagement.curl_command(entry, "bash")}
        if kind == "curl_cmd":
            return {"text": engagement.curl_command(entry, "cmd")}
        if kind == "python":
            return {"text": engagement.python_snippet(entry)}
        raise ValueError("Formato desconhecido")

    @guarded
    def siteinfo_run(self, url, advanced=True, full=False):
        info = SiteInfo(self._core.settings, url, advanced, full)
        result = self._core.runtime.run(info.run(), 120)
        traffic = self._traffic_keys(result["host"])
        known = {item["value"] for item in result["keys"]}
        result["keys"] = result["keys"] + [item for item in traffic["keys"] if item["value"] not in known]
        result["secrets"] = result["secrets"] + traffic["secrets"]
        result["traffic_requests"] = traffic["count"]
        return result

    def _traffic_keys(self, host):
        items = []
        root = ".".join(host.split(".")[-2:]).lower()
        for entry in self._core.history.all_entries():
            if entry.source in TOOL_SOURCES or not (entry.host.lower() == host.lower() or entry.host.lower().endswith("." + root)):
                continue
            head = entry.req_raw.split(b"\r\n\r\n", 1)[0].decode("latin-1")
            items.append((entry.host, head, self._response_text(entry)))
            if len(items) >= TRAFFIC_LIMIT:
                break
        found = keyscan.scan_traffic(items)
        found["count"] = len(items)
        return found

    @staticmethod
    def _response_text(entry):
        try:
            response = Response.from_raw(entry.resp_raw)
            if not keyscan.TRAFFIC_BODY_MIME.search(response.header("Content-Type", "") or ""):
                return ""
            body, _ = decompress(response.body, response.header("Content-Encoding", ""))
            return body[:RESPONSE_SCAN_BYTES].decode("utf-8", "replace")
        except Exception:
            return ""

    @guarded
    def ext_list(self):
        return {"items": self._core.extensions.listing()}

    @guarded
    def ext_reload(self):
        return {"items": self._core.extensions.reload()}

    @guarded
    def sitemap(self, only_scope=False):
        tree = sitemap.build(
            self._core.history.all_entries(), self._core.settings, bool(only_scope)
        )
        return {"tree": tree}

    @guarded
    def sequencer(self, text):
        result = sequencer.analyze(text)
        if "error" in result:
            raise ValueError(result["error"])
        return result

    @guarded
    def project_list(self):
        names = sorted(path.stem for path in PROJECTS.glob("*.suitenet"))
        return {"items": names}

    @guarded
    def project_save(self, name):
        clean = SAFE_PROJECT.sub("_", str(name)).strip("_")
        if not clean:
            raise ValueError("Nome de projeto invalido")
        save_project(PROJECTS / f"{clean}.suitenet", self._core.history, self._core.settings)
        return {"name": clean}

    @guarded
    def project_load(self, name):
        clean = SAFE_PROJECT.sub("_", str(name))
        path = PROJECTS / f"{clean}.suitenet"
        if not path.exists():
            raise ValueError("Projeto nao encontrado")
        return {"loaded": load_project(path, self._core.history)}

    @guarded
    def ca_info(self):
        info = self._core.certs.info()
        info["trusted"] = trust.is_trusted(self._core.certs.der_path)
        info["thumbprint"] = trust.thumbprint(self._core.certs.der_path)
        return {"ca": info}

    @guarded
    def ca_install(self):
        trust.install(self._core.certs.der_path)
        self._core.events.push("proxy", "Certificado da CA instalado como confiavel (usuario atual)")
        return self.ca_info()

    @guarded
    def ca_remove(self):
        trust.remove(self._core.certs.der_path)
        self._core.events.push("proxy", "Certificado da CA removido do repositorio de confianca")
        return self.ca_info()

    @guarded
    def browser_list(self):
        return {"items": list(browser.available())}

    @guarded
    def browser_open(self, label="", url=""):
        core = self._core
        if not core.proxy.running:
            core.start_proxy()
        host, port = core.proxy.address()
        target = str(url).strip()
        if target and "://" not in target:
            target = f"https://{target}"
        used = browser.launch(str(label), host, port, core.certs.spki_hash(), target)
        core.events.push("proxy", f"Navegador {used} aberto pelo proxy {host}:{port}")
        return {"browser": used}

    @guarded
    def open_folder(self, which):
        targets = {
            "certs": self._core.certs.info()["folder"],
            "projects": str(PROJECTS),
            "extensions": str(EXTENSIONS),
        }
        if which not in targets:
            raise ValueError("Pasta desconhecida")
        os.startfile(targets[which])
        return {}
