import asyncio
import random
import re
import secrets

from .probe import Prober, apply_point, clone, fingerprint, insertion_points, request_from_entry

SQL_ERRORS = re.compile(
    r"SQL syntax.*?MySQL|MariaDB server version|SQLSTATE\[|ORA-\d{5}|PG::\w*Error|"
    r"unterminated quoted string|Microsoft OLE DB|ODBC SQL Server Driver|Unclosed quotation mark|"
    r"sqlite3?\.\w*Error|SQLite3?::|near \".{0,40}\": syntax error|You have an error in your SQL syntax|"
    r"psycopg2\.errors|com\.mysql\.jdbc|System\.Data\.SqlClient",
    re.I,
)
PASSWD = re.compile(r"root:[x*!]?:0:0:")
WININI = re.compile(r"\[(?:fonts|extensions|mci extensions)\]", re.I)
URLISH = re.compile(
    r"^(?:url|uri|redirect\w*|return\w*|next|dest\w*|target|goto|continue|rurl|link|to|out|view|ref|callback|path|file|page|src|image|feed|host|domain|site)$",
    re.I,
)
REDIRECT_TARGET = "https://snet-redirect.invalid/x"
SLEEP_SECONDS = 4
BOOLEAN_TOLERANCE = 0.02
MAX_POINTS = 40
OOB_WAIT = 6

CHECKS = {
    "sqli": "Injecao SQL (erro e booleana)",
    "sqli_time": "Injecao SQL por tempo",
    "xss": "XSS refletido",
    "traversal": "Travessia de diretorio",
    "ssti": "Injecao de template",
    "cmdi": "Injecao de comando",
    "redirect": "Redirecionamento aberto",
    "crlf": "Injecao de cabecalho (CRLF)",
    "ssrf": "SSRF fora de banda (Collaborator)",
    "cors": "CORS e metodos",
}
DEFAULT_CHECKS = [name for name in CHECKS if name not in ("sqli_time", "ssrf")]


def _finding(context, severity, confidence, name, detail, probe, point=None, payload=""):
    request = context["request"]
    return {
        "severity": severity,
        "confidence": confidence,
        "name": name,
        "detail": detail,
        "host": request.host,
        "path": request.target.partition("?")[0],
        "url": request.url(),
        "entry": probe.entry_id if probe else 0,
        "param": f"{point.where}:{point.name}" if point else "",
        "payload": payload[:200],
    }


def _close(first, second):
    return abs(first - second) <= max(8, BOOLEAN_TOLERANCE * max(first, second))


async def check_sqli(context, point):
    prober, request = context["prober"], context["request"]
    baseline = context["baseline"]
    for suffix in ("'", '"', "')", "\\"):
        probe = await prober.send(apply_point(request, point, point.value + suffix))
        if SQL_ERRORS.search(probe.text) and not SQL_ERRORS.search(baseline.text):
            match = SQL_ERRORS.search(probe.text).group(0)
            return [_finding(context, "Alta", "Firme", "Injecao SQL (baseada em erro)", match[:140], probe, point, point.value + suffix)]
    pairs = (
        (f"{point.value}' AND '1'='1", f"{point.value}' AND '1'='2"),
        (f"{point.value} AND 1=1", f"{point.value} AND 1=2"),
    )
    for true_value, false_value in pairs:
        true_one = await prober.send(apply_point(request, point, true_value))
        false_one = await prober.send(apply_point(request, point, false_value))
        true_two = await prober.send(apply_point(request, point, true_value))
        stable = true_one.status == true_two.status and _close(true_one.length, true_two.length)
        matches_base = true_one.status == baseline.status and _close(true_one.length, baseline.length)
        differs = false_one.status != baseline.status or not _close(false_one.length, baseline.length)
        if stable and matches_base and differs and baseline.status:
            detail = f"verdadeiro={true_one.length}B falso={false_one.length}B base={baseline.length}B"
            return [_finding(context, "Media", "Tentativa", "Possivel injecao SQL (booleana)", detail, false_one, point, false_value)]
    return []


async def check_sqli_time(context, point):
    prober, request = context["prober"], context["request"]
    baseline = context["baseline"]
    variants = (
        f"{point.value}' AND SLEEP({SLEEP_SECONDS})-- -",
        f"{point.value} AND SLEEP({SLEEP_SECONDS})",
        f"{point.value}';SELECT pg_sleep({SLEEP_SECONDS})--",
        f"{point.value}';WAITFOR DELAY '0:0:{SLEEP_SECONDS}'--",
    )
    for payload in variants:
        probe = await prober.send(apply_point(request, point, payload))
        if probe.seconds >= baseline.seconds + SLEEP_SECONDS - 0.5:
            control = await prober.send(apply_point(request, point, payload.replace(str(SLEEP_SECONDS), "0")))
            if control.seconds < SLEEP_SECONDS - 1:
                detail = f"atraso de {probe.seconds:.1f}s contra {control.seconds:.1f}s no controle"
                return [_finding(context, "Alta", "Firme", "Injecao SQL (baseada em tempo)", detail, probe, point, payload)]
    return []


async def check_xss(context, point):
    prober, request = context["prober"], context["request"]
    token = "snx" + secrets.token_hex(3)
    payload = f'{token}"><{token}x>'
    probe = await prober.send(apply_point(request, point, payload))
    kind = (probe.header("Content-Type", "") or "").lower()
    if "html" not in kind:
        return []
    if payload in probe.text:
        return [_finding(context, "Alta", "Firme", "XSS refletido", "caracteres especiais refletidos sem codificacao", probe, point, payload)]
    if token in probe.text:
        return [_finding(context, "Info", "Certa", "Entrada refletida na resposta (codificada)", "o valor aparece na pagina com caracteres codificados", probe, point, payload)]
    return []


async def check_traversal(context, point):
    prober, request = context["prober"], context["request"]
    baseline = context["baseline"]
    payloads = ("../" * 8 + "etc/passwd", "....//" * 8 + "etc/passwd", "/etc/passwd", "..\\" * 8 + "windows\\win.ini", "..%2f" * 8 + "etc%2fpasswd")
    for payload in payloads:
        probe = await prober.send(apply_point(request, point, payload))
        for pattern in (PASSWD, WININI):
            if pattern.search(probe.text) and not pattern.search(baseline.text):
                return [_finding(context, "Alta", "Firme", "Travessia de diretorio", pattern.search(probe.text).group(0), probe, point, payload)]
    return []


async def check_ssti(context, point):
    prober, request = context["prober"], context["request"]
    baseline = context["baseline"]
    first, second = random.randint(1000, 9999), random.randint(1000, 9999)
    product = str(first * second)
    for template in ("{{%d*%d}}", "${%d*%d}", "<%%= %d*%d %%>", "#{%d*%d}"):
        payload = template % (first, second)
        probe = await prober.send(apply_point(request, point, payload))
        if product in probe.text and product not in baseline.text:
            return [_finding(context, "Alta", "Firme", "Injecao de template (SSTI)", f"{payload} avaliado como {product}", probe, point, payload)]
    return []


async def check_cmdi(context, point):
    prober, request = context["prober"], context["request"]
    token = "snc" + secrets.token_hex(3)
    seen = re.compile(r"(?<!echo )(?<![A-Za-z0-9])" + token)
    for template in (";echo {t};", "|echo {t}", "&echo {t}", "$(echo {t})", "`echo {t}`", "& echo {t} &"):
        payload = point.value + template.format(t=token)
        probe = await prober.send(apply_point(request, point, payload))
        if seen.search(probe.text):
            return [_finding(context, "Alta", "Firme", "Injecao de comando", "a saida do comando apareceu na resposta", probe, point, payload)]
    return []


async def check_redirect(context, point):
    prober, request = context["prober"], context["request"]
    if not (URLISH.match(point.name) or point.value.startswith(("http", "/"))):
        return []
    probe = await prober.send(apply_point(request, point, REDIRECT_TARGET))
    location = probe.header("Location", "") or ""
    if 300 <= probe.status < 400 and "snet-redirect.invalid" in location:
        return [_finding(context, "Media", "Firme", "Redirecionamento aberto", f"Location: {location[:120]}", probe, point, REDIRECT_TARGET)]
    return []


async def check_crlf(context, point):
    prober, request = context["prober"], context["request"]
    payload = point.value + "\r\nSNetInjected: 1"
    probe = await prober.send(apply_point(request, point, payload))
    if probe.header("SNetInjected") is not None:
        return [_finding(context, "Media", "Firme", "Injecao de cabecalho (CRLF)", "cabecalho injetado apareceu na resposta", probe, point, payload)]
    return []


async def check_ssrf(context, point):
    collab = context.get("collab")
    if collab is None or not collab.running:
        return []
    if not (URLISH.match(point.name) or point.value.startswith(("http", "/"))):
        return []
    token = collab.new_token()
    prober, request = context["prober"], context["request"]
    url = collab.url_for(token)
    probe = await prober.send(apply_point(request, point, url))
    issue = _finding(context, "Alta", "Firme", "SSRF / interacao fora de banda", "o servidor contatou o Collaborator", probe, point, url)
    context["pending_oob"].append((token, issue))
    return []


POINT_CHECKS = {
    "sqli": check_sqli,
    "sqli_time": check_sqli_time,
    "xss": check_xss,
    "traversal": check_traversal,
    "ssti": check_ssti,
    "cmdi": check_cmdi,
    "redirect": check_redirect,
    "crlf": check_crlf,
    "ssrf": check_ssrf,
}


async def check_cors(context):
    prober, request = context["prober"], context["request"]
    findings = []
    probe_request = clone(request)
    probe_request.set_header("Origin", "https://snet-evil.invalid")
    probe = await prober.send(probe_request.finalize())
    origin = probe.header("Access-Control-Allow-Origin", "") or ""
    credentials = (probe.header("Access-Control-Allow-Credentials", "") or "").lower() == "true"
    if origin == "https://snet-evil.invalid":
        severity = "Alta" if credentials else "Media"
        detail = f"Allow-Origin refletido; credenciais={'sim' if credentials else 'nao'}"
        findings.append(_finding(context, severity, "Firme", "CORS reflete qualquer origem", detail, probe))
    trace = clone(request)
    trace.method = "TRACE"
    trace.body = b""
    trace_probe = await prober.send(trace.finalize())
    if trace_probe.status == 200 and "TRACE" in trace_probe.text[:200]:
        findings.append(_finding(context, "Baixa", "Firme", "Metodo TRACE habilitado", "o servidor devolve a requisicao recebida", trace_probe))
    return findings


class ActiveScan:
    def __init__(self, settings, history, collab, config):
        self._settings = settings
        self._history = history
        self._collab = collab
        self.hosts = {str(host).lower() for host in config.get("hosts", [])}
        chosen = [name for name in config.get("checks", DEFAULT_CHECKS) if name in CHECKS]
        self.checks = chosen or DEFAULT_CHECKS

    def plan(self):
        seen = {}
        for entry in self._history.all_entries():
            if entry.host.lower() not in self.hosts or entry.source not in ("proxy", "repeater", "crawler"):
                continue
            try:
                request = request_from_entry(entry)
            except Exception:
                continue
            key = fingerprint(request)
            if key not in seen:
                seen[key] = request
        return list(seen.values())

    async def run(self, job):
        requests = self.plan()
        if not requests:
            raise ValueError("Nenhuma requisicao dos hosts escolhidos no historico")
        prober = Prober(self._settings, self._history, "scanner")
        pending_oob = []
        job.total = len(requests)
        seen = set()
        for request in requests:
            if job.stopped:
                break
            baseline = await prober.send(request)
            context = {"prober": prober, "request": request, "baseline": baseline, "collab": self._collab, "pending_oob": pending_oob}
            job.message = f"{request.method} {request.host}{request.target.partition('?')[0]}"
            found = []
            if "cors" in self.checks:
                found += await check_cors(context)
            for point in insertion_points(request)[:MAX_POINTS]:
                if job.stopped:
                    break
                for name in self.checks:
                    runner = POINT_CHECKS.get(name)
                    if runner is None:
                        continue
                    try:
                        found += await runner(context, point)
                    except (ValueError, KeyError):
                        continue
            for issue in found:
                key = (issue["name"], issue["host"], issue["path"], issue["param"])
                if key not in seen:
                    seen.add(key)
                    job.add(issue)
            job.advance()
        if pending_oob and self._collab is not None and not job.stopped:
            job.message = "aguardando interacoes do Collaborator"
            await asyncio.sleep(OOB_WAIT)
            for token, issue in pending_oob:
                if self._collab.hits(token):
                    job.add(issue)
        job.message = f"{prober.sent} requisicoes enviadas"
