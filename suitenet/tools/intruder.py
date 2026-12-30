import asyncio
import base64
import itertools
import math
import ssl
import threading
import time
from urllib.parse import quote

from ..http.codec import from_text, to_text
from ..http.message import ProtocolError, Request
from ..proxy.upstream import fetch

MARK = "§"
MAX_PAYLOADS = 1_000_000
MAX_RAW = 256 * 1024
KEEP_RAW = 5000
ATTACK_TYPES = ("sniper", "battering", "pitchfork", "cluster")


class AttackError(Exception):
    pass


def expand_payloads(spec):
    kind = spec.get("type", "list")
    if kind == "numbers":
        start = int(spec.get("from", 0))
        end = int(spec.get("to", 0))
        step = int(spec.get("step", 1)) or 1
        pad = int(spec.get("pad", 0))
        values = range(start, end + (1 if step > 0 else -1), step)
        items = [str(number).zfill(pad) for number in itertools.islice(values, MAX_PAYLOADS)]
    else:
        text = spec.get("text")
        if text is None:
            items = [str(item) for item in spec.get("items", [])]
        else:
            items = [line for line in str(text).splitlines() if line != ""]
    prefix = spec.get("prefix", "")
    suffix = spec.get("suffix", "")
    result = []
    for item in items[:MAX_PAYLOADS]:
        value = f"{prefix}{item}{suffix}"
        if spec.get("urlencode"):
            value = quote(value, safe="")
        if spec.get("base64"):
            value = base64.b64encode(value.encode("utf-8")).decode("ascii")
        result.append(value)
    return result


def parse_template(text):
    segments = text.split(MARK)
    if len(segments) % 2 == 0:
        raise AttackError(f"Marcadores {MARK} desbalanceados")
    return segments[0::2], segments[1::2]


def render_template(fixed, values):
    pieces = [fixed[0]]
    for index, value in enumerate(values):
        pieces.append(value)
        pieces.append(fixed[index + 1])
    return "".join(pieces)


def plan_attack(kind, originals, sets):
    count = len(originals)
    if count == 0:
        raise AttackError("Nenhuma posicao marcada com §")
    if not sets or any(len(items) == 0 for items in sets):
        raise AttackError("Conjunto de payloads vazio")
    if kind == "sniper":
        items = sets[0]
        total = count * len(items)

        def generate():
            for position in range(count):
                for item in items:
                    values = list(originals)
                    values[position] = item
                    yield values, (item,)

        return total, generate()
    if kind == "battering":
        items = sets[0]

        def generate():
            for item in items:
                yield [item] * count, (item,)

        return len(items), generate()
    if len(sets) < count:
        raise AttackError(f"{kind} precisa de {count} conjuntos de payloads")
    chosen = sets[:count]
    if kind == "pitchfork":
        total = min(len(items) for items in chosen)

        def generate():
            for combo in zip(*chosen):
                yield list(combo), tuple(combo)

        return total, generate()
    if kind == "cluster":
        total = math.prod(len(items) for items in chosen)

        def generate():
            for combo in itertools.product(*chosen):
                yield list(combo), tuple(combo)

        return total, generate()
    raise AttackError(f"Tipo de ataque desconhecido: {kind}")


class Attack:
    def __init__(self, attack_id, config, settings):
        self.id = attack_id
        self.config = config
        self._settings = settings
        self.state = "preparando"
        self.total = 0
        self.done = 0
        self.errors = 0
        self.results = []
        self.raws = {}
        self.started = time.time()
        self.finished = None
        self.message = ""
        self._stop = False
        self._lock = threading.Lock()
        fixed, originals = parse_template(config["text"])
        self._fixed = fixed
        sets = [expand_payloads(spec) for spec in config.get("sets", [])]
        self.total, self._generator = plan_attack(config.get("attack", "sniper"), originals, sets)
        self.grep = [item.lower() for item in config.get("grep", []) if item]

    def stop(self):
        self._stop = True

    def row(self, number):
        with self._lock:
            return self.results[number]

    async def run(self):
        self.state = "executando"
        workers = max(1, min(int(self.config.get("concurrency", 5)), 100))
        counter = itertools.count(1)
        tasks = [asyncio.create_task(self._worker(counter)) for _ in range(workers)]
        await asyncio.gather(*tasks)
        self.state = "parado" if self._stop else "concluido"
        self.finished = time.time()

    async def _worker(self, counter):
        delay = max(0, int(self.config.get("delay_ms", 0))) / 1000
        while not self._stop:
            try:
                values, payloads = next(self._generator)
            except StopIteration:
                return
            number = next(counter)
            await self._send(number, values, payloads)
            if delay:
                await asyncio.sleep(delay)

    async def _send(self, number, values, payloads):
        text = render_template(self._fixed, values)
        row = {
            "n": number,
            "payload": " | ".join(payloads),
            "status": 0,
            "length": 0,
            "ms": 0,
            "error": "",
            "grep": [],
        }
        raw = b""
        try:
            request = Request.from_raw(
                from_text(text, self.config.get("enc", "utf-8")),
                "https" if self.config.get("tls") else "http",
                self.config["host"],
                int(self.config["port"]),
            ).finalize()
            response = await fetch(
                request,
                bool(self._settings.get("upstream_verify")),
                float(self._settings.get("upstream_timeout")),
            )
            row["status"] = response.status
            row["length"] = len(response.body)
            row["ms"] = int(response.elapsed * 1000)
            raw = response.raw()
            lowered = raw.lower()
            row["grep"] = [needle.encode("utf-8") in lowered for needle in self.grep]
            sent = request.raw()
        except (OSError, asyncio.TimeoutError, ProtocolError, ssl.SSLError, ValueError) as exc:
            row["error"] = f"{type(exc).__name__}: {exc}"
            sent = text.encode("utf-8", "replace")
        with self._lock:
            self.results.append(row)
            self.done += 1
            if row["error"]:
                self.errors += 1
            if len(self.raws) < KEEP_RAW:
                self.raws[number] = (sent[:MAX_RAW], raw[:MAX_RAW])

    def snapshot(self, since):
        with self._lock:
            rows = self.results[since:]
            return {
                "id": self.id,
                "state": self.state,
                "total": self.total,
                "done": self.done,
                "errors": self.errors,
                "rows": rows,
                "next": since + len(rows),
                "grep": self.config.get("grep", []),
                "elapsed": round((self.finished or time.time()) - self.started, 1),
            }

    def detail(self, number):
        with self._lock:
            pair = self.raws.get(number)
        if pair is None:
            return None
        req_text, req_enc = to_text(pair[0])
        resp_text, resp_enc = to_text(pair[1])
        return {
            "req": {"text": req_text, "enc": req_enc},
            "resp": {"text": resp_text, "enc": resp_enc},
        }


class IntruderManager:
    def __init__(self, runtime, settings, events):
        self._runtime = runtime
        self._settings = settings
        self._events = events
        self._attacks = {}
        self._counter = itertools.count(1)

    def start(self, config):
        if config.get("attack") not in ATTACK_TYPES:
            raise AttackError("Tipo de ataque invalido")
        attack = Attack(next(self._counter), config, self._settings)
        self._attacks[attack.id] = attack
        self._events.push("intruder", f"Ataque #{attack.id} iniciado ({attack.total} requisicoes)")
        self._runtime.submit(self._execute(attack))
        return attack

    async def _execute(self, attack):
        try:
            await attack.run()
        except Exception as exc:
            attack.state = "erro"
            attack.message = repr(exc)
            self._events.push("error", f"Ataque #{attack.id} falhou: {exc!r}")
        else:
            self._events.push("intruder", f"Ataque #{attack.id} {attack.state}")

    def get(self, attack_id):
        return self._attacks.get(attack_id)

    def listing(self):
        return [
            {
                "id": attack.id,
                "state": attack.state,
                "total": attack.total,
                "done": attack.done,
                "target": f"{attack.config['host']}:{attack.config['port']}",
            }
            for attack in self._attacks.values()
        ]
