import asyncio
import dataclasses
import json
import ssl
from urllib.parse import parse_qsl, quote, urlencode

from ..core.history import mime_of
from ..http.codec import decompress
from ..http.message import ProtocolError, Request
from ..proxy.upstream import fetch

BODY_LIMIT = 600_000


@dataclasses.dataclass
class Point:
    where: str
    name: str
    value: str
    index: int = 0


@dataclasses.dataclass
class Probe:
    status: int
    text: str
    length: int
    seconds: float
    headers: list
    response: object
    entry_id: int
    error: str = ""

    def header(self, name, default=None):
        lowered = name.lower()
        for key, value in self.headers:
            if key.lower() == lowered:
                return value
        return default


def request_from_entry(entry):
    request = Request.from_raw(entry.req_raw, entry.scheme, entry.host, entry.port)
    request.set_header("Accept-Encoding", "identity")
    return request.finalize()


def clone(request):
    return dataclasses.replace(request, headers=list(request.headers))


def _pairs(text):
    return parse_qsl(text, keep_blank_values=True)


def _encode(pairs):
    return urlencode(pairs, quote_via=quote, safe="")


def insertion_points(request):
    points = []
    _, _, query = request.target.partition("?")
    for index, (name, value) in enumerate(_pairs(query)):
        points.append(Point("query", name, value, index))
    content_type = (request.header("Content-Type", "") or "").lower()
    if request.body and "x-www-form-urlencoded" in content_type:
        text = request.body.decode("latin-1")
        for index, (name, value) in enumerate(_pairs(text)):
            points.append(Point("form", name, value, index))
    elif request.body and "json" in content_type:
        try:
            data = json.loads(request.body.decode("utf-8", "replace"))
        except ValueError:
            data = None
        if isinstance(data, dict):
            for key, value in data.items():
                if isinstance(value, (str, int, float)) and not isinstance(value, bool):
                    points.append(Point("json", str(key), str(value)))
    return points


def apply_point(request, point, value):
    updated = clone(request)
    if point.where == "query":
        path, _, query = request.target.partition("?")
        pairs = _pairs(query)
        pairs[point.index] = (point.name, value)
        updated.target = f"{path}?{_encode(pairs)}"
    elif point.where == "form":
        pairs = _pairs(request.body.decode("latin-1"))
        pairs[point.index] = (point.name, value)
        updated.body = _encode(pairs).encode("latin-1", "replace")
    elif point.where == "json":
        data = json.loads(request.body.decode("utf-8", "replace"))
        data[point.name] = value
        updated.body = json.dumps(data).encode("utf-8")
    return updated.finalize()


def fingerprint(request):
    path = request.target.partition("?")[0]
    names = sorted(point.name for point in insertion_points(request))
    return (request.method, request.host, request.port, path, tuple(names))


class Prober:
    def __init__(self, settings, history, source="scanner", concurrency=6):
        self._settings = settings
        self._history = history
        self._source = source
        self._concurrency = concurrency
        self._gate = None
        self.sent = 0

    def _semaphore(self):
        if self._gate is None:
            self._gate = asyncio.Semaphore(self._concurrency)
        return self._gate

    async def send(self, request):
        async with self._semaphore():
            try:
                response = await fetch(
                    request,
                    bool(self._settings.get("upstream_verify")),
                    float(self._settings.get("upstream_timeout")),
                )
            except (OSError, asyncio.TimeoutError, ProtocolError, ssl.SSLError) as exc:
                return Probe(0, "", 0, 0.0, [], None, 0, f"{type(exc).__name__}: {exc}")
        self.sent += 1
        body, _ = decompress(response.body, response.header("Content-Encoding", ""))
        entry = self._history.add(
            scheme=request.scheme,
            host=request.host,
            port=request.port,
            method=request.method,
            path=request.target,
            status=response.status,
            length=len(response.body),
            mime=mime_of(response.raw()),
            ms=int(response.elapsed * 1000),
            req_raw=request.raw(),
            resp_raw=response.raw(),
            source=self._source,
        )
        text = body[:BODY_LIMIT].decode("utf-8", "replace")
        return Probe(
            response.status,
            text,
            len(body),
            response.elapsed,
            list(response.headers),
            response,
            entry.id,
        )
