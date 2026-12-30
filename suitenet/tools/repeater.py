import asyncio
import ssl

from ..core.history import mime_of
from ..http.codec import decompress, from_text, to_text
from ..http.message import ProtocolError, Request, split_head, Response
from ..proxy.upstream import fetch


def build_request(text, enc, host, port, tls):
    scheme = "https" if tls else "http"
    return Request.from_raw(from_text(text, enc), scheme, host, int(port)).finalize()


def render_response(response):
    head, body = split_head(response.raw())
    encoding = response.header("Content-Encoding", "")
    body, changed = decompress(body, encoding)
    raw = head + b"\r\n\r\n" + body
    text, enc = to_text(raw)
    return {"text": text, "enc": enc, "decompressed": changed}


class Repeater:
    def __init__(self, settings, history):
        self._settings = settings
        self._history = history

    async def send(self, text, enc, host, port, tls):
        try:
            request = build_request(text, enc, host, port, tls)
        except (ProtocolError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}
        try:
            response = await fetch(
                request,
                bool(self._settings.get("upstream_verify")),
                float(self._settings.get("upstream_timeout")),
            )
        except (OSError, asyncio.TimeoutError, ProtocolError, ssl.SSLError) as exc:
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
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
            source="repeater",
        )
        return {
            "ok": True,
            "status": response.status,
            "reason": response.reason,
            "length": len(response.body),
            "ms": int(response.elapsed * 1000),
            "response": render_response(response),
            "history_id": entry.id,
        }
