import asyncio
import ssl

from ..core.history import mime_of
from ..http.codec import from_text, to_text
from ..http.message import (
    LIMIT,
    ProtocolError,
    Request,
    Response,
    parse_request_head,
    read_body,
    read_head,
    split_target,
)

MAX_HELD_BODY = 512 * 1024
BINARY_TYPES = ("image/", "video/", "audio/", "font/", "application/octet-stream", "application/zip", "application/wasm")
from .upstream import fetch, open_upstream

INFO_HOSTS = ("suitenet", "suitenet.local")


class ProxyServer:
    def __init__(self, settings, history, events, intercept, rules, certs):
        self._settings = settings
        self._history = history
        self._events = events
        self._intercept = intercept
        self._rules = rules
        self._certs = certs
        self._server = None
        self._tasks = set()

    @property
    def running(self):
        return self._server is not None

    def address(self):
        return self._settings.get("listen_host"), int(self._settings.get("listen_port"))

    async def start(self):
        if self._server is not None:
            return
        host, port = self.address()
        self._server = await asyncio.start_server(self._handle, host, port, limit=LIMIT)
        self._events.push("proxy", f"Proxy ouvindo em {host}:{port}")

    async def stop(self):
        server, self._server = self._server, None
        if server is None:
            return
        server.close()
        self._intercept.release_all("drop")
        tasks = list(self._tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.wait(tasks, timeout=3)
        try:
            await asyncio.wait_for(server.wait_closed(), 3)
        except asyncio.TimeoutError:
            pass
        self._events.push("proxy", "Proxy parado")

    async def _handle(self, reader, writer):
        task = asyncio.current_task()
        self._tasks.add(task)
        try:
            await self._serve(reader, writer)
        except asyncio.CancelledError:
            pass
        except (ConnectionError, ssl.SSLError, ProtocolError, asyncio.IncompleteReadError) as exc:
            self._events.push("error", f"Conexao encerrada: {exc}")
        except Exception as exc:
            self._events.push("error", f"Erro interno do proxy: {exc!r}")
        finally:
            self._tasks.discard(task)
            writer.close()
            try:
                await writer.wait_closed()
            except (ssl.SSLError, ConnectionError, OSError):
                pass

    async def _serve(self, reader, writer):
        scheme, host, port, wrapped = "http", "", 80, False
        while True:
            head = await read_head(reader)
            if head is None:
                return
            request = parse_request_head(head)
            if request.method == "CONNECT":
                opened = await self._connect(request, reader, writer)
                if opened is None:
                    return
                scheme, host, port = opened
                wrapped = True
                continue
            request.body = await read_body(reader, request.headers)
            if wrapped:
                request.scheme, request.host, request.port = scheme, host, port
            else:
                self._resolve_target(request)
            keep = await self._exchange(request, reader, writer)
            if not keep:
                return

    def _resolve_target(self, request):
        if request.target.lower().startswith(("http://", "https://")):
            request.scheme, request.host, request.port, request.target = split_target(request.target)
            return
        authority = request.header("Host", "")
        name, _, port = authority.partition(":")
        request.scheme = "http"
        request.host = name
        request.port = int(port) if port.isdigit() else 80

    async def _connect(self, request, reader, writer):
        name, _, port_text = request.target.rpartition(":")
        host = name.strip("[]") or request.target
        port = int(port_text) if port_text.isdigit() else 443
        self._events.push("proxy", f"CONNECT {host}:{port}")
        writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        await writer.drain()
        if not self._settings.get("mitm") or self._settings.passthrough(host):
            await self._tunnel_raw(host, port, reader, writer)
            return None
        try:
            await writer.start_tls(self._certs.context_for(host))
        except (ssl.SSLError, ConnectionError, OSError) as exc:
            self._events.push("error", f"Handshake TLS falhou para {host}: {exc}")
            return None
        return "https", host, port

    async def _tunnel_raw(self, host, port, reader, writer):
        try:
            up_reader, up_writer = await open_upstream(
                "http", host, port, False, float(self._settings.get("upstream_timeout"))
            )
        except (OSError, asyncio.TimeoutError) as exc:
            self._events.push("error", f"Tunel para {host}:{port} falhou: {exc}")
            return
        await self._pipe(reader, writer, up_reader, up_writer)

    async def _pipe(self, client_reader, client_writer, up_reader, up_writer):
        async def pump(source, target):
            try:
                while True:
                    chunk = await source.read(65536)
                    if not chunk:
                        break
                    target.write(chunk)
                    await target.drain()
            except (ConnectionError, ssl.SSLError, OSError):
                pass
            finally:
                target.close()

        await asyncio.gather(pump(client_reader, up_writer), pump(up_reader, client_writer))

    def _info_response(self, request):
        if request.target.startswith("/cert"):
            body = self._certs.der_path.read_bytes()
            headers = [
                ("Content-Type", "application/x-x509-ca-cert"),
                ("Content-Disposition", 'attachment; filename="suitenet-ca.cer"'),
                ("Content-Length", str(len(body))),
            ]
            return Response("HTTP/1.1", 200, "OK", headers, body)
        html = (
            "<!doctype html><meta charset=utf-8><title>SuiteNet</title>"
            "<body style='font-family:sans-serif;background:#0b0b0f;color:#eee;padding:40px'>"
            "<h1 style='color:#a78bfa'>SuiteNet</h1>"
            "<p><a style='color:#a78bfa' href='/cert'>Baixar certificado da CA</a></p></body>"
        )
        return Response.synthetic(200, "OK", html, "text/html; charset=utf-8").normalize()

    async def _exchange(self, request, reader, writer):
        if request.host.lower() in INFO_HOSTS:
            writer.write(self._info_response(request).raw())
            await writer.drain()
            return False
        if self._settings.get("strip_accept_encoding"):
            request.remove_header("Accept-Encoding")
        request = self._rules.apply_request(request)
        upgrade = (request.header("Upgrade", "") or "").lower()
        if upgrade == "websocket":
            await self._websocket(request, reader, writer)
            return False

        in_scope = self._settings.in_scope(request.url())
        hold_request = (
            self._settings.get("intercept_requests")
            and (in_scope or not self._settings.get("intercept_only_scope"))
            and self._editable(request)
        )
        if hold_request:
            request, dropped = await self._hold_request(request)
            if dropped:
                self._record(request, None, "descartada pelo usuario")
                return False

        keep = self._wants_keepalive(request)
        try:
            response = await fetch(
                request,
                bool(self._settings.get("upstream_verify")),
                float(self._settings.get("upstream_timeout")),
            )
        except (OSError, asyncio.TimeoutError, ProtocolError, ssl.SSLError, ConnectionError) as exc:
            message = f"Falha ao contatar {request.host}:{request.port}: {exc}"
            self._events.push("warn", message)
            response = Response.synthetic(502, "Bad Gateway", message).normalize()
            self._record(request, response, message)
            writer.write(response.raw())
            await writer.drain()
            return False

        response = self._rules.apply_response(response)
        hold_response = (
            self._settings.get("intercept_responses")
            and (in_scope or not self._settings.get("intercept_only_scope"))
            and self._editable(response)
        )
        if hold_response:
            response, dropped = await self._hold_response(request, response)
            if dropped:
                self._record(request, None, "resposta descartada pelo usuario")
                return False

        response.set_header("Connection", "keep-alive" if keep else "close")
        writer.write(response.raw())
        await writer.drain()
        self._record(request, response, "")
        return keep

    @staticmethod
    def _editable(message):
        if len(message.body) > MAX_HELD_BODY:
            return False
        kind = (message.header("Content-Type", "") or "").lower()
        return not kind.startswith(BINARY_TYPES)

    @staticmethod
    def _wants_keepalive(request):
        connection = (request.header("Connection", "") or "").lower()
        if request.version.upper() == "HTTP/1.0":
            return "keep-alive" in connection
        return "close" not in connection

    async def _hold_request(self, request):
        text, enc = to_text(request.raw())
        decision = await self._intercept.hold(
            "request", request.method, request.url(), request.host, text, enc
        )
        if decision.action == "drop":
            return request, True
        try:
            edited = Request.from_raw(
                from_text(decision.text, decision.enc),
                request.scheme,
                request.host,
                request.port,
            )
        except ProtocolError as exc:
            self._events.push("error", f"Edicao invalida, enviando original: {exc}")
            return request, False
        return edited.finalize(), False

    async def _hold_response(self, request, response):
        text, enc = to_text(response.raw())
        decision = await self._intercept.hold(
            "response", request.method, request.url(), request.host, text, enc
        )
        if decision.action == "drop":
            return response, True
        try:
            edited = Response.from_raw(from_text(decision.text, decision.enc))
        except ProtocolError as exc:
            self._events.push("error", f"Edicao invalida, enviando original: {exc}")
            return response, False
        edited.elapsed = response.elapsed
        return edited.normalize(), False

    async def _websocket(self, request, reader, writer):
        self._events.push("proxy", f"WebSocket {request.url()}")
        try:
            up_reader, up_writer = await open_upstream(
                request.scheme,
                request.host,
                request.port,
                bool(self._settings.get("upstream_verify")),
                float(self._settings.get("upstream_timeout")),
            )
        except (OSError, asyncio.TimeoutError, ssl.SSLError) as exc:
            self._events.push("error", f"WebSocket falhou: {exc}")
            return
        up_writer.write(request.raw())
        await up_writer.drain()
        self._record(request, Response("HTTP/1.1", 101, "Switching Protocols"), "")
        await self._pipe(reader, writer, up_reader, up_writer)

    def _record(self, request, response, error):
        raw_response = response.raw() if response else b""
        self._history.add(
            scheme=request.scheme,
            host=request.host,
            port=request.port,
            method=request.method,
            path=request.target,
            status=response.status if response else 0,
            length=len(response.body) if response else 0,
            mime=mime_of(raw_response),
            ms=int(response.elapsed * 1000) if response else 0,
            req_raw=request.raw(),
            resp_raw=raw_response,
            error=error,
        )
