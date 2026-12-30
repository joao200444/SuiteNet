import asyncio
from dataclasses import dataclass, field
from urllib.parse import urlsplit

LIMIT = 4 * 1024 * 1024
MAX_BODY = 256 * 1024 * 1024
BODY_METHODS = ("POST", "PUT", "PATCH")


class ProtocolError(Exception):
    pass


def split_head(data):
    index = data.find(b"\r\n\r\n")
    if index >= 0:
        return data[:index], data[index + 4 :]
    index = data.find(b"\n\n")
    if index >= 0:
        return data[:index], data[index + 2 :]
    return data, b""


def parse_header_lines(lines):
    headers = []
    for line in lines:
        if not line.strip():
            continue
        name, separator, value = line.partition(":")
        if not separator:
            raise ProtocolError(f"Cabecalho invalido: {line!r}")
        headers.append((name.strip(), value.strip()))
    return headers


def header_value(headers, name, default=None):
    lowered = name.lower()
    for key, value in headers:
        if key.lower() == lowered:
            return value
    return default


def drop_header(headers, name):
    lowered = name.lower()
    return [(key, value) for key, value in headers if key.lower() != lowered]


def put_header(headers, name, value):
    lowered = name.lower()
    replaced = False
    result = []
    for key, current in headers:
        if key.lower() == lowered:
            if not replaced:
                result.append((key, value))
                replaced = True
            continue
        result.append((key, current))
    if not replaced:
        result.append((name, value))
    return result


def serialize_headers(headers):
    return b"".join(f"{key}: {value}\r\n".encode("latin-1", "replace") for key, value in headers)


def default_port(scheme):
    return 443 if scheme == "https" else 80


@dataclass
class Request:
    method: str
    target: str
    version: str = "HTTP/1.1"
    headers: list = field(default_factory=list)
    body: bytes = b""
    scheme: str = "http"
    host: str = ""
    port: int = 80

    def header(self, name, default=None):
        return header_value(self.headers, name, default)

    def set_header(self, name, value):
        self.headers = put_header(self.headers, name, value)

    def remove_header(self, name):
        self.headers = drop_header(self.headers, name)

    def finalize(self):
        self.headers = drop_header(self.headers, "Transfer-Encoding")
        has_length = self.header("Content-Length") is not None
        if self.body or has_length or self.method.upper() in BODY_METHODS:
            self.headers = put_header(self.headers, "Content-Length", str(len(self.body)))
        return self

    def url(self):
        default = default_port(self.scheme)
        authority = self.host if self.port == default else f"{self.host}:{self.port}"
        return f"{self.scheme}://{authority}{self.target}"

    def raw(self):
        line = f"{self.method} {self.target} {self.version}\r\n".encode("latin-1", "replace")
        return line + serialize_headers(self.headers) + b"\r\n" + self.body

    def wire(self):
        clone = Request(
            self.method,
            self.target,
            self.version,
            list(self.headers),
            self.body,
            self.scheme,
            self.host,
            self.port,
        )
        clone.remove_header("Proxy-Connection")
        clone.remove_header("Expect")
        clone.set_header("Connection", "close")
        return clone.finalize().raw()

    @classmethod
    def from_raw(cls, raw, scheme="http", host="", port=None):
        head, body = split_head(raw)
        lines = head.decode("latin-1").replace("\r\n", "\n").split("\n")
        first = lines[0].strip()
        if not first:
            raise ProtocolError("Requisicao vazia")
        parts = first.split(" ")
        if len(parts) < 2:
            raise ProtocolError(f"Linha de requisicao invalida: {first!r}")
        method = parts[0].upper()
        if len(parts) >= 3 and parts[-1].upper().startswith("HTTP/"):
            version = parts[-1]
            target = " ".join(parts[1:-1])
        else:
            version = "HTTP/1.1"
            target = " ".join(parts[1:])
        headers = parse_header_lines(lines[1:])
        content_type = header_value(headers, "Content-Type", "") or ""
        if "multipart" in content_type.lower() and b"\r\n" not in body:
            body = body.replace(b"\n", b"\r\n")
        resolved_port = port if port else default_port(scheme)
        return cls(method, target, version, headers, body, scheme, host, resolved_port)


@dataclass
class Response:
    version: str = "HTTP/1.1"
    status: int = 0
    reason: str = ""
    headers: list = field(default_factory=list)
    body: bytes = b""
    elapsed: float = 0.0

    def header(self, name, default=None):
        return header_value(self.headers, name, default)

    def set_header(self, name, value):
        self.headers = put_header(self.headers, name, value)

    def remove_header(self, name):
        self.headers = drop_header(self.headers, name)

    def normalize(self):
        self.headers = drop_header(self.headers, "Transfer-Encoding")
        self.headers = put_header(self.headers, "Content-Length", str(len(self.body)))
        return self

    def raw(self):
        line = f"{self.version} {self.status} {self.reason}\r\n".encode("latin-1", "replace")
        return line + serialize_headers(self.headers) + b"\r\n" + self.body

    @classmethod
    def from_raw(cls, raw):
        head, body = split_head(raw)
        lines = head.decode("latin-1").replace("\r\n", "\n").split("\n")
        first = lines[0].strip().split(" ", 2)
        if len(first) < 2 or not first[0].upper().startswith("HTTP/"):
            raise ProtocolError(f"Linha de status invalida: {lines[0]!r}")
        try:
            status = int(first[1])
        except ValueError as exc:
            raise ProtocolError(f"Status invalido: {first[1]!r}") from exc
        reason = first[2] if len(first) > 2 else ""
        return cls(first[0], status, reason, parse_header_lines(lines[1:]), body)

    @classmethod
    def synthetic(cls, status, reason, text, content_type="text/plain; charset=utf-8"):
        body = text.encode("utf-8")
        headers = [("Content-Type", content_type), ("Content-Length", str(len(body)))]
        return cls("HTTP/1.1", status, reason, headers, body)


async def read_head(reader):
    while True:
        try:
            data = await reader.readuntil(b"\r\n\r\n")
        except asyncio.IncompleteReadError as exc:
            if not exc.partial.strip():
                return None
            raise ProtocolError("Cabecalho truncado") from exc
        except asyncio.LimitOverrunError as exc:
            raise ProtocolError("Cabecalho grande demais") from exc
        head = data[:-4]
        if head.strip():
            return head


async def read_chunked(reader):
    out = bytearray()
    while True:
        line = await reader.readline()
        if not line:
            raise ProtocolError("Chunk truncado")
        token = line.split(b";")[0].strip() or b"0"
        try:
            size = int(token, 16)
        except ValueError as exc:
            raise ProtocolError("Tamanho de chunk invalido") from exc
        if size == 0:
            while True:
                trailer = await reader.readline()
                if trailer in (b"\r\n", b"\n", b""):
                    break
            return bytes(out)
        out += await reader.readexactly(size)
        await reader.readexactly(2)
        if len(out) > MAX_BODY:
            raise ProtocolError("Corpo grande demais")


async def read_body(reader, headers, response=False, status=0, head_only=False):
    if response and (head_only or status in (204, 304) or 100 <= status < 200):
        return b""
    encoding = header_value(headers, "Transfer-Encoding", "") or ""
    if "chunked" in encoding.lower():
        return await read_chunked(reader)
    length = header_value(headers, "Content-Length")
    if length is not None:
        try:
            size = int(length)
        except ValueError as exc:
            raise ProtocolError("Content-Length invalido") from exc
        if size > MAX_BODY:
            raise ProtocolError("Corpo grande demais")
        return await reader.readexactly(size) if size else b""
    if response:
        return await reader.read(-1)
    return b""


def parse_request_head(head):
    lines = head.decode("latin-1").replace("\r\n", "\n").split("\n")
    parts = lines[0].strip().split(" ")
    if len(parts) != 3:
        raise ProtocolError(f"Linha de requisicao invalida: {lines[0]!r}")
    return Request(parts[0].upper(), parts[1], parts[2], parse_header_lines(lines[1:]))


def parse_response_head(head):
    lines = head.decode("latin-1").replace("\r\n", "\n").split("\n")
    parts = lines[0].strip().split(" ", 2)
    if len(parts) < 2 or not parts[0].upper().startswith("HTTP/"):
        raise ProtocolError(f"Linha de status invalida: {lines[0]!r}")
    try:
        status = int(parts[1])
    except ValueError as exc:
        raise ProtocolError("Status invalido") from exc
    reason = parts[2] if len(parts) > 2 else ""
    return Response(parts[0], status, reason, parse_header_lines(lines[1:]))


def split_target(target):
    parts = urlsplit(target)
    scheme = parts.scheme or "http"
    host = parts.hostname or ""
    port = parts.port or default_port(scheme)
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    return scheme, host, port, path
