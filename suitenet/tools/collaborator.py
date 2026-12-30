import asyncio
import secrets
import socket
import threading
import time

from ..http.message import ProtocolError, read_head

KEEP = 2000
MAX_PREVIEW = 600


def lan_address():
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("10.255.255.255", 1))
        return probe.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        probe.close()


class Collaborator:
    def __init__(self, runtime, events):
        self._runtime = runtime
        self._events = events
        self._server = None
        self._lock = threading.Lock()
        self._items = []
        self._counter = 0
        self.bind = "127.0.0.1"
        self.port = 0
        self.public = "127.0.0.1"

    @property
    def running(self):
        return self._server is not None

    async def _serve(self, bind, port):
        self._server = await asyncio.start_server(self._handle, bind, port)
        self.port = self._server.sockets[0].getsockname()[1]

    def start(self, bind="127.0.0.1", port=0, public=""):
        if self.running:
            raise ValueError("O Collaborator ja esta ativo")
        self.bind = bind or "127.0.0.1"
        self._runtime.run(self._serve(self.bind, int(port)), 10)
        if public:
            self.public = public
        elif self.bind in ("0.0.0.0", "::"):
            self.public = lan_address()
        else:
            self.public = self.bind
        self._events.push("collab", f"Collaborator ouvindo em {self.bind}:{self.port}")

    async def _close(self):
        self._server.close()
        await self._server.wait_closed()
        self._server = None

    def stop(self):
        if self.running:
            self._runtime.run(self._close(), 10)
            self._events.push("collab", "Collaborator parado")

    async def _handle(self, reader, writer):
        peer = writer.get_extra_info("peername") or ("?", 0)
        try:
            head = await asyncio.wait_for(read_head(reader), 10)
            if head is None:
                return
            text = head.decode("latin-1")
            lines = text.split("\r\n")
            parts = lines[0].split(" ")
            method = parts[0] if parts else ""
            target = parts[1] if len(parts) > 1 else "/"
            headers = {}
            for line in lines[1:]:
                key, _, value = line.partition(":")
                headers[key.strip().lower()] = value.strip()
            token = target.lstrip("/").split("/")[0].split("?")[0]
            self._record(peer[0], method, target, headers, token, text)
            body = b"SuiteNet Collaborator"
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n"
                + f"Content-Length: {len(body)}\r\n\r\n".encode()
                + body
            )
            await writer.drain()
        except (ProtocolError, asyncio.TimeoutError, ConnectionError, OSError):
            pass
        finally:
            writer.close()

    def _record(self, ip, method, target, headers, token, text):
        with self._lock:
            self._counter += 1
            self._items.append(
                {
                    "id": self._counter,
                    "time": time.strftime("%H:%M:%S"),
                    "ts": time.time(),
                    "ip": ip,
                    "method": method,
                    "path": target,
                    "token": token,
                    "host": headers.get("host", ""),
                    "agent": headers.get("user-agent", ""),
                    "raw": text[:MAX_PREVIEW],
                }
            )
            del self._items[:-KEEP]
        self._events.push("collab", f"Interacao de {ip}: {method} {target}")

    def new_token(self):
        return secrets.token_hex(6)

    def url_for(self, token):
        return f"http://{self.public}:{self.port}/{token}"

    def since(self, last=0):
        with self._lock:
            items = [item for item in self._items if item["id"] > last]
            newest = self._items[-1]["id"] if self._items else last
        return items, newest

    def hits(self, token):
        with self._lock:
            return [item for item in self._items if item["token"] == token]

    def clear(self):
        with self._lock:
            self._items.clear()

    def state(self):
        return {
            "running": self.running,
            "bind": self.bind,
            "port": self.port,
            "public": self.public,
            "count": len(self._items),
        }
