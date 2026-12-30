import base64
import itertools
import json
import re
import threading
import time
from dataclasses import dataclass

from ..http.codec import MAX_DISPLAY, decompress, to_text
from ..http.message import Response, header_value, split_head

STATIC_EXT = re.compile(r"\.(css|js|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|mp4|mp3)(\?|$)", re.I)


@dataclass
class Entry:
    id: int
    ts: float
    scheme: str
    host: str
    port: int
    method: str
    path: str
    status: int
    length: int
    mime: str
    ms: int
    req_raw: bytes
    resp_raw: bytes
    source: str = "proxy"
    comment: str = ""
    error: str = ""

    def url(self):
        default = 443 if self.scheme == "https" else 80
        authority = self.host if self.port == default else f"{self.host}:{self.port}"
        return f"{self.scheme}://{authority}{self.path}"

    def row(self):
        return {
            "id": self.id,
            "ts": self.ts,
            "time": time.strftime("%H:%M:%S", time.localtime(self.ts)),
            "scheme": self.scheme,
            "host": self.host,
            "port": self.port,
            "method": self.method,
            "path": self.path,
            "status": self.status,
            "length": self.length,
            "mime": self.mime,
            "ms": self.ms,
            "source": self.source,
            "comment": self.comment,
            "error": self.error,
            "url": self.url(),
        }


TOOL_SOURCES = ("scanner", "crawler", "discovery")


def mime_of(response_raw):
    if not response_raw:
        return ""
    head, _ = split_head(response_raw)
    try:
        response = Response.from_raw(head + b"\r\n\r\n")
    except Exception:
        return ""
    value = response.header("Content-Type", "") or ""
    kind = value.split(";")[0].strip().lower()
    if "html" in kind:
        return "HTML"
    if "json" in kind:
        return "JSON"
    if "xml" in kind:
        return "XML"
    if "javascript" in kind or "ecmascript" in kind:
        return "script"
    if kind == "text/css":
        return "CSS"
    if kind.startswith("image/"):
        return "imagem"
    if kind.startswith("text/"):
        return "texto"
    return kind.split("/")[-1][:12]


class History:
    def __init__(self, settings):
        self._settings = settings
        self._entries = []
        self._by_id = {}
        self._ids = itertools.count(1)
        self._lock = threading.Lock()

    def add(self, **fields):
        with self._lock:
            entry = Entry(id=next(self._ids), ts=time.time(), **fields)
            self._entries.append(entry)
            self._by_id[entry.id] = entry
            limit = int(self._settings.get("history_limit"))
            while len(self._entries) > limit:
                removed = self._entries.pop(0)
                self._by_id.pop(removed.id, None)
            return entry

    def get(self, entry_id):
        with self._lock:
            return self._by_id.get(entry_id)

    def count(self):
        with self._lock:
            return len(self._entries)

    def clear(self):
        with self._lock:
            self._entries.clear()
            self._by_id.clear()

    def delete(self, ids):
        wanted = set(ids)
        with self._lock:
            self._entries = [entry for entry in self._entries if entry.id not in wanted]
            for entry_id in wanted:
                self._by_id.pop(entry_id, None)

    def comment(self, entry_id, text):
        entry = self.get(entry_id)
        if entry:
            entry.comment = text[:500]
        return entry is not None

    def _match(self, entry, filters):
        if entry.source in TOOL_SOURCES and not filters.get("tool_traffic"):
            return False
        query = (filters.get("q") or "").strip().lower()
        if query:
            haystack = f"{entry.host} {entry.path} {entry.method} {entry.status} {entry.comment}".lower()
            if query not in haystack:
                return False
        methods = filters.get("methods") or []
        if methods and entry.method not in methods:
            return False
        classes = filters.get("status") or []
        if classes and f"{entry.status // 100}xx" not in classes:
            return False
        mimes = filters.get("mime") or []
        if mimes and entry.mime not in mimes:
            return False
        if filters.get("hide_static") and STATIC_EXT.search(entry.path):
            return False
        if filters.get("scope_only") and not self._settings.in_scope(entry.url()):
            return False
        if filters.get("only_errors") and not (entry.status >= 400 or entry.error):
            return False
        return True

    def rows(self, since=0, filters=None, limit=5000):
        filters = filters or {}
        with self._lock:
            snapshot = [entry for entry in self._entries if entry.id > since]
        matched = [entry.row() for entry in snapshot if self._match(entry, filters)]
        return matched[-limit:]

    def all_entries(self):
        with self._lock:
            return list(self._entries)

    def detail(self, entry_id):
        entry = self.get(entry_id)
        if entry is None:
            return None
        req_text, req_enc = to_text(entry.req_raw[:MAX_DISPLAY])
        resp_bytes = entry.resp_raw
        note = ""
        if resp_bytes:
            head, body = split_head(resp_bytes)
            encoding = header_value(
                Response.from_raw(head + b"\r\n\r\n").headers, "Content-Encoding", ""
            )
            body, changed = decompress(body, encoding)
            if changed:
                note = f"Corpo descomprimido ({encoding})"
                resp_bytes = head + b"\r\n\r\n" + body
        truncated = len(resp_bytes) > MAX_DISPLAY
        resp_text, resp_enc = to_text(resp_bytes[:MAX_DISPLAY])
        return {
            **entry.row(),
            "req": {"text": req_text, "enc": req_enc},
            "resp": {"text": resp_text, "enc": resp_enc},
            "note": note,
            "truncated": truncated,
            "req_size": len(entry.req_raw),
            "resp_size": len(entry.resp_raw),
        }

    def export(self):
        return [
            {
                **{
                    key: value
                    for key, value in entry.__dict__.items()
                    if key not in ("req_raw", "resp_raw")
                },
                "req_raw": base64.b64encode(entry.req_raw).decode("ascii"),
                "resp_raw": base64.b64encode(entry.resp_raw).decode("ascii"),
            }
            for entry in self.all_entries()
        ]

    def import_entries(self, items):
        with self._lock:
            for item in items:
                entry = Entry(
                    id=next(self._ids),
                    ts=item.get("ts", time.time()),
                    scheme=item["scheme"],
                    host=item["host"],
                    port=item["port"],
                    method=item["method"],
                    path=item["path"],
                    status=item["status"],
                    length=item["length"],
                    mime=item.get("mime", ""),
                    ms=item.get("ms", 0),
                    req_raw=base64.b64decode(item["req_raw"]),
                    resp_raw=base64.b64decode(item["resp_raw"]),
                    source=item.get("source", "proxy"),
                    comment=item.get("comment", ""),
                    error=item.get("error", ""),
                )
                self._entries.append(entry)
                self._by_id[entry.id] = entry


def save_project(path, history, settings):
    payload = {"version": 1, "settings": settings.snapshot(), "history": history.export()}
    path.write_text(json.dumps(payload), encoding="utf-8")


def load_project(path, history):
    payload = json.loads(path.read_text(encoding="utf-8"))
    history.clear()
    history.import_entries(payload.get("history", []))
    return len(payload.get("history", []))
