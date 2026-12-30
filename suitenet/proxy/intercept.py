import itertools
import threading
import time
from dataclasses import dataclass, field


MAX_PENDING = 150


@dataclass
class Decision:
    action: str
    text: str = ""
    enc: str = "utf-8"


@dataclass
class Pending:
    id: int
    kind: str
    method: str
    url: str
    host: str
    text: str
    enc: str
    created: float = field(default_factory=time.time)
    future: object = None


class InterceptQueue:
    def __init__(self, runtime, events):
        self._runtime = runtime
        self._events = events
        self._items = {}
        self._ids = itertools.count(1)
        self._lock = threading.Lock()

    async def hold(self, kind, method, url, host, text, enc):
        loop = self._runtime.loop
        future = loop.create_future()
        item = Pending(next(self._ids), kind, method, url, host, text, enc, future=future)
        with self._lock:
            self._items[item.id] = item
            overflow = sorted(self._items.values(), key=lambda entry: entry.id)[:-MAX_PENDING]
        for old in overflow:
            self._resolve(old.future, Decision("forward", old.text, old.enc))
        self._events.push("intercept", f"Retido ({kind}): {method} {url}")
        try:
            return await future
        finally:
            with self._lock:
                self._items.pop(item.id, None)

    def decide(self, item_id, action, text="", enc="utf-8"):
        with self._lock:
            item = self._items.get(item_id)
        if item is None:
            return False
        decision = Decision(action, text or item.text, enc or item.enc)
        self._runtime.call(self._resolve, item.future, decision)
        return True

    @staticmethod
    def _resolve(future, decision):
        if not future.done():
            future.set_result(decision)

    def release_all(self, action="forward"):
        with self._lock:
            items = list(self._items.values())
        for item in items:
            self._runtime.call(self._resolve, item.future, Decision(action, item.text, item.enc))

    def snapshot(self):
        with self._lock:
            items = sorted(self._items.values(), key=lambda entry: entry.id)
        return [
            {
                "id": item.id,
                "kind": item.kind,
                "method": item.method,
                "url": item.url,
                "host": item.host,
                "size": len(item.text),
                "age": round(time.time() - item.created, 1),
            }
            for item in items
        ]

    def get(self, item_id):
        with self._lock:
            item = self._items.get(item_id)
        if item is None:
            return None
        return {"id": item.id, "text": item.text, "enc": item.enc}

    def count(self):
        with self._lock:
            return len(self._items)
