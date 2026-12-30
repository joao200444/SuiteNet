import json
import re
import threading

from ..paths import DATA

DEFAULTS = {
    "listen_host": "127.0.0.1",
    "listen_port": 8080,
    "mitm": True,
    "upstream_verify": False,
    "strip_accept_encoding": True,
    "intercept_requests": False,
    "intercept_responses": False,
    "intercept_only_scope": False,
    "scope_include": [],
    "scope_exclude": [],
    "tls_passthrough": [],
    "rules": [],
    "history_limit": 20000,
    "upstream_timeout": 30,
}

PATTERN_KEYS = ("scope_include", "scope_exclude", "tls_passthrough")


def _compile_all(patterns):
    compiled = []
    for pattern in patterns:
        try:
            compiled.append(re.compile(pattern, re.IGNORECASE))
        except re.error as exc:
            raise ValueError(f"Regex invalida '{pattern}': {exc}") from exc
    return compiled


class Settings:
    def __init__(self, path=None):
        self._lock = threading.RLock()
        self._path = path or (DATA / "settings.json")
        self._data = dict(DEFAULTS)
        self._compiled = {key: [] for key in PATTERN_KEYS}
        self.load()

    def load(self):
        with self._lock:
            if self._path.exists():
                try:
                    stored = json.loads(self._path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    stored = {}
                for key in DEFAULTS:
                    if key in stored:
                        self._data[key] = stored[key]
            self._refresh_patterns()

    def save(self):
        with self._lock:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            self._path.write_text(json.dumps(self._data, indent=2), encoding="utf-8")

    def _refresh_patterns(self):
        for key in PATTERN_KEYS:
            try:
                self._compiled[key] = _compile_all(self._data[key])
            except ValueError:
                self._compiled[key] = []

    def get(self, key):
        with self._lock:
            return self._data[key]

    def snapshot(self):
        with self._lock:
            return json.loads(json.dumps(self._data))

    def update(self, values):
        with self._lock:
            staged = dict(self._data)
            for key, value in values.items():
                if key not in DEFAULTS:
                    continue
                staged[key] = self._coerce(key, value)
            for key in PATTERN_KEYS:
                _compile_all(staged[key])
            self._data = staged
            self._refresh_patterns()
            self.save()
            return self.snapshot()

    def _coerce(self, key, value):
        default = DEFAULTS[key]
        if isinstance(default, bool):
            return bool(value)
        if isinstance(default, int):
            return int(value)
        if isinstance(default, list):
            if not isinstance(value, list):
                raise ValueError(f"{key} precisa ser uma lista")
            if key in PATTERN_KEYS:
                return [str(item).strip() for item in value if str(item).strip()]
            return value
        return str(value)

    def in_scope(self, url):
        with self._lock:
            for pattern in self._compiled["scope_exclude"]:
                if pattern.search(url):
                    return False
            includes = self._compiled["scope_include"]
            if not includes:
                return True
            return any(pattern.search(url) for pattern in includes)

    def passthrough(self, host):
        with self._lock:
            return any(pattern.search(host) for pattern in self._compiled["tls_passthrough"])
