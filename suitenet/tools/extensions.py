import importlib.util
import traceback

from ..paths import EXTENSIONS

SAMPLE = '''NAME = "Exemplo"
DESCRIPTION = "Marca toda requisicao com um cabecalho e acusa cookies sem HttpOnly. Renomeie para exemplo.py para ativar."


def on_request(request):
    request.set_header("X-SuiteNet", "1")
    return request


def on_response(response):
    return response


def scan(entry):
    return []
'''


class Extension:
    def __init__(self, path, module, error=""):
        self.path = path
        self.module = module
        self.error = error
        self.name = getattr(module, "NAME", path.stem) if module else path.stem
        self.description = getattr(module, "DESCRIPTION", "") if module else ""
        self.failures = 0


class ExtensionManager:
    def __init__(self, events):
        self._events = events
        self._items = []
        EXTENSIONS.mkdir(parents=True, exist_ok=True)
        sample = EXTENSIONS / "_exemplo.py"
        if not any(EXTENSIONS.glob("*.py")):
            sample.write_text(SAMPLE, encoding="utf-8")
        self.reload()

    def reload(self):
        loaded = []
        for path in sorted(EXTENSIONS.glob("*.py")):
            if path.name.startswith("_"):
                continue
            try:
                spec = importlib.util.spec_from_file_location(f"suitenet_ext_{path.stem}", path)
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                loaded.append(Extension(path, module))
            except Exception:
                detail = traceback.format_exc().strip().splitlines()[-1]
                loaded.append(Extension(path, None, detail))
                self._events.push("warn", f"Extensao {path.name} nao carregou: {detail}")
        self._items = loaded
        return self.listing()

    def listing(self):
        return [
            {
                "file": item.path.name,
                "name": item.name,
                "description": item.description,
                "error": item.error,
                "hooks": [hook for hook in ("on_request", "on_response", "scan") if item.module and hasattr(item.module, hook)],
                "failures": item.failures,
            }
            for item in self._items
        ]

    def _call(self, item, hook, *args):
        func = getattr(item.module, hook, None) if item.module else None
        if func is None:
            return None
        try:
            return func(*args)
        except Exception as exc:
            item.failures += 1
            self._events.push("warn", f"Extensao {item.name}.{hook}: {exc!r}")
            return None

    def request(self, request):
        for item in self._items:
            result = self._call(item, "on_request", request)
            if result is not None:
                request = result
        return request

    def response(self, response):
        for item in self._items:
            result = self._call(item, "on_response", response)
            if result is not None:
                response = result
        return response

    def scan(self, entries):
        issues = []
        for item in self._items:
            for entry in entries:
                found = self._call(item, "scan", entry)
                for issue in found or []:
                    if isinstance(issue, dict) and issue.get("name"):
                        issue.setdefault("severity", "Info")
                        issue.setdefault("confidence", "Provavel")
                        issue.setdefault("detail", "")
                        issue.setdefault("host", entry.host)
                        issue.setdefault("path", entry.path.split("?")[0])
                        issue.setdefault("url", entry.url())
                        issue.setdefault("entry", entry.id)
                        issues.append(issue)
        return issues
