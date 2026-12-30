import asyncio
import re
from urllib.parse import urldefrag, urljoin, urlsplit

from .probe import Prober
from ..http.message import Request

LINK = re.compile(r"""(?:href|src|action|data-url|poster)\s*=\s*["']([^"'#][^"']*)["']""", re.I)
JS_URL = re.compile(r"""["'`](/[A-Za-z0-9_\-./]{2,}(?:\?[^"'`\s]*)?)["'`]""")
FORM = re.compile(r"<form\b(.*?)>(.*?)</form>", re.I | re.S)
INPUT = re.compile(r"<(?:input|textarea|select)\b[^>]*?name\s*=\s*[\"']([^\"']+)[\"']", re.I)
SKIP_SUFFIX = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".zip", ".pdf", ".css")
TEXTUAL = ("html", "javascript", "json", "xml", "text")
MAX_PAGE = 800_000


def _attribute(blob, name):
    match = re.search(name + r"""\s*=\s*["']([^"']*)["']""", blob, re.I)
    return match.group(1) if match else ""


def extract(base, text, content_type):
    links = set()
    forms = []
    for match in LINK.finditer(text):
        links.add(urljoin(base, match.group(1).strip()))
    if "javascript" in content_type:
        for match in JS_URL.finditer(text):
            links.add(urljoin(base, match.group(1)))
    for attrs, inner in FORM.findall(text):
        action = urljoin(base, _attribute(attrs, "action") or base)
        method = (_attribute(attrs, "method") or "GET").upper()
        forms.append({"action": action, "method": method, "fields": sorted(set(INPUT.findall(inner)))})
    return links, forms


def make_request(url, cookie):
    parts = urlsplit(url)
    target = parts.path or "/"
    if parts.query:
        target += "?" + parts.query
    scheme = parts.scheme
    port = parts.port or (443 if scheme == "https" else 80)
    request = Request("GET", target, "HTTP/1.1", [], b"", scheme, parts.hostname or "", port)
    authority = parts.hostname if port in (80, 443) else f"{parts.hostname}:{port}"
    request.set_header("Host", authority)
    request.set_header("User-Agent", "Mozilla/5.0 SuiteNet-Crawler")
    request.set_header("Accept", "*/*")
    request.set_header("Accept-Encoding", "identity")
    if cookie:
        request.set_header("Cookie", cookie)
    return request.finalize()


class Crawler:
    def __init__(self, settings, history, config):
        self._settings = settings
        self._history = history
        start = str(config.get("url", "")).strip()
        if "://" not in start:
            start = "https://" + start
        parts = urlsplit(start)
        if not parts.hostname:
            raise ValueError("URL inicial invalida")
        self.start = start
        self.host = parts.hostname.lower()
        self.depth = max(0, min(int(config.get("depth", 3)), 8))
        self.limit = max(1, min(int(config.get("max_pages", 150)), 2000))
        self.cookie = str(config.get("cookie", "")).strip()
        self.concurrency = max(1, min(int(config.get("concurrency", 6)), 16))

    def _allowed(self, url):
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or (parts.hostname or "").lower() != self.host:
            return False
        return not parts.path.lower().endswith(SKIP_SUFFIX)

    async def run(self, job):
        prober = Prober(self._settings, self._history, "crawler", self.concurrency)
        queue = asyncio.Queue()
        seen = {urldefrag(self.start)[0]}
        await queue.put((urldefrag(self.start)[0], 0, ""))
        job.total = 1
        lock = asyncio.Lock()

        async def worker():
            while not job.stopped:
                try:
                    url, depth, origin = await asyncio.wait_for(queue.get(), 1.5)
                except asyncio.TimeoutError:
                    if queue.empty():
                        return
                    continue
                probe = await prober.send(make_request(url, self.cookie))
                kind = (probe.header("Content-Type", "") or "").lower()
                links, forms = set(), []
                if probe.status and any(token in kind for token in TEXTUAL):
                    links, forms = extract(url, probe.text, kind)
                job.add(
                    {
                        "url": url,
                        "status": probe.status,
                        "length": probe.length,
                        "type": kind.split(";")[0],
                        "from": origin,
                        "forms": len(forms),
                        "error": probe.error,
                        "entry": probe.entry_id,
                    }
                )
                if depth < self.depth:
                    for form in forms:
                        job.add({"url": form["action"], "status": 0, "length": 0, "type": f"formulario {form['method']}", "from": url, "forms": len(form["fields"]), "error": ", ".join(form["fields"]), "entry": probe.entry_id})
                    async with lock:
                        for link in sorted(links):
                            clean = urldefrag(link)[0]
                            if clean in seen or not self._allowed(clean) or len(seen) >= self.limit:
                                continue
                            seen.add(clean)
                            job.grow()
                            await queue.put((clean, depth + 1, url))
                job.advance()

        await asyncio.gather(*(worker() for _ in range(self.concurrency)))
        job.message = f"{len(seen)} URLs visitadas"
