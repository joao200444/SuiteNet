import json
import re
from urllib.parse import urljoin, urlsplit

SEED = re.compile(r"""(?:src|href)\s*=\s*["']([^"']+?\.m?js(?:\?[^"']*)?)["']""", re.I)
RELATIVE_CHUNK = re.compile(r"""["'`]((?:\.{1,2})?/[\w\-./@%\[\]]+\.m?js)(?:\?[^"'`]*)?["'`]""")
NAMED_CHUNK = re.compile(r"""["'`]((?:assets|static|_next/static|_nuxt|chunks|js|build|dist|_app)/[\w\-./@%\[\]]+\.m?js)["'`]""")
WEBPACK_MAP = re.compile(r"""["'`]((?:static/js|js|chunks|assets)/)["'`]\s*\+\s*\w+\s*\+\s*["'`]\.["'`]\s*\+\s*\{([^}]{10,4000})\}\[\w+\]\s*\+\s*["'`]([\w.\-]*\.js)["'`]""")
WEBPACK_PAIR = re.compile(r"""["']?([\w\-]+)["']?\s*:\s*["']([\w\-]+)["']""")
SOURCE_MAP = re.compile(r"""sourceMappingURL=([^\s*'"]+\.map)""")
CONFIG_PATHS = (
    "/__/firebase/init.json",
    "/__/firebase/init.js",
    "/config.js",
    "/config.json",
    "/env.js",
    "/env.json",
    "/__ENV.js",
    "/env-config.js",
    "/runtime-config.js",
    "/runtime-config.json",
    "/settings.json",
    "/app-config.json",
    "/assets/config.json",
    "/assets/env.js",
    "/assets/config/config.json",
    "/static/config.json",
    "/static/js/config.js",
    "/public/config.js",
    "/js/config.js",
    "/firebase-messaging-sw.js",
    "/manifest.json",
    "/asset-manifest.json",
    "/.vite/manifest.json",
    "/sw.js",
    "/service-worker.js",
)
SKIP_SOURCES = re.compile(r"node_modules|webpack/bootstrap|\(webpack\)", re.I)
MAX_MAP_BYTES = 6_000_000


def same_host(url, host):
    return (urlsplit(url).hostname or "").lower() == (host or "").lower()


def seed_links(base, html):
    host = urlsplit(base).hostname
    found = []
    for source in SEED.findall(html):
        absolute = urljoin(base + "/", source)
        if same_host(absolute, host) and absolute not in found:
            found.append(absolute)
    found.sort(key=lambda url: 0 if re.search(r"main|app|index|chunk|bundle|config|env", url, re.I) else 1)
    return found


def chunk_links(file_url, base, text):
    host = urlsplit(base).hostname
    found = []

    def keep(url):
        clean = url.split("#")[0]
        if same_host(clean, host) and clean not in found:
            found.append(clean)

    for path in RELATIVE_CHUNK.findall(text):
        keep(urljoin(file_url, path))
    for path in NAMED_CHUNK.findall(text):
        prefix = "_next/" if path.startswith("static/chunks") else ""
        keep(urljoin(base + "/", prefix + path))
    for prefix, table, tail in WEBPACK_MAP.findall(text):
        for chunk_id, chunk_hash in WEBPACK_PAIR.findall(table):
            keep(urljoin(base + "/", f"{prefix}{chunk_id}.{chunk_hash}{tail}"))
    return found


def map_reference(file_url, text):
    match = SOURCE_MAP.search(text[-2000:]) or SOURCE_MAP.search(text)
    if not match:
        return ""
    return urljoin(file_url, match.group(1))


def map_sources(raw):
    try:
        document = json.loads(raw)
    except ValueError:
        return []
    names = document.get("sources") or []
    contents = document.get("sourcesContent") or []
    result = []
    for name, content in zip(names, contents):
        if content and not SKIP_SOURCES.search(str(name)):
            result.append((str(name).replace("webpack://", "")[:60], content))
    return result
