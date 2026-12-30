import html
import re
import shlex
from collections import defaultdict
from urllib.parse import parse_qsl, urlsplit

from ..http.codec import decompress
from ..http.message import Request, Response, split_head
from .probe import insertion_points

HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
BLOCK_COMMENT = re.compile(r"/\*(.*?)\*/", re.S)
SCRIPT_TAG = re.compile(r"<script\b([^>]*)>(.*?)</script>", re.I | re.S)
SRC = re.compile(r"""src\s*=\s*["']([^"']+)["']""", re.I)
INTERESTING = re.compile(r"password|passwd|senha|secret|token|api[_-]?key|todo|fixme|hack|debug|admin|credential|bug", re.I)
SKIP_HEADERS = {"content-length", "host", "connection", "accept-encoding", "proxy-connection"}
LIMIT = 500
SNIPPET = 160


def split_entry(entry):
    head, body = split_head(entry.resp_raw) if entry.resp_raw else (b"", b"")
    encoding = ""
    for line in head.decode("latin-1").split("\r\n")[1:]:
        key, _, value = line.partition(":")
        if key.strip().lower() == "content-encoding":
            encoding = value.strip()
    body, _ = decompress(body, encoding)
    return head, body


def response_text(entry):
    _, body = split_entry(entry)
    return body[:600_000].decode("utf-8", "replace")


def content_type(entry):
    head, _ = split_head(entry.resp_raw) if entry.resp_raw else (b"", b"")
    for line in head.decode("latin-1").split("\r\n")[1:]:
        key, _, value = line.partition(":")
        if key.strip().lower() == "content-type":
            return value.strip().lower()
    return ""


def search(entries, options):
    query = str(options.get("query", ""))
    if not query:
        raise ValueError("Informe o texto da busca")
    flags = 0 if options.get("case") else re.I
    pattern = re.compile(query if options.get("regex") else re.escape(query), flags)
    sides = options.get("sides", ["req", "resp"])
    part = options.get("part", "all")
    negate = bool(options.get("negate"))
    rows = []
    for entry in entries:
        hits = 0
        snippet = ""
        for side, raw in (("req", entry.req_raw), ("resp", None)):
            if side not in sides:
                continue
            if side == "resp":
                head, body = split_entry(entry)
                data = head if part == "headers" else body if part == "body" else head + b"\r\n\r\n" + body
            else:
                head, body = split_head(raw)
                data = head if part == "headers" else body if part == "body" else raw
            text = data[:800_000].decode("utf-8", "replace")
            found = list(pattern.finditer(text))
            if found:
                hits += len(found)
                if not snippet:
                    first = found[0]
                    start = max(0, first.start() - 50)
                    snippet = f"[{side}] " + text[start : first.end() + 90].replace("\r", " ").replace("\n", " ")
        if bool(hits) != negate:
            rows.append(
                {
                    "entry": entry.id,
                    "host": entry.host,
                    "method": entry.method,
                    "path": entry.path,
                    "status": entry.status,
                    "hits": hits,
                    "snippet": snippet[:SNIPPET + 60],
                }
            )
            if len(rows) >= LIMIT:
                break
    return rows


def find_comments(entries):
    rows = []
    seen = set()
    for entry in entries:
        kind = content_type(entry)
        if not any(token in kind for token in ("html", "javascript", "css", "xml")):
            continue
        text = response_text(entry)
        found = [("html", match) for match in HTML_COMMENT.findall(text)]
        if "javascript" in kind or "css" in kind or "html" in kind:
            found += [("bloco", match) for match in BLOCK_COMMENT.findall(text)]
        for label, comment in found:
            clean = " ".join(comment.split())
            if len(clean) < 4 or clean.startswith(("[if ", "<![endif")):
                continue
            key = (entry.host, entry.path.split("?")[0], clean[:80])
            if key in seen:
                continue
            seen.add(key)
            rows.append(
                {
                    "entry": entry.id,
                    "host": entry.host,
                    "path": entry.path.split("?")[0],
                    "kind": label,
                    "interesting": bool(INTERESTING.search(clean)),
                    "comment": clean[:300],
                }
            )
            if len(rows) >= LIMIT * 2:
                break
    rows.sort(key=lambda row: (not row["interesting"], row["host"], row["path"]))
    return rows


def find_scripts(entries):
    rows = []
    seen = set()
    for entry in entries:
        if "html" not in content_type(entry):
            continue
        text = response_text(entry)
        for attrs, inner in SCRIPT_TAG.findall(text):
            source = SRC.search(attrs)
            if source:
                url = source.group(1)
                host = urlsplit(url).hostname
                row = {"kind": "externo" if host and host != entry.host else "local", "src": url, "size": 0}
            elif inner.strip():
                row = {"kind": "inline", "src": inner.strip()[:140].replace("\n", " "), "size": len(inner)}
            else:
                continue
            key = (entry.host, entry.path.split("?")[0], row["src"])
            if key in seen:
                continue
            seen.add(key)
            row.update({"entry": entry.id, "host": entry.host, "path": entry.path.split("?")[0]})
            rows.append(row)
    return rows[:LIMIT * 2]


def parameters(entries):
    table = defaultdict(lambda: {"count": 0, "where": set(), "hosts": set(), "samples": []})
    for entry in entries:
        try:
            request = Request.from_raw(entry.req_raw, entry.scheme, entry.host, entry.port)
        except Exception:
            continue
        for point in insertion_points(request):
            row = table[point.name]
            row["count"] += 1
            row["where"].add(point.where)
            row["hosts"].add(entry.host)
            if point.value and point.value not in row["samples"] and len(row["samples"]) < 3:
                row["samples"].append(point.value[:40])
        cookie = request.header("Cookie", "") or ""
        for name, _ in parse_qsl(cookie.replace("; ", "&"), keep_blank_values=True):
            row = table[name]
            row["count"] += 1
            row["where"].add("cookie")
            row["hosts"].add(entry.host)
    rows = [
        {
            "name": name,
            "count": data["count"],
            "where": ", ".join(sorted(data["where"])),
            "hosts": ", ".join(sorted(data["hosts"]))[:80],
            "samples": " | ".join(data["samples"]),
        }
        for name, data in table.items()
    ]
    rows.sort(key=lambda row: -row["count"])
    return rows[:LIMIT * 2]


def _entry_request(entry):
    return Request.from_raw(entry.req_raw, entry.scheme, entry.host, entry.port)


def csrf_poc(entry):
    request = _entry_request(entry)
    content_type_value = (request.header("Content-Type", "") or "").lower()
    action = html.escape(request.url(), quote=True)
    note = ""
    if request.method == "GET":
        path, _, query = request.target.partition("?")
        fields = parse_qsl(query, keep_blank_values=True)
        action = html.escape(f"{request.scheme}://{request.host}:{request.port}{path}", quote=True)
        method = "GET"
        enctype = ""
    elif "x-www-form-urlencoded" in content_type_value:
        fields = parse_qsl(request.body.decode("latin-1"), keep_blank_values=True)
        method = request.method
        enctype = ""
    elif "json" in content_type_value:
        fields = [(request.body.decode("utf-8", "replace"), "")]
        method = "POST"
        enctype = ' enctype="text/plain"'
        note = "Corpo JSON enviado como text/plain: so funciona se o servidor aceitar esse Content-Type."
    elif "multipart" in content_type_value:
        fields = []
        method = request.method
        enctype = ' enctype="multipart/form-data"'
        note = "Formulario multipart: adicione os campos manualmente."
    else:
        fields = []
        method = request.method if request.method in ("GET", "POST") else "POST"
        enctype = ""
        note = "Tipo de corpo nao suportado: gerado sem campos."
    inputs = "\n".join(
        f'    <input type="hidden" name="{html.escape(name, quote=True)}" value="{html.escape(value, quote=True)}">'
        for name, value in fields
    )
    document = (
        "<!DOCTYPE html>\n<html>\n<body>\n"
        f'  <form id="poc" action="{action}" method="{html.escape(method)}"{enctype}>\n{inputs}\n'
        '    <input type="submit" value="Enviar">\n  </form>\n'
        "  <script>document.getElementById('poc').submit();</script>\n</body>\n</html>\n"
    )
    return {"html": document, "note": note}


def curl_command(entry, flavor="bash"):
    request = _entry_request(entry)
    parts = ["curl", "-i", "-k", "-X", request.method]
    for key, value in request.headers:
        if key.lower() not in SKIP_HEADERS:
            parts += ["-H", f"{key}: {value}"]
    if request.body:
        parts += ["--data-binary", request.body.decode("utf-8", "replace")]
    parts.append(request.url())
    if flavor == "cmd":
        return " ".join('"' + part.replace('"', '\\"') + '"' if " " in part or '"' in part else part for part in parts)
    return " ".join(shlex.quote(part) for part in parts)


def python_snippet(entry):
    request = _entry_request(entry)
    headers = {key: value for key, value in request.headers if key.lower() not in SKIP_HEADERS}
    body = request.body.decode("utf-8", "replace")
    lines = ["import requests", "", f"url = {request.url()!r}", f"headers = {headers!r}"]
    if body:
        lines.append(f"data = {body!r}")
        lines.append(f"response = requests.request({request.method!r}, url, headers=headers, data=data, verify=False)")
    else:
        lines.append(f"response = requests.request({request.method!r}, url, headers=headers, verify=False)")
    lines.append("print(response.status_code, len(response.content))")
    return "\n".join(lines) + "\n"


def analyze(entries):
    hosts = defaultdict(lambda: {"requests": 0, "paths": set(), "statuses": defaultdict(int), "params": set(), "tls": False})
    for entry in entries:
        data = hosts[entry.host]
        data["requests"] += 1
        data["paths"].add(entry.path.split("?")[0])
        data["statuses"][entry.status // 100] += 1
        data["tls"] = data["tls"] or entry.scheme == "https"
        query = entry.path.partition("?")[2]
        for name, _ in parse_qsl(query, keep_blank_values=True):
            data["params"].add(name)
    return [
        {
            "host": host,
            "requests": data["requests"],
            "paths": len(data["paths"]),
            "params": len(data["params"]),
            "tls": data["tls"],
            "errors": data["statuses"].get(4, 0) + data["statuses"].get(5, 0),
        }
        for host, data in sorted(hosts.items(), key=lambda item: -item[1]["requests"])
    ]
