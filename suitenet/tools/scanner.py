import re

from ..http.codec import decompress
from ..http.message import Response, split_head

SECURITY_HEADERS = (
    ("X-Content-Type-Options", "Baixa", "Cabecalho X-Content-Type-Options ausente"),
    ("Content-Security-Policy", "Baixa", "Content-Security-Policy ausente"),
    ("Referrer-Policy", "Info", "Referrer-Policy ausente"),
)

LEAKS = (
    (re.compile(r"AKIA[0-9A-Z]{16}"), "Alta", "Possivel chave de acesso AWS exposta"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "Alta", "Chave privada exposta"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"), "Info", "JWT presente na resposta"),
    (re.compile(r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b"), "Info", "Endereco IP privado revelado"),
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"), "Info", "Endereco de e-mail revelado"),
)

ERRORS = (
    (re.compile(r"Traceback \(most recent call last\)"), "Media", "Stack trace Python exposto"),
    (re.compile(r"(?:java|javax)\.[\w.]+Exception"), "Media", "Stack trace Java exposto"),
    (re.compile(r"You have an error in your SQL syntax|ORA-\d{5}|SQLSTATE\[|PG::\w+Error", re.I), "Media", "Mensagem de erro de banco de dados exposta"),
    (re.compile(r"<title>Index of /", re.I), "Media", "Listagem de diretorio habilitada"),
)

VERSION_HEADER = re.compile(r"\d+\.\d+")


def _issue(entry, severity, confidence, name, detail):
    return {
        "severity": severity,
        "confidence": confidence,
        "name": name,
        "detail": detail,
        "host": entry.host,
        "path": entry.path.split("?")[0],
        "url": entry.url(),
        "entry": entry.id,
    }


def _cookie_issues(entry, response):
    issues = []
    for key, value in response.headers:
        if key.lower() != "set-cookie":
            continue
        lowered = value.lower()
        label = value.split("=")[0]
        if entry.scheme == "https" and "secure" not in lowered:
            issues.append(_issue(entry, "Baixa", "Certa", "Cookie sem flag Secure", label))
        if "httponly" not in lowered:
            issues.append(_issue(entry, "Baixa", "Certa", "Cookie sem flag HttpOnly", label))
        if "samesite" not in lowered:
            issues.append(_issue(entry, "Info", "Certa", "Cookie sem atributo SameSite", label))
    return issues


def _header_issues(entry, response):
    issues = []
    if entry.scheme == "https" and response.header("Strict-Transport-Security") is None:
        issues.append(_issue(entry, "Baixa", "Certa", "HSTS ausente", "Strict-Transport-Security"))
    for name, severity, title in SECURITY_HEADERS:
        if response.header(name) is None:
            issues.append(_issue(entry, severity, "Certa", title, name))
    csp = response.header("Content-Security-Policy", "") or ""
    if response.header("X-Frame-Options") is None and "frame-ancestors" not in csp:
        issues.append(_issue(entry, "Baixa", "Certa", "Protecao contra clickjacking ausente", "X-Frame-Options"))
    for name in ("Server", "X-Powered-By", "X-AspNet-Version"):
        value = response.header(name)
        if value and VERSION_HEADER.search(value):
            issues.append(_issue(entry, "Info", "Certa", f"Versao revelada em {name}", value))
    origin = response.header("Access-Control-Allow-Origin")
    if origin == "*" and (response.header("Access-Control-Allow-Credentials", "") or "").lower() == "true":
        issues.append(_issue(entry, "Media", "Firme", "CORS permissivo com credenciais", "Allow-Origin: *"))
    return issues


def _body_issues(entry, response, body):
    issues = []
    text = body[:400_000].decode("utf-8", "replace")
    content_type = (response.header("Content-Type", "") or "").lower()
    for pattern, severity, name in LEAKS + ERRORS:
        match = pattern.search(text)
        if match:
            issues.append(_issue(entry, severity, "Provavel", name, match.group(0)[:120]))
    if (
        entry.scheme == "http"
        and "html" in content_type
        and re.search(r"<input[^>]+type=[\"']?password", text, re.I)
    ):
        issues.append(_issue(entry, "Alta", "Firme", "Campo de senha servido sem HTTPS", entry.url()))
    return issues


def scan_entry(entry):
    if not entry.resp_raw:
        return []
    head, body = split_head(entry.resp_raw)
    try:
        response = Response.from_raw(head + b"\r\n\r\n")
    except Exception:
        return []
    body, _ = decompress(body, response.header("Content-Encoding", ""))
    issues = _header_issues(entry, response) + _cookie_issues(entry, response)
    content_type = (response.header("Content-Type", "") or "").lower()
    if any(kind in content_type for kind in ("html", "json", "xml", "text", "javascript")):
        issues += _body_issues(entry, response, body)
    return issues


HOST_LEVEL = (
    "Cabecalho ",
    "Content-Security-Policy",
    "Referrer-Policy",
    "HSTS",
    "Protecao",
    "Versao revelada",
    "Cookie sem",
    "CORS",
)


def scan_all(entries):
    seen = set()
    result = []
    for entry in entries:
        for issue in scan_entry(entry):
            if issue["name"].startswith(HOST_LEVEL):
                key = (issue["name"], issue["host"], issue["detail"])
            else:
                key = (issue["name"], issue["host"], issue["path"], issue["detail"])
            if key in seen:
                continue
            seen.add(key)
            result.append(issue)
    order = {"Alta": 0, "Media": 1, "Baixa": 2, "Info": 3}
    result.sort(key=lambda item: (order.get(item["severity"], 9), item["host"], item["path"]))
    return result
