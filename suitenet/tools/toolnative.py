import asyncio
import re
import socket
from urllib.parse import urlsplit

from ..proxy.upstream import fetch
from .crawler import make_request

COMMON_PORTS = (
    20, 21, 22, 23, 25, 53, 67, 69, 80, 88, 110, 111, 123, 135, 137, 139, 143, 161, 179, 389, 443, 445, 465, 514, 515, 587, 593, 631, 636, 873, 993, 995,
    1080, 1194, 1433, 1521, 1723, 1883, 2049, 2181, 2375, 3000, 3128, 3306, 3389, 4443, 4444, 5000, 5060, 5432, 5601, 5672, 5900, 5984, 6379, 6443, 7001,
    8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000, 9090, 9200, 9300, 9418, 10000, 11211, 15672, 27017, 50000,
)
HTTP_PORTS = {80, 8000, 8008, 8080, 8081, 8088, 8888, 3000, 5000, 9000}
SCAN_CONCURRENCY = 300
CONNECT_TIMEOUT = 1.5
BANNER_TIMEOUT = 0.8
BANNER_BYTES = 240
WHOIS_BYTES = 200_000
PORT_SPEC = re.compile(r"^[\d,\-]+$")
HOST_FROM = re.compile(r"^[A-Za-z0-9.\-:\[\]]+$")


def host_of(text):
    value = text.strip()
    if "://" in value:
        value = urlsplit(value).hostname or ""
    value = value.split("/")[0]
    if value.count(":") == 1:
        value = value.split(":")[0]
    if not value or not HOST_FROM.match(value):
        raise ValueError("Informe um host ou IP válido")
    return value


def parse_ports(text):
    if not text or not PORT_SPEC.match(text):
        return list(COMMON_PORTS)
    ports = set()
    for part in text.split(","):
        if "-" in part:
            low, _, high = part.partition("-")
            if low.isdigit() and high.isdigit():
                ports.update(range(int(low), min(int(high), 65535) + 1))
        elif part.isdigit():
            ports.add(int(part))
    chosen = sorted(port for port in ports if 0 < port < 65536)
    if not chosen:
        raise ValueError("Lista de portas inválida")
    return chosen[:65535]


def service_name(port):
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "desconhecido"


async def probe_port(host, port, gate):
    async with gate:
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), CONNECT_TIMEOUT)
        except (OSError, asyncio.TimeoutError):
            return None
        banner = ""
        try:
            if port in HTTP_PORTS:
                writer.write(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
                await writer.drain()
            data = await asyncio.wait_for(reader.read(BANNER_BYTES), BANNER_TIMEOUT)
            banner = " ".join(data.decode("utf-8", "replace").split())[:160]
        except (OSError, asyncio.TimeoutError):
            banner = ""
        finally:
            writer.close()
        return {"port": port, "protocol": "tcp", "state": "open", "service": service_name(port), "product": banner, "version": ""}


async def portscan(job, settings, target, extra):
    host = host_of(target)
    ports = parse_ports(extra.strip())
    job.total = len(ports)
    job.add({"stream": "out", "text": f"Varrendo {host} ({len(ports)} portas TCP)"})
    gate = asyncio.Semaphore(SCAN_CONCURRENCY)
    found = []

    async def one(port):
        if job.stopped:
            return
        result = await probe_port(host, port, gate)
        job.advance()
        if result:
            found.append(result)
            job.add({"stream": "out", "text": f"{port}/tcp aberta  {result['service']}  {result['product']}".rstrip()})

    await asyncio.gather(*[one(port) for port in ports])
    found.sort(key=lambda item: item["port"])
    job.add({"stream": "out", "text": f"Concluído: {len(found)} porta(s) aberta(s) de {len(ports)}"})
    return {"hosts": [{"address": host, "hostnames": [], "status": "up", "os": "", "ports": found}]}


HEADER_CHECKS = (
    ("strict-transport-security", "HSTS", "Força HTTPS nos próximos acessos."),
    ("content-security-policy", "Content-Security-Policy", "Limita de onde scripts e recursos podem carregar e reduz XSS."),
    ("x-frame-options", "X-Frame-Options", "Evita que o site seja colocado em um iframe de outro site (clickjacking)."),
    ("x-content-type-options", "X-Content-Type-Options", "Impede o navegador de adivinhar o tipo do arquivo (use nosniff)."),
    ("referrer-policy", "Referrer-Policy", "Controla quanta informação da URL vai para outros sites."),
    ("permissions-policy", "Permissions-Policy", "Limita câmera, microfone, localização e outros recursos do navegador."),
    ("cross-origin-opener-policy", "Cross-Origin-Opener-Policy", "Isola a janela de outras origens."),
)


def cookie_checks(headers):
    checks = []
    for key, value in headers:
        if key.lower() != "set-cookie":
            continue
        name = value.split("=", 1)[0].strip()
        lowered = value.lower()
        missing = [flag for flag, token in (("Secure", "secure"), ("HttpOnly", "httponly"), ("SameSite", "samesite")) if token not in lowered]
        checks.append({"name": f"Cookie {name}", "status": "ok" if not missing else "aviso", "detail": "Secure, HttpOnly e SameSite presentes" if not missing else f"Faltam: {', '.join(missing)}"})
    return checks


async def headers_audit(job, settings, target, extra):
    url = target.strip()
    if "://" not in url:
        url = "https://" + url
    verify = bool(settings.get("upstream_verify"))
    timeout = float(settings.get("upstream_timeout"))
    response = await fetch(make_request(url, ""), verify, timeout)
    present = {key.lower(): value for key, value in response.headers}
    checks = []
    for key, name, why in HEADER_CHECKS:
        if key in present:
            checks.append({"name": name, "status": "ok", "detail": present[key][:160]})
        else:
            checks.append({"name": name, "status": "falta", "detail": why})
    for key in ("server", "x-powered-by", "x-aspnet-version"):
        if key in present:
            checks.append({"name": f"Cabeçalho {key}", "status": "aviso", "detail": f"Revela tecnologia: {present[key][:100]}"})
    if present.get("access-control-allow-origin") == "*":
        checks.append({"name": "CORS", "status": "aviso", "detail": "Access-Control-Allow-Origin: * libera leitura para qualquer site"})
    checks.extend(cookie_checks(response.headers))
    job.add({"stream": "out", "text": f"{url} respondeu {response.status}"})
    marks = {"ok": "[OK]    ", "falta": "[FALTA] ", "aviso": "[AVISO] "}
    for check in checks:
        job.add({"stream": "err" if check["status"] != "ok" else "out", "text": f"{marks[check['status']]}{check['name']}: {check['detail']}"})
    missing = sum(1 for check in checks if check["status"] == "falta")
    job.add({"stream": "out", "text": f"Resumo: {missing} cabeçalho(s) de segurança ausente(s), {sum(1 for check in checks if check['status'] == 'aviso')} aviso(s)"})
    return {"checks": checks}


async def whois_query(server, query):
    reader, writer = await asyncio.wait_for(asyncio.open_connection(server, 43), 10)
    try:
        writer.write(query.encode() + b"\r\n")
        await writer.drain()
        data = await asyncio.wait_for(reader.read(WHOIS_BYTES), 15)
    finally:
        writer.close()
    return data.decode("utf-8", "replace")


async def whois(job, settings, target, extra):
    query = host_of(target)
    text = await whois_query("whois.iana.org", query)
    refer = re.search(r"^(?:refer|whois):\s*(\S+)", text, re.I | re.M)
    if refer:
        job.add({"stream": "out", "text": f"Servidor responsável: {refer.group(1)}"})
        text = await whois_query(refer.group(1), query)
    for line in text.splitlines():
        if line.strip() and not line.startswith(("%", "#")):
            job.add({"stream": "out", "text": line})
    return {"query": query}


async def dns_lookup(job, settings, target, extra):
    host = host_of(target)
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    addresses = sorted({info[4][0] for info in infos})
    for address in addresses:
        kind = "AAAA" if ":" in address else "A"
        job.add({"stream": "out", "text": f"{kind}  {address}"})
    for address in addresses[:4]:
        try:
            name = (await loop.run_in_executor(None, socket.gethostbyaddr, address))[0]
            job.add({"stream": "out", "text": f"PTR {address} -> {name}"})
        except OSError:
            job.add({"stream": "out", "text": f"PTR {address} -> sem nome reverso"})
    return {"addresses": addresses}


NATIVE = {
    "builtin-portscan": portscan,
    "builtin-headers": headers_audit,
    "builtin-whois": whois,
    "builtin-dns": dns_lookup,
}
