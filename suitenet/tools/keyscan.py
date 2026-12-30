import base64
import hashlib
import html
import json
import math
import re

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

PUBLIC_RULES = (
    ("Google / Firebase", "Chave de API (AIza)", r"\bAIza[0-9A-Za-z_\-]{35}\b", 0, "Identifica o projeto no navegador. Costuma ser restrita por domínio no console do Google."),
    ("Stripe", "Chave publicável", r"\bpk_(?:live|test)_[0-9A-Za-z]{16,}\b", 0, "Usada pelo Stripe.js para tokenizar cartões. Feita para ser pública."),
    ("Mapbox", "Token público", r"\bpk\.eyJ[0-9A-Za-z_\-]{20,}\.[0-9A-Za-z_\-]{10,}", 0, "Token de mapas do navegador."),
    ("reCAPTCHA", "Chave do site", r"\b6L[0-9A-Za-z_\-]{38}\b", 0, "Chave pública do widget. A chave secreta fica só no servidor."),
    ("Cloudflare Turnstile", "Chave do site", r"\b0x4AAAAA[A-Za-z0-9_\-]{10,}\b", 0, "Chave pública do widget Turnstile."),
    ("CAPTCHA", "data-sitekey", r"data-sitekey\s*=\s*[\"']([^\"']{20,60})[\"']", 1, "Chave pública de um widget de CAPTCHA."),
    ("Sentry", "DSN", r"https://[0-9a-f]{32}@(?:[\w.\-]+\.)?sentry\.io/\d+", 0, "Endereço de envio de erros. A parte pública permite apenas enviar eventos."),
    ("Google OAuth", "Client ID", r"\b\d{8,}-[a-z0-9]{20,}\.apps\.googleusercontent\.com\b", 0, "Identificador público do login com Google."),
    ("PayPal", "Client ID", r"client-id=([A-Za-z0-9_\-]{20,})", 1, "Identificador público do SDK do PayPal."),
    ("Pusher", "Chave do app", r"new\s+Pusher\(\s*[\"']([0-9a-f]{20})[\"']", 1, "Chave pública para conectar ao canal em tempo real."),
    ("Mixpanel", "Token do projeto", r"mixpanel\.init\(\s*[\"']([0-9a-f]{32})[\"']", 1, "Token de envio de eventos."),
    ("Segment", "Write key", r"analytics\.load\(\s*[\"']([A-Za-z0-9]{20,40})[\"']", 1, "Chave de envio de eventos do navegador."),
    ("AWS Cognito", "User Pool ID", r"\b(?:us|eu|ap|sa|ca|me|af)-[a-z]+-\d_[A-Za-z0-9]{9}\b", 0, "Identifica o pool de usuários de login."),
    ("AWS Cognito", "Identity Pool ID", r"\b(?:us|eu|ap|sa|ca|me|af)-[a-z]+-\d:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", 0, "Dá credenciais temporárias ao navegador conforme a política do pool."),
    ("Auth0", "Domínio do tenant", r"\b[\w\-]+(?:\.[a-z]{2})?\.auth0\.com\b", 0, "Servidor de login usado pelo site."),
    ("Supabase", "URL do projeto", r"https://[a-z0-9]{15,25}\.supabase\.co", 0, "Endereço da API do projeto Supabase."),
    ("Facebook", "App ID", r"FB\.init\(\{[^}]*?appId\s*:\s*[\"']?(\d{10,17})", 1, "Identificador público do app."),
    ("Google Analytics", "ID de medição", r"(?-i:\bG-[A-Z0-9]{8,12}\b)", 0, "Identificador público de rastreamento."),
    ("Google Analytics", "ID universal", r"\bUA-\d{4,10}-\d{1,3}\b", 0, "Identificador público de rastreamento."),
    ("Google Tag Manager", "Contêiner", r"\bGTM-[A-Z0-9]{5,8}\b", 0, "Identificador público do contêiner."),
    ("Supabase", "Chave publishable (formato novo)", r"\bsb_publishable_[A-Za-z0-9_\-]{20,}\b", 0, "Substitui a chave anon nos projetos novos. Pública por definição: quem protege os dados é o RLS."),
    ("MongoDB Atlas", "App ID (Realm / App Services)", r"(?:Realm\.App|new\s+App)\(\s*\{?\s*(?:id\s*:\s*)?[\"']([a-z][a-z0-9\-]{3,60}-[a-z]{3,10})[\"']", 1, "Identificador do app que o navegador usa para falar com o Atlas. O acesso real é limitado pelas regras do App Services."),
    ("MongoDB Atlas", "Endpoint do App Services", r"(?:data\.mongodb-api\.com/app|services\.cloud\.mongodb\.com/api/client/v2\.0/app|realm\.mongodb\.com/api/client/v2\.0/app)/([a-z][a-z0-9\-]{3,60}-[a-z]{3,10})", 1, "O trecho é o App ID usado pelo cliente."),
    ("Appwrite", "Project ID", r"(?:X-Appwrite-Project[\"'\s:=,]+|setProject\(\s*)[\"']?([A-Za-z0-9\-_]{6,40})[\"']?", 1, "Identifica o projeto Appwrite. Público: as permissões ficam no servidor."),
    ("Parse", "Application ID e chave JS", r"Parse\.initialize\(\s*[\"'][^\"']+[\"']\s*(?:,\s*[\"'][^\"']+[\"'])?", 0, "Credenciais de cliente do Parse Server. Públicas, protegidas por ACL e CLP."),
    ("Hasura", "Endpoint GraphQL", r"https://[\w\-]+\.hasura\.app/v1/graphql", 0, "Endereço GraphQL que o cliente chama."),
    ("Convex", "URL do deployment", r"https://[a-z0-9\-]+\.convex\.cloud", 0, "Endereço do backend Convex usado pelo cliente."),
    ("PocketBase", "URL do servidor", r"new\s+PocketBase\(\s*[\"']([^\"']+)[\"']", 1, "Endereço do backend PocketBase."),
    ("Firebase", "Realtime Database URL", r"https://[\w\-]+(?:-default-rtdb(?:\.[\w\-]+)?)?\.firebaseio\.com", 0, "Endereço do banco em tempo real. Quem protege é a regra de segurança do banco."),
    ("Neon (Postgres)", "Host do banco", r"\bep-[a-z0-9\-]+\.[a-z0-9\-]+\.aws\.neon\.tech\b", 0, "Host do Postgres gerenciado. Sozinho não dá acesso, é preciso usuário e senha."),
    ("Turso (libSQL)", "Host do banco", r"\b[\w\-]+\.turso\.io\b", 0, "Host do banco libSQL. Exige token de acesso."),
    ("Upstash", "Host do Redis ou REST", r"\b[\w\-]+\.upstash\.io\b", 0, "Host do Upstash. Exige token."),
    ("PlanetScale (MySQL)", "Host do banco", r"\b[\w\-]+\.(?:[\w\-]+\.)?psdb\.cloud\b", 0, "Host do MySQL gerenciado. Exige usuário e senha."),
    ("Algolia", "App ID e chave de busca", r"algoliasearch\(\s*[\"'][A-Z0-9]{10}[\"']\s*,\s*[\"'][a-f0-9]{32}[\"']\s*\)", 0, "Par App ID + chave somente de busca. Chaves de administração nunca devem aparecer aqui."),
    ("PostHog", "Chave do projeto", r"\bphc_[A-Za-z0-9]{30,}\b", 0, "Chave pública para enviar eventos."),
    ("Datadog", "Client token", r"\bpub[a-f0-9]{32}\b", 0, "Token público do RUM do Datadog."),
    ("Shopify", "Storefront access token", r"X-Shopify-Storefront-Access-Token[\"'\s:=]+([a-f0-9]{32})", 1, "Token público de leitura da loja."),
    ("Intercom", "App ID", r"app_id\s*:\s*[\"']([a-z0-9]{8})[\"']", 1, "Identificador público do chat."),
    ("OneSignal", "App ID", r"OneSignal\.init\(\{[^}]*?appId\s*:\s*[\"']([0-9a-f\-]{36})", 1, "Identificador público das notificações push."),
)
ENV_VARIABLE = re.compile(r"""[\"']?((?:NEXT_PUBLIC|REACT_APP|VITE|VUE_APP|NUXT_PUBLIC|GATSBY|EXPO_PUBLIC|PUBLIC|STORYBOOK)_[A-Z0-9_]{2,60})[\"']?\s*[:=]\s*[\"']([^\"'\s]{3,200})[\"']""")
SENSITIVE_NAME = re.compile(r"SECRET|PRIVATE|PASSWORD|PASSWD|TOKEN_SECRET|SERVICE_ROLE|ADMIN_KEY|MASTER", re.I)
GENERIC_PUBLIC = re.compile(r"""[\"']?\b((?:api|app)[_-]?key|client[_-]?(?:id|key)|public[_-]?key|site[_-]?key|publishable[_-]?key|anon[_-]?key|access[_-]?token|apikey)[\"']?\s*[:=]\s*[\"']([A-Za-z0-9_\-+/=.:]{16,200})[\"']""", re.I)
GENERIC_SECRET = re.compile(r"""[\"']?\b(client[_-]?secret|api[_-]?secret|secret[_-]?key|private[_-]?key|password|passwd)[\"']?\s*[:=]\s*[\"']([A-Za-z0-9_\-+/=.!@#$%^&*]{16,200})[\"']""", re.I)
PLACEHOLDER = re.compile(r"your|example|changeme|placeholder|xxxx|0000|1234|test|sample|dummy|\*\*\*|<|>|process\.env|undefined|null", re.I)
ATOB = re.compile(r"atob\(\s*[\"']([A-Za-z0-9+/=]{40,})[\"']\s*\)")
JOIN_LITERALS = re.compile(r"([\"'])\s*\+\s*\1")
GENERIC_LIMIT = 30
ENTROPY_MIN = 3.2
SECRET_RULES = (
    ("Banco de dados", "String de conexão com senha", r"\b(?:mongodb(?:\+srv)?|mysql|mariadb|postgres(?:ql)?|redis|rediss|mssql|sqlserver|amqps?)://[^\s:/@\"'`<>]+:[^\s@\"'`<>]+@[^\s\"'`<>]+"),
    ("Banco de dados", "JDBC com senha", r"jdbc:(?:mysql|mariadb|postgresql|sqlserver)://[^\s\"'`]+?(?:password|pwd)=[^&;\s\"'`]+"),
    ("Supabase", "Chave secret (formato novo)", r"\bsb_secret_[A-Za-z0-9_\-]{20,}\b"),
    ("Hasura", "Admin secret", r"x-hasura-admin-secret[\"'\s:=,]+[\"'][^\"']{6,}[\"']"),
    ("Stripe", "Chave secreta", r"\b[rs]k_live_[0-9A-Za-z]{16,}\b"),
    ("AWS", "Access key ID", r"\bAKIA[0-9A-Z]{16}\b"),
    ("Chave privada", "Bloco PEM", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    ("GitHub", "Token", r"\bgh[pousr]_[0-9A-Za-z]{30,}\b"),
    ("Slack", "Token", r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"),
    ("SendGrid", "Chave de API", r"\bSG\.[0-9A-Za-z_\-]{16,}\.[0-9A-Za-z_\-]{16,}\b"),
    ("Mapbox", "Token secreto", r"\bsk\.eyJ[0-9A-Za-z_\-]{20,}"),
    ("Google", "OAuth client secret", r"\bGOCSPX-[0-9A-Za-z_\-]{20,}"),
)
DB_FIELD = re.compile(r"""[\"']?\b((?:DB|DATABASE|MYSQL|MARIADB|MONGO|MONGODB|POSTGRES|POSTGRESQL|PG|REDIS|SQL)_(?:PASSWORD|PASS|PWD|URI|URL|CONNECTION_STRING|USER|USERNAME|HOST|NAME))\b[\"']?\s*[:=]\s*[\"']([^\"'\s]{3,200})[\"']""", re.I)
DB_PLACEHOLDER = re.compile(r"\$\{|<|\*{3}|password@|user:pass|your|example|changeme|placeholder|process\.env|localhost:\d+/?$", re.I)
FIREBASE_FIELDS = ("authDomain", "projectId", "storageBucket", "messagingSenderId", "appId", "measurementId", "databaseURL")
FIREBASE_BLOCK = re.compile(r"\{[^{}]{0,1500}?apiKey\s*:\s*[\"']AIza[^{}]{0,1500}?\}", re.S)
JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")
PEM_PUBLIC = re.compile(r"-----BEGIN (?:RSA )?PUBLIC KEY-----[A-Za-z0-9+/=\s\\n]+?-----END (?:RSA )?PUBLIC KEY-----")
DER_PUBLIC = re.compile(r"\bMII[A-Za-z0-9+/]{200,}={0,2}")
ABSOLUTE_URL = re.compile(r"""(?:https?|wss?)://[A-Za-z0-9.\-]+(?::\d+)?/[^\s"'`<>\\)}\],]*""")
RELATIVE_API = re.compile(r"""["'`](/(?:api|graphql|rest|trpc|v\d+|socket\.io|auth|oauth)[A-Za-z0-9_\-/{}.:]*)["'`]""")
API_HINT = re.compile(r"/api\b|/graphql|/v\d+/|/rest/|/trpc|/socket\.io|/oauth|/auth/|^wss?://", re.I)
ASSET = re.compile(r"\.(?:png|jpe?g|gif|svg|webp|ico|css|woff2?|ttf|eot|mp4|map|js)(?:\?|$)", re.I)
NOISE_HOSTS = re.compile(r"w3\.org|schema\.org|googleapis\.com/css|fonts\.g|gstatic|cloudflare\.com/ajax|jsdelivr|unpkg|cdnjs|apache\.org|github\.com/|mozilla\.org|reactjs\.org|npmjs", re.I)
MAX_ENDPOINTS = 40
MAX_VALUE = 300


def entropy(value):
    if not value:
        return 0.0
    counts = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    total = len(value)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


TRAFFIC_HEADERS = re.compile(r"^(?:x-)?(?:api[-_]?key|apikey|client[-_]?id|app[-_]?id|app[-_]?key|access[-_]?key|public[-_]?key|site[-_]?key|project[-_]?id|tenant[-_]?id|goog-api-key|algolia-api-key|algolia-application-id|csrf-token|xsrf-token|amz-security-token|firebase-appcheck|firebase-gmpid|supabase-api-version|shopify-storefront-access-token|auth-token|session-token|user-token|device-id)$|^apikey$|^authorization$|^proxy-authorization$", re.I)
TRAFFIC_PARAMS = re.compile(r"""[?&]((?:api[_-]?key|apikey|key|token|access[_-]?token|client[_-]?id|app[_-]?id|appid|project|sig|signature|code|session)=)([^&#\s"']{6,300})""", re.I)
SESSION_NAMES = re.compile(r"csrf|xsrf|session|auth-token|user-token|authorization|device-id|signature|code", re.I)
TRAFFIC_BODY_MIME = re.compile(r"json|javascript|ecmascript|text/plain|html|xml", re.I)


def describe_bearer(value):
    token = value.split(" ", 1)[1] if " " in value else value
    claims = decode_jwt(token) if token.count(".") == 2 else {}
    if not claims:
        return "", token
    shown = {key: claims[key] for key in ("iss", "aud", "sub", "role", "ref", "exp", "scope") if key in claims}
    return json.dumps(shown, ensure_ascii=False)[:160], token


def scan_traffic(items):
    keys = {}
    secrets_found = {}
    for host, head, body_text in items:
        lines = head.split("\r\n")
        request_line = lines[0] if lines else ""
        for line in lines[1:]:
            if ":" not in line:
                continue
            name, value = line.split(":", 1)
            name, value = name.strip(), value.strip()
            if not value or not TRAFFIC_HEADERS.match(name):
                continue
            lowered = name.lower()
            if lowered in ("authorization", "proxy-authorization"):
                scheme = value.split(" ", 1)[0].lower()
                if scheme == "basic":
                    identity = (host, name, mask(value))
                    secrets_found.setdefault(identity, {"service": host, "kind": "Authorization Basic", "masked": mask(value), "value": value[:MAX_VALUE], "where": "tráfego do proxy", "note": "Credencial enviada pelo navegador. Não é chave pública."})
                    continue
                meta, token = describe_bearer(value)
                if meta and '"role": "anon"' in meta:
                    keys.setdefault((host, name, token), {"service": host, "kind": "Authorization: Bearer (chave anon)", "value": token[:MAX_VALUE], "note": "O cliente envia esta chave anônima em cada chamada ao backend.", "meta": meta, "where": "tráfego do proxy"})
                else:
                    keys.setdefault((host, name, token), {"service": host, "kind": "Authorization: Bearer (sessão ou API)", "value": token[:MAX_VALUE], "note": "Token usado nas chamadas ao backend. Se for de sessão de usuário, é pessoal: não compartilhe.", "meta": meta, "where": "tráfego do proxy"})
                continue
            if PLACEHOLDER.search(value) and len(value) < 12:
                continue
            personal = bool(SESSION_NAMES.search(name))
            keys.setdefault((host, name, value), {"service": host, "kind": f"Cabeçalho {name}", "value": value[:MAX_VALUE], "note": "Enviado pelo cliente ao backend em cada chamada." + (" Parece valor de sessão ou proteção CSRF: pessoal e temporário." if personal else ""), "meta": request_line[:120], "where": "tráfego do proxy"})
        for match in TRAFFIC_PARAMS.finditer(request_line):
            name, value = match.group(1).rstrip("="), match.group(2)
            if entropy(value) < 2.8:
                continue
            keys.setdefault((host, name, value), {"service": host, "kind": f"Parâmetro de URL {name}", "value": value[:MAX_VALUE], "note": "O cliente envia este valor na URL ao chamar o backend.", "meta": request_line[:120], "where": "tráfego do proxy"})
        if body_text:
            found = scan([(f"tráfego {host}", body_text)])
            for item in found["keys"]:
                keys.setdefault((host, item["kind"], item["value"]), item)
            for item in found["secrets"]:
                secrets_found.setdefault((host, item["kind"], item["masked"]), item)
    return {"keys": list(keys.values()), "secrets": list(secrets_found.values())}


def normalize(text):
    text = html.unescape(text) if "&quot;" in text or "&#" in text or "&amp;" in text else text
    text = text.replace("\\u002F", "/").replace("\\u002f", "/").replace("\\/", "/").replace("\\u0026", "&").replace("\\u003d", "=").replace("\\u003D", "=")
    for _ in range(3):
        joined = JOIN_LITERALS.sub("", text)
        if joined == text:
            break
        text = joined
    for blob in ATOB.findall(text):
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if decoded.isprintable():
            text += "\n" + decoded
    return text


def clerk_domain(value):
    try:
        raw = value.split("_", 2)[2]
        decoded = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8")
    except (ValueError, IndexError, UnicodeDecodeError):
        return ""
    return decoded.rstrip("$") if decoded.endswith("$") and "." in decoded else ""


def mask(value):
    if len(value) <= 10:
        return value[:2] + "…"
    return f"{value[:6]}…{value[-2:]} ({len(value)} caracteres)"


def decode_jwt(token):
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload))
    except (ValueError, IndexError):
        return {}


def describe_public_key(key):
    der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    fingerprint = hashlib.sha256(der).hexdigest()
    if isinstance(key, rsa.RSAPublicKey):
        kind = f"RSA {key.key_size} bits"
    elif isinstance(key, ec.EllipticCurvePublicKey):
        kind = f"EC {key.curve.name}"
    else:
        kind = type(key).__name__
    return kind, fingerprint


def firebase_configs(text):
    configs = []
    for match in FIREBASE_BLOCK.finditer(text):
        block = match.group(0)
        config = {}
        for name in ("apiKey",) + FIREBASE_FIELDS:
            found = re.search(name + r"""\s*:\s*["']([^"']+)["']""", block)
            if found:
                config[name] = found.group(1)
        if config:
            configs.append(config)
    return configs


UNDERSCORE_FIELD = re.compile(r"""[\"']?\b(_{0,2}[A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+)+)[\"']?\s*[:=]\s*[\"']([^\"'\n\\]{3,200})[\"']""")
UNDERSCORE_LIMIT = 800
SECRET_MATCH_LIMIT = 20


def scan(sources, full=False):
    keys = {}
    secrets = {}
    endpoints = {}

    def add_key(service, kind, value, note, label, meta=""):
        identity = (service, value)
        if identity not in keys:
            keys[identity] = {"service": service, "kind": kind, "value": value[:MAX_VALUE], "note": note, "meta": meta, "where": label}

    def add_secret(service, kind, value, label, note=""):
        identity = (service, mask(value))
        if identity not in secrets:
            secrets[identity] = {"service": service, "kind": kind, "masked": mask(value), "value": value[:MAX_VALUE], "where": label, "note": note}

    generic_count = 0
    underscore = {}
    for label, raw_text in sources:
        if not raw_text:
            continue
        text = normalize(raw_text)
        if full:
            for name, value in UNDERSCORE_FIELD.findall(text):
                if len(underscore) < UNDERSCORE_LIMIT:
                    underscore.setdefault((name, value), {"name": name, "value": value[:MAX_VALUE], "where": label})
        known_values = {item[1] for item in keys}
        for name, value in ENV_VARIABLE.findall(text):
            if PLACEHOLDER.search(value) and len(value) < 12:
                continue
            if SENSITIVE_NAME.search(name):
                add_secret("Variável de ambiente", name, value, label, "O prefixo público faz o bundler embutir essa variável no JavaScript. O nome sugere um segredo: remova-a do frontend.")
            else:
                add_key("Variável de ambiente pública", name, value, "Valor embutido no build. Tudo com esse prefixo é público por definição.", label)
        for name, value in GENERIC_PUBLIC.findall(text):
            if generic_count >= GENERIC_LIMIT or value in known_values or PLACEHOLDER.search(value) or entropy(value) < ENTROPY_MIN or value.startswith(("http", "/")):
                continue
            generic_count += 1
            add_key("Candidato genérico", f"campo {name}", value, "Valor de alta entropia atribuído a um campo com nome de chave pública. Pode ser uma chave pública ou outro identificador.", label)
        for name, value in GENERIC_SECRET.findall(text):
            if PLACEHOLDER.search(value) or entropy(value) < ENTROPY_MIN + 0.3:
                continue
            add_secret("Candidato genérico", f"campo {name}", value, label, "Valor de alta entropia em um campo com nome de segredo. Confirme se é real.")
        for config in firebase_configs(text):
            extra = ", ".join(f"{name}={config[name]}" for name in FIREBASE_FIELDS if name in config)
            add_key("Google / Firebase", "Configuração do app Firebase", config.get("apiKey", ""), "Config completa do SDK web. O acesso real é controlado pelas regras do Firestore, Storage e Auth.", label, extra)
        for service, kind, pattern, group, note in PUBLIC_RULES:
            for match in re.finditer(pattern, text, re.I):
                value = match.group(group)
                if service == "Stripe":
                    domain = clerk_domain(value)
                    if domain:
                        add_key("Clerk", "Chave publicável", value, "Chave pública do Clerk. O texto dentro dela é o domínio da API de autenticação.", label, f"domínio da API: {domain}")
                        continue
                if service == "Google / Firebase":
                    note += " Chaves AIza de Maps, Firebase e outros serviços do Google têm o mesmo formato, então só as restrições no console dizem o que ela libera."
                add_key(service, kind, value, note, label)
        for service, kind, pattern in SECRET_RULES:
            for match in list(re.finditer(pattern, text))[:SECRET_MATCH_LIMIT]:
                if service == "Banco de dados" and DB_PLACEHOLDER.search(match.group(0)):
                    continue
                add_secret(service, kind, match.group(0), label, "Segredo no código público. Revogue e gere outro.")
        for name, value in DB_FIELD.findall(text):
            if DB_PLACEHOLDER.search(value):
                continue
            if re.search(r"PASS|PWD|URI|URL|CONNECTION", name, re.I):
                add_secret("Banco de dados", f"campo {name}", value, label, "Credencial ou endereço de banco dentro do código do navegador. Revogue e mova para o servidor.")
            else:
                add_key("Banco de dados", f"campo {name}", value, "Dado de conexão de banco visível no frontend. Sozinho não dá acesso, mas revela o servidor e o usuário.", label)
        for token in set(JWT.findall(text)):
            claims = decode_jwt(token)
            role = claims.get("role", "")
            issuer = str(claims.get("iss", ""))
            if role == "service_role":
                add_secret("Supabase", "JWT service_role", token, label, "Essa chave ignora as regras de segurança do banco. Revogue imediatamente.")
            elif role == "anon":
                detail = f"role=anon, emissor={issuer or '?'}, projeto={claims.get('ref', '?')}"
                add_key("Supabase", "Chave anon (JWT)", token, "Chave pública do Supabase. O acesso é limitado pelas políticas RLS do banco.", label, detail)
            else:
                shown = {key: claims[key] for key in ("iss", "aud", "sub", "role", "exp") if key in claims}
                add_key("JWT embutido", "JWT no código", token[:60] + "…", "Token fixo no código. Confira se é público ou uma sessão que vazou.", label, json.dumps(shown, ensure_ascii=False)[:160])
        for block in PEM_PUBLIC.findall(text):
            pem = block.replace("\\n", "\n")
            try:
                kind, fingerprint = describe_public_key(serialization.load_pem_public_key(pem.encode()))
            except (ValueError, TypeError):
                continue
            add_key("Criptografia do cliente", "Chave pública (PEM)", pem.strip().replace("\n", ""), "Usada pelo navegador para cifrar dados antes de enviar ao servidor.", label, f"{kind} · SHA-256 {fingerprint[:32]}…")
        for chunk in DER_PUBLIC.findall(text):
            try:
                key = serialization.load_der_public_key(base64.b64decode(chunk + "=" * (-len(chunk) % 4)))
            except (ValueError, TypeError):
                continue
            kind, fingerprint = describe_public_key(key)
            add_key("Criptografia do cliente", "Chave pública (base64)", chunk, "Formato usado por bibliotecas como JSEncrypt para cifrar no navegador.", label, f"{kind} · SHA-256 {fingerprint[:32]}…")
        for url in ABSOLUTE_URL.findall(text):
            clean = url.rstrip(".,;")
            if API_HINT.search(clean) and not ASSET.search(clean) and not NOISE_HOSTS.search(clean):
                endpoints.setdefault(clean[:200], label)
        for path in RELATIVE_API.findall(text):
            endpoints.setdefault(path[:200], label)
    ordered = sorted(keys.values(), key=lambda item: (item["service"], item["kind"]))
    return {
        "keys": ordered,
        "underscore": sorted(underscore.values(), key=lambda item: item["name"].lower()),
        "secrets": list(secrets.values()),
        "endpoints": [{"url": url, "where": where} for url, where in sorted(endpoints.items())[:MAX_ENDPOINTS]],
    }


def describe_jwks(document):
    result = []
    for key in document.get("keys", [])[:10]:
        size = ""
        if key.get("kty") == "RSA" and key.get("n"):
            raw = key["n"] + "=" * (-len(key["n"]) % 4)
            try:
                size = f"{len(base64.urlsafe_b64decode(raw)) * 8} bits"
            except ValueError:
                size = ""
        elif key.get("crv"):
            size = key["crv"]
        result.append({"kid": key.get("kid", ""), "kty": key.get("kty", ""), "alg": key.get("alg", ""), "use": key.get("use", ""), "size": size})
    return result
