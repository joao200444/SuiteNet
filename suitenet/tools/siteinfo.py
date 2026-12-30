import asyncio
import base64
import hashlib
import json
import re
import secrets
import socket
import ssl
import time
from urllib.parse import urljoin, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID

from ..http.codec import decompress
from ..http.message import ProtocolError
from ..proxy.upstream import fetch
from .crawler import make_request
from .jsharvest import CONFIG_PATHS, chunk_links, map_reference, map_sources, same_host, seed_links
from .keyscan import describe_jwks, describe_public_key, scan as scan_keys

MAX_REDIRECTS = 5
BODY_LIMIT = 600_000
PROBE_LIMIT = 40_000
RANK = {"Certa": 3, "Provavel": 2, "Indireta": 1}
CATEGORIES = (
    "Servidor web",
    "Linguagem do backend",
    "Framework do backend",
    "Banco de dados",
    "CMS e plataforma",
    "Framework do frontend",
    "Bibliotecas JavaScript",
    "CDN e proteção",
    "Hospedagem e nuvem",
    "Sistema operacional",
    "Analytics e marketing",
    "Serviços e pagamentos",
)

SERVER_HEADER = (
    (r"nginx(?:/([\d.]+))?", "Servidor web", "nginx", ()),
    (r"Apache(?:/([\d.]+))?", "Servidor web", "Apache HTTP Server", ()),
    (r"Microsoft-IIS(?:/([\d.]+))?", "Servidor web", "Microsoft IIS", (("Sistema operacional", "Windows Server"),)),
    (r"LiteSpeed", "Servidor web", "LiteSpeed", ()),
    (r"openresty(?:/([\d.]+))?", "Servidor web", "OpenResty", ()),
    (r"Caddy", "Servidor web", "Caddy", ()),
    (r"Kestrel", "Servidor web", "Kestrel", (("Linguagem do backend", "C# / .NET"), ("Framework do backend", "ASP.NET Core"))),
    (r"gunicorn(?:/([\d.]+))?", "Servidor web", "Gunicorn", (("Linguagem do backend", "Python"),)),
    (r"uvicorn", "Servidor web", "Uvicorn", (("Linguagem do backend", "Python"),)),
    (r"Werkzeug(?:/([\d.]+))?", "Servidor web", "Werkzeug", (("Linguagem do backend", "Python"), ("Framework do backend", "Flask"))),
    (r"WSGIServer|CPython|Python/([\d.]+)", "Linguagem do backend", "Python", ()),
    (r"Jetty(?:\(([\d.]+)\))?", "Servidor web", "Jetty", (("Linguagem do backend", "Java"),)),
    (r"Apache-Coyote(?:/([\d.]+))?|Tomcat", "Servidor web", "Apache Tomcat", (("Linguagem do backend", "Java"),)),
    (r"Phusion Passenger", "Servidor web", "Phusion Passenger", ()),
    (r"Cowboy", "Servidor web", "Cowboy", (("Linguagem do backend", "Erlang / Elixir"),)),
    (r"envoy", "Servidor web", "Envoy", ()),
    (r"Vercel", "Hospedagem e nuvem", "Vercel", ()),
    (r"Netlify", "Hospedagem e nuvem", "Netlify", ()),
    (r"AmazonS3", "Hospedagem e nuvem", "Amazon S3", ()),
    (r"cloudflare", "CDN e proteção", "Cloudflare", ()),
    (r"GitHub\.com", "Hospedagem e nuvem", "GitHub", ()),
    (r"gws|ESF|Google Frontend|GSE", "Hospedagem e nuvem", "Google Cloud", ()),
    (r"AkamaiGHost|AkamaiNetStorage", "CDN e proteção", "Akamai", ()),
    (r"\bPHP(?:/([\d.]+))?", "Linguagem do backend", "PHP", ()),
    (r"Deno", "Linguagem do backend", "Deno", ()),
    (r"Heroku|vegur", "Hospedagem e nuvem", "Heroku", ()),
)
OS_HINT = re.compile(r"\((Ubuntu|Debian|CentOS|Red Hat|Fedora|Unix|Win32|Win64|FreeBSD|Amazon|AlmaLinux|Rocky)[^)]*\)", re.I)

POWERED_BY = (
    (r"PHP(?:/([\d.]+))?", "Linguagem do backend", "PHP", ()),
    (r"Express", "Framework do backend", "Express", (("Linguagem do backend", "JavaScript (Node.js)"),)),
    (r"ASP\.NET", "Framework do backend", "ASP.NET", (("Linguagem do backend", "C# / .NET"), ("Sistema operacional", "Windows Server"))),
    (r"Next\.js(?: ([\d.]+))?", "Framework do backend", "Next.js", (("Linguagem do backend", "JavaScript (Node.js)"), ("Framework do frontend", "React"))),
    (r"Phusion Passenger", "Servidor web", "Phusion Passenger", ()),
    (r"Servlet|JSP", "Linguagem do backend", "Java", ()),
    (r"Nuxt", "Framework do backend", "Nuxt", (("Framework do frontend", "Vue.js"), ("Linguagem do backend", "JavaScript (Node.js)"))),
    (r"Plesk|WP Engine", "Hospedagem e nuvem", "Hospedagem gerenciada", ()),
    (r"Craft CMS", "CMS e plataforma", "Craft CMS", (("Linguagem do backend", "PHP"),)),
    (r"Strapi", "CMS e plataforma", "Strapi", (("Linguagem do backend", "JavaScript (Node.js)"),)),
)

HEADER_PRESENCE = (
    ("cf-ray", "CDN e proteção", "Cloudflare", ()),
    ("x-amz-cf-id", "CDN e proteção", "Amazon CloudFront", (("Hospedagem e nuvem", "AWS"),)),
    ("x-amz-request-id", "Hospedagem e nuvem", "AWS", ()),
    ("x-azure-ref", "Hospedagem e nuvem", "Microsoft Azure", ()),
    ("x-ms-request-id", "Hospedagem e nuvem", "Microsoft Azure", ()),
    ("x-vercel-id", "Hospedagem e nuvem", "Vercel", ()),
    ("x-nf-request-id", "Hospedagem e nuvem", "Netlify", ()),
    ("x-fly-request-id", "Hospedagem e nuvem", "Fly.io", ()),
    ("fly-request-id", "Hospedagem e nuvem", "Fly.io", ()),
    ("x-goog-generation", "Hospedagem e nuvem", "Google Cloud Storage", ()),
    ("x-served-by", "CDN e proteção", "Fastly ou Varnish", ()),
    ("x-varnish", "CDN e proteção", "Varnish", ()),
    ("x-iinfo", "CDN e proteção", "Imperva", ()),
    ("x-sucuri-id", "CDN e proteção", "Sucuri", ()),
    ("x-akamai-transformed", "CDN e proteção", "Akamai", ()),
    ("x-runtime", "Framework do backend", "Ruby on Rails", (("Linguagem do backend", "Ruby"),)),
    ("x-aspnet-version", "Framework do backend", "ASP.NET", (("Linguagem do backend", "C# / .NET"),)),
    ("x-aspnetmvc-version", "Framework do backend", "ASP.NET MVC", (("Linguagem do backend", "C# / .NET"),)),
    ("x-drupal-cache", "CMS e plataforma", "Drupal", (("Linguagem do backend", "PHP"),)),
    ("x-generator", "CMS e plataforma", "Gerador declarado", ()),
    ("x-shopify-stage", "CMS e plataforma", "Shopify", ()),
    ("x-wix-request-id", "CMS e plataforma", "Wix", ()),
    ("x-pingback", "CMS e plataforma", "WordPress", (("Linguagem do backend", "PHP"), ("Banco de dados", "MySQL / MariaDB"))),
    ("x-wp-total", "CMS e plataforma", "WordPress", (("Linguagem do backend", "PHP"), ("Banco de dados", "MySQL / MariaDB"))),
    ("x-turbo-charged-by", "CDN e proteção", "LiteSpeed Cache", ()),
    ("x-github-request-id", "Hospedagem e nuvem", "GitHub", ()),
    ("x-render-origin-server", "Hospedagem e nuvem", "Render", ()),
    ("x-railway-edge", "Hospedagem e nuvem", "Railway", ()),
    ("x-firebase-appcheck", "Serviços e pagamentos", "Firebase", ()),
    ("x-supabase-api-version", "Banco de dados", "Supabase (PostgreSQL)", ()),
)

COOKIES = (
    (r"^PHPSESSID$", "Linguagem do backend", "PHP", ()),
    (r"^JSESSIONID$", "Linguagem do backend", "Java", ()),
    (r"^ASP\.NET_SessionId$|^\.AspNetCore\.", "Framework do backend", "ASP.NET", (("Linguagem do backend", "C# / .NET"),)),
    (r"^laravel_session$|^XSRF-TOKEN$", "Framework do backend", "Laravel", (("Linguagem do backend", "PHP"),)),
    (r"^csrftoken$|^sessionid$", "Framework do backend", "Django", (("Linguagem do backend", "Python"),)),
    (r"^connect\.sid$", "Framework do backend", "Express", (("Linguagem do backend", "JavaScript (Node.js)"),)),
    (r"^_rails_session$|^_session_id$|^_[a-z0-9_]+_session$", "Framework do backend", "Ruby on Rails", (("Linguagem do backend", "Ruby"),)),
    (r"^ci_session$", "Framework do backend", "CodeIgniter", (("Linguagem do backend", "PHP"),)),
    (r"^CAKEPHP$", "Framework do backend", "CakePHP", (("Linguagem do backend", "PHP"),)),
    (r"^wordpress_|^wp-settings|^wp_woocommerce", "CMS e plataforma", "WordPress", (("Linguagem do backend", "PHP"), ("Banco de dados", "MySQL / MariaDB"))),
    (r"^__cfduid$|^__cf_bm$|^cf_clearance$", "CDN e proteção", "Cloudflare", ()),
    (r"^AWSALB|^AWSELB", "Hospedagem e nuvem", "AWS (balanceador)", ()),
    (r"^_ga|^_gid$", "Analytics e marketing", "Google Analytics", ()),
    (r"^_fbp$", "Analytics e marketing", "Meta Pixel", ()),
    (r"^session$", "Framework do backend", "Flask (sessão assinada, indício fraco)", (("Linguagem do backend", "Python"),)),
    (r"^SERVERID|^BIGipServer|^TS[0-9a-f]{8}", "CDN e proteção", "Balanceador de carga (F5 ou HAProxy)", ()),
)

HTML = (
    (r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress\s*([\d.]+)?', "CMS e plataforma", "WordPress", (("Linguagem do backend", "PHP"), ("Banco de dados", "MySQL / MariaDB"))),
    (r"/wp-content/|/wp-includes/|wp-json", "CMS e plataforma", "WordPress", (("Linguagem do backend", "PHP"), ("Banco de dados", "MySQL / MariaDB"))),
    (r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']Joomla!?\s*([\d.]+)?', "CMS e plataforma", "Joomla", (("Linguagem do backend", "PHP"), ("Banco de dados", "MySQL / MariaDB"))),
    (r"/sites/default/files|Drupal\.settings|drupal-settings-json", "CMS e plataforma", "Drupal", (("Linguagem do backend", "PHP"),)),
    (r"cdn\.shopify\.com|Shopify\.theme", "CMS e plataforma", "Shopify", (("Linguagem do backend", "Ruby"),)),
    (r"static\.wixstatic\.com|wix\.com", "CMS e plataforma", "Wix", ()),
    (r"squarespace\.com|static1\.squarespace", "CMS e plataforma", "Squarespace", ()),
    (r"assets\.website-files\.com|webflow\.js", "CMS e plataforma", "Webflow", ()),
    (r"ghost-url|content=\"Ghost\s*([\d.]+)?", "CMS e plataforma", "Ghost", (("Linguagem do backend", "JavaScript (Node.js)"),)),
    (r"Magento|mage/cookies|/static/frontend/Magento", "CMS e plataforma", "Magento", (("Linguagem do backend", "PHP"), ("Banco de dados", "MySQL / MariaDB"))),
    (r"PrestaShop|prestashop", "CMS e plataforma", "PrestaShop", (("Linguagem do backend", "PHP"), ("Banco de dados", "MySQL / MariaDB"))),
    (r"__NEXT_DATA__|/_next/static", "Framework do frontend", "Next.js", (("Framework do frontend", "React"), ("Linguagem do backend", "JavaScript (Node.js)"))),
    (r"__NUXT__|/_nuxt/", "Framework do frontend", "Nuxt", (("Framework do frontend", "Vue.js"), ("Linguagem do backend", "JavaScript (Node.js)"))),
    (r"data-reactroot|react-dom|reactjs|__REACT_DEVTOOLS", "Framework do frontend", "React", ()),
    (r"\bng-version=\"([\d.]+)\"|ng-app|angular(?:\.min)?\.js", "Framework do frontend", "Angular", ()),
    (r"data-v-[0-9a-f]{6,}|vue(?:\.runtime)?(?:\.min)?\.js|__vue__", "Framework do frontend", "Vue.js", ()),
    (r"svelte-[a-z0-9]{5,}|/_app/immutable/", "Framework do frontend", "Svelte", ()),
    (r"gatsby|___gatsby", "Framework do frontend", "Gatsby", (("Framework do frontend", "React"),)),
    (r"astro-island|data-astro-", "Framework do frontend", "Astro", ()),
    (r"remix-context|__remixContext", "Framework do frontend", "Remix", (("Framework do frontend", "React"),)),
    (r"ember(?:\.min)?\.js|data-ember-", "Framework do frontend", "Ember.js", ()),
    (r"htmx(?:\.min)?\.js|hx-get=|hx-post=", "Bibliotecas JavaScript", "htmx", ()),
    (r"jquery[-.]?([\d.]+)?(?:\.min)?\.js", "Bibliotecas JavaScript", "jQuery", ()),
    (r"bootstrap(?:\.bundle)?(?:\.min)?\.(?:js|css)|bootstrap@([\d.]+)", "Bibliotecas JavaScript", "Bootstrap", ()),
    (r"tailwindcss|cdn\.tailwindcss\.com", "Bibliotecas JavaScript", "Tailwind CSS", ()),
    (r"lodash(?:\.min)?\.js", "Bibliotecas JavaScript", "Lodash", ()),
    (r"axios(?:\.min)?\.js", "Bibliotecas JavaScript", "Axios", ()),
    (r"socket\.io", "Bibliotecas JavaScript", "Socket.IO", (("Linguagem do backend", "JavaScript (Node.js)"),)),
    (r"fontawesome|font-awesome", "Bibliotecas JavaScript", "Font Awesome", ()),
    (r"cdnjs\.cloudflare\.com", "CDN e proteção", "cdnjs (Cloudflare)", ()),
    (r"cdn\.jsdelivr\.net", "CDN e proteção", "jsDelivr", ()),
    (r"unpkg\.com", "CDN e proteção", "unpkg", ()),
    (r"googletagmanager\.com", "Analytics e marketing", "Google Tag Manager", ()),
    (r"google-analytics\.com|gtag\(|(?-i:\bG-[A-Z0-9]{8,}\b)", "Analytics e marketing", "Google Analytics", ()),
    (r"connect\.facebook\.net|fbq\(", "Analytics e marketing", "Meta Pixel", ()),
    (r"hotjar\.com", "Analytics e marketing", "Hotjar", ()),
    (r"clarity\.ms", "Analytics e marketing", "Microsoft Clarity", ()),
    (r"firebaseio\.com|firebaseapp\.com|firestore\.googleapis\.com|firebase(?:-app)?(?:\.min)?\.js", "Serviços e pagamentos", "Firebase", (("Banco de dados", "Firestore / Realtime Database (Firebase)"),)),
    (r"[a-z0-9]{10,}\.supabase\.co", "Serviços e pagamentos", "Supabase", (("Banco de dados", "PostgreSQL (Supabase)"),)),
    (r"js\.stripe\.com", "Serviços e pagamentos", "Stripe", ()),
    (r"paypal\.com/sdk|paypalobjects\.com", "Serviços e pagamentos", "PayPal", ()),
    (r"google\.com/recaptcha|recaptcha/api", "Serviços e pagamentos", "reCAPTCHA", ()),
    (r"hcaptcha\.com", "Serviços e pagamentos", "hCaptcha", ()),
    (r"challenges\.cloudflare\.com", "CDN e proteção", "Cloudflare Turnstile", ()),
    (r"\.php(?:\?|\"|')", "Linguagem do backend", "PHP", ()),
    (r"\.aspx?(?:\?|\"|')", "Linguagem do backend", "C# / .NET (ASP.NET)", ()),
    (r"\.jsp(?:\?|\"|';)|\.do(?:\?|\"|')|\.action(?:\?|\"|')", "Linguagem do backend", "Java", ()),
    (r"\.cfm(?:\?|\"|')", "Linguagem do backend", "ColdFusion", ()),
    (r"csrfmiddlewaretoken", "Framework do backend", "Django", (("Linguagem do backend", "Python"),)),
    (r"name=[\"']_token[\"']|laravel", "Framework do backend", "Laravel", (("Linguagem do backend", "PHP"),)),
    (r"authenticity_token|csrf-param|data-turbo|turbolinks", "Framework do backend", "Ruby on Rails", (("Linguagem do backend", "Ruby"),)),
    (r"__VIEWSTATE|__EVENTVALIDATION", "Framework do backend", "ASP.NET Web Forms", (("Linguagem do backend", "C# / .NET"),)),
    (r"wicket:|jsessionid=", "Linguagem do backend", "Java", ()),
    (r"phx-|data-phx-", "Framework do backend", "Phoenix (LiveView)", (("Linguagem do backend", "Elixir"),)),
)

ERRORS = (
    (r"Cannot [A-Z]+ /", "Framework do backend", "Express", (("Linguagem do backend", "JavaScript (Node.js)"),)),
    (r'"statusCode"\s*:\s*404\s*,\s*"error"\s*:\s*"Not Found"\s*,\s*"message"\s*:\s*"Not Found"', "Framework do backend", "hapi", (("Linguagem do backend", "JavaScript (Node.js)"),)),
    (r'"timestamp"\s*:.*"status"\s*:\s*404.*"error"\s*:\s*"Not Found"', "Framework do backend", "Spring Boot", (("Linguagem do backend", "Java"),)),
    (r'rfc7231#section-6\.5\.4|"title"\s*:\s*"Not Found".*"traceId"', "Framework do backend", "ASP.NET Core", (("Linguagem do backend", "C# / .NET"),)),
    (r'^\s*\{"detail":\s*"Not found\."\}', "Framework do backend", "Django REST Framework", (("Linguagem do backend", "Python"), ("Framework do backend", "Django"))),
    (r'"message"\s*:\s*"The route [^"]+ could not be found\."', "Framework do backend", "Laravel", (("Linguagem do backend", "PHP"),)),
    (r"You have requested this URI .* but did you mean", "Framework do backend", "Flask (Flask-RESTful)", (("Linguagem do backend", "Python"),)),
    (r'"error"\s*:\s*\{\s*"status"\s*:\s*404\s*,\s*"name"\s*:\s*"NotFoundError"', "CMS e plataforma", "Strapi", (("Linguagem do backend", "JavaScript (Node.js)"),)),
    (r"The page you were looking for doesn't exist\.", "Framework do backend", "Ruby on Rails", (("Linguagem do backend", "Ruby"),)),
    (r"This page could not be found.*__next|__next.*This page could not be found", "Framework do frontend", "Next.js", (("Linguagem do backend", "JavaScript (Node.js)"),)),
    (r"^File not found\.\s*$", "Linguagem do backend", "PHP (PHP-FPM)", ()),
    (r'"statusCode":\s*404.*Cannot (?:GET|POST)', "Framework do backend", "NestJS", (("Linguagem do backend", "JavaScript (Node.js)"),)),
    (r'"message":"Route (?:GET|POST):[^"]+ not found"', "Framework do backend", "Fastify", (("Linguagem do backend", "JavaScript (Node.js)"),)),
    (r'^\s*\{"detail":\s*"Not Found"\}', "Framework do backend", "FastAPI", (("Linguagem do backend", "Python"),)),
    (r"The requested URL was not found on the server\. If you entered the URL manually", "Framework do backend", "Flask (Werkzeug)", (("Linguagem do backend", "Python"),)),
    (r"Using the URLconf defined in|You're seeing this error because you have <code>DEBUG = True", "Framework do backend", "Django", (("Linguagem do backend", "Python"),)),
    (r"Whitelabel Error Page", "Framework do backend", "Spring Boot", (("Linguagem do backend", "Java"),)),
    (r"Sorry, the page you are looking for could not be found\.", "Framework do backend", "Laravel", (("Linguagem do backend", "PHP"),)),
    (r"Routing Error|No route matches", "Framework do backend", "Ruby on Rails", (("Linguagem do backend", "Ruby"),)),
    (r"Server Error in '/' Application|Description: HTTP 404\. The resource you are looking for", "Framework do backend", "ASP.NET", (("Linguagem do backend", "C# / .NET"),)),
    (r"HTTP Status 404\s*[–-]\s*Not Found|Apache Tomcat/([\d.]+)", "Servidor web", "Apache Tomcat", (("Linguagem do backend", "Java"),)),
    (r"^404 page not found\s*$", "Linguagem do backend", "Go", ()),
    (r"<h1>Not Found</h1>\s*<p>The requested URL .* was not found on this server\.", "Servidor web", "Apache HTTP Server", ()),
    (r"<center><h1>404 Not Found</h1></center>\s*<hr><center>nginx", "Servidor web", "nginx", ()),
    (r"Symfony\\Component\\HttpKernel|Symfony Exception", "Framework do backend", "Symfony", (("Linguagem do backend", "PHP"),)),
    (r"Phoenix\.Router\.NoRouteError", "Framework do backend", "Phoenix", (("Linguagem do backend", "Elixir"),)),
    (r"Sinatra doesn.t know this ditty", "Framework do backend", "Sinatra", (("Linguagem do backend", "Ruby"),)),
)

DATABASE_HINTS = (
    (r"You have an error in your SQL syntax|mysqli?_|MySQL server version|MariaDB|com\.mysql\.jdbc", "MySQL / MariaDB"),
    (r"PG::[A-Za-z]+Error|PostgreSQL|psycopg2|org\.postgresql|SQLSTATE\[(?:08|22|23|42)\d*\]", "PostgreSQL"),
    (r"ORA-\d{5}|Oracle error|oracle\.jdbc", "Oracle"),
    (r"Microsoft SQL Server|SqlException|System\.Data\.SqlClient|Unclosed quotation mark", "Microsoft SQL Server"),
    (r"SQLite(?:3)?(?:::|\.|Exception|Error)|sqlite3\.OperationalError", "SQLite"),
    (r"MongoError|MongoServerError|mongoose|MongoDB|E11000 duplicate key", "MongoDB"),
    (r"\"_id\"\s*:\s*\"[0-9a-f]{24}\"|\"\$oid\"|ObjectId\(", "MongoDB"),
    (r"redis\.exceptions|ERR unknown command|NOAUTH Authentication required", "Redis"),
    (r"CouchDB|\"couchdb\"\s*:\s*\"Welcome\"", "CouchDB"),
    (r"elastic_?search|\"cluster_name\"\s*:", "Elasticsearch"),
)

IMPLIED_DATABASE = (
    ("Django", "Python/Django costuma usar PostgreSQL, MySQL ou SQLite (não confirmado)"),
    ("Laravel", "Laravel costuma usar MySQL/MariaDB ou PostgreSQL (não confirmado)"),
    ("Ruby on Rails", "Rails costuma usar PostgreSQL (não confirmado)"),
    ("Express", "Apps Express costumam usar MongoDB, PostgreSQL ou MySQL (não confirmado)"),
)

PATH_PROBES = (
    ("/robots.txt", {200}, None, None, None, ()),
    ("/docs", {200}, r"swagger-ui|FastAPI", "Framework do backend", "FastAPI (documentação /docs)", (("Linguagem do backend", "Python"),)),
    ("/openapi.json", {200}, r"HTTPValidationError", "Framework do backend", "FastAPI", (("Linguagem do backend", "Python"),)),
    ("/v3/api-docs", {200}, r'"openapi"', "Framework do backend", "Spring Boot (springdoc)", (("Linguagem do backend", "Java"),)),
    ("/actuator/health", {200, 503}, r'"status"\s*:\s*"(?:UP|DOWN)"', "Framework do backend", "Spring Boot", (("Linguagem do backend", "Java"),)),
    ("/admin/login/", {200}, r"Django administration|csrfmiddlewaretoken", "Framework do backend", "Django", (("Linguagem do backend", "Python"),)),
    ("/admin/", {301, 302}, r"Location:[^\n]*/admin/login/\?next=/admin/", "Framework do backend", "Django", (("Linguagem do backend", "Python"),)),
    ("/static/admin/css/base.css", {200}, r"DJANGO admin styles", "Framework do backend", "Django", (("Linguagem do backend", "Python"),)),
    ("/wp-login.php", {200}, r"user_login|wp-submit", "CMS e plataforma", "WordPress", (("Linguagem do backend", "PHP"), ("Banco de dados", "MySQL / MariaDB"))),
    ("/wp-json/", {200}, r'"namespaces"', "CMS e plataforma", "WordPress", (("Linguagem do backend", "PHP"), ("Banco de dados", "MySQL / MariaDB"))),
    ("/administrator/", {200}, r"Joomla", "CMS e plataforma", "Joomla", (("Linguagem do backend", "PHP"),)),
    ("/graphql", {200, 400}, r"Must provide query string|GET query missing|Cannot query field|Apollo|graphql", "Framework do backend", "GraphQL", ()),
    ("/server-status", {200, 403}, r"Apache Server Status|You don't have permission to access|Forbidden", "Servidor web", "Apache HTTP Server", ()),
    ("/bin/", {404}, r"404\.8|hidden namespace|HTTP Error 404\.\d", "Servidor web", "Microsoft IIS", (("Sistema operacional", "Windows Server"),)),
    ("/web.config", {404}, r"404\.[78]|This type of page is not served", "Servidor web", "Microsoft IIS", (("Sistema operacional", "Windows Server"),)),
    ("/api/snet-probe", {404, 405}, None, None, None, ()),
)
EXTENSION_PROBES = (
    ("php", r"^File not found\.\s*$", "Linguagem do backend", "PHP (PHP-FPM)", ()),
    ("php", r"Fatal error:|Parse error:|X-Powered-By: PHP", "Linguagem do backend", "PHP", ()),
    ("aspx", r"ASP\.NET|Server Error in|The resource cannot be found|404\.0", "Framework do backend", "ASP.NET", (("Linguagem do backend", "C# / .NET"),)),
    ("jsp", r"HTTP Status 404|Apache Tomcat|Jetty|org\.apache\.jasper", "Servidor web", "Apache Tomcat", (("Linguagem do backend", "Java"),)),
)
BUNDLE_RULES = (
    (r"firebaseio\.com|firestore\.googleapis\.com|initializeApp\(", "Banco de dados", "Firestore / Realtime Database (Firebase)", ()),
    (r"[a-z0-9]{10,}\.supabase\.co", "Banco de dados", "PostgreSQL (Supabase)", ()),
    (r"appwrite", "Serviços e pagamentos", "Appwrite", ()),
    (r"mongodb(?:\+srv)?://", "Banco de dados", "MongoDB (referência no JavaScript)", ()),
    (r"postgres(?:ql)?://", "Banco de dados", "PostgreSQL (referência no JavaScript)", ()),
    (r"mysql://", "Banco de dados", "MySQL (referência no JavaScript)", ()),
    (r"ApolloClient|@apollo/client|graphql-tag", "Bibliotecas JavaScript", "Apollo / GraphQL", ()),
    (r"createTRPCProxyClient|@trpc/", "Bibliotecas JavaScript", "tRPC", (("Linguagem do backend", "TypeScript / Node.js"),)),
    (r"socket\.io-client|/socket\.io/", "Bibliotecas JavaScript", "Socket.IO", (("Linguagem do backend", "JavaScript (Node.js)"),)),
    (r"axios", "Bibliotecas JavaScript", "Axios", ()),
)
HOSTING_DNS = (
    (r"onrender\.com", "Render"),
    (r"herokuapp|herokudns", "Heroku"),
    (r"vercel|now\.sh", "Vercel"),
    (r"netlify", "Netlify"),
    (r"github\.io", "GitHub Pages"),
    (r"github\.com", "GitHub"),
    (r"azurewebsites|cloudapp\.net|trafficmanager|azure", "Microsoft Azure"),
    (r"amazonaws\.com|elasticbeanstalk|cloudfront", "AWS"),
    (r"googleusercontent|appspot\.com|run\.app|1e100\.net", "Google Cloud"),
    (r"fly\.dev", "Fly.io"),
    (r"railway\.app", "Railway"),
    (r"digitalocean", "DigitalOcean"),
    (r"linode", "Linode"),
    (r"hetzner", "Hetzner"),
    (r"ovh", "OVH"),
)
PROBE_SLOTS = 6
BUNDLE_LIMIT = 4
JS_FILE_LIMIT = 30
JS_DEPTH = 2
MAP_LIMIT = 4
MAP_BYTES = 6_000_000
BUNDLE_BYTES = 1_500_000
BLOCKED = {403, 429, 503}
TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
SCRIPT_SRC = re.compile(r"""<script[^>]+src\s*=\s*["']([^"']+)["']""", re.I)


class Findings:
    def __init__(self):
        self._items = {}

    def add(self, category, name, confidence, evidence, version=""):
        key = (category, name)
        current = self._items.get(key)
        if current is None:
            self._items[key] = {"category": category, "name": name, "version": version, "confidence": confidence, "evidence": [evidence]}
            return
        if version and not current["version"]:
            current["version"] = version
        if RANK[confidence] > RANK[current["confidence"]]:
            current["confidence"] = confidence
        if evidence not in current["evidence"] and len(current["evidence"]) < 3:
            current["evidence"].append(evidence)

    def has(self, category, name):
        return (category, name) in self._items

    def names(self):
        return {name for _, name in self._items}

    def expand(self, implied, source):
        for category, name in implied:
            self.add(category, name, "Indireta", f"deduzido de {source}")

    def result(self):
        order = {category: index for index, category in enumerate(CATEGORIES)}
        ordered = sorted(self._items.values(), key=lambda item: (order.get(item["category"], 99), -RANK[item["confidence"]], item["name"]))
        return [{**item, "evidence": "; ".join(item["evidence"])} for item in ordered]


def _version(match):
    if match and match.groups():
        for group in match.groups():
            if group:
                return group
    return ""


def apply_rules(findings, rules, text, confidence, label, flags=re.I):
    for pattern, category, name, implied in rules:
        match = re.search(pattern, text, flags)
        if match:
            findings.add(category, name, confidence, f"{label}: {match.group(0)[:70]}", _version(match))
            findings.expand(implied, name)


def analyze_headers(findings, headers, label):
    analyze_behavior(findings, headers, label)
    lowered = {key.lower(): value for key, value in headers}
    server = lowered.get("server", "")
    if server:
        apply_rules(findings, SERVER_HEADER, server, "Certa", f"{label} Server")
        hint = OS_HINT.search(server)
        if hint:
            findings.add("Sistema operacional", hint.group(1), "Certa", f"{label} Server: {hint.group(0)}")
    powered = lowered.get("x-powered-by", "")
    if powered:
        apply_rules(findings, POWERED_BY, powered, "Certa", f"{label} X-Powered-By")
    for header, category, name, implied in HEADER_PRESENCE:
        if header in lowered:
            findings.add(category, name, "Certa", f"{label} cabeçalho {header}")
            findings.expand(implied, name)
    via = lowered.get("via", "")
    if via:
        if re.search(r"cloudfront", via, re.I):
            findings.add("CDN e proteção", "Amazon CloudFront", "Certa", f"{label} Via: {via[:60]}")
        if re.search(r"varnish", via, re.I):
            findings.add("CDN e proteção", "Varnish", "Certa", f"{label} Via: {via[:60]}")
        if re.search(r"vegur", via, re.I):
            findings.add("Hospedagem e nuvem", "Heroku", "Certa", f"{label} Via: {via[:60]}")
    for key, value in headers:
        if key.lower() == "set-cookie":
            name = value.split("=", 1)[0].strip()
            for pattern, category, tech, implied in COOKIES:
                if re.search(pattern, name):
                    confidence = "Provavel" if tech.startswith("Flask") else "Certa"
                    findings.add(category, tech, confidence, f"cookie {name}")
                    findings.expand(implied, tech)


def analyze_behavior(findings, headers, label):
    lowered = {key.lower(): value for key, value in headers}
    node = (("Linguagem do backend", "JavaScript (Node.js)"),)
    if lowered.get("x-dns-prefetch-control", "").lower() == "off" and lowered.get("x-download-options", "").lower() == "noopen":
        findings.add("Framework do backend", "Express (middleware Helmet)", "Provavel", f"{label}: conjunto de cabeçalhos do Helmet")
        findings.expand(node, "Helmet")
    if re.search(r"no-cache, no-store, max-age=0, must-revalidate", lowered.get("cache-control", "")) and "x-xss-protection" in lowered and lowered.get("pragma", "").lower() == "no-cache":
        findings.add("Framework do backend", "Spring Security", "Provavel", f"{label}: conjunto de cabeçalhos padrão do Spring Security")
        findings.expand((("Linguagem do backend", "Java"),), "Spring Security")
    if lowered.get("cross-origin-opener-policy", "").lower() == "same-origin" and lowered.get("referrer-policy", "").lower() == "same-origin" and lowered.get("x-frame-options", "").upper() == "DENY":
        findings.add("Framework do backend", "Django", "Provavel", f"{label}: cabeçalhos de segurança padrão do Django")
        findings.expand((("Linguagem do backend", "Python"),), "Django")
    if "x-matched-path" in lowered or "x-nextjs-cache" in lowered or "x-nextjs-prerender" in lowered:
        findings.add("Framework do frontend", "Next.js", "Certa", f"{label}: cabeçalho próprio do Next.js")
        findings.expand(node, "Next.js")
    etag = lowered.get("etag", "")
    if re.match(r'^W/"[0-9a-f]{2,8}-[A-Za-z0-9+/]{27}"$', etag):
        findings.add("Linguagem do backend", "JavaScript (Node.js)", "Provavel", f"{label}: ETag fraco no formato do Express")
    if re.search(r"timeout=5", lowered.get("keep-alive", "")):
        findings.add("Linguagem do backend", "JavaScript (Node.js)", "Provavel", f"{label}: Keep-Alive timeout=5, padrão do Node.js")
    if re.match(r'^"[0-9a-f]+:0"$', etag):
        findings.add("Servidor web", "Microsoft IIS", "Provavel", f"{label}: ETag no formato do IIS")
    if "x-envoy-upstream-service-time" in lowered:
        findings.add("Servidor web", "Envoy (proxy)", "Certa", f"{label}: cabeçalho x-envoy-upstream-service-time")


def analyze_body(findings, text, label):
    apply_rules(findings, HTML, text, "Provavel", label)
    found = {}
    for pattern, database in DATABASE_HINTS:
        match = re.search(pattern, text, re.I)
        if match:
            found.setdefault(database, match.group(0)[:60])
    for database, evidence in found.items():
        findings.add("Banco de dados", database, "Provavel", f"{label}: {evidence}")


def analyze_error_page(findings, text):
    apply_rules(findings, ERRORS, text[:PROBE_LIMIT], "Certa", "página de erro", re.I | re.M)


def finish(findings):
    names = findings.names()
    for framework, note in IMPLIED_DATABASE:
        if framework in names and not any(category == "Banco de dados" for category, _ in findings._items):
            findings.add("Banco de dados", "Não identificado", "Indireta", note)
            break


def cert_info(host, port):
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=8) as raw:
        with context.wrap_socket(raw, server_hostname=host) as wrapped:
            der = wrapped.getpeercert(binary_form=True)
            version = wrapped.version()
            cipher = wrapped.cipher()
    cert = x509.load_der_x509_certificate(der)

    def attribute(name, oid):
        values = name.get_attributes_for_oid(oid)
        return values[0].value if values else ""

    try:
        alt = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = [str(item.value) for item in alt]
    except x509.ExtensionNotFound:
        names = []
    return {
        "subject": attribute(cert.subject, NameOID.COMMON_NAME),
        "issuer": attribute(cert.issuer, NameOID.ORGANIZATION_NAME) or attribute(cert.issuer, NameOID.COMMON_NAME),
        "valid_from": cert.not_valid_before_utc.strftime("%Y-%m-%d"),
        "valid_to": cert.not_valid_after_utc.strftime("%Y-%m-%d"),
        "names": names[:12],
        "tls": version,
        "cipher": cipher[0] if cipher else "",
        "key": describe_public_key(cert.public_key())[0],
        "fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
        "spki_pin": base64.b64encode(
            hashlib.sha256(cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).digest()
        ).decode("ascii"),
    }


def resolve(host):
    try:
        records = socket.getaddrinfo(host, None, flags=socket.AI_CANONNAME)
    except OSError:
        return [], "", ""
    addresses = sorted({item[4][0] for item in records})
    canonical = records[0][3] if records and records[0][3] else ""
    reverse = ""
    if addresses:
        try:
            reverse = socket.gethostbyaddr(addresses[0])[0]
        except OSError:
            reverse = ""
    return addresses, canonical, reverse


def hosting_from_dns(findings, host, canonical, reverse):
    for label, text in (("CNAME", canonical if canonical.lower() != host.lower() else ""), ("DNS reverso", reverse)):
        if not text:
            continue
        for pattern, name in HOSTING_DNS:
            if re.search(pattern, text, re.I):
                findings.add("Hospedagem e nuvem", name, "Certa", f"{label}: {text[:70]}")
                break


class SiteInfo:
    def __init__(self, settings, url, advanced=True, full=False):
        self.advanced = bool(advanced)
        self.full = bool(full)
        text = str(url).strip()
        if not text:
            raise ValueError("Informe o link do site")
        if "://" not in text:
            text = "https://" + text
        parts = urlsplit(text)
        if not parts.hostname:
            raise ValueError("Link invalido")
        self._settings = settings
        self.url = text

    async def _get(self, url):
        verify = bool(self._settings.get("upstream_verify"))
        timeout = float(self._settings.get("upstream_timeout"))
        try:
            return await fetch(make_request(url, ""), verify, timeout)
        except ProtocolError as exc:
            raise ValueError(f"Resposta invalida de {urlsplit(url).hostname}: {exc}") from exc
        except (OSError, asyncio.TimeoutError) as exc:
            raise ValueError(f"Nao foi possivel acessar {urlsplit(url).hostname}: {exc}") from exc

    async def _probe(self, base, path, method="GET"):
        request = make_request(base + path, "")
        request.method = method
        verify = bool(self._settings.get("upstream_verify"))
        timeout = min(float(self._settings.get("upstream_timeout")), 15.0)
        try:
            async with self._slots:
                response = await fetch(request.finalize(), verify, timeout)
        except (OSError, asyncio.TimeoutError, ProtocolError, ssl.SSLError):
            return None
        body, _ = decompress(response.body, response.header("Content-Encoding", ""))
        return {
            "status": response.status,
            "headers": list(response.headers),
            "text": body[:PROBE_LIMIT].decode("utf-8", "replace"),
            "location": response.header("Location", "") or "",
        }

    async def _script(self, url, limit):
        try:
            async with self._slots:
                response = await self._get(url)
        except ValueError:
            return None
        if response.status != 200:
            return None
        body, _ = decompress(response.body, response.header("Content-Encoding", ""))
        return body[:limit].decode("utf-8", "replace")

    async def _bundles(self, base, html, deep=False):
        seeds = seed_links(base, html)
        limit = JS_FILE_LIMIT if deep else BUNDLE_LIMIT
        depth_limit = JS_DEPTH if deep else 0
        queue = [(url, 0) for url in seeds]
        seen = set(seeds)
        texts = []
        pending_maps = []
        while queue and len(texts) < limit:
            batch = queue[: min(PROBE_SLOTS, limit - len(texts))]
            del queue[: len(batch)]
            contents = await asyncio.gather(*[self._script(url, BUNDLE_BYTES) for url, _ in batch])
            for (url, depth), content in zip(batch, contents):
                if content is None:
                    continue
                texts.append((url, content))
                if deep and len(pending_maps) < MAP_LIMIT:
                    reference = map_reference(url, content)
                    if reference and same_host(reference, urlsplit(base).hostname):
                        pending_maps.append((url, reference))
                if depth < depth_limit:
                    for link in chunk_links(url, base, content):
                        if link not in seen:
                            seen.add(link)
                            queue.append((link, depth + 1))
        if deep:
            for url, reference in pending_maps:
                raw = await self._script(reference, MAP_BYTES)
                for name, content in map_sources(raw or ""):
                    texts.append((f"{url.rsplit('/', 1)[-1].split('?')[0]} › {name}", content[:BUNDLE_BYTES]))
        return texts

    async def _configs(self, base):
        outcomes = await asyncio.gather(*[self._script(base + path, BUNDLE_BYTES) for path in CONFIG_PATHS])
        found = []
        for path, content in zip(CONFIG_PATHS, outcomes):
            if content and not re.match(r"\s*<(?:!doctype|html)", content, re.I):
                found.append((base + path, content))
        return found

    @staticmethod
    def _json(outcome):
        if not outcome or outcome["status"] != 200:
            return None
        try:
            return json.loads(outcome["text"])
        except ValueError:
            return None

    async def _advanced(self, findings, base, html, plain_404, notes, bundles, identity):
        paths = [item[0] for item in PATH_PROBES]
        extras = [("/snet-" + secrets.token_hex(4) + "." + ext) for ext in ("php", "aspx", "jsp")]
        results = await asyncio.gather(
            *[self._probe(base, path) for path in paths],
            *[self._probe(base, path) for path in extras],
            self._probe(base, "/", "OPTIONS"),
            self._probe(base, "/", "FOO"),
            self._probe(base, "/ROBOTS.TXT"),
            self._probe(base, "/.well-known/openid-configuration"),
            self._probe(base, "/.well-known/jwks.json"),
        )
        path_results = results[: len(paths)]
        extension_results = results[len(paths) : len(paths) + 3]
        options, unknown, upper, openid, jwks = results[len(paths) + 3 :]
        configuration = self._json(openid)
        if isinstance(configuration, dict) and configuration.get("issuer"):
            identity["openid"] = {key: configuration.get(key, "") for key in ("issuer", "authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri", "end_session_endpoint")}
            findings.add("Serviços e pagamentos", "OpenID Connect", "Certa", "rota /.well-known/openid-configuration respondeu com a configuração do provedor")
        document = self._json(jwks)
        if isinstance(document, dict) and document.get("keys"):
            identity["jwks"] = describe_jwks(document)
        answered = [item for item in path_results if item]
        if answered and sum(1 for item in answered if item["status"] in BLOCKED) * 2 > len(answered):
            notes.append("O site bloqueou parte das sondagens (403/429/503). Proteções como o Cloudflare escondem o servidor de origem, então o resultado pode ficar incompleto.")
        for (path, statuses, pattern, category, name, implied), outcome in zip(PATH_PROBES, path_results):
            if not outcome:
                continue
            blob = f"{outcome['text']}\nLocation: {outcome['location']}"
            if path == "/robots.txt" and outcome["status"] == 200:
                analyze_body(findings, outcome["text"], "robots.txt")
                continue
            if path == "/api/snet-probe":
                analyze_headers(findings, outcome["headers"], "rota /api inexistente")
                analyze_error_page(findings, outcome["text"])
                continue
            if outcome["status"] in statuses and pattern and re.search(pattern, blob, re.I | re.M):
                findings.add(category, name, "Certa", f"rota {path} respondeu {outcome['status']} com assinatura própria")
                findings.expand(implied, name)
        plain = (plain_404["status"], len(plain_404["text"]) // 40) if plain_404 else None
        for ext, outcome in zip(("php", "aspx", "jsp"), extension_results):
            if not outcome:
                continue
            analyze_headers(findings, outcome["headers"], f"arquivo .{ext} inexistente")
            matched = False
            for rule_ext, pattern, category, name, implied in EXTENSION_PROBES:
                if rule_ext == ext and re.search(pattern, outcome["text"], re.I | re.M):
                    findings.add(category, name, "Certa", f"arquivo .{ext} inexistente respondeu com a página de erro do {name}")
                    findings.expand(implied, name)
                    matched = True
                    break
            if not matched and plain and (outcome["status"], len(outcome["text"]) // 40) != plain and outcome["status"] != 0:
                findings.add("Linguagem do backend", {"php": "PHP", "aspx": "C# / .NET (ASP.NET)", "jsp": "Java"}[ext], "Indireta", f"extensão .{ext} tratada de forma diferente de uma página 404 comum")
        if options:
            analyze_headers(findings, options["headers"], "OPTIONS")
            allow = dict((key.lower(), value) for key, value in options["headers"]).get("allow", "")
            if allow:
                notes.append(f"Métodos aceitos (OPTIONS): {allow}")
        if unknown:
            analyze_headers(findings, unknown["headers"], "método inválido")
            analyze_error_page(findings, unknown["text"])
        robots = next((item for (path, *_), item in zip(PATH_PROBES, path_results) if path == "/robots.txt"), None)
        if robots and upper and robots["status"] == 200:
            if upper["status"] == 200 and abs(len(upper["text"]) - len(robots["text"])) < 8:
                findings.add("Sistema operacional", "Windows (indício)", "Indireta", "caminhos sem distinção de maiúsculas, comum em Windows/IIS (também ocorre em frameworks como o Express)")
            elif upper["status"] == 404:
                findings.add("Sistema operacional", "Linux/Unix (indício)", "Indireta", "caminhos com distinção de maiúsculas, típico de Linux")
        for url, text in bundles:
            analyze_body(findings, text, "bundle JS")
            for pattern, category, name, implied in BUNDLE_RULES:
                if " › " not in url and re.search(pattern, text, re.I):
                    findings.add(category, name, "Provavel", f"bundle {url.rsplit('/', 1)[-1][:40]}")
                    findings.expand(implied, name)
        mapped = [url for url, text in bundles if " › " not in url and map_reference(url, text)]
        if mapped:
            notes.append(f"Source map publicado em {mapped[0].rsplit('/', 1)[-1].split('?')[0][:50]}" + (f" e mais {len(mapped) - 1}" if len(mapped) > 1 else "") + ": o código-fonte original do frontend pode ser reconstruído e foi analisado.")
        files = sum(1 for url, _ in bundles if " › " not in url)
        if files:
            notes.append(f"{files} arquivo(s) JavaScript analisado(s), incluindo os carregados sob demanda.")

    async def _follow(self):
        url = self.url
        chain = []
        for _ in range(MAX_REDIRECTS + 1):
            response = await self._get(url)
            chain.append({"url": url, "status": response.status})
            location = response.header("Location", "")
            if 300 <= response.status < 400 and location:
                url = urljoin(url, location)
                continue
            return url, response, chain
        return url, response, chain

    async def run(self):
        loop = asyncio.get_running_loop()
        started = time.perf_counter()
        final_url, response, chain = await self._follow()
        elapsed = int((time.perf_counter() - started) * 1000)
        parts = urlsplit(final_url)
        host = parts.hostname
        port = parts.port or (443 if parts.scheme == "https" else 80)
        body, _ = decompress(response.body, response.header("Content-Encoding", ""))
        text = body[:BODY_LIMIT].decode("utf-8", "replace")
        findings = Findings()
        analyze_headers(findings, response.headers, "página")
        analyze_body(findings, text, "HTML")
        base = f"{parts.scheme}://{parts.netloc}"
        probe_url = f"{base}/snet-{secrets.token_hex(5)}"
        probe_status = 0
        plain_404 = None
        notes = []
        try:
            probe = await self._get(probe_url)
            probe_status = probe.status
            probe_body, _ = decompress(probe.body, probe.header("Content-Encoding", ""))
            probe_text = probe_body[:PROBE_LIMIT].decode("utf-8", "replace")
            plain_404 = {"status": probe.status, "text": probe_text}
            analyze_headers(findings, probe.headers, "página 404")
            analyze_error_page(findings, probe_text)
            analyze_body(findings, probe_text, "página 404")
        except (OSError, asyncio.TimeoutError, ValueError, ssl.SSLError):
            pass
        for source in SCRIPT_SRC.findall(text)[:60]:
            apply_rules(findings, HTML, source, "Provavel", "script")
        self._slots = asyncio.Semaphore(PROBE_SLOTS)
        bundles = await self._bundles(base, text, self.advanced)
        configs = await self._configs(base) if self.advanced else []
        identity = {}
        if self.advanced:
            await self._advanced(findings, base, text, plain_404, notes, bundles, identity)
            if configs:
                notes.append("Arquivos de configuração públicos: " + ", ".join(url.replace(base, "") for url, _ in configs[:8]))
        sources = [("HTML", text)]
        sources += [(f"config {url.replace(base, '')[:40]}", content) for url, content in configs]
        sources += [(f"arquivo {url.rsplit('/', 1)[-1].split('?')[0][:50]}", content) for url, content in bundles]
        exposure = scan_keys(sources, self.full)
        finish(findings)
        certificate = None
        if parts.scheme == "https":
            try:
                certificate = await asyncio.wait_for(loop.run_in_executor(None, cert_info, host, port), 12)
            except (OSError, asyncio.TimeoutError, ssl.SSLError, ValueError):
                certificate = None
        addresses, canonical, reverse = await loop.run_in_executor(None, resolve, host)
        hosting_from_dns(findings, host, canonical, reverse)
        match = TITLE.search(text)
        cookies = [value.split(";", 1)[0].split("=", 1)[0].strip() for key, value in response.headers if key.lower() == "set-cookie"]
        return {
            "url": self.url,
            "final_url": final_url,
            "host": host,
            "status": response.status,
            "title": " ".join(match.group(1).split())[:140] if match else "",
            "size": len(body),
            "ms": elapsed,
            "addresses": addresses,
            "redirects": chain,
            "cookies": cookies,
            "certificate": certificate,
            "probe_status": probe_status,
            "advanced": self.advanced,
            "notes": notes,
            "keys": exposure["keys"],
            "underscore": exposure["underscore"],
            "secrets": exposure["secrets"],
            "endpoints": exposure["endpoints"],
            "identity": identity,
            "findings": findings.result(),
            "server_header": response.header("Server", "") or "",
        }
