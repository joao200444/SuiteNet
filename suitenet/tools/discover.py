import asyncio
import secrets
from urllib.parse import urlsplit

from .crawler import make_request
from .probe import Prober

WORDS = "admin administrator login logout signin signup register dashboard panel console manage manager portal user users account accounts profile settings config configuration conf setup install installer backup backups bak old new test tests testing dev development staging stage prod api api/v1 api/v2 v1 v2 rest graphql swagger swagger-ui swagger.json openapi.json docs doc documentation help support status health healthz ping metrics debug trace info phpinfo.php info.php server-status server-info robots.txt sitemap.xml crossdomain.xml favicon.ico .env .env.local .env.production .git .git/config .git/HEAD .gitignore .svn .hg .htaccess .htpasswd .DS_Store web.config wp-admin wp-login.php wp-content wp-includes xmlrpc.php wp-json administrator joomla drupal user/login cms uploads upload files file download downloads media images img static assets js css scripts includes inc lib libs vendor node_modules src source app apps application cgi-bin bin tmp temp cache logs log error errors db database sql dump data export import private secret secrets internal intranet staff employees hr internal-api actuator actuator/health actuator/env actuator/heapdump env.json config.json config.php config.yml settings.py local.settings.json appsettings.json package.json composer.json Dockerfile docker-compose.yml Makefile README.md readme.txt CHANGELOG.md LICENSE id_rsa id_rsa.pub authorized_keys passwd shadow backup.zip backup.sql backup.tar.gz site.zip www.zip db.sql database.sql dump.sql admin.php admin.html login.php login.html index.php.bak index.html.bak test.php shell.php cmd.php phpmyadmin pma myadmin adminer adminer.php solr jenkins manager/html jmx-console web-console invoker status.php old.php".split()
SOFT_TOLERANCE = 0.05
HIDDEN_STATUSES = {404, 0}


class Discovery:
    def __init__(self, settings, history, config):
        self._settings = settings
        self._history = history
        base = str(config.get("url", "")).strip()
        if "://" not in base:
            base = "https://" + base
        parts = urlsplit(base)
        if not parts.hostname:
            raise ValueError("URL base invalida")
        self.base = base if base.endswith("/") else base + "/"
        custom = [line.strip().strip("/") for line in str(config.get("wordlist", "")).splitlines() if line.strip()]
        self.words = custom or WORDS
        self.extensions = [ext.strip().lstrip(".") for ext in str(config.get("extensions", "")).split(",") if ext.strip()]
        self.cookie = str(config.get("cookie", "")).strip()
        self.concurrency = max(1, min(int(config.get("concurrency", 10)), 32))
        self.hide = {int(code) for code in config.get("hide", []) if str(code).isdigit()} | HIDDEN_STATUSES

    def candidates(self):
        seen = set()
        for word in self.words:
            for variant in [word] + [f"{word}.{ext}" for ext in self.extensions]:
                if variant not in seen:
                    seen.add(variant)
                    yield variant
        for word in self.words:
            if not word.startswith(".") and "." not in word.split("/")[-1]:
                folder = word + "/"
                if folder not in seen:
                    seen.add(folder)
                    yield folder

    async def run(self, job):
        prober = Prober(self._settings, self._history, "discovery", self.concurrency)
        control = await prober.send(make_request(self.base + secrets.token_hex(8), self.cookie))
        control_signature = (control.status, control.length)
        items = list(self.candidates())
        job.total = len(items)
        queue = asyncio.Queue()
        for item in items:
            queue.put_nowait(item)

        def soft_missing(probe):
            if probe.status != control_signature[0]:
                return False
            return abs(probe.length - control_signature[1]) <= max(16, SOFT_TOLERANCE * max(probe.length, control_signature[1]))

        async def worker():
            while not job.stopped:
                try:
                    word = queue.get_nowait()
                except asyncio.QueueEmpty:
                    return
                url = self.base + word
                probe = await prober.send(make_request(url, self.cookie))
                job.advance()
                if probe.status in self.hide or soft_missing(probe):
                    continue
                job.add(
                    {
                        "url": url,
                        "path": "/" + word,
                        "status": probe.status,
                        "length": probe.length,
                        "type": (probe.header("Content-Type", "") or "").split(";")[0],
                        "redirect": probe.header("Location", "") or "",
                        "entry": probe.entry_id,
                    }
                )

        await asyncio.gather(*(worker() for _ in range(self.concurrency)))
        job.message = f"{len(items)} caminhos testados"
