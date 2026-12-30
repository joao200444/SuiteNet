from ..core.events import EventLog
from ..core.history import History
from ..core.runtime import Runtime
from ..core.settings import Settings
from ..paths import ensure_dirs
from ..proxy.certs import CertAuthority
from ..proxy.engine import ProxyServer
from ..proxy.intercept import InterceptQueue
from ..proxy.rules import RuleEngine
from ..tools.collaborator import Collaborator
from ..tools.extensions import ExtensionManager
from ..tools.intruder import IntruderManager
from ..tools.jobs import JobManager
from ..tools.repeater import Repeater


PORT_ATTEMPTS = 20


class Core:
    def __init__(self):
        ensure_dirs()
        self.settings = Settings()
        self.events = EventLog()
        self.history = History(self.settings)
        self.runtime = Runtime()
        self.certs = CertAuthority()
        self.intercept = InterceptQueue(self.runtime, self.events)
        self.rules = RuleEngine(self.settings)
        self.proxy = ProxyServer(
            self.settings,
            self.history,
            self.events,
            self.intercept,
            self.rules,
            self.certs,
        )
        self.extensions = ExtensionManager(self.events)
        self.rules.extensions = self.extensions
        self.jobs = JobManager(self.runtime, self.events)
        self.collab = Collaborator(self.runtime, self.events)
        self.repeater = Repeater(self.settings, self.history)
        self.intruder = IntruderManager(self.runtime, self.settings, self.events)

    def start_proxy(self):
        wanted = int(self.settings.get("listen_port"))
        last_error = None
        for port in range(wanted, min(wanted + PORT_ATTEMPTS, 65535) + 1):
            if port != wanted:
                self.settings.update({"listen_port": port})
            try:
                self.runtime.run(self.proxy.start(), 10)
            except OSError as exc:
                last_error = exc
                continue
            if port != wanted:
                self.events.push("proxy", f"Porta {wanted} ocupada, usando {port}")
            return
        self.settings.update({"listen_port": wanted})
        raise last_error

    def stop_proxy(self):
        self.runtime.run(self.proxy.stop(), 10)

    def shutdown(self):
        try:
            self.collab.stop()
            self.stop_proxy()
        finally:
            self.runtime.stop()
