import os
import shutil
import subprocess
from pathlib import Path

from ..paths import DATA

PROFILE_ROOT = DATA / "navegador"

CANDIDATES = (
    ("Chrome", ("Google/Chrome/Application/chrome.exe",), "chrome.exe"),
    ("Edge", ("Microsoft/Edge/Application/msedge.exe",), "msedge.exe"),
    ("Brave", ("BraveSoftware/Brave-Browser/Application/brave.exe",), "brave.exe"),
    ("Chromium", ("Chromium/Application/chrome.exe",), "chromium.exe"),
)


class BrowserError(ValueError):
    pass


def _roots():
    names = ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA")
    return [Path(os.environ[name]) for name in names if os.environ.get(name)]


def available():
    found = {}
    for label, relatives, executable in CANDIDATES:
        path = None
        for root in _roots():
            for relative in relatives:
                candidate = root / relative
                if candidate.exists():
                    path = candidate
                    break
            if path:
                break
        if path is None:
            located = shutil.which(executable)
            path = Path(located) if located else None
        if path:
            found[label] = str(path)
    return found


def launch(label, host, port, spki, url):
    browsers = available()
    if not browsers:
        raise BrowserError("Nenhum navegador Chromium (Chrome, Edge ou Brave) foi encontrado")
    chosen = label if label in browsers else next(iter(browsers))
    profile = PROFILE_ROOT / chosen.lower()
    profile.mkdir(parents=True, exist_ok=True)
    arguments = [
        browsers[chosen],
        f"--proxy-server=http://{host}:{port}",
        "--proxy-bypass-list=<-loopback>",
        f"--ignore-certificate-errors-spki-list={spki}",
        f"--user-data-dir={profile}",
        "--test-type",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-quic",
        "--disable-features=HttpsUpgrades",
        url or "http://suitenet/",
    ]
    subprocess.Popen(arguments, close_fds=True)
    return chosen
