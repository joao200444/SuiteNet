import ctypes
import os
import platform
import shutil
import site
import subprocess
import sys
import sysconfig
import time
from pathlib import Path

from ..paths import DATA
from .toolcatalog import all_tools

TOOLBOX = DATA / "ferramentas"
CACHE_SECONDS = 45
WSL_TIMEOUT = 20
NO_WINDOW = 0x08000000 if os.name == "nt" else 0
MANAGERS = {
    "windows": ("winget", "choco", "scoop", "wsl-apt", "pip"),
    "linux": ("apt", "pip"),
    "macos": ("brew", "pip"),
}
_cache = {"at": 0.0, "value": None}


def host_os():
    if os.name == "nt":
        return "windows"
    return "macos" if sys.platform == "darwin" else "linux"


def distro():
    try:
        for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return platform.platform()


def is_admin():
    try:
        if os.name == "nt":
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except (AttributeError, OSError):
        return False


def search_dirs():
    folders = []
    try:
        TOOLBOX.mkdir(parents=True, exist_ok=True)
        folders.append(str(TOOLBOX))
        folders.extend(str(item) for item in TOOLBOX.iterdir() if item.is_dir())
        folders.extend(str(item / "bin") for item in TOOLBOX.iterdir() if (item / "bin").is_dir())
    except OSError:
        pass
    for scheme in ("nt_user", "posix_user"):
        try:
            folders.append(sysconfig.get_path("scripts", scheme))
        except KeyError:
            continue
    folders.append(sysconfig.get_path("scripts"))
    folders.append(os.path.join(site.getuserbase(), "Scripts" if os.name == "nt" else "bin"))
    if os.name == "nt":
        roots = [os.environ.get("ProgramFiles", r"C:\Program Files"), os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")]
        for root in roots:
            for sub in ("Nmap", "Wireshark", r"Metasploit-framework\bin", r"OpenSSL-Win64\bin", "ClamAV", "Git\\usr\\bin", "hashcat", "ExifTool"):
                folders.append(os.path.join(root, sub))
    return [folder for folder in dict.fromkeys(folders) if folder and os.path.isdir(folder)]


def locate(binary):
    path = os.pathsep.join([os.environ.get("PATH", "")] + search_dirs())
    return shutil.which(binary, path=path) or ""


def run_quiet(argv, timeout=WSL_TIMEOUT):
    try:
        done = subprocess.run(argv, capture_output=True, timeout=timeout, creationflags=NO_WINDOW)
    except (OSError, subprocess.SubprocessError):
        return None
    return done


def wsl_ready():
    if host_os() != "windows" or not shutil.which("wsl"):
        return False
    done = run_quiet(["wsl", "-l", "-q"], 10)
    if done is None or done.returncode != 0:
        return False
    names = done.stdout.decode("utf-16-le", "ignore").replace("\x00", "").split()
    return bool(names)


def wsl_found(binaries):
    script = 'for b in "$@"; do command -v "$b" >/dev/null 2>&1 && echo "$b"; done'
    done = run_quiet(["wsl", "-e", "sh", "-c", script, "sh"] + sorted(binaries))
    if done is None:
        return set()
    return set(done.stdout.decode("utf-8", "ignore").split())


def manager_state():
    names = {"winget": "winget", "choco": "choco", "scoop": "scoop", "apt": "apt-get", "brew": "brew"}
    state = {key: bool(shutil.which(binary)) for key, binary in names.items()}
    state["pip"] = True
    return state


def environment(wsl):
    system = host_os()
    managers = manager_state()
    managers["wsl-apt"] = wsl
    return {
        "os": system,
        "system": distro() if system == "linux" else platform.platform(),
        "arch": platform.machine(),
        "python": platform.python_version(),
        "admin": is_admin(),
        "wsl": wsl,
        "kali": "kali" in distro().lower() if system == "linux" else False,
        "managers": {key: value for key, value in managers.items() if key in MANAGERS[system] or key == "pip"},
        "toolbox": str(TOOLBOX),
    }


def detect(tool, wsl_names):
    if not tool["binaries"]:
        return {"installed": True, "mode": "nativo do SuiteNet", "path": "", "binary": ""}
    for binary in tool["binaries"]:
        path = locate(binary)
        if path:
            return {"installed": True, "mode": "local", "path": path, "binary": binary}
    for binary in tool["binaries"]:
        if binary in wsl_names:
            return {"installed": True, "mode": "wsl", "path": f"wsl:{binary}", "binary": binary}
    return {"installed": False, "mode": "", "path": "", "binary": ""}


def snapshot(force=False):
    if not force and _cache["value"] and time.time() - _cache["at"] < CACHE_SECONDS:
        return _cache["value"]
    tools = all_tools()
    wsl = wsl_ready()
    system = host_os()
    wanted = {binary for tool in tools for binary in tool["binaries"]}
    wsl_names = wsl_found(wanted) if wsl else set()
    items = []
    for tool in tools:
        status = detect(tool, wsl_names)
        supported = system in tool["os"] or status["installed"] or (wsl and "linux" in tool["os"])
        items.append({**tool, "status": status, "supported": supported, "plan": install_options(tool, system, wsl)})
    value = {"env": environment(wsl), "tools": items}
    _cache.update(at=time.time(), value=value)
    return value


def install_options(tool, system, wsl):
    options = []
    ids = tool["install"]
    state = manager_state()
    for manager in MANAGERS[system]:
        if manager == "wsl-apt":
            package = ids.get("apt")
            available = wsl
        else:
            package = ids.get(manager)
            available = state.get(manager, False)
        if package and available:
            options.append({"manager": manager, "package": package})
    return options


def install_command(manager, package):
    if manager == "apt":
        prefix = [] if is_admin() else ["sudo", "-n"]
        return prefix + ["apt-get", "install", "-y", package]
    if manager == "wsl-apt":
        return ["wsl", "-u", "root", "-e", "apt-get", "install", "-y", package]
    if manager == "winget":
        return ["winget", "install", "--id", package, "-e", "--accept-package-agreements", "--accept-source-agreements", "--silent"]
    if manager == "choco":
        return ["choco", "install", package, "-y"]
    if manager == "scoop":
        return ["scoop", "install", package]
    if manager == "brew":
        return ["brew", "install", package]
    if manager == "pip":
        return [sys.executable, "-m", "pip", "install", "--user", package]
    raise ValueError("Gerenciador de pacotes desconhecido")


def invalidate():
    _cache.update(at=0.0, value=None)
