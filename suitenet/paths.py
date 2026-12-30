from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
CERTS = DATA / "certs"
PROJECTS = DATA / "projects"
EXTENSIONS = DATA / "extensions"
UI = ROOT / "suitenet" / "ui"


def ensure_dirs():
    for folder in (DATA, CERTS, PROJECTS, EXTENSIONS):
        folder.mkdir(parents=True, exist_ok=True)
