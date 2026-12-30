import hashlib
import subprocess

CREATE_NO_WINDOW = 0x08000000
STORE = "Root"


class TrustError(Exception):
    pass


def thumbprint(der_path):
    return hashlib.sha1(der_path.read_bytes()).hexdigest().upper()


def _certutil(*args):
    try:
        return subprocess.run(
            ["certutil", "-user", *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            creationflags=CREATE_NO_WINDOW,
        )
    except FileNotFoundError as exc:
        raise TrustError("O utilitario certutil nao foi encontrado neste Windows") from exc
    except subprocess.TimeoutExpired as exc:
        raise TrustError("O Windows nao respondeu a tempo ao instalar o certificado") from exc


def is_trusted(der_path):
    result = _certutil("-store", STORE, thumbprint(der_path))
    return result.returncode == 0


def install(der_path):
    result = _certutil("-addstore", "-f", STORE, str(der_path))
    if result.returncode != 0:
        detail = (result.stdout + result.stderr).strip().splitlines()
        raise TrustError(detail[-1] if detail else "Falha ao instalar o certificado")
    if not is_trusted(der_path):
        raise TrustError("O certificado nao ficou confiavel. A confirmacao do Windows foi recusada?")


def remove(der_path):
    result = _certutil("-delstore", STORE, thumbprint(der_path))
    if result.returncode != 0 and is_trusted(der_path):
        detail = (result.stdout + result.stderr).strip().splitlines()
        raise TrustError(detail[-1] if detail else "Falha ao remover o certificado")
