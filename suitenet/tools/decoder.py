import base64
import binascii
import gzip
import hashlib
import html
import json
import re
import zlib
from urllib.parse import quote, unquote_to_bytes

HASHES = ("md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_256", "blake2b")


class DecodeError(Exception):
    pass


def _url_all(data):
    return "".join(f"%{byte:02x}" for byte in data).encode("ascii")


def _unicode_escape(data):
    return "".join(f"\\u{ord(char):04x}" for char in data.decode("utf-8", "replace")).encode("ascii")


def _unicode_unescape(data):
    text = data.decode("utf-8", "replace")
    return re.sub(
        r"\\u([0-9a-fA-F]{4})", lambda match: chr(int(match.group(1), 16)), text
    ).encode("utf-8")


def _b64_decode(data):
    cleaned = re.sub(rb"\s+", b"", data)
    cleaned += b"=" * (-len(cleaned) % 4)
    return base64.b64decode(cleaned, validate=False)


def _b64url_decode(data):
    cleaned = re.sub(rb"\s+", b"", data)
    cleaned += b"=" * (-len(cleaned) % 4)
    return base64.urlsafe_b64decode(cleaned)


def _hex_decode(data):
    cleaned = re.sub(rb"(0x|\\x|\s|:|,)", b"", data)
    return binascii.unhexlify(cleaned)


def _binary_encode(data):
    return " ".join(f"{byte:08b}" for byte in data).encode("ascii")


def _binary_decode(data):
    bits = re.sub(rb"[^01]", b"", data)
    if len(bits) % 8:
        raise DecodeError("Quantidade de bits nao e multipla de 8")
    return bytes(int(bits[index : index + 8], 2) for index in range(0, len(bits), 8))


def _deflate_decode(data):
    try:
        return zlib.decompress(data)
    except zlib.error:
        return zlib.decompress(data, -zlib.MAX_WBITS)


def _rot13(data):
    return data.decode("utf-8", "replace").translate(
        str.maketrans(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm",
        )
    ).encode("utf-8")


TRANSFORMS = {
    "URL": (lambda d: quote(d.decode("utf-8", "replace"), safe="").encode(), unquote_to_bytes),
    "URL (todos os caracteres)": (_url_all, unquote_to_bytes),
    "HTML": (
        lambda d: html.escape(d.decode("utf-8", "replace")).encode(),
        lambda d: html.unescape(d.decode("utf-8", "replace")).encode(),
    ),
    "Base64": (base64.b64encode, _b64_decode),
    "Base64 URL-safe": (base64.urlsafe_b64encode, _b64url_decode),
    "Base32": (base64.b32encode, lambda d: base64.b32decode(re.sub(rb"\s+", b"", d))),
    "Hex": (binascii.hexlify, _hex_decode),
    "Binario": (_binary_encode, _binary_decode),
    "Unicode (\\uXXXX)": (_unicode_escape, _unicode_unescape),
    "Gzip": (gzip.compress, gzip.decompress),
    "Deflate": (zlib.compress, _deflate_decode),
    "ROT13": (_rot13, _rot13),
}


def hash_value(data, name):
    if name not in HASHES:
        raise DecodeError(f"Hash desconhecido: {name}")
    return hashlib.new(name, data).hexdigest().encode("ascii")


def transform(data, name, mode):
    if mode == "hash":
        return hash_value(data, name)
    if name not in TRANSFORMS:
        raise DecodeError(f"Transformacao desconhecida: {name}")
    encode, decode = TRANSFORMS[name]
    try:
        return encode(data) if mode == "encode" else decode(data)
    except (ValueError, binascii.Error, OSError, zlib.error, EOFError) as exc:
        raise DecodeError(f"{name}: {exc}") from exc


def run_chain(text, steps):
    data = text.encode("utf-8")
    trail = []
    for step in steps:
        data = transform(data, step["name"], step["mode"])
        trail.append(
            {
                "step": f"{step['mode']}: {step['name']}",
                "output": data.decode("utf-8", "replace")[:20000],
                "hex": binascii.hexlify(data[:2000]).decode("ascii"),
            }
        )
    return {
        "text": data.decode("utf-8", "replace"),
        "hex": binascii.hexlify(data).decode("ascii"),
        "size": len(data),
        "trail": trail,
    }


def smart_decode(text):
    found = []
    data = text.strip().encode("utf-8")
    for name in TRANSFORMS:
        if name in ("ROT13", "Gzip", "Deflate", "Binario", "Base32"):
            continue
        try:
            decoded = transform(data, name, "decode")
        except DecodeError:
            continue
        if not decoded or decoded == data:
            continue
        try:
            shown = decoded.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if shown.isprintable() or "\n" in shown:
            found.append({"name": name, "text": shown[:20000]})
    return found


def jwt_parts(token):
    pieces = token.strip().split(".")
    if len(pieces) != 3:
        raise DecodeError("Um JWT tem tres partes separadas por ponto")
    parsed = []
    for piece in pieces[:2]:
        try:
            parsed.append(json.loads(_b64url_decode(piece.encode("ascii"))))
        except (ValueError, binascii.Error) as exc:
            raise DecodeError(f"Parte invalida do JWT: {exc}") from exc
    return {"header": parsed[0], "payload": parsed[1], "signature": pieces[2]}


def catalog():
    return {"transforms": list(TRANSFORMS), "hashes": list(HASHES)}
