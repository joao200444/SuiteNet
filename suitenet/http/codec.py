import gzip
import zlib

MAX_DISPLAY = 2 * 1024 * 1024


def to_text(data):
    try:
        return data.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return data.decode("latin-1"), "latin-1"


def from_text(text, enc):
    if enc == "latin-1":
        try:
            return text.encode("latin-1")
        except UnicodeEncodeError:
            return text.encode("utf-8")
    return text.encode("utf-8")


def decompress(body, encoding):
    encoding = (encoding or "").strip().lower()
    if not body or not encoding or encoding == "identity":
        return body, False
    try:
        if encoding in ("gzip", "x-gzip"):
            return gzip.decompress(body), True
        if encoding == "deflate":
            try:
                return zlib.decompress(body), True
            except zlib.error:
                return zlib.decompress(body, -zlib.MAX_WBITS), True
    except (OSError, zlib.error, EOFError):
        return body, False
    return body, False
