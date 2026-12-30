import difflib
import re

WORD = re.compile(r"\s+|\w+|[^\w\s]", re.UNICODE)


def tokens(text, mode):
    if mode == "words":
        return WORD.findall(text)
    if mode == "bytes":
        return list(text)
    return text.splitlines(keepends=True)


def compare(left, right, mode="lines"):
    a = tokens(left, mode)
    b = tokens(right, mode)
    matcher = difflib.SequenceMatcher(None, a, b, autojunk=False)
    ops = []
    changed = 0
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        ops.append({"tag": tag, "a": "".join(a[i1:i2]), "b": "".join(b[j1:j2])})
        if tag != "equal":
            changed += 1
    return {
        "ops": ops,
        "changes": changed,
        "similarity": round(matcher.ratio() * 100, 1),
        "mode": mode,
    }
