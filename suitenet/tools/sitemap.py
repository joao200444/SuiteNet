from urllib.parse import urlsplit


def _insert(node, segments, status):
    node["count"] += 1
    node["statuses"][str(status)] = node["statuses"].get(str(status), 0) + 1
    if not segments:
        return
    head, rest = segments[0], segments[1:]
    child = node["children"].setdefault(
        head, {"name": head, "count": 0, "statuses": {}, "children": {}}
    )
    _insert(child, rest, status)


def _freeze(node):
    children = sorted(node["children"].values(), key=lambda item: item["name"])
    return {
        "name": node["name"],
        "count": node["count"],
        "statuses": node["statuses"],
        "children": [_freeze(child) for child in children],
    }


def build(entries, settings, only_scope=False):
    hosts = {}
    for entry in entries:
        if only_scope and not settings.in_scope(entry.url()):
            continue
        key = f"{entry.scheme}://{entry.host}:{entry.port}"
        root = hosts.setdefault(
            key, {"name": key, "count": 0, "statuses": {}, "children": {}}
        )
        parts = urlsplit(entry.path)
        segments = [segment for segment in parts.path.split("/") if segment]
        if not segments:
            segments = ["/"]
        _insert(root, segments, entry.status)
    return [_freeze(host) for host in sorted(hosts.values(), key=lambda item: item["name"])]
