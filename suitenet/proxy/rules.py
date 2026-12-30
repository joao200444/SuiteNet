import re

from ..http.message import Request, Response, split_head

KINDS = {
    "request_header": "Cabecalho da requisicao",
    "request_body": "Corpo da requisicao",
    "response_header": "Cabecalho da resposta",
    "response_body": "Corpo da resposta",
}


def _substitute(pattern, replacement, text):
    try:
        return re.sub(pattern, replacement, text, flags=re.IGNORECASE | re.MULTILINE)
    except re.error:
        return text


class RuleEngine:
    def __init__(self, settings):
        self._settings = settings
        self.extensions = None

    def apply_request(self, request):
        request = self._apply_request_rules(request)
        if self.extensions is not None:
            request = self.extensions.request(request)
        return request

    def apply_response(self, response):
        response = self._apply_response_rules(response)
        if self.extensions is not None:
            response = self.extensions.response(response)
        return response

    def _active(self, prefix):
        return [
            rule
            for rule in self._settings.get("rules")
            if rule.get("enabled", True) and str(rule.get("kind", "")).startswith(prefix)
        ]

    def _apply_request_rules(self, request):
        rules = self._active("request_")
        if not rules:
            return request
        head_text = request.raw().split(b"\r\n\r\n", 1)[0].decode("latin-1")
        body_text = request.body.decode("latin-1")
        for rule in rules:
            if rule["kind"] == "request_header":
                head_text = _substitute(rule["match"], rule.get("replace", ""), head_text)
            else:
                body_text = _substitute(rule["match"], rule.get("replace", ""), body_text)
        rebuilt = head_text.encode("latin-1", "replace") + b"\r\n\r\n" + body_text.encode("latin-1", "replace")
        updated = Request.from_raw(rebuilt, request.scheme, request.host, request.port)
        return updated.finalize()

    def _apply_response_rules(self, response):
        rules = self._active("response_")
        if not rules:
            return response
        head, _ = split_head(response.raw())
        head_text = head.decode("latin-1")
        body_text = response.body.decode("latin-1")
        for rule in rules:
            if rule["kind"] == "response_header":
                head_text = _substitute(rule["match"], rule.get("replace", ""), head_text)
            else:
                body_text = _substitute(rule["match"], rule.get("replace", ""), body_text)
        rebuilt = head_text.encode("latin-1", "replace") + b"\r\n\r\n" + body_text.encode("latin-1", "replace")
        updated = Response.from_raw(rebuilt)
        updated.elapsed = response.elapsed
        return updated.normalize()
