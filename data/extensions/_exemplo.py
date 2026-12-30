NAME = "Exemplo"
DESCRIPTION = "Marca toda requisicao com um cabecalho e acusa cookies sem HttpOnly. Renomeie para exemplo.py para ativar."


def on_request(request):
    request.set_header("X-SuiteNet", "1")
    return request


def on_response(response):
    return response


def scan(entry):
    return []
