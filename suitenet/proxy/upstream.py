import asyncio
import ssl
import time

from ..http.message import (
    LIMIT,
    parse_response_head,
    read_body,
    read_head,
)


def build_context(scheme, verify):
    if scheme != "https":
        return None
    context = ssl.create_default_context() if verify else ssl._create_unverified_context()
    context.set_alpn_protocols(["http/1.1"])
    return context


async def open_upstream(scheme, host, port, verify, timeout):
    context = build_context(scheme, verify)
    return await asyncio.wait_for(
        asyncio.open_connection(
            host,
            port,
            ssl=context,
            server_hostname=host if context else None,
            limit=LIMIT,
        ),
        timeout,
    )


async def fetch(request, verify=False, timeout=30):
    started = time.perf_counter()
    reader, writer = await open_upstream(request.scheme, request.host, request.port, verify, timeout)
    try:
        writer.write(request.wire())
        await writer.drain()
        head = await asyncio.wait_for(read_head(reader), timeout)
        if head is None:
            raise ConnectionError("Servidor fechou a conexao sem responder")
        response = parse_response_head(head)
        response.body = await asyncio.wait_for(
            read_body(
                reader,
                response.headers,
                response=True,
                status=response.status,
                head_only=request.method == "HEAD",
            ),
            timeout,
        )
        response.elapsed = time.perf_counter() - started
        return response.normalize()
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except (ssl.SSLError, ConnectionError, OSError):
            pass
