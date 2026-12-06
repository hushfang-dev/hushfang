# /// script
# requires-python = ">=3.11"
# dependencies = ["hushfang", "aiohttp==3.14.5"]
# ///
"""aiohttp: a debug line shows the Basic header, and ClientResponseError repeats the query token."""

import asyncio
import logging
import sys

import aiohttp
from aiohttp import web

from hushfang import RedactingFormatter, SecretCredentials, SecretRegistry, SecretToken

LOGIN = SecretCredentials.from_pair("svc-reports", "S3cure-pa55word!")
TOKEN = SecretToken("tok_live_8f3K29xQm4Lp7Vb2")
registry = SecretRegistry()
registry.register(LOGIN, TOKEN)

handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(RedactingFormatter(registry, "%(name)s %(levelname)s %(message)s"))
logging.basicConfig(level=logging.DEBUG, handlers=[handler], force=True)
logging.getLogger("asyncio").setLevel(logging.WARNING)
log = logging.getLogger("reports")


async def reject(request: web.Request) -> web.Response:
    return web.json_response({"error": "unauthorized"}, status=401)


async def main() -> None:
    # A local server that rejects every request, so the example runs offline.
    app = web.Application()
    app.router.add_get("/v1/reports", reject)
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]

    user, _, password = LOGIN.get_secret_value().partition(":")
    headers = {"Authorization": aiohttp.encode_basic_auth(user, password)}
    log.debug("client headers %s", headers)
    url = f"http://127.0.0.1:{port}/v1/reports?token={TOKEN.get_secret_value()}"
    try:
        async with aiohttp.ClientSession(headers=headers, raise_for_status=True) as session:
            async with session.get(url) as response:
                await response.text()
    except aiohttp.ClientResponseError as error:
        log.error("report download failed request=r-17: %s", error)
    finally:
        await runner.cleanup()


asyncio.run(main())
