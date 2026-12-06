"""HTTP clients: retry warnings, status errors, echoed headers and frame locals."""

import base64
import unittest
import warnings

from pydantic import SecretStr

from hushfang import SecretRegistry

from .harness import LeakAssertions, installed, observe
from .servers import CLOSED_PORT, Loopback

TOKEN = "tok_live_8f3K29xQm4Lp7Vb2"  # gitleaks:allow
PASSWORD = "S3cure-pa55word!"
BASIC = base64.b64encode(f"svc:{PASSWORD}".encode()).decode()
NEEDLES = (TOKEN, PASSWORD, BASIC)


def registry() -> SecretRegistry:
    secrets = SecretRegistry()
    secrets.register(SecretStr(TOKEN), SecretStr(PASSWORD))
    return secrets


class HttpCase(LeakAssertions):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = Loopback("http").__enter__()
        cls.base = f"http://127.0.0.1:{cls.server.port}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.__exit__()


@unittest.skipUnless(installed("requests"), "requests is not installed")
class RequestsTests(HttpCase):
    def test_retry_and_connection_error_keep_the_query_token(self):
        import requests
        from requests.adapters import HTTPAdapter
        from urllib3 import Retry

        def call():
            session = requests.Session()
            session.mount("http://", HTTPAdapter(max_retries=Retry(total=2, backoff_factor=0)))
            session.get(
                f"http://127.0.0.1:{CLOSED_PORT}/v1/items?api_key={TOKEN}",
                headers={"Authorization": f"Bearer {TOKEN}"},
                timeout=1,
            )

        seen = observe(registry(), call)
        self.assertMasked(
            seen, NEEDLES, keep=("Retrying", "/v1/items?api_key=***"), channels=("log", "locals")
        )

    def test_status_error_and_echoed_basic_header(self):
        import requests

        def call():
            response = requests.get(
                f"{self.base}/v1/items?api_key={TOKEN}", auth=("svc", PASSWORD), timeout=2
            )
            try:
                response.raise_for_status()
            except requests.HTTPError as error:
                raise RuntimeError(f"upstream said {response.text}") from error

        seen = observe(registry(), call)
        self.assertMasked(seen, NEEDLES, keep=("401 Client Error", "req-41"), channels=("log",))


@unittest.skipUnless(installed("httpx"), "httpx is not installed")
class HttpxTests(HttpCase):
    def test_request_log_and_status_error(self):
        import httpx

        def call():
            with httpx.Client(headers={"Authorization": f"Bearer {TOKEN}"}) as client:
                client.get(
                    f"{self.base}/v1/items", params={"access_token": TOKEN}
                ).raise_for_status()

        seen = observe(registry(), call)
        self.assertMasked(seen, NEEDLES, keep=("401 Unauthorized",), channels=("log", "locals"))

    def test_userinfo_in_locals(self):
        import httpx

        seen = observe(
            registry(), lambda: httpx.get(f"http://svc:{PASSWORD}@127.0.0.1:{CLOSED_PORT}/")
        )
        self.assertMasked(seen, NEEDLES, keep=("ConnectError",), channels=("locals",))


@unittest.skipUnless(installed("aiohttp"), "aiohttp is not installed")
class AiohttpTests(HttpCase):
    def test_basic_auth_repr_and_response_error(self):
        import aiohttp

        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            auth = aiohttp.BasicAuth("svc", PASSWORD)

        async def call():
            headers = {"Authorization": auth.encode()}
            async with aiohttp.ClientSession(headers=headers, raise_for_status=True) as session:
                async with session.get(f"{self.base}/v1/items?token={TOKEN}") as response:
                    await response.text()

        # BasicAuth is a namedtuple: its repr shows the raw password.
        seen = observe(registry(), call, show=lambda: {"auth": auth})
        self.assertMasked(seen, NEEDLES, keep=("401", "BasicAuth(login='svc'"), channels=("repr",))


@unittest.skipUnless(installed("urllib3"), "urllib3 is not installed")
class Urllib3Tests(HttpCase):
    def test_retry_warnings_and_max_retry_error(self):
        import urllib3

        def call():
            pool = urllib3.PoolManager(retries=urllib3.Retry(total=2, backoff_factor=0))
            pool.request(
                "GET",
                f"http://127.0.0.1:{CLOSED_PORT}/x?api_key={TOKEN}",
                headers=urllib3.make_headers(basic_auth=f"svc:{PASSWORD}"),
            )

        seen = observe(registry(), call)
        self.assertMasked(
            seen, NEEDLES, keep=("Incremented Retry", "MaxRetryError"), channels=("log", "locals")
        )


if __name__ == "__main__":
    unittest.main()
