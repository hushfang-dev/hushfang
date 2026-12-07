# HTTP clients

HTTP clients rarely log a credential on purpose. It travels with the request instead: in the query string, in URL userinfo, or in an `Authorization` header. When the request fails, the URL shows up in a retry warning, in the exception message and in the frame variables of the traceback.

Register each credential where your settings load it, and put a [`RedactingFormatter`](stdlib-logging.md) on every handler. The host, the route, the other query parameters and the status code stay readable.

| What the client sends | Register it as | What stays visible |
| --- | --- | --- |
| API key or bearer token | `SecretToken` | Vendor prefix on its own, header scheme |
| User name and password (Basic) | `SecretCredentials.from_pair(user, password)` | The user name |
| URL with a secret in the path or userinfo, such as a webhook | `SecretURL` | Scheme, host, port |

Each example below runs offline: the client fails against a closed loopback port, a local server or a mock transport. The output under each one is what the example printed when this site was built.

## requests

urllib3 logs each retry with the request path and query, and `requests.ConnectionError` repeats the URL. A response body that echoes the `Authorization` header is another common path.

<!-- example: requests_demo -->
[requests example](../../examples/libraries/requests_demo.py)

## httpx

httpx logs every request at INFO, query string included, and `HTTPStatusError` repeats the URL. httpx already hides the password in its own `URL` and `Headers` reprs; the request line and the error message still carry the query.

<!-- example: httpx_demo -->
[httpx example](../../examples/libraries/httpx_demo.py) · [A longer httpx example with Basic, Bearer and two log files](../../examples/httpx_failure.py)

## aiohttp

`ClientResponseError` repeats the URL with its query. `BasicAuth` is a named tuple whose `repr` shows the raw password, and a debug line that prints the session headers shows the Basic value. Registering the pair as `SecretCredentials` covers both the password and its Basic encoding.

<!-- example: aiohttp_demo -->
[aiohttp example](../../examples/libraries/aiohttp_demo.py)

## urllib3

urllib3 logs `Retrying (...) after connection broken by ...: /path?api_key=...` at WARNING, and `MaxRetryError` repeats the path. The retry counters stay readable.

<!-- example: urllib3_demo -->
[urllib3 example](../../examples/libraries/urllib3_demo.py)

## Debug output that bypasses logging

`http.client.HTTPConnection.debuglevel = 1` prints request headers with `print()`, so no formatter sees them. Leave it off in services, or capture stdout separately. [Limits](../concepts/limits.md#output-that-bypasses-logging)
