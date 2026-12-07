"""Output that a library prints instead of logging, through a redacting stream."""

import http.client
import io
import os
import signal
import sys
import threading
import unittest
import warnings
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from pydantic import SecretStr

from hushfang import RedactingStream, SecretRegistry, redact_std_streams
from hushfang.streams import _HOLD, _MAX_PENDING

TOKEN = "stream-T0ken-8841-QwZx"  # gitleaks:allow


def registry() -> SecretRegistry:
    secrets = SecretRegistry()
    secrets.register(SecretStr(TOKEN))
    return secrets


class _Quiet(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(204)
        self.send_header("X-Request-ID", "req-61")
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        pass


class RedactingStreamTests(unittest.TestCase):
    def test_a_value_printed_in_pieces(self):
        target = io.StringIO()
        stream = RedactingStream(registry(), target)
        # print() writes each argument and the separator separately.
        print("token:", TOKEN[:9], file=stream, end="")
        print(TOKEN[9:], "request_id=r-5", file=stream)
        self.assertEqual(target.getvalue(), "token: *** request_id=r-5\n")

    def test_flush_writes_a_held_partial_line(self):
        target = io.StringIO()
        stream = RedactingStream(registry(), target)
        stream.write(f"prompt {TOKEN}")
        self.assertEqual(target.getvalue(), "")
        stream.flush()
        self.assertEqual(target.getvalue(), "prompt ***")

    def test_carriage_returns_end_a_line(self):
        target = io.StringIO()
        stream = RedactingStream(registry(), target)
        stream.write(f"progress {TOKEN}\r")
        self.assertEqual(target.getvalue(), "progress ***\r")

    def test_attributes_come_from_the_wrapped_stream(self):
        target = io.StringIO()
        stream = RedactingStream(registry(), target)
        self.assertIs(stream.stream, target)
        self.assertFalse(stream.isatty())
        self.assertEqual(stream.getvalue(), "")
        with self.assertRaises(TypeError):
            RedactingStream(registry(), stream)  # ty: ignore[invalid-argument-type]
        with self.assertRaises(TypeError):
            stream.write(b"bytes")  # ty: ignore[invalid-argument-type]


class LongLineTests(unittest.TestCase):
    """A line without an end is written in parts once it passes the buffer limit."""

    SECRET = "Qx7mN2pL9sV4tK8z"  # gitleaks:allow

    def streams(self):
        for mode in ("auto", "exact", "delimited"):
            secrets = SecretRegistry(token_mode=mode)
            secrets.register(SecretStr(self.SECRET))
            target = io.StringIO()
            with self.subTest(mode=mode):
                yield RedactingStream(secrets, target), target

    def test_a_value_split_at_the_limit(self):
        for stream, target in self.streams():
            stream.write(" " * _MAX_PENDING + self.SECRET[:8])
            stream.write(self.SECRET[8:] + "\n")
            output = target.getvalue()
            self.assertNotIn(self.SECRET[:8], output)
            self.assertNotIn(self.SECRET[8:], output)
            self.assertTrue(output.endswith(" ***\n"))

    def test_a_held_value_is_never_cut(self):
        # The default cut would fall inside the value: the whole value stays held.
        for stream, target in self.streams():
            stream.write("x " * (_MAX_PENDING // 2) + self.SECRET + " " * (_HOLD - 8))
            self.assertNotIn(self.SECRET[:8], target.getvalue())
            stream.write("\n")
            output = target.getvalue()
            self.assertNotIn(self.SECRET[:8], output)
            self.assertNotIn(self.SECRET[8:], output)
            self.assertIn(" *** ", output)

    def test_the_buffer_stays_bounded(self):
        for stream, target in self.streams():
            for _ in range(8):
                stream.write("y" * _MAX_PENDING)
            self.assertLessEqual(len(stream._pending), _MAX_PENDING)
            self.assertEqual(len(target.getvalue()) + len(stream._pending), 8 * _MAX_PENDING)


class ForkTests(unittest.TestCase):
    @unittest.skipUnless(hasattr(os, "fork"), "requires POSIX fork")
    def test_child_can_write_while_parent_lock_was_held(self):
        read, write = os.pipe()
        with os.fdopen(write, "w", closefd=False) as pipe:
            stream = RedactingStream(registry(), pipe)
            holding, release = threading.Event(), threading.Event()

            def hold():
                with stream._lock:
                    holding.set()
                    release.wait(5)

            thread = threading.Thread(target=hold)
            thread.start()
            try:
                self.assertTrue(holding.wait(5))
                child = os.fork()
                if child == 0:
                    signal.alarm(3)
                    stream.write(f"child {TOKEN}\n")
                    stream.flush()
                    os._exit(0)
                _, status = os.waitpid(child, 0)
                self.assertEqual(os.waitstatus_to_exitcode(status), 0)
            finally:
                release.set()
                thread.join()
                stream.close()
        os.close(write)
        with os.fdopen(read) as output:
            self.assertEqual(output.read(), "child ***\n")


class StandardStreamTests(unittest.TestCase):
    def setUp(self) -> None:
        self.saved = sys.stdout, sys.stderr
        sys.stdout, sys.stderr = io.StringIO(), io.StringIO()
        self.out, self.err = sys.stdout, sys.stderr

    def tearDown(self) -> None:
        sys.stdout, sys.stderr = self.saved

    def test_print_and_warnings(self):
        restore = redact_std_streams(registry())
        try:
            print(f"debug token={TOKEN}")
            with warnings.catch_warnings():
                warnings.simplefilter("always")
                warnings.warn(f"retrying with {TOKEN}", UserWarning, stacklevel=1)
        finally:
            restore()
        self.assertIs(sys.stdout, self.out)
        self.assertEqual(self.out.getvalue(), "debug token=***\n")
        self.assertIn("retrying with ***", self.err.getvalue())
        self.assertNotIn(TOKEN, self.err.getvalue())

    def test_http_client_debug_output(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), _Quiet)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        restore = redact_std_streams(registry())
        try:
            connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1])
            connection.set_debuglevel(1)
            connection.request("GET", "/v1/items", headers={"Authorization": f"Bearer {TOKEN}"})
            connection.getresponse().read()
            connection.close()
        finally:
            restore()
            server.shutdown()
            server.server_close()
        output = self.out.getvalue()
        self.assertIn("Bearer ***", output)
        self.assertIn("req-61", output)
        self.assertNotIn(TOKEN, output)


if __name__ == "__main__":
    unittest.main()
