"""Message brokers: SASL and AMQP credentials in client configuration and frame locals.

kafka-python, confluent-kafka and pika keep passwords out of their own messages. The exposure
is the configuration that a traceback with variables shows (structlog, rich, loguru's
``diagnose=True``, Sentry). librdkafka also writes its own logs to stderr unless the
``logger`` setting routes them into Python logging.
"""

import logging
import unittest

from pydantic import SecretStr

from hushfang import SecretRegistry, SecretURL

from .harness import LeakAssertions, installed, observe
from .servers import CLOSED_PORT

PASSWORD = "kafka-Pa55w0rd_Q7x"
BROKER = f"127.0.0.1:{CLOSED_PORT}"


def registry() -> SecretRegistry:
    secrets = SecretRegistry()
    secrets.register(SecretStr(PASSWORD))
    return secrets


@unittest.skipUnless(installed("kafka"), "kafka-python is not installed")
class KafkaPythonTests(LeakAssertions):
    def test_bootstrap_failure_shows_the_sasl_configuration(self):
        import kafka

        def call():
            kafka.KafkaConsumer(
                bootstrap_servers=BROKER,
                security_protocol="SASL_PLAINTEXT",
                sasl_mechanism="PLAIN",
                sasl_plain_password=PASSWORD,
                request_timeout_ms=1000,
                bootstrap_timeout_ms=1000,
            )

        seen = observe(registry(), call)
        self.assertMasked(seen, (PASSWORD,), keep=("Unable to bootstrap",), channels=("locals",))


@unittest.skipUnless(installed("confluent_kafka"), "confluent-kafka is not installed")
class ConfluentKafkaTests(LeakAssertions):
    def test_metadata_failure_with_the_config_in_the_caller(self):
        from confluent_kafka.admin import AdminClient

        def call():
            config = {
                "bootstrap.servers": BROKER,
                "security.protocol": "SASL_PLAINTEXT",
                "sasl.mechanisms": "PLAIN",
                "sasl.username": "svc",
                "sasl.password": PASSWORD,
                "logger": logging.getLogger("rdkafka"),
            }
            AdminClient(config).list_topics(timeout=1)

        seen = observe(registry(), call)
        self.assertMasked(seen, (PASSWORD,), keep=("Failed to get metadata",), channels=("locals",))


@unittest.skipUnless(installed("pika"), "pika is not installed")
class PikaTests(LeakAssertions):
    def test_url_parameters_in_locals(self):
        import pika

        url = f"amqp://svc:{PASSWORD}@{BROKER}/%2F?connection_attempts=1&socket_timeout=1"
        secrets = registry()
        secrets.register(SecretURL(url))

        def call():
            parameters = pika.URLParameters(url)
            pika.BlockingConnection(parameters)

        seen = observe(secrets, call)
        self.assertMasked(seen, (PASSWORD,), keep=("AMQPConnectionError",), channels=("locals",))


if __name__ == "__main__":
    unittest.main()
