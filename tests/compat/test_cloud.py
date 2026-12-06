"""Object storage and cloud SDKs: signing debug logs, credential reprs and key parsing."""

import unittest

from pydantic import SecretStr

from hushfang import SecretKey, SecretRegistry

from .harness import LeakAssertions, installed, observe
from .servers import CLOSED_PORT

# AWS documentation example credentials. The session token is a synthetic fixture.
ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
SESSION_TOKEN = "IQoJb3JpZ2luX2VjEXAMPLEtokenFwYXRoL3Rlc3QvdG9rZW4xMjM0NTY3ODkw"  # gitleaks:allow
ENDPOINT = f"http://127.0.0.1:{CLOSED_PORT}"


def registry(*extra) -> SecretRegistry:
    secrets = SecretRegistry()
    secrets.register(SecretStr(SECRET_KEY), SecretStr(SESSION_TOKEN), *extra)
    return secrets


@unittest.skipUnless(installed("boto3"), "boto3 is not installed")
class Boto3Tests(LeakAssertions):
    def test_signing_debug_log_and_endpoint_error(self):
        import boto3
        from botocore.config import Config

        def call():
            session = boto3.session.Session(
                aws_access_key_id=ACCESS_KEY,
                aws_secret_access_key=SECRET_KEY,
                aws_session_token=SESSION_TOKEN,
                region_name="us-east-1",
            )
            config = Config(retries={"max_attempts": 2, "mode": "standard"}, connect_timeout=1)
            client = session.client("s3", endpoint_url=ENDPOINT, config=config)
            client.list_objects_v2(Bucket="orders")

        seen = observe(registry(), call)
        # botocore logs the canonical request with x-amz-security-token at DEBUG.
        self.assertMasked(
            seen,
            (SECRET_KEY, SESSION_TOKEN),
            keep=("x-amz-security-token:***", "Could not connect to the endpoint URL"),
            channels=("log", "locals"),
        )


@unittest.skipUnless(installed("minio"), "minio is not installed")
class MinioTests(LeakAssertions):
    def test_credentials_repr_and_connection_error(self):
        import minio

        def client():
            return minio.Minio(
                f"127.0.0.1:{CLOSED_PORT}",
                access_key=ACCESS_KEY,
                secret_key=SECRET_KEY,
                secure=False,
            )

        seen = observe(
            registry(),
            lambda: client().list_buckets(),
            show=lambda: {"credentials": client()._provider.retrieve()},
        )
        self.assertMasked(
            seen, (SECRET_KEY,), keep=("Max retries exceeded",), channels=("repr", "locals")
        )


@unittest.skipUnless(installed("azure.storage.blob"), "azure-storage-blob is not installed")
class AzureBlobTests(LeakAssertions):
    # Fixed so the truncated text always ends in a long Base64 run (no "+" or "/").
    account_key = "Zm9vYmFyYmF6cXV4c2VjcmV0a2V5MDEyMzQ1Njc4OWFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6MDEyMzQ1Njc4OQ=="  # gitleaks:allow

    def connection_string(self, key: str) -> str:
        return (
            "DefaultEndpointsProtocol=http;AccountName=devacct;"
            f"AccountKey={key};BlobEndpoint={ENDPOINT}/devacct;"
        )

    def test_truncated_account_key(self):
        from azure.storage.blob import BlobServiceClient

        # A key cut during copy and paste: the signing error shows the shortened Base64 text.
        cut = self.account_key.rstrip("=")[:-1]

        def call():
            service = BlobServiceClient.from_connection_string(self.connection_string(cut))
            service.get_container_client("orders").get_container_properties()

        seen = observe(registry(SecretStr(self.account_key)), call)
        self.assertMasked(seen, (cut,), channels=("locals",))


@unittest.skipUnless(installed("google.oauth2"), "google-auth is not installed")
class GoogleAuthTests(LeakAssertions):
    @classmethod
    def setUpClass(cls) -> None:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode()
        cls.lines = cls.pem.splitlines()[1:-1]
        cls.info = {
            "type": "service_account",
            "project_id": "demo",
            "private_key_id": "k1",
            "private_key": cls.pem,
            "client_email": "svc@demo.iam.gserviceaccount.com",
            "client_id": "1",
            "token_uri": f"{ENDPOINT}/token",
        }

    def test_damaged_service_account_key(self):
        from google.oauth2 import service_account

        # One damaged line: every other PEM line of the RSA key is still in the locals.
        damaged = dict(self.info, private_key=self.pem.replace(self.lines[5], self.lines[5][::-1]))
        seen = observe(
            registry(SecretKey(self.pem)),
            lambda: service_account.Credentials.from_service_account_info(damaged),
        )
        private_lines = self.lines[8:-2]  # past the public modulus
        self.assertMasked(seen, private_lines, channels=("locals",))


if __name__ == "__main__":
    unittest.main()
