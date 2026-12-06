# /// script
# requires-python = ">=3.11"
# dependencies = ["hushfang", "boto3==1.44.19"]
# ///
"""boto3: botocore's signing log prints the session token, and locals hold the secret key."""

import logging
import sys

import boto3
from botocore.config import Config
from botocore.exceptions import EndpointConnectionError

from hushfang import RedactingFormatter, SecretCredentials, SecretRegistry, SecretToken

# AWS documentation example keys. The access key ID is public; the secret half is not.
AWS_KEYS = SecretCredentials.from_pair(
    "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
)
SESSION_TOKEN = SecretToken("IQoJb3JpZ2luX2VjEXAMPLEtokenFwYXRoL3Rlc3QvdG9rZW4xMjM0NTY3ODkw")
registry = SecretRegistry()
registry.register(AWS_KEYS, SESSION_TOKEN)

handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(RedactingFormatter(registry, "%(name)s %(levelname)s %(message)s"))
logging.basicConfig(level=logging.INFO, handlers=[handler], force=True)
# botocore.auth logs the canonical request, including x-amz-security-token, at DEBUG.
logging.getLogger("botocore.auth").setLevel(logging.DEBUG)
log = logging.getLogger("exports")

access_key_id, _, secret_access_key = AWS_KEYS.get_secret_value().partition(":")
session = boto3.session.Session(
    aws_access_key_id=access_key_id,
    aws_secret_access_key=secret_access_key,
    aws_session_token=SESSION_TOKEN.get_secret_value(),
    region_name="us-east-1",
)
# Port 1 on loopback stands in for an unreachable endpoint.
s3 = session.client(
    "s3",
    endpoint_url="http://127.0.0.1:1",
    config=Config(retries={"max_attempts": 1}, connect_timeout=1),
)
try:
    s3.list_objects_v2(Bucket="exports")
except EndpointConnectionError as error:
    log.error("export listing failed request=r-17: %s", error)
