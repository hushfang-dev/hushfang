# Cloud SDKs

Cloud SDKs sign requests with a secret key, and most of them are careful with their own logs. The leaks are at debug level, in credential objects, and in frame variables when a key is damaged.

| Credential | Register it as | What stays visible |
| --- | --- | --- |
| AWS access key ID and secret access key | `SecretCredentials.from_pair(key_id, secret)` | The access key ID |
| AWS session token | `SecretToken` | Nothing of the token |
| Azure storage connection string | `SecretDSN` | Account name, endpoint suffix |
| Google service-account private key | `SecretKey(info["private_key"])` | PEM header and public modulus lines |

An access key ID or a client email is an identifier, not a secret. It stays visible unless you register it.

## boto3 and botocore

At DEBUG, `botocore.auth` logs the canonical request it signs, including the `x-amz-security-token` header. An endpoint error is safe by itself.

<!-- example: boto3_demo -->
[boto3 example](../../examples/libraries/boto3_demo.py)

## MinIO

The `Credentials` object prints the secret key in its `repr`. MinIO's own HTTP trace hides the `Authorization` value.

<!-- example: minio_demo -->
[MinIO example](../../examples/libraries/minio_demo.py)

## Azure Storage

When an account key is cut during copy and paste, signing fails before any request, and the shortened key is in the frame variables. Hushfang masks a truncated Base64 key when its last run between `+` and `/` has at least 12 characters with letters and digits. azure-core already redacts headers in its HTTP log.

<!-- example: azure_blob_demo -->
[Azure Storage example](../../examples/libraries/azure_blob_demo.py)

## google-auth

A service-account JSON with a damaged key leaves every intact PEM line in the frame variables. Register the private key as `SecretKey`: Hushfang masks the PEM lines from the private exponent on. The lines that hold only the algorithm header, the public modulus and the public exponent stay visible, because they are public.

<!-- example: google_auth_demo -->
[google-auth example](../../examples/libraries/google_auth_demo.py)
