# Message brokers

kafka-python, confluent-kafka and pika keep passwords out of their own messages. The exposure is the client configuration in frame variables, which an error reporter, rich, structlog's `dict_tracebacks` or loguru's `diagnose=True` prints when the broker is unreachable.

| Credential | Register it as |
| --- | --- |
| SASL password | `SecretText` |
| AMQP URL with a password | `SecretDSN` |

## kafka-python

A failed bootstrap leaves the consumer's configuration, including `sasl_plain_password`, in the frame variables.

<!-- example: kafka_python_demo -->
[kafka-python example](../../examples/libraries/kafka_python_demo.py)

## confluent-kafka

The configuration dictionary with `sasl.password` is a local variable of your own code. librdkafka writes its own log to stderr unless you pass a Python logger in the `logger` setting; do that, so its lines go through your formatter. librdkafka already redacts `sasl.password` in its debug output.

<!-- example: confluent_kafka_demo -->
[confluent-kafka example](../../examples/libraries/confluent_kafka_demo.py)

## pika

`URLParameters` keeps the AMQP URL, and the URL is in the frame variables when the connection fails. `PlainCredentials` has no password in its `repr`.

<!-- example: pika_demo -->
[pika example](../../examples/libraries/pika_demo.py)
