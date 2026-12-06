import json
import logging
import unittest

from pydantic import SecretStr

from hushfang import RedactingFormatter, SecretRegistry


class JsonFieldTests(unittest.TestCase):
    def setUp(self):
        self.registry = SecretRegistry()
        self.formatter = RedactingFormatter(self.registry, "%(message)s", mask_extra={"password"})

    def render(self, msg, *args):
        return self.formatter.format(logging.LogRecord("sdk", 30, "", 1, msg, args, None))

    def test_rendered_json_preserves_original_spelling_and_duplicate_members(self):
        body = (
            r' { "request": "\u0061", "n":1.20e+02, "password" : "one", '
            r'"nested":[{"pass\u0077ord": {"nested": true}}],"password":42 } '
        )
        expected = body.replace('"one"', '"***"').replace('{"nested": true}', '"***"')
        expected = expected.replace('"password":42', '"password":"***"')
        self.assertEqual(self.render("retry=%s %s end", 2, body), f"retry=2 {expected} end")
        self.assertEqual(self.render(body), expected)

    def test_multiple_objects_and_non_string_sensitive_values(self):
        for value in [None, False, 7, [], [1, {"a": 3}], {}, 'quoted " } text']:
            with self.subTest(value=value):
                body = json.dumps({"password": value, "status": True})
                masked = '{"password": "***", "status": true}'
                self.assertEqual(
                    self.render("body=%s list=[%s]", body, body), f"body={masked} list=[{masked}]"
                )

    def test_named_field_in_json_built_by_interpolation_and_in_extra(self):
        record = logging.makeLogRecord(
            {
                "msg": '{"password":"%s","id":%d}',
                "args": ("unregistered", 7),
                "context": '{"password":false,"retry":true}',
            }
        )
        fmt = RedactingFormatter(
            self.registry, "%(context)s / %(message)s", mask_extra={"password"}
        )
        self.assertEqual(
            fmt.format(record), '{"password":"***","retry":true} / {"password":"***","id":7}'
        )
        self.assertEqual(record.args, ("unregistered", 7))
        self.assertEqual(record.__dict__["context"], '{"password":false,"retry":true}')

    def test_quoted_examples_and_unconfigured_keys_are_public(self):
        body = json.dumps({"note": '{"password":"documentation"}', "password_hint": 3})
        self.assertEqual(self.render("body=%s", body), "body=" + body)
        unprotected = RedactingFormatter(self.registry)
        record = logging.makeLogRecord({"msg": '{"password":"example"}'})
        self.assertEqual(unprotected.format(record), record.msg)

    def test_field_names_match_regardless_of_case(self):
        body = json.dumps({"Password": 7, "PASSWORD": "x", "password_hint": 3})
        self.assertEqual(
            self.render("body=%s", body),
            'body={"Password": "***", "PASSWORD": "***", "password_hint": 3}',
        )
        fmt = RedactingFormatter(self.registry, "%(message)s", mask_extra={"Authorization"})
        record = logging.makeLogRecord(
            {"msg": "headers %s", "args": ({"authorization": "Bearer unset-71", "x-id": "r-1"},)}
        )
        self.assertEqual(fmt.format(record), "headers {'authorization': '***', 'x-id': 'r-1'}")
        record = logging.makeLogRecord({"msg": "retry", "API_KEY": "unset-72"})
        fmt = RedactingFormatter(self.registry, "%(message)s %(API_KEY)s", mask_extra={"api_key"})
        self.assertEqual(fmt.format(record), "retry ***")
        with self.assertRaises(ValueError):
            RedactingFormatter(self.registry, mask_extra={"MSG"})

    def test_malformed_input_still_gets_registered_value_redaction(self):
        self.registry.register(SecretStr("known-example-42"))
        self.assertEqual(
            self.render('broken {"password": known-example-42'), 'broken {"password": ***'
        )
        self.assertEqual(
            self.render('broken {"password":oops} valid {"password":true}'),
            'broken {"password":oops} valid {"password":"***"}',
        )

    def test_registry_and_field_policy_match_original_text(self):
        body = '{"password":"first","token":"second"}'
        self.registry.register(SecretStr(body))
        self.assertEqual(self.render("retry %s end", body), "retry *** end")
        self.registry.clear()
        self.registry.register(SecretStr("password"))
        self.assertEqual(self.render(body), '{"***":"***","token":"second"}')
