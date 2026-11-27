import json
import unittest

from audit.audit_logger import audit_tool_call, logger
from server.logging import JsonFormatter


class AuditLogTests(unittest.TestCase):
    def test_completion_is_metadata_only_on_success_and_failure(self):
        secret = 'audit-test-canary'
        failure = ValueError(secret + '\nsecond line')

        @audit_tool_call('fixture_tool')
        def tool(positional, *, token, payload, fail):
            if fail:
                raise failure
            return positional

        for fail in (False, True):
            with self.subTest(fail=fail), self.assertLogs(logger) as captured:
                args = dict(token=secret, payload={'nested': [secret]}, fail=fail)
                if fail:
                    with self.assertRaises(ValueError) as caught:
                        tool(secret, **args)
                    self.assertIs(caught.exception, failure)
                else:
                    self.assertEqual(tool(secret, **args), secret)
            lines = [JsonFormatter().format(record) for record in captured.records]
            self.assertNotIn(secret, '\n'.join(lines))
            self.assertEqual(len(lines), 1)
            data = json.loads(lines[0])
            outcome = 'failed' if fail else 'succeeded'
            keys = {'timestamp', 'level', 'message', 'logger', 'event', 'tool', 'outcome', 'duration_ms'}
            if fail:
                keys.add('error_type')
                self.assertEqual(data['error_type'], 'ValueError')
            self.assertEqual(set(data), keys)
            self.assertEqual(data['tool'], 'fixture_tool')
            self.assertEqual(data['outcome'], outcome)
            self.assertEqual(data['event'], 'tool_call_' + outcome)
            self.assertIsInstance(data['duration_ms'], int)
            self.assertGreaterEqual(data['duration_ms'], 0)
