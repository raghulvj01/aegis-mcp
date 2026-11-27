import json
import tempfile
import unittest
from pathlib import Path

from tools.aws.iam import audit_iam_policy


class IAMTests(unittest.TestCase):
    def test_external_principal_and_allow_complements(self):
        findings = self.audit({"Effect": "Allow", "NotAction": "s3:GetObject",
                               "NotResource": "arn:example", "Principal": {"AWS": ["*"]}})
        self.assertEqual({f["type"] for f in findings},
                         {"wildcard_principal", "allow_not_action", "allow_not_resource"})

    def test_scoped_policy_is_clean(self):
        self.assertEqual(self.audit({"Effect": "Allow", "Action": "s3:GetObject",
                                     "Resource": "arn:aws:s3:::logs/*"}), [])

    def test_rejects_invalid_statement(self):
        with self.assertRaises(ValueError):
            self.audit([None])

    def audit(self, statements):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "policy.json")
            path.write_text(json.dumps({"Statement": statements}), encoding="utf-8")
            return audit_iam_policy(str(path))

    def test_wildcards_only_in_allow_statements(self):
        findings = self.audit([
            {"Effect": "Deny", "Action": "*", "Resource": "*"},
            {"Effect": "Allow", "Action": ["s3:Get*"], "Resource": "*"},
        ])
        self.assertEqual([f["type"] for f in findings], ["wildcard_action", "wildcard_resource"])
        self.assertTrue(all(f["resource"] == "Statement[1]" for f in findings))
