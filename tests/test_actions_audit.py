import tempfile
import unittest
from pathlib import Path

from tools.cicd.actions import audit_actions


class ActionsTests(unittest.TestCase):
    def test_privileged_trigger_and_write_all_permissions(self):
        results = self.audit("""on: {pull_request_target: {}}
permissions: write-all
jobs:
  build:
    permissions: write-all
    steps: []
""")
        self.assertEqual({(f["type"], f["resource"]) for f in results},
                         {("pull_request_target", "on"), ("write_all_permissions", "permissions"),
                          ("write_all_permissions", "jobs.build.permissions")})

    def test_scoped_reusable_workflow_is_clean(self):
        self.assertEqual(self.audit("on: [push]\npermissions: {contents: read}\n"
                                    "jobs: {ci: {uses: ./.github/workflows/ci.yml}}"), [])

    def test_rejects_non_workflow(self):
        with self.assertRaises(ValueError):
            self.audit("[invalid]")

    def audit(self, workflow):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "ci.yml")
            path.write_text(workflow, encoding="utf-8")
            return audit_actions(str(path))

    def test_only_mutable_remote_action_is_reported(self):
        results = self.audit("""jobs:
  build:
    steps:
      - uses: actions/checkout@v4
      - uses: org/action@0123456789abcdef0123456789abcdef01234567
      - uses: ./local
      - run: |
          echo 'uses: org/action@main'
""")
        self.assertEqual([f["type"] for f in results], ["unpinned_action"])
        self.assertEqual(results[0]["resource"], "jobs.build.steps[0]")
