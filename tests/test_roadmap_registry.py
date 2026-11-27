import unittest

from server.main import mcp, role_policies, scope_policies


class RoadmapRegistry(unittest.IsolatedAsyncioTestCase):
    async def test_registered_tools_have_expected_policies(self):
        names = {tool.name for tool in await mcp.list_tools()}
        scanners = {'security_scan_terraform', 'security_scan_terraform_hcl', 'aws_audit_iam_policy', 'cicd_audit_github_actions'}
        for name in scanners | {'aws_cost_summary'}:
            with self.subTest(name=name):
                self.assertIn(name, names)
                self.assertIn(name, role_policies['admin'])
                self.assertNotIn(name, role_policies['viewer'])
                scope = 'aegis.security' if name in scanners else 'aegis.billing'
                self.assertIn(name, scope_policies[scope])
                self.assertEqual(name in role_policies['security'], name in scanners)
