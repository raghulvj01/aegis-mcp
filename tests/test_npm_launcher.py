import shutil
import tempfile
import unittest
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[1]


class LocalNpmLauncher(unittest.IsolatedAsyncioTestCase):
    async def test_npm_stdio_outside_checkout(self):
        self.assertTrue((ROOT / 'package.json').is_file(), 'Missing local npm package')
        npm = shutil.which('npm.cmd') or shutil.which('npm')
        self.assertIsNotNone(npm, 'Install npm to run the launcher smoke test')
        with tempfile.TemporaryDirectory(prefix='aegis smoke ') as cwd:
            workflow = Path(cwd) / 'review.yml'
            workflow.write_text('permissions: write-all\njobs: {test: {steps: []}}\n', encoding='utf8')
            params = StdioServerParameters(command=npm, args=['--silent', '--prefix', str(ROOT), 'run', 'start:local'], cwd=cwd)
            async with stdio_client(params) as (reader, writer), ClientSession(reader, writer) as client:
                await client.initialize()
                names = {tool.name for tool in (await client.list_tools()).tools}
                self.assertGreaterEqual(len(names), 17)
                result = await client.call_tool('cicd_audit_github_actions', {'path': str(workflow)})
                self.assertFalse(result.isError)
                self.assertIn('write_all_permissions', str(result.content))
