import sys
import tempfile
import unittest
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import get_default_environment, stdio_client


class ToolTests(unittest.IsolatedAsyncioTestCase):
    async def test_stdio(self):
        with tempfile.TemporaryDirectory() as folder:
            skill = Path(folder) / "demo"
            skill.mkdir()
            (skill / "SKILL.md").write_text("Summarize a text file.")
            env = dict(get_default_environment(), LOCALAPPDATA=folder, GITGUARD_SKILL_ROOT=folder)
            params = StdioServerParameters(command=sys.executable, args=["-m", "gitguard_mcp"], env=env)
            async with stdio_client(params) as streams, ClientSession(*streams) as client:
                await client.initialize()
                tools = await client.list_tools()
                self.assertEqual({tool.name for tool in tools.tools},
                                 {"scan_repo", "scan_skill", "get_report", "list_scans"})
                denied = await client.call_tool("scan_skill", {"source": ".."})
                self.assertTrue(denied.isError)
                scan = await client.call_tool("scan_skill", {"source": "demo"})
                self.assertFalse(scan.isError, scan.content)
                report = scan.structuredContent
                self.assertTrue(report["complete"], report)
                params = {"scan_id": report["scan_id"]}
                saved = await client.call_tool("get_report", params)
                self.assertEqual(saved.structuredContent, report)
                recent = await client.call_tool("list_scans", {"limit": 1})
                self.assertIn(report["scan_id"], str(recent.content))
                invalid = await client.call_tool("scan_repo", {"url": "file:///invalid"})
                self.assertFalse(invalid.structuredContent["complete"])
