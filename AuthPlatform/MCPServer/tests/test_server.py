import importlib.util
import os
import unittest
from pathlib import Path

os.environ.setdefault("AUTOMATION_REPO_ROOT", str(Path(__file__).resolve().parents[3]))

MODULE_PATH = Path(__file__).resolve().parents[1] / "server.py"
spec = importlib.util.spec_from_file_location("authplatform_mcp_server", MODULE_PATH)
mcp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mcp)


class MCPServerSafetyTests(unittest.TestCase):
    def test_tool_catalog_is_fixed_and_has_no_arbitrary_shell(self):
        names = {tool["name"] for tool in mcp.TOOLS}
        self.assertEqual(names, {"repo_status", "list_files", "read_file", "git_diff", "validate_config", "run_checks"})
        self.assertNotIn("exec", names)

    def test_path_traversal_and_secret_files_are_blocked(self):
        for path in ("../outside", ".env", "AuthPlatform/Server/.env.example", "id_rsa", ".git/config"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                mcp._safe_path(path)

    def test_config_validation_never_returns_values(self):
        import os
        os.environ["MCP_TEST_PRESENT"] = "do-not-return-this-value"
        try:
            result = mcp.call_tool("validate_config", {"required": ["MCP_TEST_PRESENT", "MCP_TEST_MISSING"]})
        finally:
            os.environ.pop("MCP_TEST_PRESENT", None)
        self.assertIn('"valid": false', result)
        self.assertIn("MCP_TEST_MISSING", result)
        self.assertNotIn("do-not-return-this-value", result)

    def test_repository_snapshot_does_not_require_git_metadata(self):
        self.assertTrue(mcp._repo().is_dir())
        self.assertTrue((mcp._repo() / "AuthPlatform").is_dir())

    def test_arbitrary_test_suite_is_rejected(self):
        with self.assertRaises(ValueError):
            mcp.call_tool("run_checks", {"suite": "shell"})


if __name__ == "__main__":
    unittest.main()
