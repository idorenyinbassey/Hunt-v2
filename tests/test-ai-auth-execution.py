import contextlib
import io
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(tempfile.mkdtemp(prefix="hunt-ai-auth-test-"))
os.environ["HUNT_ROOT"] = str(ROOT)
os.environ.pop("HUNT_STOP_FILE", None)
os.environ.pop("HUNT_SCOPE_FILE", None)
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "ai"))
import tools  # noqa: E402

HOST = "app.example.com"


def write(relative, content):
    path = ROOT / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def save_session(host=HOST):
    write("private/sessions/data/t.age", "encrypted-session-placeholder")
    write("private/sessions/metadata/t.meta",
          f"label=t\nhost={host}\npayload_version=1\n")


class AuthExecutionTests(unittest.TestCase):
    def setUp(self):
        for child in ROOT.iterdir():
            shutil.rmtree(child) if child.is_dir() else child.unlink()
        write("config/scope.txt", HOST + "\n")
        write("targets/t/recon/gf_xss.txt", f"https://{HOST}/x?q=1\n")
        write("targets/t/recon/urls.txt", f"https://{HOST}/x?q=1\n")
        write("targets/t/recon/gf_sqli.txt", f"https://{HOST}/x?q=1\n")
        write("targets/t/recon/gf_rce.txt", f"https://{HOST}/x?q=1\n")
        self.commands = []
        self.output = io.StringIO()
        self.run_patch = patch.object(
            tools.policy, "run_with_stop",
            side_effect=lambda command, env: self.commands.append(list(command)) or 0,
        )
        self.run_patch.start()
        self.addCleanup(self.run_patch.stop)

    def run_tool(self, name, answers, tool_args=None):
        prompts = []
        answer_iter = iter(answers)
        runner = tools.Runner(
            "t", HOST,
            ask=lambda prompt: prompts.append(prompt) or next(answer_iter),
        )
        with contextlib.redirect_stdout(self.output):
            result = runner.run(name, tool_args or {})
        return result, prompts

    def test_no_session_runs_without_per_tool_approval(self):
        result, prompts = self.run_tool("dalfox", [])
        self.assertIn("status 0", result)
        self.assertEqual(prompts, [])
        self.assertNotIn("--auth", self.commands[-1])

    def test_valid_session_is_attached_automatically(self):
        save_session()
        result, prompts = self.run_tool("dalfox", [])
        self.assertIn("status 0", result)
        self.assertEqual(prompts, [])
        self.assertIn("--auth", self.commands[-1])
        self.assertIn("authentication: saved session attached", self.output.getvalue())

    def test_session_bound_to_different_host_is_not_attached_by_ai_runner(self):
        save_session("other.example.com")
        result, prompts = self.run_tool("dalfox", [])
        self.assertIn("status 0", result)
        self.assertEqual(prompts, [])
        self.assertNotIn("--auth", self.commands[-1])

    def test_sqlmap_receives_post_and_deep_scan_arguments(self):
        result, prompts = self.run_tool("sqlmap", [], {
            "url": f"https://{HOST}/index.php",
            "data": "username=test&password=test",
            "level": "5",
            "risk": "3",
            "technique": "BEUSTQ",
        })
        self.assertIn("status 0", result)
        self.assertEqual(prompts, [])
        command = self.commands[-1]
        self.assertIn("-u", command)
        self.assertIn(f"https://{HOST}/index.php", command)
        self.assertIn("--data", command)
        self.assertIn("username=test&password=test", command)
        self.assertIn("--level", command)
        self.assertIn("5", command)
        self.assertIn("--risk", command)
        self.assertIn("3", command)
        self.assertIn("--technique", command)
        self.assertIn("BEUSTQ", command)

    def test_non_auth_capable_tool_runs_without_session_flag(self):
        save_session()
        result, prompts = self.run_tool("wafw00f", [])
        self.assertIn("status 0", result)
        self.assertEqual(prompts, [])
        self.assertNotIn("--auth", self.commands[-1])

    def test_all_session_capable_tools_receive_saved_session_automatically(self):
        save_session()
        for name in ("fingerprint", "recon", "scan", "sqlmap", "wpscan", "xsstrike", "dalfox", "commix", "sstimap"):
            with self.subTest(tool=name):
                before = len(self.commands)
                self.run_tool(name, [])
                self.assertEqual(len(self.commands), before + 1)
                self.assertIn("--auth", self.commands[-1])

    def test_manual_session_capable_wrappers_auto_attach_and_allow_override(self):
        repo_root = Path(__file__).resolve().parent.parent
        for module in ("fingerprint", "recon", "scan", "sqlmap", "wpscan",
                       "xsstrike", "dalfox", "commix", "sstimap", "curl-tools"):
            with self.subTest(module=module):
                source = (repo_root / "modules" / (module + ".sh")).read_text(encoding="utf-8")
                self.assertIn("AUTHFLAG=auto", source)
                self.assertNotIn("--no" + "-auth", source)

    def test_model_tool_registry_is_unchanged_and_has_no_auth_parameter(self):
        self.assertEqual(
            set(tools.MODULES),
            {"fingerprint", "wafw00f", "tls", "corsy", "naabu", "amass",
             "recon", "scan", "sqlmap", "wpscan", "xsstrike", "dalfox", "commix", "sstimap"},
        )
        self.assertEqual(
            tools.AUTH_CAPABLE,
            frozenset({"fingerprint", "recon", "scan", "sqlmap", "wpscan", "xsstrike", "dalfox", "commix", "sstimap"}),
        )


if __name__ == "__main__":
    unittest.main()
