import contextlib
import csv
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ROOT = Path(tempfile.mkdtemp(prefix="hunt-ai-report-draft-"))
os.environ["HUNT_ROOT"] = str(ROOT)
os.environ.pop("HUNT_STOP_FILE", None)
os.environ.pop("HUNT_SCOPE_FILE", None)
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "ai"))
import agent  # noqa: E402
import findings  # noqa: E402
import tools  # noqa: E402

HOST = "app.example.com"


class ScriptedLLM:
    is_local = True

    def __init__(self, finding_id, title):
        self.finding_id = finding_id
        self.title = title
        self.requests = []

    def chat(self, messages, tool_definitions):
        self.requests.append(messages)
        if len(self.requests) == 1:
            return {
                "tool_calls": [{
                    "id": "call_report_draft",
                    "function": {
                        "name": "propose_finding",
                        "arguments": json.dumps({
                            "finding_id": self.finding_id,
                            "title": self.title,
                        }),
                    },
                }]
            }
        return {"content": "Understood."}


def write(relative, content):
    path = ROOT / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def init_report():
    script = (
        'source "$PROJECT_ROOT/core/common.sh"\n'
        'source "$PROJECT_ROOT/core/logging.sh"\n'
        'source "$PROJECT_ROOT/core/report.sh"\n'
        'report_init "$1" >/dev/null\n'
    )
    env = {
        **os.environ,
        "HUNT_ROOT": str(ROOT),
        "PROJECT_ROOT": str(PROJECT_ROOT),
    }
    subprocess.run(["bash", "-c", script, "test-report", "t"],
                   cwd=ROOT, env=env, check=True, capture_output=True, text=True)


class ReportDraftTests(unittest.TestCase):
    def setUp(self):
        for child in ROOT.iterdir():
            shutil.rmtree(child) if child.is_dir() else child.unlink()
        write("config/scope.txt", HOST + "\n")
        write(
            "runs/t/r1/dalfox/output/dalfox_results.txt",
            f"[POC][R][GET] https://{HOST}/search?q=%3Cscript%3E&token=TOP_SECRET\n",
        )
        self.finding = next(iter(findings.collect("t", HOST).values()))
        self.prompts = []
        self.answer = ""
        self.output = io.StringIO()
        self.runner = tools.Runner(
            "t", HOST,
            ask=lambda prompt: self.prompts.append(prompt) or self.answer,
        )
        self.bot = agent.Agent(None, self.runner, "agent")
        # The model may only propose findings that were actually shown to it.
        self.bot.displayed_finding_ids = agent._finding_ids_in_content(
            agent.page(findings.collect("t", HOST))
        )

    def propose(self, finding_id=None, title="Missing access control"):
        payload = {"finding_id": finding_id or self.finding["id"], "title": title}
        with contextlib.redirect_stdout(self.output):
            return self.bot.call_tool("propose_finding", json.dumps(payload))

    def rows(self):
        path = ROOT / "reports/t/findings.csv"
        if not path.exists():
            return []
        with path.open(newline="", encoding="utf-8") as stream:
            return list(csv.DictReader(stream))

    def test_agent_tool_spec_exposes_proposal_with_only_finding_id_and_title(self):
        specs = agent.tool_specs("agent")
        proposal = next(item["function"] for item in specs
                        if item["function"]["name"] == "propose_finding")
        params = proposal["parameters"]
        self.assertEqual(params["required"], ["finding_id", "title"])
        self.assertTrue(params["additionalProperties"] is False)
        self.assertEqual(set(params["properties"]), {"finding_id", "title"})

    def test_ask_mode_does_not_expose_or_allow_report_proposal(self):
        self.assertNotIn("propose_finding", {
            item["function"]["name"] for item in agent.tool_specs("ask")
        })
        ask_bot = agent.Agent(None, self.runner, "ask")
        result = ask_bot.call_tool(
            "propose_finding",
            json.dumps({"finding_id": self.finding["id"], "title": "Do not write"}),
        )
        self.assertIn("available only in Agent mode", result)
        self.assertEqual(self.prompts, [])
        self.assertFalse((ROOT / "reports/t/findings.csv").exists())

    def test_approved_proposal_uses_real_finding_fields_and_open_status(self):
        self.answer = "ADD TO REPORT"
        result = self.propose(title="Missing access-control validation")
        self.assertIn("added to the evidence report", result)
        self.assertEqual(len(self.prompts), 1)
        self.assertIn("ADD TO REPORT", self.prompts[0])
        self.assertIn(self.finding["id"], self.output.getvalue())
        self.assertIn(self.finding["location"], self.output.getvalue())
        self.assertIn(self.finding["severity"], self.output.getvalue())
        self.assertIn(self.finding["tool"], self.output.getvalue())
        self.assertIn("Missing access-control validation", self.output.getvalue())
        rows = self.rows()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["finding_id"], self.finding["id"])
        self.assertEqual(row["asset"], self.finding["location"])
        self.assertEqual(row["severity"], self.finding["severity"])
        self.assertEqual(row["title"], "Missing access-control validation")
        self.assertEqual(row["status"], "Open")
        # Runner.label initializes the report separately and is also the first
        # argument to report_add_finding (which defensively initializes again).
        self.assertEqual(self.runner.label, "t")
        self.assertTrue((ROOT / "reports" / self.runner.label / "findings.csv").is_file())

    def test_decline_returns_standard_tool_declined_message_and_writes_nothing(self):
        init_report()
        path = ROOT / "reports/t/findings.csv"
        before = path.read_bytes()
        title = "Cookie: sid=VERY_SECRET_VALUE"
        result = self.propose(title=title)
        self.assertEqual(
            result,
            "The operator declined. Do not request this tool again unless asked. "
            f"Finding ID: {self.finding['id']}. Proposed title: Cookie: [redacted]. "
            "No report change was made.",
        )
        self.assertIn(self.finding["id"], result)
        self.assertIn("Cookie: [redacted]", result)
        self.assertNotIn("VERY_SECRET_VALUE", result)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(self.rows(), [])
        self.assertEqual(len(self.prompts), 1)
        self.assertIn("ADD TO REPORT", self.prompts[0])

    def test_declined_proposal_uses_standard_tool_message_envelope(self):
        llm = ScriptedLLM(self.finding["id"], "Cookie: sid=VERY_SECRET_VALUE")
        bot = agent.Agent(llm, self.runner, "agent")
        with contextlib.redirect_stdout(self.output):
            answer = bot.ask("Add this finding to the report")
        self.assertEqual(answer, "Understood.")
        tool_message = llm.requests[1][-1]
        self.assertEqual(set(tool_message), {"role", "tool_call_id", "content"})
        self.assertEqual(tool_message["role"], "tool")
        self.assertEqual(tool_message["tool_call_id"], "call_report_draft")
        self.assertEqual(
            tool_message["content"],
            "The operator declined. Do not request this tool again unless asked. "
            f"Finding ID: {self.finding['id']}. Proposed title: Cookie: [redacted]. "
            "No report change was made.",
        )
        self.assertEqual(self.rows(), [])

    def test_real_but_not_displayed_finding_is_refused_without_prompt(self):
        lines = [
            f"[POC][R][GET] https://{HOST}/item-{number}?q=%3Cscript%3E"
            for number in range(21)
        ]
        write("runs/t/r1/dalfox/output/dalfox_results.txt", "\n".join(lines) + "\n")
        current = findings.collect("t", HOST)
        self.assertEqual(len(current), 21)
        hidden = list(current.values())[20]
        init_report()
        result = self.propose(finding_id=hidden["id"], title="Not shown to model")
        self.assertIn("has not been displayed", result)
        self.assertEqual(self.prompts, [])
        self.assertEqual(self.rows(), [])

    def test_fabricated_finding_id_is_refused_without_prompt_or_write(self):
        init_report()
        path = ROOT / "reports/t/findings.csv"
        before = path.read_bytes()
        result = self.propose(finding_id="F-000000", title="Invented finding")
        self.assertIn("not a currently-known finding", result)
        self.assertEqual(self.prompts, [])
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(self.rows(), [])

    def test_title_is_redacted_before_display_and_before_csv_write(self):
        self.answer = "ADD TO REPORT"
        secret_title = "Cookie: sid=VERY_SECRET_VALUE"
        result = self.propose(title=secret_title)
        self.assertIn("added to the evidence report", result)
        self.assertNotIn("VERY_SECRET_VALUE", self.output.getvalue())
        rows = self.rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["title"], "Cookie: [redacted]")
        self.assertNotIn("VERY_SECRET_VALUE", (ROOT / "reports/t/findings.csv").read_text())

    def test_model_cannot_supply_asset_severity_or_status(self):
        init_report()
        path = ROOT / "reports/t/findings.csv"
        before = path.read_bytes()
        payload = {
            "finding_id": self.finding["id"],
            "title": "Injected metadata",
            "asset": "attacker.example",
            "severity": "critical",
            "status": "Confirmed",
        }
        result = self.bot.call_tool("propose_finding", json.dumps(payload))
        self.assertIn("invalid finding proposal", result)
        self.assertEqual(self.prompts, [])
        self.assertEqual(path.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
