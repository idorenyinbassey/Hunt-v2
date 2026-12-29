import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

tmp = Path(tempfile.mkdtemp())
os.environ["HUNT_ROOT"] = str(tmp)
os.environ.pop("HUNT_STOP_FILE", None)
os.environ.pop("HUNT_SCOPE_FILE", None)
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "ai"))
import agent
import findings
import llm
import tools

HOST = "app.example.com"


class FakeLLM:
    is_local = True

    def __init__(self, answer):
        self.answer = answer

    def chat(self, messages, tool_specs):
        return {"role": "assistant", "content": self.answer}


class ToolRunLLM(FakeLLM):
    def chat(self, messages, tool_specs):
        if not any(message.get("role") == "tool" for message in messages):
            return {"role": "assistant", "content": "Running the scanner.",
                    "tool_calls": [{"id": "run-1", "function": {
                        "name": "run_dalfox", "arguments": "{}"}}]}
        return {"role": "assistant", "content": self.answer}


class FindingWriterRunner(tools.Runner):
    def __init__(self, label, host, output, content):
        super().__init__(label, host)
        self.output, self.content = output, content

    def run(self, name, tool_args=None):
        self.output.write_text(self.content)
        return "Scanner completed."


class CitationTests(unittest.TestCase):
    def setUp(self):
        for child in tmp.iterdir():
            shutil.rmtree(child) if child.is_dir() else child.unlink()
        (tmp / "config").mkdir()
        (tmp / "config/scope.txt").write_text(HOST + "\n")
        output = tmp / "runs/t/r1/dalfox/output"
        output.mkdir(parents=True)
        (output / "dalfox_results.txt").write_text(
            f"[POC][R][GET] https://{HOST}/search?q=%3Cscript%3E\n"
        )

    def test_fabricated_finding_id_adds_warning(self):
        real_ids = set(findings.collect("t", HOST))
        self.assertNotIn("F-28f9a2", real_ids)
        bot = agent.Agent(FakeLLM("This is supported by F-28f9a2."), tools.Runner("t", HOST), "ask")
        answer = bot.ask("Summarize the findings.")
        self.assertIn("F-28f9a2", answer)
        self.assertIn("WARNING", answer)
        self.assertIn("do not match real findings", answer)
        self.assertIn("Treat those citations with suspicion", answer)

    def test_real_finding_id_does_not_add_warning(self):
        real_id = next(iter(findings.collect("t", HOST)))
        bot = agent.Agent(FakeLLM(f"This finding is supported by {real_id}."), tools.Runner("t", HOST), "ask")
        answer = bot.ask("Summarize the findings.")
        self.assertIn(real_id, answer)
        self.assertNotIn("WARNING", answer)

    def test_tool_run_citations_outside_top_20_are_not_marked_as_seen(self):
        output = tmp / "runs/t/r1/dalfox/output/dalfox_results.txt"
        rows = [
            f"[POC][R][GET] https://{HOST}/search/item-{i}?q=%3Cscript%3E"
            for i in range(28)
        ]
        content = "\n".join(rows) + "\n"
        output.write_text(content)
        all_ids = list(findings.collect("t", HOST))
        self.assertEqual(len(all_ids), 28)
        hidden_id = all_ids[27]
        output.write_text("")

        runner = FindingWriterRunner("t", HOST, output, content)
        bot = agent.Agent(ToolRunLLM(f"The scanner found {hidden_id}."), runner, "agent")
        answer = bot.ask("Run the scanner and summarize the results.")

        self.assertIn(hidden_id, answer)
        self.assertIn("WARNING", answer)
        self.assertIn(hidden_id, answer.split("WARNING", 1)[1])
        self.assertIn("Treat those citations with suspicion", answer)

    def test_llm_requests_3000_output_tokens(self):
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                seen.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                body = json.dumps({"choices": [{
                    "message": {"role": "assistant", "content": "ok"},
                    "finish_reason": "stop",
                }]}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        old_url = llm.PROVIDERS["local"]["base_url"]
        llm.PROVIDERS["local"]["base_url"] = f"http://127.0.0.1:{server.server_port}/v1"
        try:
            llm.LLM("local", "test-model", "").chat([{"role": "user", "content": "test"}], [])
            self.assertEqual(seen[0]["max_tokens"], 3000)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
            llm.PROVIDERS["local"]["base_url"] = old_url


if __name__ == "__main__":
    unittest.main()
