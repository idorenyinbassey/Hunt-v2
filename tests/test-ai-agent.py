import builtins, json, os, shutil, subprocess, sys, tempfile, threading, time, unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

tmp = Path(tempfile.mkdtemp())
os.environ["HUNT_ROOT"] = str(tmp)
os.environ.pop("HUNT_STOP_FILE", None)
os.environ.pop("HUNT_SCOPE_FILE", None)
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "ai"))
import agent, findings, llm, tools, request_tools  # noqa: E402

HOST = "app.example.com"

_null = os.open(os.devnull, os.O_RDONLY)
os.dup2(_null, 0)
os.close(_null)


def write(path, text):
    (tmp / path).parent.mkdir(parents=True, exist_ok=True)
    (tmp / path).write_text(text)


def wait_for(path, timeout=6):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return True
        time.sleep(0.05)
    return path.exists()


class Tests(unittest.TestCase):
    def setUp(self):
        for child in tmp.iterdir():
            shutil.rmtree(child) if child.is_dir() else child.unlink()
        write("config/scope.txt", HOST + "\n")
        write("targets/t/recon/gf_xss.txt", f"https://{HOST}/s?q=hunter2\nhttps://evil.test/?q=1\n")
        write("runs/t/r1/dalfox/output/dalfox_results.txt",
              f"[POC][R][GET] https://{HOST}/s?q=%3Cscript%3E&token=abc123\n[POC][R] https://evil.test/?a=1\n")
        for name in ("fingerprint", "dalfox"):
            write(f"modules/{name}.sh", f'#!/bin/bash\necho "$@" >> "$HUNT_ROOT/{name}.ran"\n')

    def runner_process(self):
        write("modules/fingerprint.sh",
              '#!/bin/bash\necho started > "$HUNT_ROOT/module.started"\nsleep 2\necho done > "$HUNT_ROOT/module.done"\n')
        script = ("import sys; sys.path.insert(0, " + repr(str(Path(__file__).resolve().parent.parent / "ai")) +
                  "); import tools; print(tools.Runner('t', '" + HOST +
                  "', ask=lambda _: 'APPROVE').run('fingerprint'), flush=True)")
        return subprocess.Popen([sys.executable, "-c", script], env=os.environ.copy(),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def test_findings_are_scoped_and_redacted(self):
        found = findings.collect("t", HOST)
        text = json.dumps(found)
        self.assertEqual(sorted(f["tool"] for f in found.values()), ["dalfox", "recon"])
        for secret in ("hunter2", "abc123", "script", "evil.test"):
            self.assertNotIn(secret, text)

    def test_redact(self):
        self.assertNotIn("s3cr3t", findings.redact("Cookie: sid=s3cr3t"))
        self.assertNotIn("s3cr3t", findings.redact("password=s3cr3t"))

    def test_recon_inventory_reads_live_httpx_metadata_and_scoped_subdomains(self):
        write("config/scope.txt", HOST + "\n*." + HOST + "\n")
        write("targets/t/recon/live.txt",
              f"https://api.{HOST}/health?token=TOP_SECRET\nhttps://evil.test/\n")
        write("targets/t/recon/httpx_full.txt",
              f"https://api.{HOST} [200] [Welcome Portal] [nginx, PHP]\n"
              "https://evil.test [403] [Outside] [Apache]\n")
        write("targets/t/recon/subs.txt", f"api.{HOST}\nmail.{HOST}\nevil.test\n")
        encoded = json.dumps(findings.collect("t", HOST))
        for expected in ("Welcome Portal", "HTTP status 200", "nginx", "PHP",
                        "Live HTTP endpoint", "mail." + HOST):
            self.assertIn(expected, encoded)
        self.assertNotIn("evil.test", encoded)
        self.assertNotIn("TOP_SECRET", encoded)

    def test_both_modes_expose_existing_tools_without_selection_gating(self):
        ask_tools = {item["function"]["name"] for item in agent.tool_specs("ask")}
        agent_tools = {item["function"]["name"] for item in agent.tool_specs("agent")}
        for name in ("run_sqlmap", "run_commix", "run_recon", "run_dalfox",
                     "capture_request", "extract_forms"):
            self.assertIn(name, ask_tools)
            self.assertIn(name, agent_tools)
        sqlmap = next(item for item in agent.tool_specs("agent")
                      if item["function"]["name"] == "run_sqlmap")
        self.assertTrue({"url", "data", "request_file", "level", "risk", "technique"}
                        <= set(sqlmap["function"]["parameters"]["properties"]))
        self.assertEqual(ask_tools, agent_tools)

    def test_form_extractor_identifies_post_fields_and_csrf(self):
        parser = request_tools._Forms()
        parser.feed('<form method="POST" action="/login"><input name="username">'
                    '<input type="password" name="password">'
                    '<input type="hidden" name="csrf_token"></form>')
        self.assertEqual(len(parser.forms), 1)
        form = parser.forms[0]
        self.assertEqual(form["method"], "POST")
        self.assertEqual([field["name"] for field in form["fields"]],
                         ["username", "password", "csrf_token"])
        self.assertEqual(form["csrf_field"], "csrf_token")

    def test_exit_commands_are_local_and_case_insensitive(self):
        for command in ("/quit", "/exit", "/QUIT", "/EXIT", "exit"):
            self.assertTrue(agent.is_exit_command(command))
        for command in ("quit", "exit now", "please exit"):
            self.assertFalse(agent.is_exit_command(command))

    def test_tool_failure_reason_is_redacted_for_model(self):
        script = (
            '#!/bin/bash\n'
            'mkdir -p "$HUNT_ROOT/runs/t/tool-failure/fingerprint"\n'
            'printf "FAILED (exit 7)\\n" > "$HUNT_ROOT/runs/t/tool-failure/fingerprint/.status"\n'
            'printf "authentication failed: password=DO_NOT_LEAK https://app.example.com/login?token=HIDDEN\\n" '
            '> "$HUNT_ROOT/runs/t/tool-failure/fingerprint/stage.log"\n'
            'exit 7\n'
        )
        write("modules/fingerprint.sh", script)
        bot = agent.Agent(None, tools.Runner("t", HOST, ask=lambda _: "APPROVE"), "agent")
        result = bot.call_tool("run_fingerprint", "{}")
        self.assertIn("failed with status 7", result)
        self.assertIn("authentication failed", result)
        self.assertNotIn("DO_NOT_LEAK", result)
        self.assertNotIn("HIDDEN", result)

    def test_agent_explains_output_token_limit(self):
        class LimitedLLM:
            is_local = True
            def chat(self, messages, tools):
                return {"role": "assistant", "content": "partial answer", "_hunt_truncated": True}
        bot = agent.Agent(LimitedLLM(), tools.Runner("t", HOST), "ask")
        answer = bot.ask("Explain this result")
        self.assertIn("cut off", answer)
        self.assertIn("output-token limit", answer)

    def test_cloud_send_summary_shows_newest_messages_and_tool_results(self):
        payload = json.dumps({"model": "test-model", "messages": [
            {"role": "user", "content": f"old question {i}"} for i in range(7)
        ] + [{"role": "tool", "content": "newest redacted tool result"}], "tools": []})
        summary = llm.cloud_request_summary(payload)
        self.assertIn("newest redacted tool result", summary)
        self.assertNotIn("old question 0", summary)
        self.assertIn("earlier message(s) omitted", summary)

    def test_real_program_loop_routes_groq_without_local_model(self):
        from contextlib import redirect_stdout
        from unittest.mock import patch
        import io
        seen = []
        class GroqMock(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
                seen.append(body)
                user_text = " ".join(m.get("content", "") for m in body["messages"]
                                     if m.get("role") == "user")
                if "run nmap scan on scope" in user_text and not any(
                        m.get("role") == "tool" for m in body["messages"]):
                    message = {"role": "assistant", "content": "I can request the approved scan tool.",
                               "tool_calls": [{"id": "scan-call", "type": "function",
                                               "function": {"name": "run_scan", "arguments": "{}"}}]}
                    finish = "tool_calls"
                else:
                    message = {"role": "assistant", "content": "Cloud test response."}
                    finish = "stop"
                data = json.dumps({"choices": [{"message": message, "finish_reason": finish}]}).encode()
                self.send_response(200); self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
            def log_message(self, *args): pass

        server = HTTPServer(("127.0.0.1", 0), GroqMock)
        thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
        old_groq = dict(agent.PROVIDERS["groq"])
        old_local = dict(agent.PROVIDERS["local"])
        output = io.StringIO()
        try:
            agent.PROVIDERS["groq"]["base_url"] = f"http://127.0.0.1:{server.server_port}/v1"
            agent.PROVIDERS["groq"]["model"] = "openai/gpt-oss-120b"
            agent.PROVIDERS["local"]["model"] = ""
            write("private/ai/routing-preference.json",
                  json.dumps({"version": 1, "preference": "cloud"}))
            (tmp / "private/ai").chmod(0o700)
            (tmp / "private/ai/routing-preference.json").chmod(0o600)
            answers = iter(["what is bug bounty", "SEND",
                            "which finding should I check first?", "SEND",
                            "run nmap scan on scope", "SEND",
                            "password=TOP_SECRET", "SEND", "/quit"])
            runner_cls = tools.Runner
            with patch.dict(os.environ, {"HUNT_ROOT": str(tmp)}, clear=False), \
                 patch.dict(os.environ, {"HUNT_LOCAL_MODEL": ""}, clear=False), \
                 patch("builtins.input", side_effect=lambda prompt="": next(answers)), \
                 patch.object(agent, "Runner",
                              side_effect=lambda label, host: runner_cls(
                                  label, host, ask=lambda prompt: next(answers))), \
                 patch.object(agent, "load_cloud_credential", return_value="FAKE_GROQ_KEY"), \
                 patch.object(llm, "reserve_cloud_budget", return_value={"requests_remaining": 96}), \
                 redirect_stdout(output):
                agent.main(["t", HOST, "--mode", "agent"])
            prompts = [" ".join(m.get("content", "") for m in req["messages"]
                                if m.get("role") == "user") for req in seen]
            joined = "\n".join(prompts)
            for expected in ("what is bug bounty", "which finding should I check first?",
                             "run nmap scan on scope"):
                self.assertIn(expected, joined)
            self.assertEqual(len(seen), 5)
            self.assertTrue(all(req["model"] == "openai/gpt-oss-120b" for req in seen))
            self.assertTrue(all("tools" in req for req in seen[:3]))
            self.assertIn("Local model is not configured", output.getvalue())
            self.assertIn("Approval needed: scan", output.getvalue())
            self.assertIn("operator declined", output.getvalue())
            self.assertNotIn("TOP_SECRET", json.dumps(seen))
            displayed = output.getvalue()
            warning_at = displayed.index("Redaction changed your question")
            summary_at = displayed.rindex("CLOUD REQUEST SUMMARY")
            self.assertLess(warning_at, summary_at)
            self.assertFalse((tmp / "scan.ran").exists())
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=2)
            agent.PROVIDERS["groq"].clear(); agent.PROVIDERS["groq"].update(old_groq)
            agent.PROVIDERS["local"].clear(); agent.PROVIDERS["local"].update(old_local)

    def test_cloud_send_summary_and_v_full_body_option(self):
        from contextlib import redirect_stdout
        from unittest.mock import patch
        import io
        payload = json.dumps({"model": "test-model", "messages": [
            {"role": "user", "content": "Review password=HIDDEN_SECRET in evidence"}
        ], "tools": []})
        output = io.StringIO()
        with patch("builtins.input", side_effect=["v", "SEND"]):
            with redirect_stdout(output):
                result = llm.confirm_cloud_send(payload)
        shown = output.getvalue()
        self.assertEqual(result, "SEND")
        self.assertIn("CLOUD REQUEST SUMMARY", shown)
        self.assertIn("password=[redacted]", shown)
        self.assertIn("--- EXACT CLOUD REQUEST BODY ---", shown)
        self.assertIn(payload, shown)

    def test_every_tool_run_requires_fresh_approval(self):
        answers = iter(["APPROVE", "no"])
        prompts = []
        runner = tools.Runner("t", HOST, ask=lambda prompt: (prompts.append(prompt), next(answers))[1])
        self.assertIn("status 0", runner.run("fingerprint"))
        self.assertIn("declined", runner.run("fingerprint"))
        self.assertEqual(len(prompts), 2)
        self.assertTrue(all("APPROVE" in prompt for prompt in prompts))
        self.assertEqual(len((tmp / "fingerprint.ran").read_text().splitlines()), 1)

    def test_active_tool_also_requires_approval(self):
        runner = tools.Runner("t", HOST, ask=lambda _: "no")
        self.assertIn("declined", runner.run("dalfox"))
        self.assertFalse((tmp / "dalfox.ran").exists())

    def test_unknown_and_out_of_scope_tools_are_refused(self):
        runner = tools.Runner("t", HOST, ask=lambda _: "APPROVE")
        self.assertIn("Refused", runner.run("sqlmap"))
        self.assertIn("Refused", tools.Runner("t", "evil.test").run("fingerprint"))

    def test_stop_refuses_without_prompt_or_execution(self):
        prompts = []
        runner = tools.Runner("t", HOST, ask=lambda prompt: (prompts.append(prompt), "APPROVE")[1])
        write("STOP", "")
        self.assertIn("STOP", runner.run("fingerprint"))
        self.assertEqual(prompts, [])
        self.assertFalse((tmp / "fingerprint.ran").exists())

    def test_approved_run_gets_filtered_urls(self):
        write("modules/dalfox.sh", '#!/bin/bash\ncat "$2" > "$HUNT_ROOT/seen"\n')
        tools.Runner("t", HOST, ask=lambda _: "APPROVE").run("dalfox")
        self.assertNotIn("evil.test", (tmp / "seen").read_text())

    def test_lock_is_taken_before_approval_prompt(self):
        nested_prompts = []
        nested_results = []

        def ask(_):
            nested_results.append(tools.Runner(
                "t", HOST,
                ask=lambda prompt: (nested_prompts.append(prompt), "APPROVE")[1]
            ).run("fingerprint"))
            return "no"

        result = tools.Runner("t", HOST, ask=ask).run("fingerprint")
        self.assertIn("declined", result)
        self.assertEqual(len(nested_results), 1)
        self.assertIn("already holds", nested_results[0])
        self.assertEqual(nested_prompts, [])

    def test_second_run_is_refused_without_prompt(self):
        first = self.runner_process()
        try:
            self.assertTrue(wait_for(tmp / "module.started"), "first module did not start")
            prompts = []
            result = tools.Runner("t", HOST, ask=lambda prompt: (prompts.append(prompt), "APPROVE")[1]).run("fingerprint")
            self.assertIn("already holds", result)
            self.assertEqual(prompts, [])
            self.assertTrue((tmp / "private/ai/locks/t.lock").is_file())
        finally:
            first.wait(timeout=8)
            first.stdout.close()
            first.stderr.close()

    def test_lock_released_after_refusal_and_module_failure(self):
        prompts = []
        runner = tools.Runner("t", HOST, ask=lambda prompt: (prompts.append(prompt), "no")[1])
        self.assertIn("declined", runner.run("fingerprint"))
        write("modules/fingerprint.sh", "#!/bin/bash\nexit 7\n")
        runner.ask = lambda prompt: (prompts.append(prompt), "APPROVE")[1]
        self.assertIn("status 7", runner.run("fingerprint"))
        write("modules/fingerprint.sh", '#!/bin/bash\necho ok > "$HUNT_ROOT/retried"\n')
        self.assertIn("status 0", runner.run("fingerprint"))
        self.assertEqual(len(prompts), 3)
        self.assertTrue((tmp / "retried").is_file())
        self.assertTrue((tmp / "private/ai/locks/t.lock").is_file())

    def test_killed_agent_keeps_lock_until_live_module_exits(self):
        first = self.runner_process()
        try:
            self.assertTrue(wait_for(tmp / "module.started"), "module did not start")
            first.kill()
            first.wait(timeout=3)
            prompts = []
            result = tools.Runner("t", HOST, ask=lambda prompt: (prompts.append(prompt), "APPROVE")[1]).run("fingerprint")
            self.assertIn("already holds", result)
            self.assertEqual(prompts, [])
            self.assertTrue(wait_for(tmp / "module.done", timeout=6), "orphaned module did not finish")
            deadline = time.monotonic() + 5
            result = "Refused: another HUNT AI run still holds the workspace lock."
            while time.monotonic() < deadline:
                prompts.clear()
                result = tools.Runner("t", HOST, ask=lambda prompt: (prompts.append(prompt), "no")[1]).run("fingerprint")
                if "declined" in result:
                    break
                time.sleep(0.05)
            self.assertIn("declined", result)
            self.assertEqual(len(prompts), 1)
        finally:
            if first.poll() is None:
                first.kill()
                first.wait(timeout=3)
            first.stdout.close()
            first.stderr.close()

    def test_lock_file_symlink_is_rejected(self):
        lock_dir = tmp / "private/ai/locks"
        lock_dir.mkdir(parents=True)
        outside = tmp / "outside.lock"
        outside.write_text("")
        (lock_dir / "t.lock").symlink_to(outside)
        prompts = []
        result = tools.Runner("t", HOST, ask=lambda prompt: (prompts.append(prompt), "APPROVE")[1]).run("fingerprint")
        self.assertIn("Refused", result)
        self.assertEqual(prompts, [])
        self.assertEqual(outside.read_text(), "")

    def test_agent_loop_over_http(self):
        replies = [{"role": "assistant", "content": None, "tool_calls": [
            {"id": "1", "type": "function", "function": {"name": "run_fingerprint", "arguments": "{}"}}]},
            {"role": "assistant", "content": "Done."}]
        seen = []

        class Fake(BaseHTTPRequestHandler):
            def do_POST(self):
                seen.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                body = json.dumps({"choices": [{"message": replies.pop(0)}]}).encode()
                self.send_response(200)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        server = HTTPServer(("127.0.0.1", 0), Fake)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        llm.PROVIDERS["local"]["base_url"] = f"http://127.0.0.1:{server.server_port}/v1"
        bot = agent.Agent(llm.LLM("local", "m", ""), tools.Runner("t", HOST, ask=lambda _: "APPROVE"), "agent")
        self.assertEqual(bot.ask("check it"), "Done.")
        server.shutdown()
        server.server_close()
        self.assertTrue((tmp / "fingerprint.ran").exists())
        self.assertEqual(seen[1]["messages"][-1]["role"], "tool")
        self.assertNotIn("hunter2", json.dumps(seen))

    def cloud_server(self):
        seen = []

        class Fake(BaseHTTPRequestHandler):
            def do_POST(self):
                seen.append(self.rfile.read(int(self.headers["Content-Length"])).decode("utf-8"))
                body = json.dumps({"choices": [{"message": {"role": "assistant", "content": "ok"}}]}).encode()
                self.send_response(200)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        server = HTTPServer(("127.0.0.1", 0), Fake)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server, seen

    def test_cloud_decline_makes_no_request(self):
        server, seen = self.cloud_server()
        old_url = llm.PROVIDERS["groq"]["base_url"]
        llm.PROVIDERS["groq"]["base_url"] = f"http://127.0.0.1:{server.server_port}/v1"
        shown = []
        try:
            client = llm.LLM("groq", "m", "test-key", consent=lambda payload: (shown.append(payload), "no")[1])
            with self.assertRaisesRegex(llm.LLMError, "no request was made"):
                client.chat([{"role": "user", "content": "private question"}], [])
            self.assertEqual(len(shown), 1)
            self.assertEqual(seen, [])
            self.assertEqual(client.requests, 0)
        finally:
            server.shutdown()
            server.server_close()
            llm.PROVIDERS["groq"]["base_url"] = old_url

    def test_changed_evidence_requires_send_again(self):
        server, seen = self.cloud_server()
        old_url = llm.PROVIDERS["groq"]["base_url"]
        llm.PROVIDERS["groq"]["base_url"] = f"http://127.0.0.1:{server.server_port}/v1"
        answers = iter(["SEND", "no"])
        shown = []
        try:
            client = llm.LLM("groq", "m", "", consent=lambda payload: (shown.append(payload), next(answers))[1])
            self.assertEqual(client.chat([{"role": "user", "content": "finding F-1: old evidence"}], [])["content"], "ok")
            with self.assertRaisesRegex(llm.LLMError, "no request was made"):
                client.chat([{"role": "user", "content": "finding F-1: changed evidence"}], [])
            self.assertEqual(len(shown), 2)
            self.assertNotEqual(shown[0], shown[1])
            self.assertEqual(len(seen), 1)
        finally:
            server.shutdown()
            server.server_close()
            llm.PROVIDERS["groq"]["base_url"] = old_url

    def test_cloud_preview_is_exact_request_body(self):
        server, seen = self.cloud_server()
        old_url = llm.PROVIDERS["groq"]["base_url"]
        llm.PROVIDERS["groq"]["base_url"] = f"http://127.0.0.1:{server.server_port}/v1"
        shown = []
        try:
            client = llm.LLM("groq", "m", "", consent=lambda payload: (shown.append(payload), "SEND")[1])
            client.chat([{"role": "user", "content": "exact \u202e question"}], [])
            self.assertEqual(len(seen), 1)
            self.assertEqual(shown[0], seen[0])
            self.assertIn("\\u202e", shown[0])
        finally:
            server.shutdown()
            server.server_close()
            llm.PROVIDERS["groq"]["base_url"] = old_url

    def test_declined_agent_turn_is_not_queued(self):
        client = llm.LLM("groq", "m", "", consent=lambda _: "no")
        bot = agent.Agent(client, tools.Runner("t", HOST), "ask")
        with self.assertRaises(llm.LLMError):
            bot.ask("do not queue this question")
        self.assertEqual(bot.turns, [])

    def test_local_provider_requires_loopback_ip_url(self):
        old_url = llm.PROVIDERS["local"]["base_url"]
        try:
            llm.PROVIDERS["local"]["base_url"] = "http://localhost:11434/v1"
            with self.assertRaises(ValueError):
                llm.LLM("local", "m", "")
            llm.PROVIDERS["local"]["base_url"] = "http://192.0.2.10:11434/v1"
            with self.assertRaises(ValueError):
                llm.LLM("local", "m", "")
            llm.PROVIDERS["local"]["base_url"] = "http://127.0.0.1:11434/v1"
            self.assertTrue(llm.LLM("local", "m", "").is_local)
        finally:
            llm.PROVIDERS["local"]["base_url"] = old_url

    def test_second_question_includes_first_question_and_answer(self):
        class FakeLLM:
            is_local = True
            def __init__(self):
                self.calls = []
            def chat(self, messages, tools):
                self.calls.append(messages)
                return {"role": "assistant", "content": "First answer." if len(self.calls) == 1 else "Second answer."}

        client = FakeLLM()
        bot = agent.Agent(client, tools.Runner("t", HOST), "ask")
        self.assertEqual(bot.ask("First question?"), "First answer.")
        self.assertEqual(bot.ask("Second question?"), "Second answer.")
        second = json.dumps(client.calls[1])
        self.assertIn("First question?", second)
        self.assertIn("First answer.", second)
        self.assertIn("Second question?", second)

    def test_stop_after_send_prevents_cloud_request(self):
        server, seen = self.cloud_server()
        old_url = llm.PROVIDERS["groq"]["base_url"]
        llm.PROVIDERS["groq"]["base_url"] = f"http://127.0.0.1:{server.server_port}/v1"
        try:
            def approve_then_stop(_payload):
                write("STOP", "")
                return "SEND"
            client = llm.LLM("groq", "m", "", consent=approve_then_stop)
            with self.assertRaisesRegex(llm.LLMError, "STOP switch"):
                client.chat([{"role": "user", "content": "stop test"}], [])
            self.assertEqual(seen, [])
            self.assertEqual(client.requests, 0)
        finally:
            (tmp / "STOP").unlink(missing_ok=True)
            server.shutdown()
            server.server_close()
            llm.PROVIDERS["groq"]["base_url"] = old_url

    def test_local_provider_ignores_http_proxy(self):
        server, seen = self.cloud_server()
        proxy, proxy_seen = self.cloud_server()
        old_url = llm.PROVIDERS["local"]["base_url"]
        old_proxy = os.environ.get("http_proxy")
        old_upper = os.environ.get("HTTP_PROXY")
        llm.PROVIDERS["local"]["base_url"] = f"http://127.0.0.1:{server.server_port}/v1"
        os.environ["http_proxy"] = f"http://127.0.0.1:{proxy.server_port}"
        os.environ.pop("HTTP_PROXY", None)
        try:
            client = llm.LLM("local", "m", "")
            self.assertEqual(client.chat([{"role": "user", "content": "local only"}], [])["content"], "ok")
            self.assertEqual(len(seen), 1)
            self.assertEqual(proxy_seen, [])
        finally:
            if old_proxy is None:
                os.environ.pop("http_proxy", None)
            else:
                os.environ["http_proxy"] = old_proxy
            if old_upper is not None:
                os.environ["HTTP_PROXY"] = old_upper
            server.shutdown()
            server.server_close()
            proxy.shutdown()
            proxy.server_close()
            llm.PROVIDERS["local"]["base_url"] = old_url


    def test_cloud_budget_and_key_follow_send_and_stop(self):
        server, seen = self.cloud_server()
        old_url = llm.PROVIDERS["groq"]["base_url"]
        llm.PROVIDERS["groq"]["base_url"] = f"http://127.0.0.1:{server.server_port}/v1"
        events = []
        try:
            client = llm.LLM(
                "groq", "m", "", consent=lambda _: events.append("send") or "SEND",
                credential_loader=lambda: events.append("key") or "FAKE_TEST_KEY_ONLY",
                budget_reserver=lambda: events.append("budget"),
            )
            self.assertEqual(client.chat([{"role": "user", "content": "test"}], [])["content"], "ok")
            self.assertEqual(events, ["key", "send", "budget"])
            self.assertEqual(len(seen), 1)
        finally:
            server.shutdown()
            server.server_close()
            llm.PROVIDERS["groq"]["base_url"] = old_url

    def test_failed_cloud_request_consumes_persistent_reservation(self):
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from persistent_budget import reserve_persistent_request
        from request_budget import RequestBudgetPolicy
        events = []
        class Failure(BaseHTTPRequestHandler):
            def do_POST(self):
                events.append("network")
                self.send_response(500)
                self.end_headers()
            def log_message(self, *args):
                pass
        server = HTTPServer(("127.0.0.1", 0), Failure)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        old_url = llm.PROVIDERS["groq"]["base_url"]
        llm.PROVIDERS["groq"]["base_url"] = f"http://127.0.0.1:{server.server_port}/v1"
        db = tmp / "private/ai/failure-budget.sqlite3"
        db.parent.mkdir(parents=True, mode=0o700)
        db.parent.chmod(0o700)
        policy = RequestBudgetPolicy(max_requests=1, max_output_tokens=1500,
                                     timeout_seconds=10, max_retries=0)
        def reserve():
            reserve_persistent_request(db, "cloud-global", "2026-12", policy, 1500)
        client = llm.LLM("groq", "m", "FAKE_TEST_KEY_ONLY",
                         consent=lambda _: "SEND", budget_reserver=reserve)
        try:
            with self.assertRaises(llm.LLMError):
                client.chat([{"role": "user", "content": "first"}], [])
            self.assertTrue(db.is_file())
            with self.assertRaisesRegex(llm.LLMError, "budget"):
                client.chat([{"role": "user", "content": "second"}], [])
            self.assertEqual(events, ["network"])
            self.assertEqual(client.requests, 1)
        finally:
            server.shutdown()
            server.server_close()
            llm.PROVIDERS["groq"]["base_url"] = old_url

    def test_local_request_skips_cloud_key_and_budget(self):
        server, seen = self.cloud_server()
        old_url = llm.PROVIDERS["local"]["base_url"]
        llm.PROVIDERS["local"]["base_url"] = f"http://127.0.0.1:{server.server_port}/v1"
        calls = []
        try:
            client = llm.LLM("local", "m", "", credential_loader=lambda: calls.append("key"),
                             budget_reserver=lambda: calls.append("budget"))
            self.assertEqual(client.chat([{"role": "user", "content": "local"}], [])["content"], "ok")
            self.assertEqual(calls, [])
            self.assertEqual(len(seen), 1)
        finally:
            server.shutdown()
            server.server_close()
            llm.PROVIDERS["local"]["base_url"] = old_url

    def test_damaged_vault_does_not_fall_back_to_environment_or_prompt(self):
        from unittest.mock import patch
        from provider_vault import ProviderVaultError
        prompts = []
        with patch.object(llm, "vault_status", return_value={"configured": True}), \
             patch.object(llm, "get_provider_credential",
                          side_effect=ProviderVaultError("simulated damaged vault")):
            with self.assertRaisesRegex(llm.LLMError, "no fallback"):
                llm.load_cloud_credential("groq", "GROQ_API_KEY",
                                          prompt_fn=lambda prompt: prompts.append(prompt) or "FAKE",
                                          environ={"GROQ_API_KEY": "FAKE_ENV"})
        self.assertEqual(prompts, [])

    def test_key_management_commands_use_hidden_input_and_vault_functions(self):
        from unittest.mock import patch
        import provider_keys
        with patch.object(provider_keys.getpass, "getpass", return_value="FAKE_API_KEY") as hidden, \
             patch.object(provider_keys, "set_provider_credential") as save:
            self.assertEqual(provider_keys.main(["set", "groq"]), 0)
            hidden.assert_called_once()
            save.assert_called_once()
            self.assertEqual(save.call_args.args[1:], ("groq", "FAKE_API_KEY"))
        with patch.object(provider_keys, "remove_provider_credential") as remove:
            self.assertEqual(provider_keys.main(["remove", "groq"]), 0)
            remove.assert_called_once()
        with patch.object(provider_keys, "vault_status", return_value={"configured": True}), \
             patch.object(provider_keys, "verify_vault_unlock", return_value=["groq", "gemini"]):
            self.assertEqual(provider_keys.main(["status", "groq"]), 0)
        with patch.object(provider_keys, "vault_status", return_value={"configured": True}), \
             patch.object(provider_keys, "verify_vault_unlock", return_value=["gemini"]):
            self.assertEqual(provider_keys.main(["status", "groq"]), 1)

    def test_cloud_monthly_limit_defaults_and_validates_bounds(self):
        self.assertEqual(llm.cloud_monthly_limit({}), 100)
        self.assertEqual(llm.cloud_monthly_limit({"HUNT_CLOUD_MONTHLY_LIMIT": "1"}), 1)
        self.assertEqual(llm.cloud_monthly_limit({"HUNT_CLOUD_MONTHLY_LIMIT": "1000"}), 1000)
        for value in ("0", "1001", "-1", "1.5", " 5", "abc", ""):
            with self.subTest(value=value), self.assertRaises(llm.LLMError):
                llm.cloud_monthly_limit({"HUNT_CLOUD_MONTHLY_LIMIT": value})

    def test_cloud_budget_enforces_limit_and_reports_remaining(self):
        first = llm.reserve_cloud_budget(1)
        self.assertEqual(first["requests_remaining"], 0)
        with self.assertRaisesRegex(llm.LLMError, "0 requests remaining"):
            llm.reserve_cloud_budget(1)

    def test_cloud_credential_unlocks_before_send_and_is_cached(self):
        server, seen = self.cloud_server()
        old_url = llm.PROVIDERS["groq"]["base_url"]
        llm.PROVIDERS["groq"]["base_url"] = f"http://127.0.0.1:{server.server_port}/v1"
        events = []
        try:
            client = llm.LLM(
                "groq", "m", "", consent=lambda _: events.append("send") or "SEND",
                credential_loader=lambda: events.append("unlock") or "FAKE_SESSION_KEY",
                budget_reserver=lambda: events.append("budget") or {"requests_remaining": 99},
            )
            self.assertEqual(events, ["unlock"])
            self.assertEqual(client.chat([{"role": "user", "content": "one"}], [])["content"], "ok")
            self.assertEqual(client.chat([{"role": "user", "content": "two"}], [])["content"], "ok")
            self.assertEqual(events, ["unlock", "send", "budget", "send", "budget"])
            self.assertEqual(client.key, "FAKE_SESSION_KEY")
            self.assertEqual(client.requests_remaining, 99)
            self.assertEqual(len(seen), 2)
        finally:
            server.shutdown()
            server.server_close()
            llm.PROVIDERS["groq"]["base_url"] = old_url

    def test_failed_unlock_happens_before_send_and_budget(self):
        events = []
        def fail_unlock():
            events.append("unlock")
            raise llm.LLMError("vault unlock failed")
        with self.assertRaisesRegex(llm.LLMError, "unlock failed"):
            llm.LLM("groq", "m", "", consent=lambda _: events.append("send") or "SEND",
                    credential_loader=fail_unlock,
                    budget_reserver=lambda: events.append("budget"))
        self.assertEqual(events, ["unlock"])

    def test_cloud_credential_environment_then_prompt_fallback(self):
        from unittest.mock import patch
        with patch.object(llm, "vault_status", return_value={"configured": False}):
            self.assertEqual(llm.load_cloud_credential(
                "groq", "GROQ_API_KEY", environ={"GROQ_API_KEY": "FAKE_ENV_KEY"}),
                "FAKE_ENV_KEY")
            prompts = []
            self.assertEqual(llm.load_cloud_credential(
                "groq", "GROQ_API_KEY",
                prompt_fn=lambda prompt: prompts.append(prompt) or "FAKE_PROMPT_KEY",
                environ={}), "FAKE_PROMPT_KEY")
            self.assertEqual(len(prompts), 1)

    def test_ask_mode_cannot_run(self):
        bot = agent.Agent(None, tools.Runner("t", HOST), "ask")
        self.assertIn("Refused", bot.call_tool("run_fingerprint", "{}"))
        self.assertNotIn("run_", json.dumps(agent.tool_specs("ask")))


    def test_provider_selection_is_shown_before_each_request(self):
        from contextlib import redirect_stdout
        import io
        server, seen = self.cloud_server()
        old_url = llm.PROVIDERS["local"]["base_url"]
        llm.PROVIDERS["local"]["base_url"] = f"http://127.0.0.1:{server.server_port}/v1"
        output = io.StringIO()
        try:
            client = llm.LLM("local", "test-model", "")
            with redirect_stdout(output):
                client.chat([{"role": "user", "content": "one"}], [])
                client.chat([{"role": "user", "content": "two"}], [])
            self.assertEqual(output.getvalue().count("Selected provider for this request: local (test-model)."), 2)
            self.assertEqual(len(seen), 2)
        finally:
            server.shutdown()
            server.server_close()
            llm.PROVIDERS["local"]["base_url"] = old_url

    def test_llm_exposes_output_token_limit_signal(self):
        class LimitedHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.dumps({"choices": [{
                    "message": {"role": "assistant", "content": "partial"},
                    "finish_reason": "length",
                }]}).encode()
                self.send_response(200)
                self.end_headers()
                self.wfile.write(body)
            def log_message(self, *args):
                pass
        server = HTTPServer(("127.0.0.1", 0), LimitedHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        old_url = llm.PROVIDERS["local"]["base_url"]
        llm.PROVIDERS["local"]["base_url"] = f"http://127.0.0.1:{server.server_port}/v1"
        try:
            reply = llm.LLM("local", "m", "").chat([{"role": "user", "content": "test"}], [])
            self.assertTrue(reply["_hunt_truncated"])
        finally:
            server.shutdown()
            server.server_close()
            llm.PROVIDERS["local"]["base_url"] = old_url


if __name__ == "__main__":
    unittest.main()
