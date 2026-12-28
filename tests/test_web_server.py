#!/usr/bin/env python3
"""Offline security and lifecycle tests for the stage-1 web server."""
from __future__ import annotations
import http.client, secrets, signal, socket, subprocess, sys, threading, time, unittest
from pathlib import Path
from unittest import mock
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import web_server  # noqa: E402

class RunningServer:
    def __init__(self, token=None):
        self.token = token or web_server.generate_launch_token()
        self.server = web_server.HuntWebHTTPServer(0, self.token)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval":0.02})
        self.thread.start()
    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        if self.thread.is_alive(): raise AssertionError("server thread did not stop")
    def request(self, path="/", host=None, headers=None, method="GET"):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=2)
        values = {"Host":host if host is not None else f"127.0.0.1:{self.port}"}
        values.update(headers or {})
        conn.request(method, path, headers=values)
        response = conn.getresponse()
        result = (response.status, dict(response.getheaders()), response.read())
        conn.close()
        return result

class WebServerTests(unittest.TestCase):
    def setUp(self): self.running = RunningServer()
    def tearDown(self): self.running.close()
    def test_launch_token_uses_csprng_with_256_bits_requested(self):
        original, calls = secrets.token_urlsafe, []
        def observed(nbytes=32):
            calls.append(nbytes)
            return original(nbytes)
        with mock.patch.object(web_server.secrets, "token_urlsafe", side_effect=observed):
            token = web_server.generate_launch_token()
        self.assertEqual(calls, [32])
        self.assertGreaterEqual(len(token), 40)
        self.assertNotEqual(token, "")
    def test_missing_session_cookie_is_401(self):
        self.assertEqual(self.running.request("/")[0], 401)
    def test_correct_token_exchanges_for_cookie_and_cookie_serves_page(self):
        status, headers, body = self.running.request("/?token="+quote(self.running.token, safe=""))
        self.assertEqual(status, 303)
        self.assertEqual(headers.get("Location"), "/")
        cookie = headers.get("Set-Cookie", "")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        self.assertIn("Max-Age=10800", cookie)
        self.assertNotIn("Secure", cookie)
        self.assertNotIn(self.running.token.encode(), body)
        pair = cookie.split(";",1)[0]
        status, page_headers, page = self.running.request("/", headers={"Cookie":pair})
        self.assertEqual(status, 200)
        self.assertIn(b"HUNT V2 web server is running", page)
        self.assertNotIn(self.running.token.encode(), page)
        self.assertEqual(page_headers.get("Cache-Control"), "no-store")
        self.assertEqual(self.running.request("/?token="+quote(self.running.token, safe=""))[0], 401)
    def test_wrong_and_missing_host_are_rejected(self):
        self.assertEqual(self.running.request("/", host=f"evil.example:{self.running.port}")[0], 400)
        self.assertEqual(self.running.request("/", host="")[0], 400)
    def test_localhost_host_alias_is_accepted(self):
        self.assertEqual(self.running.request("/?token="+quote(self.running.token, safe=""),
            host=f"localhost:{self.running.port}")[0], 303)
    def test_mismatched_origin_or_referer_is_rejected_for_token_exchange(self):
        path = "/?token="+quote(self.running.token, safe="")
        self.assertEqual(self.running.request(path, headers={"Origin":"http://evil.example"})[0], 403)
        self.assertEqual(self.running.request(path, headers={"Referer":"http://evil.example/attacker"})[0], 403)
    def test_every_non_exchange_path_requires_auth_and_only_fixed_root_is_served(self):
        self.assertEqual(self.running.request("/etc/passwd")[0], 401)
        self.assertEqual(self.running.request("/../README.md")[0], 401)
        status, headers, _ = self.running.request("/?token="+quote(self.running.token, safe=""))
        self.assertEqual(status, 303)
        pair = headers["Set-Cookie"].split(";",1)[0]
        self.assertEqual(self.running.request("/etc/passwd", headers={"Cookie":pair})[0], 404)
    def test_unsupported_methods_require_auth_and_have_no_route(self):
        self.assertEqual(self.running.request("/", method="POST")[0], 401)
        _, headers, _ = self.running.request("/?token="+quote(self.running.token, safe=""))
        pair = headers["Set-Cookie"].split(";",1)[0]
        self.assertEqual(self.running.request("/", method="POST", headers={"Cookie":pair})[0], 404)

class LauncherAndSignalTests(unittest.TestCase):
    def test_web_sh_rejects_missing_and_wrong_arguments(self):
        for args in ([], ["--allow-remote","8080"], ["8080"], ["--web"], ["--web","0"], ["--web","abc"]):
            result = subprocess.run(["bash",str(ROOT/"web.sh"),*args],capture_output=True,text=True,timeout=3)
            self.assertNotEqual(result.returncode,0,args)
            self.assertIn("Usage:",result.stderr,args)
            self.assertNotIn("one-time URL",result.stdout,args)
    def _free_port(self):
        sock=socket.socket()
        sock.bind(("127.0.0.1",0))
        port=sock.getsockname()[1]
        sock.close()
        return port
    def _assert_signal_shutdown_releases_port(self, sig):
        port=self._free_port()
        proc=subprocess.Popen([sys.executable,str(ROOT/"web_server.py"),"--web",str(port)],
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            lines=[]
            deadline=time.monotonic()+5
            while time.monotonic()<deadline and len(lines)<4:
                line=proc.stdout.readline()
                if line:
                    lines.append(line)
                elif proc.poll() is not None: break
            self.assertTrue(any("Listening on http://127.0.0.1:" in line for line in lines),lines)
            proc.send_signal(sig)
            proc.wait(timeout=5)
            self.assertEqual(proc.returncode,0,proc.stderr.read())
            self.assertIn("HUNT Web UI stopped",proc.stdout.read())
            probe=socket.socket()
            try:
                probe.bind(("127.0.0.1",port))
                probe.listen(1)
            finally: probe.close()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=3)
            if proc.stdout: proc.stdout.close()
            if proc.stderr: proc.stderr.close()
    def test_sigint_shutdown_releases_port(self):
        self._assert_signal_shutdown_releases_port(signal.SIGINT)
    def test_sigterm_shutdown_releases_port(self):
        self._assert_signal_shutdown_releases_port(signal.SIGTERM)

if __name__ == "__main__":
    unittest.main(verbosity=2)
