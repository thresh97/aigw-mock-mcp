"""Contract test: the `mcp-remote` npm client (stdio <-> Streamable HTTP proxy, pinned to mcp-remote@0.18.0) drives a
locally started mock in recorder mode through the MCP authorization flow (401 -> PRM -> AS metadata -> DCR -> authorize ->
token -> initialize -> tools/list -> tools/call whoami), and the same without DCR, with a pre-registered public client
(`--static-oauth-client-info`, the "B0" control).

mcp-remote opens the authorization URL with the `open` package; with no desktop detected its bundled xdg-open runs
$BROWSER. The test points $BROWSER at fake_browser.py, which GETs the URL (the recorder auto-approves) and follows the 302
to mcp-remote's localhost callback. JSON-RPC goes over mcp-remote's stdin/stdout. Its token cache (MCP_REMOTE_CONFIG_DIR)
lives in a temporary directory removed after each test.

Needs Linux, node and npx (the package is fetched by `npx -y` on first use and then cached by npm). Skipped when npx or
the package is unavailable. Override the version with MCP_REMOTE_VERSION.
"""
import json
import os
import queue
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BROWSER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fake_browser.py")
VERSION = os.environ.get("MCP_REMOTE_VERSION", "0.18.0")
PACKAGE = f"mcp-remote@{VERSION}"
DESKTOP_VARS = ("DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS", "XDG_CURRENT_DESKTOP", "DESKTOP_SESSION",
                "KDE_FULL_SESSION", "GNOME_DESKTOP_SESSION_ID", "MATE_DESKTOP_SESSION_ID", "LXQT_SESSION_CONFIG", "BROWSER")


def mcp_remote_available():
    if not sys.platform.startswith("linux") or not shutil.which("npx"):
        return False
    try:
        r = subprocess.run(["npx", "-y", PACKAGE, "--help"], capture_output=True, text=True, timeout=180,
                           cwd=tempfile.gettempdir())
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0 and "Usage: mcp-remote" in r.stdout + r.stderr


AVAILABLE = mcp_remote_available()


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@unittest.skipUnless(AVAILABLE, f"npx or {PACKAGE} not available (Linux, node and npx needed)")
class MCPRemoteContract(unittest.TestCase):
    def setUp(self):
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}/rec/mcp"
        spec = [{"name": "rec", "path": "/rec/mcp", "tools": ["whoami", "search_parts", "get_part"], "recorder": True,
                 "oauth": {"resource": self.url, "scopes_supported": ["parts.read"], "required_scopes": ["parts.read"],
                           "audience": "require-resource"}}]
        env = dict(os.environ, PORT=str(self.port), MCP_SERVERS=json.dumps(spec))
        self.proc = subprocess.Popen([sys.executable, "-m", "mockmcp.server"], cwd=ROOT, env=env,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        for _ in range(100):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{self.port}/healthz", timeout=1).close()
                break
            except OSError:
                time.sleep(0.1)
        self.tmp = tempfile.TemporaryDirectory(prefix="mcp-remote-contract-")
        self.remote = None

    def tearDown(self):
        if self.remote:
            if self.remote.poll() is None:
                self.remote.kill()
                self.remote.wait(10)
            for pipe in (self.remote.stdin, self.remote.stdout):
                try:
                    pipe.close()
                except OSError:
                    pass
        self.proc.terminate()
        self.log = self.proc.communicate(timeout=10)[0]
        self.tmp.cleanup()

    def run_mcp_remote(self, *extra):
        """Start mcp-remote with a fresh token cache and the headless browser; initialize, tools/list, tools/call whoami
        and search_parts over stdio. Returns ({method: result}, browser log entries, recorder events)."""
        tmp = self.tmp.name
        wrapper = os.path.join(tmp, "browser")  # $BROWSER is word-split by xdg-open: a path-safe wrapper
        with open(wrapper, "w") as f:
            f.write(f"#!/bin/sh\nexec '{sys.executable}' -I '{BROWSER}' \"$@\"\n")
        os.chmod(wrapper, 0o700)
        env = {k: v for k, v in os.environ.items() if k not in DESKTOP_VARS}
        env.update(BROWSER=wrapper, XDG_CURRENT_DESKTOP="X-Generic", MCP_REMOTE_CONFIG_DIR=os.path.join(tmp, "auth"),
                   FAKE_BROWSER_LOG=os.path.join(tmp, "browser.log"))
        self.stderr_path = os.path.join(tmp, "mcp-remote.stderr")
        with open(self.stderr_path, "w") as err:
            self.remote = subprocess.Popen(["npx", "-y", PACKAGE, self.url, str(self.callback_port), *extra], cwd=tmp,
                                           env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err, text=True)
        lines = queue.Queue()
        threading.Thread(target=lambda: [lines.put(l) for l in self.remote.stdout] + [lines.put(None)], daemon=True).start()

        def call(msg_id, method, params):
            self.remote.stdin.write(json.dumps({"jsonrpc": "2.0", "id": msg_id, "method": method, "params": params}) + "\n")
            self.remote.stdin.flush()
            deadline = time.time() + 90
            while True:
                try:
                    line = lines.get(timeout=max(0.1, deadline - time.time()))
                except queue.Empty:
                    self.fail(f"no reply to {method}: {self.stderr()}")
                if line is None:
                    self.fail(f"mcp-remote exited before replying to {method}: {self.stderr()}")
                msg = json.loads(line)
                if msg.get("id") == msg_id:
                    self.assertNotIn("error", msg, method)
                    return msg["result"]

        out = {"initialize": call(1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                                    "clientInfo": {"name": "mock-contract", "version": "1"}})}
        self.remote.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        out["tools/list"] = call(2, "tools/list", {})
        out["whoami"] = call(3, "tools/call", {"name": "whoami", "arguments": {}})
        out["search_parts"] = call(4, "tools/call", {"name": "search_parts", "arguments": {"query": "ldo"}})
        self.remote.stdin.close()
        self.remote.wait(15)
        with open(env["FAKE_BROWSER_LOG"]) as f:
            browser = [json.loads(l) for l in f]
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/rec/mcp/_recorder/events") as resp:
            events = json.load(resp)
        return out, browser, events

    def stderr(self):
        with open(self.stderr_path) as f:
            return f.read()[-3000:]

    def check_common(self, out, browser, events):
        """Assertions shared by the DCR and static-client runs. Returns the whoami claims."""
        self.assertEqual(sorted(t["name"] for t in out["tools/list"]["tools"]), ["get_part", "search_parts", "whoami"])
        self.assertEqual(out["initialize"]["serverInfo"]["name"], "rec")
        self.assertFalse(out["whoami"].get("isError"))
        who = json.loads(out["whoami"]["content"][0]["text"])
        self.assertEqual((who["verified"], who["claims"]["username"], who["claims"]["aud"], who["claims"]["scope"]),
                         (True, "recorder-user", self.url, "parts.read"))
        self.assertEqual(json.loads(out["search_parts"]["content"][0]["text"])["count"], 2)
        callback = f"http://localhost:{self.callback_port}/oauth/callback"
        self.assertEqual(len(browser), 1, browser)
        b = browser[0]
        self.assertEqual((b["authorize_status"], b["callback_target"], b["callback_status"]), (302, callback, 200))
        self.assertEqual((b["resource"], b["scope"], b["redirect_uri"], b["code_challenge_method"]),
                         (self.url, "parts.read", callback, "S256"))
        self.assertEqual(b["callback_params"], ["code", "iss", "state"])
        auth = next(e for e in events if e["endpoint"] == "authorize")
        self.assertEqual((auth["pkce"], auth["resource"], auth["params"]["scope"], auth["params"]["redirect_uri"]),
                         ("S256", "equals instance", ["parts.read"], callback))
        tok = next(e for e in events if e["endpoint"] == "token" and "client_auth" in e)
        self.assertEqual((tok["client_auth"], tok["resource"], tok["params"]["grant_type"]), ("none", "present", "authorization_code"))
        self.assertTrue(any(e["endpoint"] == "token" and e.get("result") == "issued" for e in events))
        self.assertFalse([e for e in events if e.get("result", "").startswith("error") or e.get("token") == "rejected"])
        return who["claims"], auth, tok

    @staticmethod
    def flow(events):
        steps = []
        for e in events:
            step = e["endpoint"] if e["endpoint"] != "mcp" else f"mcp:{e['token']}"
            if not steps or steps[-1] != step:
                steps.append(step)
        return steps

    def test_full_flow_with_dynamic_registration(self):
        self.callback_port = free_port()
        out, browser, events = self.run_mcp_remote()
        claims, auth, tok = self.check_common(out, browser, events)
        # mcp-remote discovers PRM and AS metadata once before its first MCP request, then again after the 401.
        flow = self.flow(events)
        self.assertEqual(flow[flow.index("mcp:absent"):][:7],
                         ["mcp:absent", "prm", "as-metadata", "register", "authorize", "token", "mcp:valid"])
        reg = next(e for e in events if e["endpoint"] == "register")
        self.assertEqual((reg["params"]["token_endpoint_auth_method"], reg["params"]["redirect_uris"]),
                         ("none", [f"http://localhost:{self.callback_port}/oauth/callback"]))
        self.assertEqual((auth["client"], tok["client"]), ("registered", "registered"))
        self.assertTrue(claims["client_id"].startswith("rec-"))

    def test_static_client_without_registration(self):
        """B0: a pre-registered public client and a fixed callback port, as the customer runs mcp-remote."""
        self.callback_port = free_port()
        out, browser, events = self.run_mcp_remote(
            "--static-oauth-client-info", json.dumps({"client_id": "preregistered-public-client"}))
        claims, auth, tok = self.check_common(out, browser, events)
        self.assertNotIn("register", [e["endpoint"] for e in events])
        flow = self.flow(events)
        self.assertEqual(flow[flow.index("mcp:absent"):][:6], ["mcp:absent", "prm", "as-metadata", "authorize", "token", "mcp:valid"])
        self.assertEqual((auth["client"], tok["client"]), ("unknown", "unknown"))
        self.assertEqual(claims["client_id"], "preregistered-public-client")


if __name__ == "__main__":
    unittest.main()
