"""Contract test: the official MCP Python SDK client drives a locally started mock in recorder mode through the MCP
authorization flow (401 -> PRM -> AS metadata -> DCR -> authorize -> token -> initialize -> tools/list -> tools/call).

The SDK is not a dependency of the mock: it lives in a venv outside the repo. Set MCP_CONTRACT_PYTHON to its interpreter
(default ~/.venvs/mcp-contract/bin/python; create it with `python3 -m venv ~/.venvs/mcp-contract &&
~/.venvs/mcp-contract/bin/pip install mcp`). Skipped when that interpreter or `import mcp` is missing.
"""
import json
import os
import socket
import subprocess
import sys
import time
import unittest
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SDK_PYTHON = os.environ.get("MCP_CONTRACT_PYTHON", os.path.expanduser("~/.venvs/mcp-contract/bin/python"))
DRIVER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sdk_client.py")


def sdk_version():
    if not os.path.exists(SDK_PYTHON):
        return None
    r = subprocess.run([SDK_PYTHON, "-I", "-c", "import importlib.metadata as m, mcp; print(m.version('mcp'))"],
                       capture_output=True, text=True, timeout=60)
    return r.stdout.strip() if r.returncode == 0 else None


SDK = sdk_version()


@unittest.skipUnless(SDK, f"MCP Python SDK not available at {SDK_PYTHON} (set MCP_CONTRACT_PYTHON)")
class SDKContract(unittest.TestCase):
    def setUp(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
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

    def tearDown(self):
        self.proc.terminate()
        self.log = self.proc.communicate(timeout=10)[0]

    def test_full_flow_with_the_official_sdk(self):
        r = subprocess.run([SDK_PYTHON, "-I", DRIVER, self.url], capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr[-3000:])
        out = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertEqual(out["tools"], ["get_part", "search_parts", "whoami"])
        self.assertEqual((out["token_type"].lower(), out["has_refresh_token"]), ("bearer", True))
        self.assertTrue(out["client_id"].startswith("rec-"))
        self.assertEqual((out["authorize_resource"], out["authorize_scope"]), (self.url, "parts.read"))
        self.assertIn("code_challenge", out["authorize_params"])
        who = out["whoami"]
        self.assertFalse(out["whoami_is_error"])
        self.assertEqual((who["verified"], who["claims"]["username"], who["claims"]["client_id"], who["claims"]["aud"]),
                         (True, "recorder-user", out["client_id"], self.url))
        self.assertEqual(out["search_count"], 2)
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/rec/mcp/_recorder/events") as resp:
            events = json.load(resp)
        flow = []
        for e in events:
            step = e["endpoint"] if e["endpoint"] != "mcp" else f"mcp:{e['token']}"
            if not flow or flow[-1] != step:
                flow.append(step)
        self.assertEqual(flow[:7], ["mcp:absent", "prm", "as-metadata", "register", "authorize", "token", "mcp:valid"])
        auth = next(e for e in events if e["endpoint"] == "authorize")
        self.assertEqual((auth["pkce"], auth["resource"], auth["params"]["scope"]), ("S256", "equals instance", ["parts.read"]))
        tok = next(e for e in events if e["endpoint"] == "token" and "client_auth" in e)
        self.assertEqual((tok["client_auth"], tok["resource"], tok["params"]["grant_type"]), ("none", "present", "authorization_code"))


if __name__ == "__main__":
    unittest.main()
