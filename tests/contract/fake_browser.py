"""A headless "browser" for mcp-remote: `fake_browser.py <authorize URL>`.

mcp-remote opens the authorization URL with the `open` npm package, whose bundled xdg-open falls back to $BROWSER when no
desktop is detected. The contract test points $BROWSER at this script. The recorder auto-approves, so "logging in" is one
GET whose 302 is read, then a GET of the redirect target (mcp-remote's localhost callback), as a browser would follow it.

Appends one JSON line to $FAKE_BROWSER_LOG with what it saw (parameter names, resource, scope, redirect and callback
target, statuses). Never writes code, state or token values. Stdlib only.
"""
import json
import os
import sys
import urllib.error
import urllib.request
from urllib.parse import parse_qs, urlsplit


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def target(url):
    u = urlsplit(url)
    return f"{u.scheme}://{u.netloc}{u.path}"


def main(url):
    q = parse_qs(urlsplit(url).query)
    seen = {"authorize_target": target(url), "authorize_params": sorted(q),
            "resource": q.get("resource", [None])[0], "scope": q.get("scope", [None])[0],
            "redirect_uri": q.get("redirect_uri", [None])[0], "code_challenge_method": q.get("code_challenge_method", [None])[0]}
    opener = urllib.request.build_opener(NoRedirect)
    try:
        opener.open(url, timeout=20)
        seen["authorize_status"] = 200
    except urllib.error.HTTPError as e:
        seen["authorize_status"] = e.code
        location = e.headers.get("location")
        if location:
            seen["callback_target"] = target(location)
            seen["callback_params"] = sorted(parse_qs(urlsplit(location).query))
            try:
                with urllib.request.urlopen(location, timeout=20) as r:
                    seen["callback_status"] = r.status
            except urllib.error.HTTPError as e2:
                seen["callback_status"] = e2.code
    log = os.environ.get("FAKE_BROWSER_LOG")
    if log:
        with open(log, "a") as f:
            f.write(json.dumps(seen) + "\n")
    return 0 if seen.get("callback_status") == 200 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
