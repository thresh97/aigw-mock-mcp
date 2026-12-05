"""sleep: a long tool call that sends nothing until it returns. For idle timeouts on every hop between client and server."""
import time

from . import ToolError

MAX_SECONDS = 3600

TOOL = {
    "name": "sleep",
    "description": f"Wait the given number of seconds (at most {MAX_SECONDS}) without sending anything, then return.",
    "inputSchema": {"type": "object", "properties": {"seconds": {"type": "number", "minimum": 0}}, "required": ["seconds"]},
}


def run(args, ctx):
    try:
        seconds = float(args.get("seconds", 0))
    except (TypeError, ValueError):
        seconds = -1
    if not 0 <= seconds <= MAX_SECONDS:
        raise ToolError(f"seconds must be a number from 0 to {MAX_SECONDS}")
    t0 = time.monotonic()
    time.sleep(seconds)
    return [{"type": "text", "text": f"slept {time.monotonic() - t0:.3f}s"}]
