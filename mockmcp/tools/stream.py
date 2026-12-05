"""stream: a long tool call that reports progress every `interval` seconds, `count` times, then returns.

Progress goes out as SSE events when the client accepts text/event-stream: notifications/progress if the call carried a
progressToken, otherwise notifications/message (log level info). With a JSON-only client it just takes the time.
"""
import time

from . import ToolError

MAX_COUNT, MAX_SECONDS = 10000, 3600

TOOL = {
    "name": "stream",
    "description": "Send `count` progress updates, one every `interval` seconds, then return.",
    "inputSchema": {"type": "object", "properties": {
        "count": {"type": "integer", "minimum": 1, "maximum": MAX_COUNT},
        "interval": {"type": "number", "minimum": 0}}, "required": ["count", "interval"]},
}


def run(args, ctx):
    try:
        count, interval = int(args.get("count", 0)), float(args.get("interval", 0))
    except (TypeError, ValueError):
        count, interval = 0, -1
    if not 1 <= count <= MAX_COUNT or interval < 0 or count * interval > MAX_SECONDS:
        raise ToolError(f"count 1-{MAX_COUNT}, interval >= 0, count * interval at most {MAX_SECONDS}s")
    for i in range(1, count + 1):
        time.sleep(interval)
        ctx.progress(i, count, f"step {i} of {count}")
    return [{"type": "text", "text": f"streamed {count} updates"}]
