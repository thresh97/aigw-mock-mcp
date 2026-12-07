"""search_parts: case-insensitive search over a small canned list of invented parts (read-only, no external calls)."""
import json

from . import ToolError
from .parts_data import NOTICE, PARTS

MAX_RESULTS = 20

TOOL = {
    "name": "search_parts",
    "description": "Search invented demo parts by part number, manufacturer, category or description. Canned data only.",
    "inputSchema": {"type": "object", "properties": {"query": {"type": "string", "minLength": 1}}, "required": ["query"]},
    "annotations": {"readOnlyHint": True, "openWorldHint": False},
}


def run(args, ctx):
    query = args.get("query")
    if not isinstance(query, str) or not query.strip():
        raise ToolError("query must be a non-empty string")
    words = query.lower().split()
    hits = [p for p in PARTS
            if all(w in " ".join((p["part_number"], p["manufacturer"], p["category"], p["description"])).lower() for w in words)]
    out = {"query": query, "count": len(hits), "notice": NOTICE,
           "results": [{k: p[k] for k in ("part_number", "manufacturer", "category", "description", "lifecycle")}
                       for p in hits[:MAX_RESULTS]]}
    return [{"type": "text", "text": json.dumps(out, indent=1)}]
