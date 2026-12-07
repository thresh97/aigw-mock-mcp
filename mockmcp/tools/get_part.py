"""get_part: details of one invented part by exact part number (case-insensitive; read-only, canned data)."""
import json

from . import ToolError
from .parts_data import BY_NUMBER, NOTICE

TOOL = {
    "name": "get_part",
    "description": "Get the details of one invented demo part by its part number (from search_parts). Canned data only.",
    "inputSchema": {"type": "object", "properties": {"part_number": {"type": "string", "minLength": 1}},
                    "required": ["part_number"]},
    "annotations": {"readOnlyHint": True, "openWorldHint": False},
}


def run(args, ctx):
    number = args.get("part_number")
    if not isinstance(number, str) or not number.strip():
        raise ToolError("part_number must be a non-empty string")
    part = BY_NUMBER.get(number.strip().upper())
    if not part:
        raise ToolError(f"no part {number.strip()!r} (try search_parts)")
    return [{"type": "text", "text": json.dumps({**part, "notice": NOTICE}, indent=1)}]
