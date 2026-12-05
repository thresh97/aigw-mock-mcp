"""echo: returns the text it was given, plus the name of the server instance that answered."""

TOOL = {
    "name": "echo",
    "description": "Echo the input text back unchanged.",
    "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]},
}


def run(args, ctx):
    return [{"type": "text", "text": str(args.get("text", ""))}]
