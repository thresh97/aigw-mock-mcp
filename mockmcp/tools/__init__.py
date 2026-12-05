"""Tool registry. A tool is a module with:

    TOOL = {"name": ..., "description": ..., "inputSchema": {...}}   # as returned by tools/list
    def run(args, ctx): ...                                          # returns a list of MCP content blocks, or a str

`ctx.progress(progress, total=None, message=None)` sends a progress notification while the call runs (only when the
response is a stream; otherwise it is a no-op). `ctx.server` is the name of the server instance that received the call.
Raise ToolError(message) for a tool-level failure (returned as a result with isError: true).

Built-in tools are the modules in this package. More can be loaded from a directory (env MCP_TOOLS_DIR): every *.py file
in it that defines TOOL and run is added; a name that already exists replaces the built-in.
"""
import importlib
import importlib.util
import os
import pkgutil


class ToolError(Exception):
    pass


def _valid(mod):
    return isinstance(getattr(mod, "TOOL", None), dict) and callable(getattr(mod, "run", None)) and mod.TOOL.get("name")


def load(extra_dir=None):
    """{name: module} for the built-in tools plus any in extra_dir."""
    tools = {}
    for info in pkgutil.iter_modules(__path__):
        mod = importlib.import_module(f"{__name__}.{info.name}")
        if _valid(mod):
            tools[mod.TOOL["name"]] = mod
    if extra_dir:
        for fname in sorted(os.listdir(extra_dir)):
            if not fname.endswith(".py") or fname.startswith("_"):
                continue
            spec = importlib.util.spec_from_file_location(f"mockmcp_extra_{fname[:-3]}", os.path.join(extra_dir, fname))
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            if not _valid(mod):
                raise ValueError(f"{fname}: a tool module needs TOOL (with a name) and run(args, ctx)")
            tools[mod.TOOL["name"]] = mod
    return tools
