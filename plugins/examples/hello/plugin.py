"""Smallest possible Ogedakru plugin.

It contributes one tool that needs no capabilities at run time (it touches
nothing). Note what it does NOT do: it cannot register a tool needing
undeclared capabilities, cannot subscribe to hooks, and cannot touch the
filesystem or network - the manifest's empty `capabilities` list is its
entire privilege envelope.
"""
from ogedakru.tools.base import Tool, ToolResult


class HelloWorld(Tool):
    name = "hello_world"
    description = "Returns a friendly greeting."
    parameters = {"type": "object", "properties": {}}

    def run(self, args, ctx) -> ToolResult:
        return ToolResult(True, "hello from a plugin!")


def register(ctx):
    ctx.register_tool(HelloWorld())
    ctx.log("hello plugin loaded")
