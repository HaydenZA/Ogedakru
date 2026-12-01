from ogedakru.tools.fs import FsList, FsRead, FsWrite
from ogedakru.tools.shell import Shell


def register(ctx):
    for tool in (FsRead(), FsWrite(), FsList(), Shell()):
        ctx.register_tool(tool)
