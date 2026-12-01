"""Filesystem tools - jailed to the policy's read/write roots."""
from __future__ import annotations

import os

from .base import Tool, ToolResult, ToolContext

_MAX_READ = 200_000
_LIST_CAP = 500


class FsRead(Tool):
    name = "fs_read"
    description = "Read a text file. Paths outside the policy read-roots are denied."
    parameters = {
        "type": "object",
        "properties": {
            "path": {"type": "string", "description": "Absolute or workspace-relative path"},
            "offset_lines": {"type": "integer", "minimum": 1},
            "limit_lines": {"type": "integer", "minimum": 1},
        },
        "required": ["path"],
    }

    def run(self, args: dict, ctx: ToolContext) -> ToolResult:
        path = self._resolve(ctx, args.get("path", ""))
        if path is None:
            return ToolResult(False, "", error="path is required")
        d = ctx.check_path("read", path)
        if not d.granted:
            return ToolResult(False, "", error=f"DENIED by policy: {d.reason}")
        try:
            with open(path, "rb") as fh:
                blob = fh.read(_MAX_READ + 1)
            if b"\x00" in blob[:1024]:
                return ToolResult(True, f"<binary file, {os.path.getsize(path)} bytes>")
            text = blob.decode("utf-8", errors="replace")
        except OSError as exc:
            return ToolResult(False, "", error=f"read failed: {exc}")
        if len(blob) > _MAX_READ:
            text += f"\n...[read capped at {_MAX_READ} bytes]"
        if args.get("offset_lines") or args.get("limit_lines"):
            lines = text.splitlines()
            off = max(int(args.get("offset_lines") or 1), 1)
            lim = int(args.get("limit_lines") or len(lines))
            text = "\n".join(f"{n}|{line}" for n, line in
                             enumerate(lines[off - 1: off - 1 + lim], off))
        return ToolResult(True, text, data={"path": path, "bytes": len(blob)})

    @staticmethod
    def _resolve(ctx: ToolContext, path: str) -> str | None:
        if not path:
            return None
        return path if os.path.isabs(path) else os.path.join(ctx.workspace, path)


class FsWrite(Tool):
    name = "fs_write"
    description = "Write a text file (overwrites). Paths outside the policy write-roots are denied."
    parameters = {
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "content": {"type": "string"},
        },
        "required": ["path", "content"],
    }

    def run(self, args: dict, ctx: ToolContext) -> ToolResult:
        path = FsRead._resolve(ctx, args.get("path", ""))
        content = args.get("content", "")
        if path is None:
            return ToolResult(False, "", error="path is required")
        assert path is not None
        d = ctx.check_path("write", path)
        if not d.granted:
            return ToolResult(False, "", error=f"DENIED by policy: {d.reason}")
        try:
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(content)
        except OSError as exc:
            return ToolResult(False, "", error=f"write failed: {exc}")
        ctx.audit.append("tool:fs_write", "fs.write", path=path, bytes=len(content))
        return ToolResult(True, f"wrote {len(content)} bytes to {path}")


class FsList(Tool):
    name = "fs_list"
    description = "List a directory. Paths outside the policy read-roots are denied."
    parameters = {
        "type": "object",
        "properties": {"path": {"type": "string"}},
        "required": ["path"],
    }

    def run(self, args: dict, ctx: ToolContext) -> ToolResult:
        path = FsRead._resolve(ctx, args.get("path", "."))
        d = ctx.check_path("read", path)
        if not d.granted:
            return ToolResult(False, "", error=f"DENIED by policy: {d.reason}")
        try:
            entries = sorted(os.scandir(path), key=lambda e: e.name)
        except OSError as exc:
            return ToolResult(False, "", error=f"list failed: {exc}")
        lines = []
        for i, e in enumerate(entries):
            if i >= _LIST_CAP:
                lines.append(f"...[{len(entries) - _LIST_CAP} more entries omitted]")
                break
            kind = "dir" if e.is_dir() else "file"
            size = "" if kind == "dir" else f" {e.stat().st_size}B"
            lines.append(f"{kind:4} {e.name}{size}")
        return ToolResult(True, "\n".join(lines) or "(empty)")
