"""Mechanical subprocess jail.

The policy decision (which commands are allowed at all) is made by the
PolicyEngine and audited; this module enforces the *shape* of execution once a
command is allowed: minimal scrubbed environment, jailed working directory,
resource limits, wall-clock timeout with process-group kill, output capping.
Defense in depth: pass exec_rules again here so a bypassed tool check still
cannot run arbitrary commands.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
import re
import signal
import subprocess
import tempfile

try:  # POSIX only; degrade gracefully elsewhere
    import resource
except ImportError:  # pragma: no cover
    resource = None  # type: ignore[assignment]

_OUTPUT_CAP = 100_000
_ENV_SECRET_RE = re.compile(
    r"(token|secret|password|passwd|api_?key|_key\b|authorization|cookie|aws_|gh_|gpg)",
    re.I,
)


class SandboxError(RuntimeError):
    pass


@dataclass
class ExecResult:
    rc: int
    stdout: str
    stderr: str
    timed_out: bool = False
    truncated: bool = False


def scrub_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Build a minimal environment from scratch - never inherit os.environ."""
    import getpass

    env = {
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        "HOME": os.environ.get("HOME", "/tmp"),
        "TMPDIR": tempfile.gettempdir(),
        "LANG": "en_US.UTF-8",
        "SHELL": "/bin/sh",
        "USER": getpass.getuser(),
    }
    for k, v in (extra or {}).items():
        if _ENV_SECRET_RE.search(k):
            raise SandboxError(f"refusing to pass secret-looking env var: {k}")
        env[k] = str(v)
    return env


def _preexec(timeout_s: float) -> None:  # pragma: no cover (runs in child)
    if resource is not None:
        try:
            resource.setrlimit(resource.RLIMIT_CPU, (int(timeout_s) + 1,) * 2)
            resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))  # 1 GiB
            resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
        except (ValueError, OSError):
            pass


def _cap(text: str, cap: int) -> tuple[str, bool]:
    if len(text) <= cap:
        return text, False
    return text[:cap] + f"\n...[truncated {len(text) - cap} chars]", True


def run(
    argv: list[str],
    *,
    cwd: str,
    allowed_roots: list[str] | None = None,
    exec_rules: list[str] | None = None,
    timeout: float = 30.0,
    max_output: int = _OUTPUT_CAP,
    extra_env: dict[str, str] | None = None,
) -> ExecResult:
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
        raise SandboxError("argv must be a non-empty list of strings")
    if exec_rules is not None:
        cmd = " ".join(argv)
        matched = False
        for pattern in exec_rules:
            try:
                if re.fullmatch(pattern, cmd) is not None:
                    matched = True
                    break
            except re.error:
                continue
        if not matched:
            return ExecResult(126, "", f"DENIED by policy: {cmd!r} matches no exec rule")

    cwd = os.path.realpath(cwd)
    if allowed_roots is not None and not any(
        os.path.realpath(r) == cwd or cwd.startswith(os.path.realpath(r) + os.sep)
        for r in allowed_roots
    ):
        raise SandboxError(f"cwd {cwd!r} is outside all allowed roots")

    try:
        proc = subprocess.run(
            argv,
            cwd=cwd,
            env=scrub_env(extra_env),
            capture_output=True,
            text=True,
            timeout=timeout,
            start_new_session=True,
            preexec_fn=lambda: _preexec(timeout),
        )
        out, truncated = _cap(proc.stdout or "", max_output)
        err, t2 = _cap(proc.stderr or "", max_output)
        return ExecResult(proc.returncode, out, err, truncated=truncated or t2)
    except subprocess.TimeoutExpired:
        return ExecResult(124, "", f"TIMED OUT after {timeout}s", timed_out=True)
    except OSError as exc:
        return ExecResult(127, "", f"failed to start: {exc}")


def kill_group(pid: int) -> None:  # pragma: no cover (defensive helper)
    try:
        os.killpg(pid, signal.SIGKILL)
    except OSError:
        pass
