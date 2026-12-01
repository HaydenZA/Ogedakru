"""Ogedakru CLI - thin, auditable control surface over the kernel.

Everything prints what happened; nothing mutates policy or harness state
without an explicit command.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .config import Config
from .kernel import Kernel
from .loop import AgentLoop
from .security.audit import AuditLog
from .security.capabilities import Capability
from .sessions.store import Session, SessionStore
from .improve.lessons import Lessons
from .improve.propose import propose
from .improve.compose import compose
from .improve.trajectories import extract


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ogedakru", description="Ogedakru: the zero-trust agent harness")
    p.add_argument("--config", default=None, help="path to ogedakru.toml")
    p.add_argument("--workspace", default=None, help="working directory (default: cwd)")
    p.add_argument("--provider", default=None, help="override provider kind")
    p.add_argument("--scripted", action="store_true",
                   help="declare this run as scripted (replay a recorded model)")
    p.add_argument("--model", default=None, help="override provider model")
    p.add_argument("--ask", action="store_true", help="prompt for denied capabilities")
    p.add_argument("--api", default=None, metavar="NAME",
                   help="select a named API server (see /api)")
    p.add_argument("--version", action="version", version=f"ogedakru {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run one task")
    run.add_argument("task")
    run.add_argument("--session", default=None, help="resume session id")
    run.add_argument("--max-turns", type=int, default=None)

    chat = sub.add_parser("chat", help="interactive REPL")
    chat.add_argument("--session", default=None)

    sess = sub.add_parser("session", help="session inspection")
    sess.add_argument("op", choices=["list", "show"])
    sess.add_argument("id", nargs="?", default=None)
    sess.add_argument("--tail", type=int, default=20)

    sub.add_parser("plugins", help="list plugins").add_argument("op", nargs="?",
                                                                default="list")
    sub.add_parser("skills", help="list skills")
    sub.add_parser("doctor", help="check provider, plugins, audit")

    pol = sub.add_parser("policy", help="policy inspection")
    pol.add_argument("op", choices=["show", "check"])
    pol.add_argument("cap", nargs="?", default=None)

    sub.add_parser("audit", help="audit log verification")

    auth = sub.add_parser("auth", help="manage named credentials (secrets are referenced, never stored)")
    auth.add_argument("op", choices=["list", "add", "remove"])
    auth.add_argument("name", nargs="?", default=None)
    auth.add_argument("--host", default=None, help="host the credential is bound to")
    auth.add_argument("--base-url", default=None, help="base URL for the credential")
    auth.add_argument("--env", default=None, help="environment variable NAME holding the secret")
    auth.add_argument("--file", default=None, help="path to a 0600 file holding the secret")
    auth.add_argument("--header", default=None, help="header to carry the secret (default Authorization)")
    auth.add_argument("--prefix", default=None, help="prefix for the secret (default 'Bearer ')")

    imp = sub.add_parser("improve", help="harness self-improvement (Propose-Probe-Compose)")
    imp.add_argument("tasks", nargs="*", help="probe tasks")
    imp.add_argument("--apply", action="store_true",
                     help="write refined harness to .ogedakru/harness.json")
    return p


def _config(args) -> Config:
    ws = os.path.abspath(args.workspace) if args.workspace else os.getcwd()
    cfg_path = args.config
    if cfg_path is None:
        auto = os.path.join(ws, "ogedakru.toml")
        if os.path.isfile(auto):  # auto-discovery: harness config in the workspace
            cfg_path = auto
    cfg = Config.load(cfg_path, workspace=ws)
    # The command line is a deployment surface even with no config file, so a
    # run driven from here must declare a scripted provider rather than
    # inherit one by default.
    cfg.deployment = True
    if args.provider:
        cfg.provider_kind = args.provider
        if args.provider == "fake":
            # naming the scripted provider on the command line IS the
            # declaration: it is explicit, never a silent fallback
            cfg.scripted = True
    if getattr(args, "scripted", False):
        cfg.scripted = True
    if args.model:
        cfg.provider_opts["model"] = args.model
    if getattr(args, "api", None):
        cfg.active_api = args.api
    # resolve provider file paths against the workspace
    for key in ("script_path",):
        v = cfg.provider_opts.get(key)
        if v and not os.path.isabs(str(v)):
            cfg.provider_opts[key] = cfg.resolve(str(v))
    return cfg


def _kernel(args, cfg: Config) -> Kernel:
    try:
        k = Kernel(cfg)
    except ValueError as exc:
        raise SystemExit(f"error: {exc}") from None
    if args.ask:
        def approver(cap, reason):
            try:
                ans = input(f"allow {cap}? [{reason[:80]}] [y/N] ")
            except EOFError:
                return False
            return ans.strip().lower() in ("y", "yes")
        from .security.policy import PolicyEngine
        k.engine = PolicyEngine(k.policy, audit=k.audit, approver=approver)
    return k


def _harness_override(cfg: Config) -> dict | None:
    path = os.path.join(cfg.ogedakru_path, "harness.json")
    if os.path.isfile(path):
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    return None


def cmd_run(args, cfg: Config) -> int:
    k = _kernel(args, cfg)
    overrides = {}
    if args.max_turns:
        overrides["max_turns"] = args.max_turns
    h = _harness_override(cfg)
    if h:
        from .harness import HarnessSpec
        overrides = {**HarnessSpec.from_dict(h).to_dict(), **overrides}
    spec = k.build_spec(**overrides)
    session = k.sessions.load(args.session) if args.session else k.sessions.new()
    loop = AgentLoop(spec, k.provider, k.registry, k.engine, k.audit, k.bus,
                     session=session, workspace=cfg.workspace, kernel=k)
    r = loop.run(args.task)
    print(f"session: {session.id}")
    print(f"({r.stopped_reason} after {r.turns} turns, "
          f"{r.tool_calls} tool calls, {r.usage.total_tokens} tokens)")
    if r.final_text:
        print(r.final_text)
    else:
        print("(no final text)")
    return 0 if r.stopped_reason == "final" else 1


_BANNER = r"""
   )     ###  ##### ##### ####    #   #   # ####  #   #
  ) \   #   # #     #     #   #  # #  #  #  #  #   # #   #
 / ) (  #   # #  ## ###   #   # ##### ###   ####  #   #
 \(_)/  #   # #   # #     #   # #   # #  #  #  #  #   #
   |     ###  ##### ##### ####  #   # #   # #   #  ###
"""


def _print_banner() -> None:
    print(_BANNER)
    print(f"ogedakru {__version__} - the zero-trust agent harness")


_API_HELP = """usage:
  /api                     list configured API servers
  /api add NAME BASE_URL [--model M] [--kind K] [--api-key-env VAR] [--script-path P]
                           [--gate-keep K]   token-gated prefill: server skims
                                             the <state> span, keeps top-K tokens
  /api use NAME|default    switch the active API server (shorthand: /api NAME)
  /api remove NAME         remove a runtime-added API
  /api help                this text"""


def _api_command(k: "Kernel", line: str) -> str:
    """Handle /api in the chat REPL. Returns 'rebuild' when the provider changed."""
    parts = line.split()
    if len(parts) == 1:
        if not k.apis:
            print("no named APIs; add one: /api add NAME BASE_URL [--model M]")
            return ""
        for name in sorted(k.apis):
            e = k.apis[name]
            active = "*" if name == k.active_api else " "
            print(f"{active} {name} ({k.api_sources.get(name, '?')}): kind={e.get('kind')} "
                  f"model={e.get('model', '-')} base_url={e.get('base_url', '-')}")
        if not k.active_api:
            print("  (active: default [provider] from config)")
        return ""
    op = parts[1]
    if op in ("help", "?"):
        print(_API_HELP)
        return ""
    if op == "add":
        if len(parts) < 4:
            print(_API_HELP)
            return ""
        name, base_url = parts[2], parts[3]
        kind = "openai-compat"
        opts: dict = {"base_url": base_url}
        it = iter(parts[4:])
        for tok in it:
            value = next(it, None)
            if value is None:
                print(f"error: {tok} needs a value")
                print(_API_HELP)
                return ""
            if tok == "--model":
                opts["model"] = value
            elif tok == "--kind":
                kind = value
            elif tok == "--api-key-env":
                opts["api_key_env"] = value
            elif tok == "--script-path":
                opts["script_path"] = value
            elif tok == "--gate-keep":
                if not value.isdigit():
                    print(f"error: --gate-keep needs a positive integer (got {value!r})")
                    print(_API_HELP)
                    return ""
                opts["gate_keep_budget"] = int(value)
            else:
                print(f"error: unknown flag {tok!r}")
                print(_API_HELP)
                return ""
        try:
            k.add_api(name, kind, opts)
        except ValueError as exc:
            print(f"error: {exc}")
            return ""
        print(f"added api {name!r} (kind={kind}); switch with: /api use {name}")
        return ""
    if op == "use":
        try:
            k.use_api(parts[2] if len(parts) > 2 else "")
        except ValueError as exc:
            print(f"error: {exc}")
            return ""
        print(f"provider: {k.provider_summary()}")
        return "rebuild"
    if op == "remove":
        try:
            k.remove_api(parts[2] if len(parts) > 2 else "")
        except ValueError as exc:
            print(f"error: {exc}")
            return ""
        print(f"removed api {parts[2]!r}")
        return "rebuild"
    # shorthand: /api NAME switches to it
    try:
        k.use_api(op)
    except ValueError as exc:
        print(f"error: {exc}")
        print(_API_HELP)
        return ""
    print(f"provider: {k.provider_summary()}")
    return "rebuild"


def cmd_chat(args, cfg: Config) -> int:
    k = _kernel(args, cfg)
    h = _harness_override(cfg)
    spec = k.build_spec(**(h or {}))
    session = k.sessions.load(args.session) if args.session else k.sessions.new()
    _print_banner()
    print(f"provider: {k.provider_summary()}")
    print(f"ogedakru chat - session {session.id} (harness {spec.fingerprint()}); "
          "/exit to quit, /api for servers")
    loop = AgentLoop(spec, k.provider, k.registry, k.engine, k.audit, k.bus,
                     session=session, workspace=cfg.workspace, kernel=k)
    while True:
        try:
            line = input("you> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not line:
            continue
        if line in ("/exit", "/quit"):
            break
        if line == "/new":
            session = k.sessions.new()
            loop.session = session
            print(f"new session {session.id}")
            continue
        if line == "/api" or line.startswith("/api "):
            if _api_command(k, line) == "rebuild":
                loop = AgentLoop(spec, k.provider, k.registry, k.engine, k.audit,
                                 k.bus, session=session, workspace=cfg.workspace,
                                 kernel=k)
            continue
        r = loop.run(line)
        print(f"ogedakru> {r.final_text or f'({r.stopped_reason} after {r.turns} turns)'}")
    print(f"session saved: {session.id}")
    return 0


def cmd_session(args, cfg: Config) -> int:
    store = SessionStore(os.path.join(cfg.ogedakru_path, "sessions"))
    if args.op == "list":
        ids = store.list()
        print("\n".join(ids) if ids else "(no sessions)")
        return 0
    if not args.id:
        print("session show <id> required", file=sys.stderr)
        return 2
    s = store.load(args.id)
    recs = s.records[-args.tail:]
    for rec in recs:
        t = rec.get("type")
        if t == "message":
            head = rec.get("content", "").replace("\n", " ")[:120]
            tc = ""
            if rec.get("tool_calls"):
                tc = " tools=[" + ",".join(c["name"] for c in rec["tool_calls"]) + "]"
            print(f"[{rec.get('ts')}] {rec.get('role')}{tc}: {head}")
        else:
            print(f"[{rec.get('ts')}] <{t}>")
    return 0


def cmd_plugins(args, cfg: Config) -> int:
    k = _kernel(args, cfg)
    roots = [cfg.builtin_plugins_path] + [cfg.resolve(pth) for pth in cfg.plugins_paths]
    for m in k.loader.available_manifests(roots):
        status = "loaded" if m.get("name") in k.loader.loaded else "available"
        if "invalid" in m:
            print(f"INVALID  {m.get('name')}: {m['invalid'][:100]}")
        else:
            caps = ",".join(m.get("capabilities", []))
            print(f"{status:9} {m['name']} {m['version']} caps=[{caps}] - {m['description'][:60]}")
    print(f"tools registered: {', '.join(k.registry.names())}")
    return 0


def cmd_skills(args, cfg: Config) -> int:
    from .plugins.builtin.skills.plugin import _load_skills
    paths = [cfg.resolve(p) for p in cfg.skills_paths]
    paths.append(os.path.join(cfg.ogedakru_path, "skills"))
    skills = _load_skills(paths)
    if not skills:
        print("(no skills installed)")
        return 0
    for s in skills.values():
        print(f"{s['name']} - {s['description']}")
    return 0


def cmd_doctor(args, cfg: Config) -> int:
    ok = True
    # provider
    try:
        k = _kernel(args, cfg)
        print(f"provider: {cfg.provider_kind} ok (plugins: {len(k.loader.loaded)})")
        print(f"apis: {', '.join(sorted(k.apis)) or '(none)'} "
              f"(active: {k.active_api or 'default'})")
    except Exception as exc:
        print(f"provider: FAILED - {exc}")
        return 1
    # audit
    audit = AuditLog(os.path.join(cfg.workspace, cfg.ogedakru_dir, "audit.jsonl"))
    good, err, n = audit.verify()
    print(f"audit: {'ok' if good else 'TAMPERED'} ({n} records{', ' + err if err else ''})")
    ok &= good
    # failed plugins
    failed = {name: r.error for name, r in k.loader.loaded.items() if not r.ok}
    if failed:
        ok = False
        for name, err2 in failed.items():
            print(f"plugin {name}: FAILED - {err2}")
    # skills
    from .plugins.builtin.skills.plugin import _load_skills
    n_skills = len(_load_skills([os.path.join(cfg.ogedakru_path, "skills")]))
    print(f"skills: {n_skills}")
    return 0 if ok else 1


def cmd_policy(args, cfg: Config) -> int:
    k = _kernel(args, cfg)
    p = k.policy
    if args.op == "show":
        print(f"default: {p.default}")
        print("grants:")
        for cap, allowed in sorted(p.grants.items()):
            print(f"  {'ALLOW' if allowed else 'DENY '} {cap}")
        print(f"read_roots: {p.read_roots}")
        print(f"write_roots: {p.write_roots}")
        print(f"exec_allowed: {p.exec_allowed}")
        print(f"net_hosts: {p.net_hosts}")
        print(f"max_spawn_depth: {p.max_spawn_depth}")
        return 0
    if not args.cap:
        print("policy check <capability> required", file=sys.stderr)
        return 2
    d = k.engine.check(Capability.parse(args.cap))
    print(f"{'GRANTED' if d.granted else 'DENIED '}: {args.cap} ({d.reason})")
    return 0 if d.granted else 1


def cmd_audit(args, cfg: Config) -> int:
    path = os.path.join(cfg.workspace, cfg.ogedakru_dir, "audit.jsonl")
    good, err, n = AuditLog(path).verify()
    print(f"audit {'VERIFIED' if good else 'FAILED'}: {n} records"
          + (f" - {err}" if err else ""))
    return 0 if good else 1


def _auth_path(cfg: Config) -> str:
    return os.path.join(cfg.ogedakru_path, "auth.json")


def cmd_auth(args, cfg: Config) -> int:
    """Manage named credentials.

    Only DESCRIPTORS are written - a variable name or a file path. The secret
    itself is never taken on the command line and never stored: there is no
    flag for it, because a secret typed into a shell ends up in your history.
    """
    from .auth import Credential, CredentialError, load_registry, resolve_secret, save_registry

    path = _auth_path(cfg)
    if args.op == "list":
        creds = load_registry(path, cfg.auth_credentials)
        if not creds:
            print("(no credentials configured)")
            return 0
        for name in sorted(creds):
            cred = creds[name]
            secret, err = resolve_secret(cred)
            state = "ready" if secret is not None else f"UNAVAILABLE ({err})"
            origin = "config" if name in cfg.auth_credentials else "runtime"
            print(f"{name} [{origin}] host={cred.host} source={cred.source}:"
                  f"{cred.source_ref} {state}")
        return 0

    if not args.name:
        print("error: credential name required", file=sys.stderr)
        return 2

    if args.op == "remove":
        creds = load_registry(path, None)
        if args.name not in creds:
            print(f"error: no such credential {args.name!r}", file=sys.stderr)
            return 2
        if args.name in cfg.auth_credentials:
            print(f"error: {args.name!r} is defined in ogedakru.toml; remove it there",
                  file=sys.stderr)
            return 2
        del creds[args.name]
        save_registry(path, creds)
        print(f"removed credential {args.name!r}")
        return 0

    # add
    if bool(args.env) == bool(args.file):
        print("error: pass exactly one of --env (variable NAME) or --file (path)",
              file=sys.stderr)
        return 2
    if not args.host or not args.base_url:
        print("error: --host and --base-url are required", file=sys.stderr)
        return 2
    raw: dict = {
        "host": args.host,
        "base_url": args.base_url,
        "source": "env" if args.env else "file",
        "source_ref": args.env or args.file,
    }
    if args.header:
        raw["header"] = args.header
    if args.prefix is not None:
        raw["prefix"] = args.prefix
    try:
        cred = Credential.from_dict(args.name, raw)
    except CredentialError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    creds = load_registry(path, None)
    creds[cred.name] = cred
    save_registry(path, creds)
    secret, err = resolve_secret(cred)
    if secret is None:
        print(f"added credential {cred.name!r} (host={cred.host}) - UNAVAILABLE: {err}")
    else:
        print(f"added credential {cred.name!r} (host={cred.host}, source={cred.source}:"
              f"{cred.source_ref})")
    return 0


def cmd_improve(args, cfg: Config) -> int:
    k = _kernel(args, cfg)
    spec = k.build_spec()
    lessons = Lessons(os.path.join(cfg.ogedakru_path, "lessons.jsonl"))
    # evidence: last session's trajectory
    store = SessionStore(os.path.join(cfg.ogedakru_path, "sessions"))
    trajs = []
    ids = store.list()
    if ids:
        trajs = [extract(store.load(ids[-1]).records)]
    print(f"evidence: {len(trajs)} trajectory(ies), {len(lessons.all())} lesson(s)")
    proposals = propose(k.provider, spec, trajs, lessons)
    print(f"proposals: {len(proposals)}")
    tasks = args.tasks or [t.task for t in trajs if t.task] or ["complete a small task"]
    report = compose(spec, proposals, tasks, k.provider, k.registry, k.engine,
                     k.audit, k.bus, cfg.workspace, lessons, kernel=k)
    for a in report.adopted:
        print(f"ADOPTED  {a['proposal']} {str(a['value'])[:80]} (wins {a['wins']}/{a['tasks']})")
    for r in report.rejected:
        print(f"REJECTED {r['proposal']} ({r.get('reason', '')[:60]})")
    assert report.refined_spec is not None
    refined_json = json.dumps(report.refined_spec.to_dict(), indent=2)
    if args.apply:
        out = os.path.join(cfg.ogedakru_path, "harness.json")
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(refined_json)
        print(f"refined harness written to {out} (fingerprint {report.refined_spec.fingerprint()})")
    else:
        print("refined harness (not applied; use --apply):")
        print(refined_json)
    return 0


COMMANDS = {
    "run": cmd_run, "chat": cmd_chat, "session": cmd_session,
    "plugins": cmd_plugins, "skills": cmd_skills, "doctor": cmd_doctor,
    "policy": cmd_policy, "audit": cmd_audit, "improve": cmd_improve,
    "auth": cmd_auth,
}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cfg = _config(args)
    return COMMANDS[args.command](args, cfg)


if __name__ == "__main__":
    sys.exit(main())
