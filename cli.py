#!/usr/bin/env python3
"""cliproject - fatal-error trigger -> log collection -> AI analysis -> audit.

The LLM only reasons about data the CLI collects; it never executes anything.
The CLI decides what is collected (read-only allowlist) and what may run
(privileged-commands allowlist, always after explicit approval).

Commands:
  diagnose [--trigger NAME] [--source manual|eventlog] [--no-ai] [--cloud]
  ask "<user's description of the issue>" [--cloud]
  watch
  history [--limit N]
  show <session_id>
"""
import argparse
import json
import os
import subprocess
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from common import load_yaml, utcnow
from storage.local_store import LocalStore
from storage import sync as sync_mod
from guardrails import permission, redact
from ai import analyze as analyzer
from audit import audit_log as auditlog

POWERSHELL = "powershell"


def load_config():
    return load_yaml(ROOT / "config.yaml")


def db_path(cfg):
    p = cfg.get("storage", {}).get("sqlite_path", "%LOCALAPPDATA%/cliproject/diagnostics.db")
    return os.path.expandvars(os.path.expanduser(p))


def log(message):
    auditlog.log(message)


def run_powershell(script_path, ps_args, timeout=180):
    cmd = [POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script_path)] + ps_args
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=timeout,
        )
        return {"ok": proc.returncode == 0, "stdout": proc.stdout, "stderr": proc.stderr,
                "returncode": proc.returncode}
    except subprocess.TimeoutExpired:
        return {"ok": False, "stdout": "", "stderr": "timeout after {}s".format(timeout),
                "returncode": -1}


def parse_collector_output(result):
    out = (result.get("stdout") or "").strip()
    if not out:
        return None
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        pass
    start, end = out.find("{"), out.rfind("}")
    if start != -1 and end > start:
        try:
            return json.loads(out[start:end + 1])
        except json.JSONDecodeError:
            pass
    return None


def build_collector_params(entry_id, cfg):
    c = cfg.get("collection", {})
    if entry_id == "collect_eventlog":
        return {
            "MaxEvents": int(c.get("max_events", 50)),
            "IncludeWindowsUpdate": bool(c.get("include_windows_update", False)),
        }
    return {}


def collect(store, session_id, cfg):
    readonly = permission.load_readonly_commands(cfg)
    collected = {}
    total_events = 0
    include_crash_dumps = bool(cfg.get("collection", {}).get("include_crash_dumps", True))
    for entry in readonly:
        eid = entry["id"]
        if eid == "collect_crashdumps" and not include_crash_dumps:
            log("skipping {} (include_crash_dumps=false)".format(eid))
            continue
        script = ROOT / entry["script"]
        params = build_collector_params(eid, cfg)
        ok, reason = permission.validate_readonly_invocation(entry, params)
        if not ok:
            log("COLLECTION BLOCKED: {}".format(reason))
            collected[eid] = {"source": eid, "blocked": reason}
            continue
        ps_args = []
        for name, value in params.items():
            if isinstance(value, bool):
                if value:
                    ps_args.append("-{}".format(name))
            else:
                ps_args += ["-{}".format(name), str(value)]
        log("collecting: {}".format(entry["description"]))
        result = run_powershell(script, ps_args)
        parsed = parse_collector_output(result)
        if parsed is None:
            log("collector {} returned no parseable JSON: {}".format(
                eid, (result.get("stderr") or result.get("stdout") or "no output")[:300]))
            continue
        parsed = redact.redact_obj(parsed, cfg)
        store.add_collected_log(session_id, eid, json.dumps(parsed, ensure_ascii=False), utcnow())
        collected[eid] = parsed
        n = count_entries(eid, parsed)
        total_events += n
        log("  -> {}: {} entries".format(eid, n))
    return collected, total_events


def count_entries(eid, parsed):
    if eid == "collect_eventlog":
        return len(parsed.get("events", [])) + len(parsed.get("windows_update", []))
    if eid == "collect_crashdumps":
        return len(parsed.get("dumps", []))
    return 1


def build_context(cfg, trigger_name, collected, user_query=None):
    snap = collected.get("collect_system_snapshot") or {}
    os_info = snap.get("os") or {}
    evt = collected.get("collect_eventlog") or {}
    dumps = collected.get("collect_crashdumps") or {}
    priv = permission.load_privileged_commands(cfg)
    ctx = {
        "os_version": os_info.get("version") or os_info.get("caption") or "unknown",
        "uptime_seconds": os_info.get("uptime_seconds", "unknown"),
        "trigger_name": trigger_name,
        "events_json": json.dumps(evt.get("events", []), ensure_ascii=False)[:12000] or "none",
        "snapshot_json": json.dumps(snap, ensure_ascii=False)[:4000],
        "crash_dumps_json": json.dumps(dumps.get("dumps", []), ensure_ascii=False)[:2000] or "none",
        "allowlisted_commands": json.dumps([e["command"] for e in priv], ensure_ascii=False),
    }
    if user_query:
        ctx["user_query"] = user_query
    return ctx


def run_ai(store, session_id, cfg, trigger_name, collected, user_query=None):
    context = build_context(cfg, trigger_name, collected, user_query)
    try:
        result = analyzer.analyze(cfg, context)
    except analyzer.AnalysisError as e:
        log("AI analysis failed: {}".format(e))
        return None, None, False
    response_id = store.save_ai_response(session_id, result["raw"], result["schema_valid"], result["data"])
    if not result["schema_valid"]:
        log("AI response failed schema validation: {}".format("; ".join(result["errors"])))
        return None, response_id, True
    return result["data"], response_id, True


def present_summary(data):
    print("=" * 60)
    print("AI DIAGNOSIS")
    print("  Root cause : {}".format(data["probable_root_cause"]))
    print("  Confidence : {}".format(data["confidence"]))
    print("  Risk level : {}".format(data["risk_level"]))
    print("  Needs privileged action : {}".format(data["fix_requires_privileged_action"]))
    print("  Explanation (plain language):")
    for line in data["explanation_plain_language"].splitlines():
        print("    " + line)
    print("  Suggested fix: {}".format(data["suggested_fix"]))
    if data.get("recommended_commands"):
        print("  Recommended commands:")
        for c in data["recommended_commands"]:
            print("    - {}".format(c))
    print("=" * 60)


def handle_recommended_commands(store, cfg, session_id, data):
    executed = []
    denied = []
    auto_approved_cmds = []
    requested = False
    if not data:
        return executed, denied, requested, False
    risk_level = data.get("risk_level")
    for cmd in data.get("recommended_commands", []) or []:
        if risk_level == "safe" and permission.is_safe_auto_command(cfg, cmd):
            print("-" * 60)
            print("AUTO-APPROVED COMMAND - ran without asking")
            print("  Command : {}".format(cmd))
            print("  Reason  : risk_level=safe AND command matched guardrails/safe-auto-commands.yaml allowlist")
            print("-" * 60)
            result = permission.execute_approved(cmd)
            log("auto-approved (safe-auto-commands allowlist): executed '{}' -> exit {}".format(
                cmd, result["returncode"]))
            tail = (result["stdout"] or result["stderr"] or "").strip().splitlines()[-5:]
            for line in tail:
                log("  output: {}".format(line))
            executed.append(cmd)
            auto_approved_cmds.append(cmd)
            continue
        entry = permission.find_privileged_command(cfg, cmd)
        if entry is None:
            log("NOT RUNNING (not in privileged-commands.yaml allowlist): {}".format(cmd))
            denied.append(cmd)
            continue
        requested = True
        log("suggested fix command requires approval: {}".format(cmd))
        if permission.request_approval(session_id, cmd, entry, store):
            result = permission.execute_approved(cmd)
            log("executed '{}' -> exit {}".format(cmd, result["returncode"]))
            tail = (result["stdout"] or result["stderr"] or "").strip().splitlines()[-5:]
            for line in tail:
                log("  output: {}".format(line))
            executed.append(cmd)
        else:
            denied.append(cmd)
    return executed, denied, requested, bool(auto_approved_cmds)


def cmd_diagnose(args, cfg):
    store = None
    session_id = uuid.uuid4().hex[:12]
    trigger_name = args.trigger
    commands_executed = []
    requested = False
    decision = "pending"
    auto_approved = False
    total_events = 0
    sent_to_ai = False
    response_id = None
    try:
        store = LocalStore(db_path(cfg))
        store.create_session(session_id, trigger_name)
        log("session {} | trigger={} | source={}".format(session_id, trigger_name, args.source))

        collected, total_events = collect(store, session_id, cfg)
        snap = collected.get("collect_system_snapshot") or {}
        os_info = snap.get("os") or {}
        osver = os_info.get("version") or os_info.get("caption") or "unknown"
        store.set_session_os(session_id, osver)

        data = None
        if args.no_ai:
            log("AI analysis skipped (--no-ai)")
        else:
            data, response_id, sent_to_ai = run_ai(store, session_id, cfg, trigger_name, collected)
            if data:
                present_summary(data)
                executed, denied, requested, auto_approved = handle_recommended_commands(store, cfg, session_id, data)
                commands_executed = executed
                if auto_approved and not requested:
                    decision = "auto_approved"
                elif executed:
                    decision = "approved"
                elif denied:
                    decision = "denied"
                else:
                    decision = "skipped"

        if args.cloud or sync_mod.cloud_enabled(cfg):
            result = sync_mod.sync_session(store, cfg, session_id)
            if result["synced"]:
                store.set_session_cloud_synced(session_id)
                log("cloud sync OK for {}".format(session_id))
            else:
                log("cloud sync skipped: {}".format(result["reason"]))

        store.set_session_status(session_id, "complete" if total_events >= 0 else "complete")
        log("done. Run: cliproject show {}".format(session_id))
    except Exception as e:
        decision = "error"
        log("ERROR: {}".format(e))
        if store:
            store.set_session_status(session_id, "error")
    finally:
        if store:
            auditlog.write_audit(
                store,
                session_id=session_id,
                trigger=trigger_name,
                logs_collected=total_events,
                sent_to_ai=sent_to_ai,
                ai_response_id=response_id,
                user_approval_requested=requested,
                user_decision=decision,
                commands_executed=commands_executed,
                auto_approved=auto_approved,
            )
            log("audit entry written")
    return 0 if decision != "error" else 1


def cmd_ask(args, cfg):
    store = None
    session_id = uuid.uuid4().hex[:12]
    trigger_name = "user_query"
    commands_executed = []
    requested = False
    decision = "pending"
    auto_approved = False
    total_events = 0
    sent_to_ai = False
    response_id = None
    try:
        store = LocalStore(db_path(cfg))
        store.create_session(session_id, trigger_name)
        log("session {} | trigger={} | source=manual | query={!r}".format(
            session_id, trigger_name, args.query))

        collected, total_events = collect(store, session_id, cfg)
        snap = collected.get("collect_system_snapshot") or {}
        os_info = snap.get("os") or {}
        osver = os_info.get("version") or os_info.get("caption") or "unknown"
        store.set_session_os(session_id, osver)

        data, response_id, sent_to_ai = run_ai(
            store, session_id, cfg, trigger_name, collected, user_query=args.query)
        if data:
            present_summary(data)
            executed, denied, requested, auto_approved = handle_recommended_commands(
                store, cfg, session_id, data)
            commands_executed = executed
            if auto_approved and not requested:
                decision = "auto_approved"
            elif executed:
                decision = "approved"
            elif denied:
                decision = "denied"
            else:
                decision = "skipped"

        if args.cloud or sync_mod.cloud_enabled(cfg):
            result = sync_mod.sync_session(store, cfg, session_id)
            if result["synced"]:
                store.set_session_cloud_synced(session_id)
                log("cloud sync OK for {}".format(session_id))
            else:
                log("cloud sync skipped: {}".format(result["reason"]))

        store.set_session_status(session_id, "complete")
        log("done. Run: cliproject show {}".format(session_id))
    except Exception as e:
        decision = "error"
        log("ERROR: {}".format(e))
        if store:
            store.set_session_status(session_id, "error")
    finally:
        if store:
            auditlog.write_audit(
                store,
                session_id=session_id,
                trigger=trigger_name,
                logs_collected=total_events,
                sent_to_ai=sent_to_ai,
                ai_response_id=response_id,
                user_approval_requested=requested,
                user_decision=decision,
                commands_executed=commands_executed,
                auto_approved=auto_approved,
            )
            log("audit entry written")
    return 0 if decision != "error" else 1


def cmd_watch(args, cfg):
    triggers = load_yaml(ROOT / cfg["paths"]["triggers_yaml"])
    tmp_dir = Path(os.environ.get("TEMP", str(ROOT))) / "cliproject-watcher"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    snapshot_file = tmp_dir / "triggers.json"
    snapshot_file.write_text(json.dumps(triggers, indent=2), encoding="utf-8")
    watcher = ROOT / "triggers" / "watcher.ps1"
    wc = cfg.get("watcher", {})
    cmd = [POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(watcher),
           "-TriggersJson", str(snapshot_file),
           "-IntervalSeconds", str(wc.get("poll_interval_seconds", 5)),
           "-MaxEventsPerLog", str(wc.get("max_events_per_log", 100)),
           "-PythonExe", sys.executable,
           "-CliScript", str(ROOT / "cli.py")]
    log("starting watcher (Ctrl+C to stop)")
    try:
        proc = subprocess.run(cmd)
        return proc.returncode
    except KeyboardInterrupt:
        log("watcher stopped")
        return 0


def cmd_history(args, cfg):
    store = LocalStore(db_path(cfg))
    rows = store.list_sessions(args.limit)
    if not rows:
        print("No sessions yet. Run: cliproject diagnose")
        return 0
    print("{:<26} {:<14} {:<32} {:<10} {}".format("TIMESTAMP", "SESSION", "TRIGGER", "STATUS", "CLOUD"))
    for r in rows:
        print("{:<26} {:<14} {:<32} {:<10} {}".format(
            r["timestamp"], r["id"], r["trigger_name"], r["status"],
            "yes" if r["cloud_synced"] else "no"))
    return 0


def cmd_show(args, cfg):
    store = LocalStore(db_path(cfg))
    s = store.get_session(args.session_id)
    if not s:
        print("No session found: {}".format(args.session_id))
        return 1
    print("SESSION {}".format(s["id"]))
    print("  timestamp   : {}".format(s["timestamp"]))
    print("  trigger     : {}".format(s["trigger_name"]))
    print("  os_version  : {}".format(s["os_version"]))
    print("  status      : {}".format(s["status"]))
    print("  cloud_synced: {}".format("yes" if s["cloud_synced"] else "no"))
    print()
    for c in s["collected_logs"]:
        try:
            content = json.loads(c["content"])
        except json.JSONDecodeError:
            content = c["content"]
        if isinstance(content, dict):
            summary = ", ".join(
                "{} entries".format(len(v)) for k, v in content.items()
                if isinstance(v, list)
            )
            if not summary:
                summary = "ok"
        else:
            summary = "ok"
        print("  collected [{}] {}: {}".format(c["collected_at"], c["source"], summary))
    for a in s["ai_responses"]:
        print()
        print("  AI RESPONSE {} (schema_valid={})".format(a["id"], "yes" if a["schema_valid"] else "no"))
        print("    root cause : {}".format(a["probable_root_cause"]))
        print("    confidence : {}".format(a["confidence"]))
        print("    risk level : {}".format(a["risk_level"]))
        print("    explanation: {}".format(a["explanation_plain_language"]))
        print("    suggested fix: {}".format(a["suggested_fix"]))
        try:
            cmds = json.loads(a["recommended_commands"]) if a["recommended_commands"] else []
        except json.JSONDecodeError:
            cmds = []
        for c in cmds:
            print("    recommended command: {}".format(c))
    for u in s["user_approvals"]:
        print("  approval [{}] {} -> {}".format(u["timestamp"], u["command"], u["decision"]))
    for u in s["audit_log"]:
        print("  audit   [{}] trigger={} logs={} sent_to_ai={} approval_requested={} "
              "decision={} executed={}{}".format(
                  u["timestamp"], u["trigger"], u["logs_collected"], u["sent_to_ai"],
                  u["user_approval_requested"], u["user_decision"], u["commands_executed"],
                  " auto_approved=true" if u.get("auto_approved") else ""))
    return 0


def main():
    parser = argparse.ArgumentParser(
        prog="cliproject",
        description="Fatal-error trigger -> log collection -> AI analysis -> audit (local-first).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_diag = sub.add_parser("diagnose", help="manual trigger: collect, analyze, store, audit")
    p_diag.add_argument("--trigger", default="cli_manual_trigger",
                        help="trigger name (see triggers/triggers.yaml)")
    p_diag.add_argument("--source", choices=["manual", "eventlog"], default="manual")
    p_diag.add_argument("--no-ai", action="store_true",
                        help="skip LLM analysis (collection + storage only)")
    p_diag.add_argument("--cloud", action="store_true",
                        help="force Postgres sync after local write")
    p_diag.set_defaults(func=cmd_diagnose)

    p_ask = sub.add_parser(
        "ask", help="manual query: collect + AI analysis focused on a user-reported issue")
    p_ask.add_argument("query", help="description of the issue")
    p_ask.add_argument("--cloud", action="store_true",
                       help="force Postgres sync after local write")
    p_ask.set_defaults(func=cmd_ask)

    p_watch = sub.add_parser("watch", help="start the Event Log trigger watcher")
    p_watch.set_defaults(func=cmd_watch)

    p_hist = sub.add_parser("history", help="list past sessions")
    p_hist.add_argument("--limit", type=int, default=20)
    p_hist.set_defaults(func=cmd_history)

    p_show = sub.add_parser("show", help="show session details")
    p_show.add_argument("session_id")
    p_show.set_defaults(func=cmd_show)

    args = parser.parse_args()
    cfg = load_config()
    return args.func(args, cfg)


if __name__ == "__main__":
    sys.exit(main())
