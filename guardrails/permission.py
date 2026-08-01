import re
import subprocess
import sys

from common import load_yaml


class PermissionDenied(Exception):
    pass


def load_readonly_commands(cfg):
    data = load_yaml(cfg["paths"]["readonly_commands_yaml"], root=str(cfg.get("root", "")))
    return data.get("readonly_commands", [])


def load_privileged_commands(cfg):
    data = load_yaml(cfg["paths"]["privileged_commands_yaml"], root=str(cfg.get("root", "")))
    return data.get("privileged_commands", [])


def load_safe_auto_commands(cfg):
    data = load_yaml(cfg["paths"]["safe_auto_commands_yaml"], root=str(cfg.get("root", "")))
    return data.get("safe_auto_commands", [])


def is_safe_auto_command(cfg, command):
    normalized = command.strip().lower()
    return any(c.strip().lower() == normalized for c in load_safe_auto_commands(cfg))


def validate_readonly_invocation(entry, params):
    specs = entry.get("parameters", {})
    for name, value in params.items():
        spec = specs.get(name)
        if spec is None:
            return False, "'{}' is not an allowlisted parameter for {}".format(name, entry["id"])
        ptype = spec.get("type")
        if ptype == "int":
            if isinstance(value, bool) or not isinstance(value, int):
                return False, "'{}' must be an int".format(name)
            if value < spec.get("min", 0) or value > spec.get("max", 10**9):
                return False, "'{}' out of allowed range [{}, {}]".format(
                    name, spec.get("min", 0), spec.get("max", 10**9)
                )
        elif ptype == "bool":
            if not isinstance(value, bool):
                return False, "'{}' must be a bool".format(name)
        else:
            return False, "unknown parameter type '{}' for {}".format(ptype, name)
    return True, ""


def find_privileged_command(cfg, command):
    for entry in load_privileged_commands(cfg):
        if _command_matches(entry["command"], command):
            return entry
    return None


def _command_matches(pattern, command):
    parts = re.split(r"\{([a-z_]+)\}", pattern)
    regex = "^"
    for i, part in enumerate(parts):
        regex += re.escape(part) if i % 2 == 0 else r".+"
    regex += "$"
    return re.match(regex, command.strip(), re.IGNORECASE) is not None


def request_approval(session_id, command, entry, store):
    print("-" * 60)
    print("PRIVILEGED ACTION - APPROVAL REQUIRED (never auto-run)")
    print("  Session     : {}".format(session_id))
    print("  Command     : {}".format(command))
    print("  Description : {}".format(entry.get("description", "")))
    print("  Risk        : {}".format(entry.get("risk", "unknown")))
    if not sys.stdin.isatty():
        print("  Non-interactive stdin: DENYING.")
        store.add_approval(session_id, command, "denied", "non-interactive stdin")
        return False
    answer = input("  Approve and execute? [y/N]: ").strip().lower()
    approved = answer in ("y", "yes")
    store.add_approval(session_id, command, "approved" if approved else "denied", None)
    print("  APPROVED" if approved else "  DENIED")
    return approved


def execute_approved(command, timeout=300):
    cmd = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", command]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=timeout,
        )
        return {"returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}
    except subprocess.TimeoutExpired:
        return {"returncode": -1, "stdout": "", "stderr": "timeout after {}s".format(timeout)}
