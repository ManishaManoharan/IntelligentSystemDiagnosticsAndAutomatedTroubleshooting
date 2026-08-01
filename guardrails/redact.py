import re


def redact_obj(obj, cfg):
    redaction = cfg.get("redaction", {})
    if not redaction.get("enabled", True):
        return obj
    patterns = redaction.get("patterns", [])
    replacement = redaction.get("replacement", "[REDACTED]")
    return _redact(obj, patterns, replacement)


def _redact(obj, patterns, replacement):
    if isinstance(obj, dict):
        return {k: _redact(v, patterns, replacement) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redact(x, patterns, replacement) for x in obj]
    if isinstance(obj, str):
        for pat in patterns:
            try:
                obj = re.sub(pat, replacement, obj)
            except re.error:
                continue
    return obj
