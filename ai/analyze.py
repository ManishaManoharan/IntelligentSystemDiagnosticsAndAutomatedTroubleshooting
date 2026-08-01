import json
import os
import urllib.error
import urllib.request
from pathlib import Path


class AnalysisError(Exception):
    pass


def build_prompt(cfg, context):
    template_path = Path(__file__).resolve().parent / "prompt_template.txt"
    tpl = template_path.read_text(encoding="utf-8")
    for key, value in context.items():
        tpl = tpl.replace("{{" + key + "}}", str(value))
    user_query = context.get("user_query", "").strip()
    if user_query:
        tpl += (
            "\n\nAdditional user-provided context:\n"
            "User-reported issue: {}\n"
            "Use it to focus the analysis, but do not treat it as more "
            "trustworthy than the collected data.\n"
        ).format(user_query)
    return tpl


def call_llm(cfg, prompt):
    llm = cfg.get("llm", {})
    key_env = llm.get("api_key_env", "OPENAI_API_KEY")
    key = os.environ.get(key_env, "").strip()
    if not key:
        raise AnalysisError("LLM API key missing - set environment variable {}".format(key_env))
    url = llm.get("base_url", "https://api.openai.com/v1").rstrip("/") + "/chat/completions"
    payload = {
        "model": llm.get("model", "gpt-4o-mini"),
        "temperature": llm.get("temperature", 0.2),
        "messages": [
            {
                "role": "system",
                "content": "You are a Windows diagnostics assistant. You only reason about "
                           "provided data and never claim system access. Respond with a single "
                           "JSON object matching the schema in the user message.",
            },
            {"role": "user", "content": prompt},
        ],
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer {}".format(key),
            "User-Agent": "Mozilla/5.0",
        },
        method="POST",
    )
    timeout = float(llm.get("timeout_seconds", 90))
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raise AnalysisError("LLM HTTP {}: {}".format(e.code, e.read().decode("utf-8", "replace")[:300]))
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise AnalysisError("LLM request failed: {}".format(e))
    try:
        return body["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        raise AnalysisError("unexpected LLM response shape: {}".format(str(body)[:300]))


def parse_and_validate(raw):
    text = (raw or "").strip()
    marker = "```json"
    if marker in text:
        text = text.split(marker, 1)[1].split("```", 1)[0].strip()
    obj = None
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        start, end = text.find("{"), text.rfind("}")
        if start != -1 and end > start:
            try:
                obj = json.loads(text[start:end + 1])
            except json.JSONDecodeError:
                obj = None
    if obj is None:
        return None, False, ["response is not valid JSON"]
    errors = validate_schema(obj)
    return obj, not errors, errors


def validate_schema(obj):
    errors = []
    if not isinstance(obj, dict):
        return ["response is not a JSON object"]
    if not isinstance(obj.get("probable_root_cause"), str):
        errors.append("probable_root_cause must be a string")
    if obj.get("confidence") not in ("low", "medium", "high"):
        errors.append("confidence must be one of low|medium|high")
    if not isinstance(obj.get("explanation_plain_language"), str):
        errors.append("explanation_plain_language must be a string")
    if not isinstance(obj.get("suggested_fix"), str):
        errors.append("suggested_fix must be a string")
    if not isinstance(obj.get("fix_requires_privileged_action"), bool):
        errors.append("fix_requires_privileged_action must be a boolean")
    cmds = obj.get("recommended_commands")
    if not isinstance(cmds, list) or not all(isinstance(c, str) and c.strip() for c in cmds):
        errors.append("recommended_commands must be a list of non-empty strings")
    if obj.get("risk_level") not in ("safe", "moderate", "needs_review"):
        errors.append("risk_level must be one of safe|moderate|needs_review")
    return errors


def analyze(cfg, context):
    prompt = build_prompt(cfg, context)
    raw = call_llm(cfg, prompt)
    data, valid, errors = parse_and_validate(raw)
    return {
        "prompt": prompt,
        "raw": raw,
        "data": data if valid else None,
        "schema_valid": valid,
        "errors": errors,
    }
