from common import utcnow


def log(message):
    print("[{}] {}".format(utcnow(), message), flush=True)


def write_audit(store, *, session_id=None, trigger, logs_collected=0, sent_to_ai=False,
                ai_response_id=None, user_approval_requested=False, user_decision="pending",
                commands_executed=None, auto_approved=False):
    row = {
        "timestamp": utcnow(),
        "session_id": session_id,
        "trigger": trigger,
        "logs_collected": int(logs_collected or 0),
        "sent_to_ai": bool(sent_to_ai),
        "ai_response_id": ai_response_id,
        "user_approval_requested": bool(user_approval_requested),
        "user_decision": user_decision,
        "commands_executed": commands_executed or [],
        "auto_approved": bool(auto_approved),
    }
    store.add_audit_entry(row)
    return row
