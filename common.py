import os
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv
load_dotenv()

try:
    import yaml
    YAML_AVAILABLE = True
except ImportError:
    yaml = None
    YAML_AVAILABLE = False


def utcnow():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def expand_path(p):
    return os.path.expandvars(os.path.expanduser(str(p)))


def load_yaml(path, root=None):
    if not YAML_AVAILABLE:
        raise RuntimeError("PyYAML is required: pip install pyyaml")
    p = Path(path)
    if root is not None and not p.is_absolute():
        p = Path(root) / p
    with open(p, encoding="utf-8") as f:
        return yaml.safe_load(f)
