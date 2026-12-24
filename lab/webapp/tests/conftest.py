import os
import sys
from pathlib import Path

# The app reads its settings at import time, so set them first.
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("LAB_USERS", "alice:Sunflower-42,bob:Riverbank-17")
os.environ.setdefault("TRUSTED_PROXIES", "10.9.9.9")
os.environ.setdefault("ADMIN_TOKEN", "admin-test-token")
os.environ["AUTH_LOG"] = str(
    Path(os.environ.get("TMPDIR", "/tmp")) / "bulwark-webapp-test-auth.jsonl"
)
