"""Settings shared by FreshCart, the SOC console and the lab controller.

Everything can be overridden with environment variables, which is how the
Docker setup changes them. The defaults are for running directly on your PC.
"""
import ipaddress
import os
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SHOP_DB_NAME = "freshcart.db"
SECURITY_DB_NAME = "security.db"
EVENTS_FILE_NAME = "events.jsonl"

FRESHCART_PORT = int(os.environ.get("LOYALOCK_FRESHCART_PORT", "5000"))
SOC_PORT = int(os.environ.get("LOYALOCK_SOC_PORT", "5001"))
HOST = os.environ.get("LOYALOCK_HOST", "127.0.0.1")

# Requests from anywhere else are refused with 403. Docker widens this to its
# private network, while publishing the ports on 127.0.0.1 only.
_DEFAULT_TRUSTED = "127.0.0.1/32,::1/128"

# Secure mode settings
LOCKOUT_FAILURES = 5          # failed logins allowed...
LOCKOUT_MINUTES = 5           # ...per IP, or per account, within this window
SESSION_MINUTES = 30          # secure mode: sessions expire after this long
DISPLAY_TZ = "Australia/Melbourne"


def data_dir(override=None):
    return Path(override or os.environ.get("LOYALOCK_DATA_DIR") or ROOT / "data")


def trusted_networks():
    raw = os.environ.get("LOYALOCK_TRUSTED_NETS", _DEFAULT_TRUSTED)
    return [ipaddress.ip_network(n.strip(), strict=False) for n in raw.split(",") if n.strip()]


def secret_key():
    """A fixed key from the environment, or a fresh random one per start."""
    key = os.environ.get("LOYALOCK_SECRET_KEY")
    return key.encode() if key else secrets.token_bytes(32)


def https_cookies():
    """Set LOYALOCK_HTTPS=1 when served over HTTPS so cookies get the Secure flag."""
    return os.environ.get("LOYALOCK_HTTPS") == "1"
