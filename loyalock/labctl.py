"""Lab control: reset the FreshCart data and the security store, set the mode.

Used by lab.py (the command line) and by the tests.
"""
from . import config
from .data import seed
from .security_store import DEMO_ANALYST, MODES, SecurityStore


def reset(data_dir=None, members=1000, keep_events=False, progress=None):
    """Fresh FreshCart data, a clean security store, secure mode, demo analyst."""
    data_dir = config.data_dir(data_dir)
    counts = seed(data_dir / config.SHOP_DB_NAME, members=members, progress=progress)
    store = SecurityStore(data_dir)
    if not keep_events:
        store.clear_events()
    store.add_analyst(*DEMO_ANALYST)
    traps = counts.pop("traps", {})
    store.set_json("canary_members", traps.get("canary_members", []))
    store.set_json("honey_accounts", traps.get("honey_accounts", []))
    set_mode("secure", data_dir, store=store, reason="reset")
    return counts


def set_mode(mode, data_dir=None, store=None, reason="manual"):
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    store = store or SecurityStore(config.data_dir(data_dir))
    previous = store.get_mode()
    store.set_mode(mode)
    store.log(app="lab", portal="lab", event_type="lab.mode_change", outcome="success",
              mode=mode, actor="lab-controller",
              details={"from": previous, "to": mode, "reason": reason})
    return previous
