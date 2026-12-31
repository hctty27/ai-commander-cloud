"""Checks actual owner-managed native receipt persistence without a local prompt.
Only disposable fixture files are used; never print credential contents.
"""
import json
import stat

def await_owner_managed_receipt(prefix, space_id, epoch, wait):
    pair_file = prefix / "os-user-pair.json"
    pair_before = pair_file.read_bytes()
    pair = json.loads(pair_before)
    def ready():
        pending_file = prefix / "shared-space-pending.json"
        if pending_file.exists():
            try:
                pending = json.loads(pending_file.read_text())
            except (OSError, ValueError):
                return False
            assert not pending, "new Cloud must never issue a native local sharing prompt"
        try:
            file = prefix / "shared-space-receipts.json"
            mode = file.stat().st_mode
            assert stat.S_ISREG(mode) and mode & 0o077 == 0
            rows = json.loads(file.read_text())["receipts"]
        except (FileNotFoundError, ValueError, KeyError):
            return False
        matching = [row["consent"] for row in rows
                    if row["consent"]["space_id"] == space_id
                    and row["consent"]["share_epoch"] == epoch]
        if not matching:
            return False
        assert len(matching) == 1
        assert matching[0]["device_id"] == pair["device_id"]
        assert matching[0]["access_grant"] == pair["access_grant"]
        assert pair_file.read_bytes() == pair_before, "sharing must not modify old native pair credentials"
        return True
    wait(ready)
