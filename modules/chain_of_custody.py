import json
import hashlib
import uuid
from datetime import datetime, timezone
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent
LOG_DIR = PROJECT_DIR / "audit_logs"
CUSTODY_FILE = LOG_DIR / "custody_chain.jsonl"

GENESIS_HASH = "0" * 64


def calculate_event_hash(event):
    """SHA-256 of a custody event (canonical JSON)."""
    data = json.dumps(
        event, sort_keys=True, separators=(",", ":"), default=str
    )
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def record_custody_event(
    audit_id, action, actor="SYSTEM", evidence_id=None, details=None
):
    """Append an event to the hash-chained custody log."""
    LOG_DIR.mkdir(parents=True, exist_ok=True)

    previous_hash = GENESIS_HASH

    if CUSTODY_FILE.exists() and CUSTODY_FILE.stat().st_size > 0:
        with open(CUSTODY_FILE, "r", encoding="utf-8") as file:
            lines = [l for l in file.read().splitlines() if l.strip()]
        if lines:
            try:
                previous_hash = json.loads(lines[-1])["event_hash"]
            except (json.JSONDecodeError, KeyError):
                # Corrupt tail: keep chain going so the break is detectable
                previous_hash = "CORRUPT_PREVIOUS_RECORD"

    event = {
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "audit_id": audit_id,
        "evidence_id": evidence_id,
        "action": action,
        "actor": actor,
        "details": details or {},
        "previous_hash": previous_hash,
    }
    event["event_hash"] = calculate_event_hash(event)

    with open(CUSTODY_FILE, "a", encoding="utf-8") as file:
        file.write(json.dumps(event, default=str) + "\n")

    return event


def get_custody_events(audit_id=None):
    if not CUSTODY_FILE.exists():
        return []

    events = []
    with open(CUSTODY_FILE, "r", encoding="utf-8") as file:
        for line in file:
            try:
                event = json.loads(line)
                if audit_id is None or event.get("audit_id") == audit_id:
                    events.append(event)
            except json.JSONDecodeError:
                continue
    return events


def verify_custody_chain():
    """Verify hash links and event hashes across the custody chain."""
    if not CUSTODY_FILE.exists():
        return {
            "status": "EMPTY",
            "total_events": 0,
            "verified_events": 0,
            "tampered_events": 0,
            "errors": [],
            "message": "No custody events found.",
        }

    previous_hash = GENESIS_HASH
    total = verified = tampered = 0
    errors = []

    with open(CUSTODY_FILE, "r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                continue
            total += 1

            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                tampered += 1
                errors.append({"line": line_number, "error": "Invalid JSON record"})
                continue

            stored_hash = event.get("event_hash")
            body = {k: v for k, v in event.items() if k != "event_hash"}
            calculated = calculate_event_hash(body)

            link_ok = event.get("previous_hash") == previous_hash
            hash_ok = stored_hash == calculated

            if not link_ok:
                errors.append({"line": line_number, "error": "Previous hash mismatch"})
            if not hash_ok:
                errors.append({"line": line_number, "error": "Event hash mismatch"})

            if link_ok and hash_ok:
                verified += 1
            else:
                tampered += 1

            previous_hash = stored_hash

    status = (
        "CHAIN_VERIFIED"
        if tampered == 0 and total > 0
        else "CHAIN_INTEGRITY_FAILURE"
    )

    return {
        "status": status,
        "total_events": total,
        "verified_events": verified,
        "tampered_events": tampered,
        "errors": errors,
    }
