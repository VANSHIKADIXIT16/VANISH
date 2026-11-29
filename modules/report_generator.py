import json
import hashlib
from datetime import datetime, timezone
from pathlib import Path

from modules.ai_analyzer import analyze_evidence

PROJECT_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = PROJECT_DIR / "reports"
SANITIZATION_DIR = REPORT_DIR / "sanitization"


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            h.update(chunk)
    return h.hexdigest()


def generate_integrity_report(integrity_results, erasure_result=None, report_id=None):
    """Save an integrity + forensic analysis report (JSON) and return it with its SHA-256."""
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    analysis = analyze_evidence(integrity_results, erasure_result)
    stats = analysis["statistics"]
    stamp = datetime.now(timezone.utc)
    report_id = report_id or f"VANISH-{stamp.strftime('%Y%m%dT%H%M%SZ')}"

    overall = (
        "INTEGRITY_VERIFIED"
        if stats["total_files"] > 0
        and stats["modified"] == 0 and stats["missing"] == 0 and stats["errors"] == 0
        else "INTEGRITY_FAILURE" if stats["total_files"] > 0
        else "NOT_ASSESSED"
    )

    report = {
        "report_id": report_id,
        "project": "VANISH",
        "report_type": "Digital Integrity Verification Report",
        "generated_at": stamp.isoformat(),
        "summary": {**stats, "overall_status": overall},
        "erasure_assessment": erasure_result,
        "file_results": integrity_results,
        "forensic_analysis": analysis,
    }

    path = REPORT_DIR / f"{report_id}_report.json"
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=4, default=str)

    return {
        "report": report,
        "report_path": str(path),
        "report_hash": _sha256_file(path),
        "hash_algorithm": "SHA-256",
        "status": "GENERATED",
    }


def generate_sanitization_report(verification_result):
    SANITIZATION_DIR.mkdir(parents=True, exist_ok=True)
    vid = verification_result["verification_id"]

    report = {
        "report_type": "SANITIZATION_VERIFICATION_REPORT",
        "report_id": vid,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "verification": {
            k: verification_result[k] for k in (
                "verification_id", "target_path", "sanitization_method",
                "storage_type", "verification_time", "status")
        },
        "checks": verification_result["checks"],
        "findings": verification_result["findings"],
        "limitations": verification_result["limitations"],
        "conclusion": (
            "Sanitization verification completed. Review the checks, findings, "
            "and limitations before drawing forensic conclusions."
        ),
    }

    path = SANITIZATION_DIR / f"{vid}.json"
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=4, ensure_ascii=False)

    return {
        "report_id": vid,
        "report_status": "GENERATED",
        "report_path": str(path),
        "hash_algorithm": "SHA-256",
        "report_hash": _sha256_file(path),
        "report": report,
    }


def verify_report_integrity(report_path, expected_hash):
    """Compare a stored report's SHA-256 with the hash recorded in custody."""
    path = Path(report_path)
    if not path.is_file():
        return {"integrity_status": "MISSING", "actual_hash": None}
    actual = _sha256_file(path)
    if not expected_hash:
        return {"integrity_status": "UNVERIFIED", "actual_hash": actual}
    return {
        "integrity_status": "VERIFIED" if actual == expected_hash else "TAMPERED",
        "actual_hash": actual,
    }
