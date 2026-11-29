from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from modules.evidence_collector import ALLOWED_ROOT


def verify_sanitization(
    target_path,
    sanitization_method="unknown",
    storage_type="filesystem",
    residual_marker=None,
):
    """Path-level sanitization check (restricted to the evidence directory)."""
    root = ALLOWED_ROOT.resolve()
    target = Path(target_path).expanduser().resolve(strict=False)

    result = {
        "verification_id": str(uuid4()),
        "target_path": str(target),
        "sanitization_method": sanitization_method,
        "storage_type": storage_type,
        "verification_time": datetime.now(timezone.utc).isoformat(),
        "status": "INCONCLUSIVE",
        "checks": [],
        "findings": [],
        "limitations": [],
    }

    try:
        target.relative_to(root)
    except ValueError:
        result["checks"].append({
            "check": "scope_restriction",
            "result": "OUTSIDE_SCOPE",
            "details": "Target is outside the authorised evidence directory.",
        })
        result["findings"].append("Verification refused: target is out of scope.")
        return result

    try:
        stat = target.stat()

        result["checks"].append({
            "check": "target_existence", "result": "FOUND",
            "details": "Target exists at the specified path.",
        })

        if target.is_file():
            target_type = "FILE"
        elif target.is_dir():
            target_type = "DIRECTORY"
        else:
            target_type = "OTHER"

        result["checks"].append({
            "check": "target_type", "result": target_type,
            "details": f"Target identified as {target_type.lower()}.",
        })
        result["checks"].append({
            "check": "metadata_accessibility", "result": "ACCESSIBLE",
            "details": f"Metadata accessible. Size: {stat.st_size} bytes.",
        })

        result["status"] = "FAILED"
        result["findings"].append("The target remains present at the specified path.")

        if residual_marker and target.is_file():
            try:
                content = target.read_text(encoding="utf-8", errors="replace")
                if residual_marker in content:
                    marker_result = "MARKER_FOUND"
                    result["findings"].append(
                        "The specified residual marker was detected in the target file.")
                else:
                    marker_result = "MARKER_NOT_DETECTED"
                    result["findings"].append(
                        "The specified residual marker was not detected in the target file.")
                result["checks"].append({
                    "check": "residual_content", "result": marker_result,
                    "details": "Checked for the supplied synthetic marker.",
                })
            except OSError as error:
                result["checks"].append({
                    "check": "residual_content", "result": "ERROR",
                    "details": str(error),
                })

    except FileNotFoundError:
        result["checks"].append({
            "check": "target_existence", "result": "NOT_FOUND",
            "details": "Target does not exist at the specified path.",
        })
        result["status"] = "INCONCLUSIVE"
        result["findings"].append(
            "Target absence was observed, but secure erasure has not been established.")

    except PermissionError:
        result["checks"].append({
            "check": "target_accessibility", "result": "ACCESS_DENIED",
            "details": "Permission denied while accessing the target.",
        })
        result["findings"].append(
            "Verification could not complete due to access restrictions.")

    except OSError as error:
        result["checks"].append({
            "check": "target_accessibility", "result": "ERROR", "details": str(error),
        })
        result["findings"].append("An operating system error prevented verification.")

    result["limitations"].append(
        "Path-level verification cannot prove that data is unrecoverable from "
        "physical storage, remapped sectors, snapshots, backups, caches, or "
        "other residual locations."
    )
    return result
