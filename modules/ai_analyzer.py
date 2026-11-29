"""
VANISH Forensic Analysis Engine (rules-based).

Interprets SHA-256 integrity results (from modules.hash_verifier) and,
optionally, the erasure assessment, producing a risk level, findings and
recommendations. It does not replace cryptographic verification.
"""


def analyze_evidence(integrity_results, erasure_result=None):
    if not isinstance(integrity_results, list):
        raise TypeError("integrity_results must be a list")

    if not integrity_results:
        return {
            "analysis_status": "NOT_ANALYZED",
            "analysis_type": "RULES_BASED_FORENSIC_ANALYSIS",
            "risk_level": "UNKNOWN",
            "risk_score": 0,
            "summary": "No evidence records were available for analysis.",
            "statistics": {
                "total_files": 0, "intact": 0, "modified": 0,
                "missing": 0, "errors": 0,
            },
            "findings": [],
            "file_findings": [],
            "recommendations": [
                "Collect evidence and run integrity verification first."
            ],
        }

    def count(*statuses):
        return sum(r.get("integrity_status") in statuses for r in integrity_results)

    total = len(integrity_results)
    intact = count("MATCH")
    modified = count("MODIFIED")
    missing = count("MISSING")
    errors = count("ERROR", "UNSTABLE")

    findings, recommendations = [], []

    if modified:
        findings.append({
            "finding_id": "MODIFIED_EVIDENCE", "severity": "HIGH", "count": modified,
            "description": "One or more evidence files have hashes that differ "
                           "from their originally recorded SHA-256 hashes.",
        })
        recommendations.append(
            "Investigate modified files and compare recorded and current SHA-256 hashes.")

    if missing:
        findings.append({
            "finding_id": "MISSING_EVIDENCE", "severity": "HIGH", "count": missing,
            "description": "One or more previously recorded evidence files "
                           "could not be located.",
        })
        recommendations.append(
            "Investigate missing files, storage locations and evidence handling records.")

    if errors:
        findings.append({
            "finding_id": "UNVERIFIABLE_EVIDENCE", "severity": "MEDIUM", "count": errors,
            "description": "One or more evidence files could not be reliably "
                           "verified (read error, symlink, or file changed "
                           "during verification).",
        })
        recommendations.append(
            "Re-run verification on a stable copy and review file permissions.")

    if erasure_result:
        status = erasure_result.get("status")
        if status == "FAILED":
            findings.append({
                "finding_id": "ERASURE_FAILED", "severity": "HIGH",
                "description": erasure_result.get("reason", ""),
            })
            recommendations.append(
                "Target is still accessible: repeat sanitization and re-verify.")
        elif status in ("PARTIALLY VERIFIED", "INCONCLUSIVE"):
            findings.append({
                "finding_id": "ERASURE_NOT_CONFIRMED", "severity": "MEDIUM",
                "description": erasure_result.get("reason", ""),
            })
            recommendations.append(
                "Complete and document backup and cloud checks to strengthen the claim.")

    file_findings = [
        {
            "file_name": r.get("file_name", "Unknown"),
            "file_path": r.get("file_path", "Unknown"),
            "status": r.get("integrity_status"),
            "expected_hash": r.get("original_hash"),
            "actual_hash": r.get("current_hash"),
        }
        for r in integrity_results
        if r.get("integrity_status") in ("MODIFIED", "MISSING", "ERROR", "UNSTABLE")
    ]

    high = any(f["severity"] == "HIGH" for f in findings)
    medium = any(f["severity"] == "MEDIUM" for f in findings)

    if high:
        risk_level, risk_score = "HIGH", 100
        summary = ("Integrity anomalies were detected. "
                   "Further forensic investigation is recommended.")
    elif medium:
        risk_level, risk_score = "MEDIUM", 50
        summary = ("Some evidence could not be conclusively verified. "
                   "Review the findings below.")
    else:
        risk_level, risk_score = "LOW", 0
        summary = "All recorded evidence files passed integrity verification."

    if not recommendations:
        recommendations.append(
            "Maintain secure evidence storage and periodically re-verify integrity.")

    return {
        "analysis_status": "COMPLETED",
        "analysis_type": "RULES_BASED_FORENSIC_ANALYSIS",
        "risk_level": risk_level,
        "risk_score": risk_score,
        "summary": summary,
        "statistics": {
            "total_files": total, "intact": intact, "modified": modified,
            "missing": missing, "errors": errors,
        },
        "findings": findings,
        "file_findings": file_findings,
        "recommendations": recommendations,
    }
