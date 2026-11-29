import json
import uuid
from pathlib import Path

from modules.verification_engine import evaluate_erasure
from modules.hash_verifier import verify_all_evidence
from modules.audit_logger import log_event, get_audit_logs
from modules.chain_of_custody import (
    record_custody_event,
    get_custody_events,
    verify_custody_chain,
)
from modules.ai_analyzer import analyze_evidence
from modules.cloud_analyzer import analyze_cloud_evidence
from modules.sanitization_verifier import verify_sanitization
from modules.report_generator import (
    generate_integrity_report,
    generate_sanitization_report,
    verify_report_integrity,
)
import pandas as pd

from modules.evidence_collector import (
    scan_folder,
    get_all_evidence,
    ALLOWED_ROOT,
    initialise_database
)
import streamlit as st
import pandas as pd
from datetime import datetime
initialise_database()

# ----------------------------------
# VANISH - Main Application
# ----------------------------------

st.set_page_config(
    page_title="VANISH | Digital Forensics",
    page_icon="🔐",
    layout="wide"
)

# ----------------------------------
# Custom Styling
# ----------------------------------

st.markdown("""
<style>
    .stApp {
        background-color: #0b1220;
        color: #ffffff;
    }

    [data-testid="stSidebar"] {
        background-color: #111c2e;
    }

    .main-title {
        font-size: 38px;
        font-weight: 800;
        color: #55c7ed;
    }

    .subtitle {
        font-size: 15px;
        color: #aab8ca;
    }

    .metric-card {
        background-color: #17263a;
        border: 1px solid #29425e;
        padding: 20px;
        border-radius: 12px;
        margin-bottom: 10px;
    }

    .metric-label {
        color: #aab8ca;
        font-size: 14px;
    }

    .metric-value {
        color: #ffffff;
        font-size: 29px;
        font-weight: bold;
    }
</style>
""", unsafe_allow_html=True)


# ----------------------------------
# Sidebar Navigation
# ----------------------------------

st.sidebar.title("🔐 VANISH")
st.sidebar.caption("Digital Forensic Audit Platform")

page = st.sidebar.radio(
    "NAVIGATION",
    [
        "Dashboard",
        "Evidence Collection",
        "SHA-256 Integrity Verification",
        "Erasure Verification",
        "Sanitization Verification",
        "AI Analysis",
        "Cloud Audit",
        "Chain of Custody",
        "Forensic Reports"
    ]
)

st.sidebar.divider()

st.sidebar.info(
    "VANISH 1.0\n\n"
    "Verification and Audit of Networked "
    "Information Sanitisation and Handling"
)


# ----------------------------------
# Dashboard
# ----------------------------------

if page == "Dashboard":

    st.markdown(
        '<div class="main-title">VANISH</div>',
        unsafe_allow_html=True
    )

    st.markdown(
        '<div class="subtitle">'
        'Digital Forensic Erasure Verification System'
        '</div>',
        unsafe_allow_html=True
    )

    st.write("")

    st.success("VANISH forensic auditing workspace is ready.")

    st.subheader("System Overview")

    col1, col2, col3, col4 = st.columns(4)

    evidence_count = len(get_all_evidence())
    integrity_count = len(st.session_state.get("hash_results", []))
    erasure_result = st.session_state.get("erasure_result")
    erasure_status = (
        erasure_result.get("status", "Not assessed")
        if erasure_result else "Not assessed"
    )
    chain_state = verify_custody_chain()["status"].replace("_", " ")
    metrics = [
        ("Evidence Records", evidence_count),
        ("Integrity Checks", integrity_count),
        ("Erasure Assessment", erasure_status),
        ("Custody Chain", chain_state)
    ]

    for column, (label, value) in zip(
        [col1, col2, col3, col4], metrics
    ):
        with column:
            st.markdown(
                f"""
                <div class="metric-card">
                    <div class="metric-label">{label}</div>
                    <div class="metric-value">{value}</div>
                </div>
                """,
                unsafe_allow_html=True
            )

    st.divider()

    st.subheader("Recent Audit Activity")

    logs = get_audit_logs()[-10:][::-1]

    if logs:
        st.dataframe(
            pd.DataFrame([
                {
                    "Time (UTC)": l["timestamp"],
                    "Event": l["event"],
                    "Status": l["status"],
                }
                for l in logs
            ]),
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No audit activity recorded yet.")


# ----------------------------------
# SHA-256 INTEGRITY VERIFICATION
# ----------------------------------

elif page == "SHA-256 Integrity Verification":

    st.title("🔏 SHA-256 Integrity Verification")

    st.write(
        "Compare previously collected SHA-256 hashes "
        "against the current contents of evidence files."
    )

    if st.button("🔍 Verify Evidence Integrity"):

        with st.spinner("Verifying evidence hashes..."):

            results = verify_all_evidence()

        if results:

            st.session_state["hash_results"] = results

            overall = (
                "INTEGRITY_VERIFIED"
                if all(r["integrity_status"] == "MATCH" for r in results)
                else "INTEGRITY_FAILURE"
            )
            run_id = str(uuid.uuid4())
            summary = {
                s_: sum(r["integrity_status"] == s_ for r in results)
                for s_ in ("MATCH", "MODIFIED", "MISSING", "ERROR", "UNSTABLE")
            }

            log_event(
                event="INTEGRITY_VERIFICATION_COMPLETED",
                audit_id=run_id,
                status=overall,
                details={"total_files": len(results), **summary},
            )
            record_custody_event(
                audit_id=run_id,
                action=(
                    "INTEGRITY_VERIFIED"
                    if overall == "INTEGRITY_VERIFIED"
                    else "INTEGRITY_FAILURE"
                ),
                actor="VANISH_SYSTEM",
                details={"verification_status": overall, **summary},
            )

            st.success(
                f"Verification completed for {len(results)} records."
            )

        else:

            st.warning("No stored evidence records found.")

    results = st.session_state.get("hash_results", [])

    if results:

        df = pd.DataFrame(results)

        st.subheader("Integrity Verification Results")

        st.dataframe(
            df,
            use_container_width=True,
            hide_index=True
        )

        match_count = sum(
            r["integrity_status"] == "MATCH"
            for r in results
        )

        modified_count = sum(
            r["integrity_status"] == "MODIFIED"
            for r in results
        )

        missing_count = sum(
            r["integrity_status"] == "MISSING"
            for r in results
        )

        error_count = sum(
            r["integrity_status"] in ["ERROR", "UNSTABLE"]
            for r in results
        )

        st.divider()

        c1, c2, c3, c4 = st.columns(4)

        c1.metric("Matching", match_count)
        c2.metric("Modified", modified_count)
        c3.metric("Missing", missing_count)
        c4.metric("Errors / Unstable", error_count)

        st.caption(
            "A matching hash establishes content consistency "
            "with the recorded baseline, not proof of secure erasure."
        )


# ----------------------------------
# EVIDENCE COLLECTION
# ----------------------------------

elif page == "Evidence Collection":

    st.title("📁 Evidence Collection")

    st.write(
        "Scan authorised test folders and collect "
        "digital forensic evidence."
    )

    st.info(
        f"Authorised evidence directory: {ALLOWED_ROOT}"
    )

    # Choose a folder inside the evidence directory
    folder_input = st.text_input(
        "Enter test folder path",
        value=str(ALLOWED_ROOT / "test_files")
    )

    if st.button("🔍 Start Forensic Scan"):

        try:

            with st.spinner(
                "Collecting forensic evidence..."
            ):

                records = scan_folder(folder_input)

            if records:
                scan_id = records[0]["scan_id"]

                log_event(
                    event="EVIDENCE_SCAN_COMPLETED",
                    audit_id=scan_id,
                    status="SUCCESS",
                    details={
                        "folder": folder_input,
                        "files_scanned": len(records),
                        "errors": sum(
                            r["collection_status"] == "ERROR"
                            for r in records
                        ),
                    },
                )

                for r in records:
                    record_custody_event(
                        audit_id=scan_id,
                        action="EVIDENCE_COLLECTED",
                        actor="VANISH_SYSTEM",
                        evidence_id=r["evidence_id"],
                        details={
                            "file_name": r["file_name"],
                            "sha256": r["sha256"],
                            "collection_status": r["collection_status"],
                        },
                    )

            st.success(
                f"Scan completed! {len(records)} "
                "file records processed."
            )

            if records:

                df = pd.DataFrame(records)

                st.subheader("Collected Evidence")

                st.dataframe(
                    df,
                    use_container_width=True,
                    hide_index=True
                )

                successful = sum(
                    r["collection_status"] == "COLLECTED"
                    for r in records
                )

                failed = sum(
                    r["collection_status"] == "ERROR"
                    for r in records
                )

                unstable = sum(
                    r["collection_status"] == "UNSTABLE"
                    for r in records
                )

                col1, col2, col3 = st.columns(3)

                col1.metric("Collected", successful)
                col2.metric("Errors", failed)
                col3.metric("Unstable", unstable)

            else:

                st.warning(
                    "No files were found in this folder."
                )

        except (ValueError, OSError) as error:

            st.error(f"Scan could not be completed: {error}")

    # Display previous evidence records
    st.divider()

    st.subheader("Previously Collected Evidence")

    previous_records = get_all_evidence()

    if previous_records:

        previous_df = pd.DataFrame(previous_records)

        st.dataframe(
            previous_df,
            use_container_width=True,
            hide_index=True
        )

    else:

        st.info("No evidence has been collected yet.")


# ----------------------------------
# ERASURE VERIFICATION
# ----------------------------------

elif page == "Erasure Verification":

    st.title("🔍 Erasure Verification Engine")

    st.write(
        "Evaluate whether available forensic evidence "
        "supports a digital erasure claim."
    )

    st.warning(
        "A missing file does not independently prove "
        "permanent or secure erasure."
    )

    target_path = st.text_input(
        "Target file path",
        value=str(
            ALLOWED_ROOT / "test_files" / "confidential.txt"
        )
    )

    st.subheader("Evidence Coverage")

    st.caption(
        "These checkboxes are analyst attestations. "
        "They do not perform automatic backup or cloud scans."
    )

    backup_checked = st.checkbox(
        "I have completed and documented the relevant backup checks."
    )

    cloud_checked = st.checkbox(
        "I have completed and documented the relevant cloud checks."
    )

    if st.button("⚖️ Evaluate Erasure Claim"):

        # Get current integrity results
        integrity_results = verify_all_evidence()

        result = evaluate_erasure(
            target_path=target_path,
            integrity_results=integrity_results,
            backup_checked=backup_checked,
            cloud_checked=cloud_checked
        )

        st.session_state["erasure_result"] = result

        erasure_id = str(uuid.uuid4())
        details = {
            "target_path": target_path,
            "status": result["status"],
            "reason": result["reason"],
            "backup_checked": backup_checked,
            "cloud_checked": cloud_checked,
        }
        log_event(
            event="ERASURE_ASSESSMENT_COMPLETED",
            audit_id=erasure_id,
            status=result["status"],
            details=details,
        )
        record_custody_event(
            audit_id=erasure_id,
            action="ERASURE_ASSESSMENT_COMPLETED",
            actor="VANISH_SYSTEM",
            details=details,
        )

    result = st.session_state.get("erasure_result")

    if result:

        st.divider()

        st.subheader("Forensic Assessment")

        status = result["status"]

        if status == "VERIFIED":

            st.success("VERIFIED")

        elif status == "PARTIALLY VERIFIED":

            st.warning("PARTIALLY VERIFIED")

        elif status == "FAILED":

            st.error("FAILED")

        else:

            st.info("INCONCLUSIVE")

        st.write("**Reason for classification:**")

        st.write(result["reason"])

        st.caption(
            "Assessment is restricted to the documented "
            "investigation scope. It does not establish "
            "the absence of every possible copy."
        )


# ----------------------------------
# SANITIZATION VERIFICATION
# ----------------------------------

elif page == "Sanitization Verification":

    st.title("🧹 Sanitization Verification")

    st.write(
        "Check the outcome of a sanitization attempt on a target "
        "inside the authorised evidence directory."
    )

    st.warning(
        "Path-level checks cannot prove data is unrecoverable from "
        "physical storage, snapshots, backups or caches."
    )

    s_target = st.text_input(
        "Target path",
        value=str(ALLOWED_ROOT / "test_files" / "confidential.txt"),
        key="san_target"
    )

    c1, c2 = st.columns(2)

    s_method = c1.text_input(
        "Sanitization method",
        value="unknown"
    )

    s_storage = c2.selectbox(
        "Storage type",
        ["filesystem", "ssd", "hdd", "removable", "other"]
    )

    s_marker = st.text_input(
        "Residual marker (optional synthetic text to search for)"
    )

    if st.button("🧪 Run Sanitization Verification"):

        result = verify_sanitization(
            target_path=s_target,
            sanitization_method=s_method,
            storage_type=s_storage,
            residual_marker=s_marker or None
        )

        vid = result["verification_id"]

        log_event(
            event="SANITIZATION_VERIFICATION_COMPLETED",
            audit_id=vid,
            status=result["status"],
            details={
                "target_path": result["target_path"],
                "sanitization_method": result["sanitization_method"],
                "findings": result["findings"],
            },
        )

        record_custody_event(
            audit_id=vid,
            action="SANITIZATION_VERIFICATION_COMPLETED",
            actor="VANISH_SYSTEM",
            details={
                "target_path": result["target_path"],
                "sanitization_method": result["sanitization_method"],
                "storage_type": result["storage_type"],
                "verification_status": result["status"],
                "checks": result["checks"],
                "findings": result["findings"],
            },
        )

        # Report + trusted hash recorded in the custody chain
        report = generate_sanitization_report(result)

        record_custody_event(
            audit_id=vid,
            action="SANITIZATION_REPORT_GENERATED",
            actor="VANISH_SYSTEM",
            details={
                "verification_id": vid,
                "report_path": report["report_path"],
                "report_hash": report["report_hash"],
                "hash_algorithm": report["hash_algorithm"],
            },
        )

        result["report_path"] = report["report_path"]
        result["report_hash"] = report["report_hash"]
        st.session_state["sanitization_result"] = result

    result = st.session_state.get("sanitization_result")

    if result:

        st.divider()
        st.subheader("Verification Result")

        status = result["status"]

        if status == "FAILED":
            st.error("FAILED - target still present")
        elif status == "VERIFIED":
            st.success("VERIFIED")
        else:
            st.info("INCONCLUSIVE")

        st.write("**Checks**")
        st.dataframe(
            pd.DataFrame(result["checks"]),
            use_container_width=True,
            hide_index=True
        )

        st.write("**Findings**")
        for finding in result["findings"]:
            st.write(f"- {finding}")

        st.write("**Limitations**")
        for limitation in result["limitations"]:
            st.caption(limitation)

        st.caption(f"Report: {result.get('report_path')}")
        st.caption(f"Report SHA-256: {result.get('report_hash')}")


# ----------------------------------
# AI Analysis
# ----------------------------------

elif page == "AI Analysis":

    st.title("🤖 Forensic Analysis")

    st.write(
        "Rules-based analysis of integrity and erasure results: "
        "risk level, findings and recommendations."
    )

    if st.button("🧠 Run Forensic Analysis"):

        integrity_results = verify_all_evidence()
        st.session_state["hash_results"] = integrity_results

        analysis = analyze_evidence(
            integrity_results,
            st.session_state.get("erasure_result")
        )

        st.session_state["analysis"] = analysis

        run_id = str(uuid.uuid4())

        log_event(
            event="FORENSIC_ANALYSIS_COMPLETED",
            audit_id=run_id,
            status=analysis["risk_level"],
            details={
                "risk_score": analysis["risk_score"],
                "statistics": analysis["statistics"],
            },
        )

    analysis = st.session_state.get("analysis")

    if analysis:

        st.divider()

        level = analysis["risk_level"]

        if level == "HIGH":
            st.error(f"Risk level: HIGH ({analysis['risk_score']}/100)")
        elif level == "MEDIUM":
            st.warning(f"Risk level: MEDIUM ({analysis['risk_score']}/100)")
        elif level == "LOW":
            st.success(f"Risk level: LOW ({analysis['risk_score']}/100)")
        else:
            st.info("Risk level: UNKNOWN")

        st.write(analysis["summary"])

        stats = analysis["statistics"]

        cols = st.columns(len(stats))
        for col, (key, value) in zip(cols, stats.items()):
            col.metric(key.replace("_", " ").title(), value)

        if analysis["findings"]:
            st.subheader("Findings")
            st.dataframe(
                pd.DataFrame(analysis["findings"]),
                use_container_width=True,
                hide_index=True
            )

        if analysis["file_findings"]:
            st.subheader("Affected Files")
            st.dataframe(
                pd.DataFrame(analysis["file_findings"]),
                use_container_width=True,
                hide_index=True
            )

        st.subheader("Recommendations")
        for recommendation in analysis["recommendations"]:
            st.write(f"- {recommendation}")


# ----------------------------------
# Cloud Audit
# ----------------------------------

elif page == "Cloud Audit":

    st.title("☁️ Cloud Evidence Audit")

    st.write(
        "Analyse supplied cloud deletion evidence using deterministic "
        "rules. No connection is made to any cloud provider."
    )

    deletion_confirmed = st.checkbox("Deletion confirmed by provider records")
    retention_active = st.checkbox("Retention policy / legal hold active")
    evidence_complete = st.checkbox("Cloud evidence is complete")

    def _lines(label):
        raw = st.text_area(label, help="One item per line", height=80)
        return [l.strip() for l in raw.splitlines() if l.strip()]

    residual_objects = _lines("Residual objects found")
    retained_versions = _lines("Retained versions found")
    backup_copies = _lines("Backup copies found")
    locations_checked = _lines("Storage locations checked")

    if st.button("☁️ Analyse Cloud Evidence"):

        cloud_evidence = {
            "deletion_confirmed": deletion_confirmed,
            "residual_objects": residual_objects,
            "retained_versions": retained_versions,
            "backup_copies": backup_copies,
            "retention_active": retention_active,
            "locations_checked": locations_checked,
            "evidence_complete": evidence_complete,
        }

        result = analyze_cloud_evidence(cloud_evidence)
        result["verification_id"] = str(uuid.uuid4())

        log_event(
            event="CLOUD_DELETION_VERIFICATION_COMPLETED",
            audit_id=result["verification_id"],
            status=result["verification_status"],
            details=result,
        )
        record_custody_event(
            audit_id=result["verification_id"],
            action="CLOUD_DELETION_VERIFICATION_COMPLETED",
            actor="VANISH_SYSTEM",
            details={
                "verification_status": result["verification_status"],
                "risk_level": result["risk_level"],
                "cloud_analysis": result,
            },
        )

        st.session_state["cloud_result"] = result

    result = st.session_state.get("cloud_result")

    if result:

        st.divider()

        status = result["verification_status"]

        if status == "VERIFIED":
            st.success("VERIFIED")
        elif status == "FAILED":
            st.error("FAILED")
        else:
            st.info("INCONCLUSIVE")

        st.write(f"**Risk level:** {result['risk_level']}")
        st.write(result["summary"])

        if result.get("findings"):
            st.dataframe(
                pd.DataFrame(result["findings"]),
                use_container_width=True,
                hide_index=True
            )

        st.subheader("Recommendations")
        for recommendation in result["recommendations"]:
            st.write(f"- {recommendation}")

        st.caption(
            "Supplied-evidence analysis only; it does not establish "
            "permanent erasure across all cloud systems."
        )


# ----------------------------------
# Chain of Custody
# ----------------------------------

elif page == "Chain of Custody":

    st.title("🔗 Chain of Custody")

    st.write(
        "Hash-chained record of every evidence handling event. "
        "Each event stores the SHA-256 of the previous one, so "
        "tampering breaks the chain."
    )

    if st.button("🔍 Verify Custody Chain"):
        st.session_state["chain_result"] = verify_custody_chain()

    chain = st.session_state.get("chain_result")

    if chain:

        if chain["status"] == "CHAIN_VERIFIED":
            st.success("CHAIN VERIFIED")
        elif chain["status"] == "EMPTY":
            st.info("No custody events recorded yet.")
        else:
            st.error("CHAIN INTEGRITY FAILURE")

        c1, c2, c3 = st.columns(3)
        c1.metric("Total Events", chain["total_events"])
        c2.metric("Verified", chain["verified_events"])
        c3.metric("Tampered", chain["tampered_events"])

        if chain.get("errors"):
            st.dataframe(
                pd.DataFrame(chain["errors"]),
                use_container_width=True,
                hide_index=True
            )

    st.divider()
    st.subheader("Custody Events")

    events = get_custody_events()[::-1]

    if events:
        st.dataframe(
            pd.DataFrame([
                {
                    "timestamp": e["timestamp"],
                    "action": e["action"],
                    "actor": e["actor"],
                    "audit_id": e["audit_id"],
                    "evidence_id": e.get("evidence_id"),
                    "event_hash": e["event_hash"],
                }
                for e in events
            ]),
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No custody events recorded yet.")


# ----------------------------------
# Forensic Reports
# ----------------------------------

elif page == "Forensic Reports":

    st.title("📄 Forensic Reports")

    st.write(
        "Generate a forensic report combining integrity results, "
        "the erasure assessment and rules-based analysis."
    )

    if st.button("📝 Generate Forensic Report"):

        integrity_results = verify_all_evidence()

        if not integrity_results:
            st.warning("No evidence records found. Run a scan first.")
        else:
            st.session_state["hash_results"] = integrity_results

            generated = generate_integrity_report(
                integrity_results,
                st.session_state.get("erasure_result")
            )

            rid = generated["report"]["report_id"]

            log_event(
                event="REPORT_GENERATED",
                audit_id=rid,
                status="SUCCESS",
                details={"report_path": generated["report_path"]},
            )
            record_custody_event(
                audit_id=rid,
                action="REPORT_GENERATED",
                actor="VANISH_SYSTEM",
                details={
                    "report_path": generated["report_path"],
                    "report_hash": generated["report_hash"],
                    "hash_algorithm": generated["hash_algorithm"],
                },
            )

            st.session_state["generated_report"] = generated

    generated = st.session_state.get("generated_report")

    if generated:

        report = generated["report"]

        st.divider()
        st.success(f"Report generated: {report['report_id']}")

        summary = report["summary"]

        if summary["overall_status"] == "INTEGRITY_VERIFIED":
            st.success("INTEGRITY VERIFIED")
        else:
            st.error(summary["overall_status"].replace("_", " "))

        st.write(report["forensic_analysis"]["summary"])
        st.caption(f"Saved to: {generated['report_path']}")
        st.caption(f"Report SHA-256: {generated['report_hash']}")

        st.download_button(
            "⬇️ Download Report (JSON)",
            data=json.dumps(report, indent=4, default=str),
            file_name=f"{report['report_id']}_report.json",
            mime="application/json"
        )

        with st.expander("View full report"):
            st.json(report)

    # Integrity check of stored reports against the custody chain
    st.divider()
    st.subheader("Verify Stored Report Integrity")

    report_files = sorted(
        Path(__file__).resolve().parent.glob("reports/**/*.json")
    )

    if report_files:

        chosen = st.selectbox(
            "Select a stored report",
            report_files,
            format_func=lambda p: p.name
        )

        if st.button("🔐 Verify Report Hash"):

            expected = None

            for event in get_custody_events():
                d = event.get("details", {})
                if (
                    event["action"] in (
                        "REPORT_GENERATED",
                        "SANITIZATION_REPORT_GENERATED"
                    )
                    and Path(d.get("report_path", "")).resolve()
                    == chosen.resolve()
                ):
                    expected = d.get("report_hash")

            check = verify_report_integrity(chosen, expected)
            state = check["integrity_status"]

            if state == "VERIFIED":
                st.success("VERIFIED - report matches custody record")
            elif state == "TAMPERED":
                st.error("TAMPERED - report differs from custody record")

                log_event(
                    event="REPORT_INTEGRITY_FAILURE",
                    status="FAILED",
                    details={
                        "report_path": str(chosen),
                        "expected_hash": expected,
                        "actual_hash": check["actual_hash"],
                    },
                )
                record_custody_event(
                    audit_id=chosen.stem,
                    action="REPORT_INTEGRITY_FAILURE",
                    actor="VANISH_SYSTEM",
                    details={
                        "report_path": str(chosen),
                        "expected_hash": expected,
                        "actual_hash": check["actual_hash"],
                    },
                )
            else:
                st.warning(f"{state} - no trusted hash found in custody chain")

            st.caption(f"Actual SHA-256: {check['actual_hash']}")
    else:
        st.info("No stored reports yet.")


# ----------------------------------
# Footer
# ----------------------------------

st.sidebar.divider()

st.sidebar.caption(
    "VANISH Research Prototype | Version 1.0"
)

st.sidebar.caption(
    f"Session: {datetime.now().strftime('%d-%m-%Y %H:%M')}"
)
