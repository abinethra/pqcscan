"""Streamlit web application for pqcscan repository scanning and CBOM/report export."""

from __future__ import annotations

import hashlib
import io
import stat
import tempfile
import zipfile
from collections import Counter
from collections.abc import Sequence
from pathlib import Path, PurePosixPath
from typing import Any

import altair as alt
import pandas as pd
import streamlit as st

from pqcscan.cbom import cbom_to_json
from pqcscan.models import Finding, QuantumStatus, Severity
from pqcscan.report import generate_markdown_report
from pqcscan.rules import RuleValidationError, load_rules
from pqcscan.scanners import scan_repository
from pqcscan.scoring import MoscaParams, default_mosca_params, load_policy, score_findings

MAX_ZIP_UNCOMPRESSED_BYTES = 50 * 1024 * 1024  # 50 MB


class UnsafeZipError(ValueError):
    """Raised when an uploaded ZIP archive attempts path traversal or exceeds safety limits."""


def safe_extract_zip(
    zip_bytes: bytes,
    dest_dir: Path,
    max_total_bytes: int = MAX_ZIP_UNCOMPRESSED_BYTES,
) -> Path:
    """Safely extract ZIP archive bytes into dest_dir while blocking path traversal and symlinks."""
    dest_root = dest_dir.resolve()
    total_size = 0

    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes))
    except zipfile.BadZipFile as exc:
        raise UnsafeZipError("Uploaded file is not a valid ZIP archive.") from exc

    with zf:
        for info in zf.infolist():
            raw_name = info.filename
            if not raw_name:
                continue

            # Reject Windows drive letters, leading slashes, backslashes, or '..' segments
            normalized_slashes = raw_name.replace("\\", "/")
            if normalized_slashes.startswith("/") or (
                len(normalized_slashes) >= 2 and normalized_slashes[1] == ":"
            ):
                raise UnsafeZipError(f"Blocked unsafe absolute path in ZIP: {raw_name!r}")

            posix_path = PurePosixPath(normalized_slashes)
            if posix_path.is_absolute() or ".." in posix_path.parts:
                raise UnsafeZipError(f"Blocked path traversal entry in ZIP: {raw_name!r}")

            # Reject symlinks encoded in Unix external attributes
            unix_mode = info.external_attr >> 16
            if unix_mode and stat.S_ISLNK(unix_mode):
                raise UnsafeZipError(f"Blocked symlink entry in ZIP: {raw_name!r}")

            target_path = (dest_root / Path(*posix_path.parts)).resolve()
            if target_path != dest_root and not target_path.is_relative_to(dest_root):
                raise UnsafeZipError(f"Blocked escaping path in ZIP: {raw_name!r}")

            if info.is_dir():
                target_path.mkdir(parents=True, exist_ok=True)
                continue

            total_size += info.file_size
            if total_size > max_total_bytes:
                raise UnsafeZipError(
                    f"ZIP uncompressed size exceeds {max_total_bytes // (1024 * 1024)} MB safety limit."
                )

            target_path.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, target_path.open("wb") as dst:
                bytes_written = 0
                while chunk := src.read(65536):
                    bytes_written += len(chunk)
                    if total_size - info.file_size + bytes_written > max_total_bytes:
                        raise UnsafeZipError("ZIP uncompressed stream exceeded safety limit.")
                    dst.write(chunk)

    return dest_root


def compute_readiness_score(findings: Sequence[Finding]) -> int:
    """Return 0-100 PQC readiness score (100 = fully quantum-ready, 0 = severe exposure)."""
    if not findings:
        return 100
    avg_risk = sum(f.score for f in findings) / len(findings)
    return max(0, min(100, round(100 - avg_risk)))


@st.cache_data(show_spinner="Scanning local repository...")
def _scan_local_cached(
    path_str: str,
    exclude_globs: tuple[str, ...],
    refresh_token: int,
) -> list[Finding]:
    _ = refresh_token  # cache-busting hook when user triggers Re-scan
    rules = load_rules()
    return scan_repository(path_str, rules=rules, exclude_globs=exclude_globs or None)


@st.cache_data(show_spinner="Extracting and scanning uploaded ZIP...")
def _scan_zip_cached(
    zip_sha256: str,
    zip_bytes: bytes,
    exclude_globs: tuple[str, ...],
) -> list[Finding]:
    _ = zip_sha256
    rules = load_rules()
    with tempfile.TemporaryDirectory(prefix="pqcscan_zip_") as tmp_dir:
        extracted_root = safe_extract_zip(zip_bytes, Path(tmp_dir))
        return scan_repository(extracted_root, rules=rules, exclude_globs=exclude_globs or None)


def _render_charts(findings: Sequence[Finding]) -> None:
    if not findings:
        st.info("No findings to chart.")
        return

    col1, col2, col3 = st.columns(3)

    with col1:
        st.subheader("By Algorithm")
        alg_counts = Counter(f.algorithm for f in findings)
        alg_df = pd.DataFrame(
            [{"Algorithm": alg, "Count": cnt} for alg, cnt in alg_counts.most_common(12)]
        )
        chart_alg = (
            alt.Chart(alg_df)
            .mark_bar(cornerRadiusTopRight=4, cornerRadiusBottomRight=4)
            .encode(
                x=alt.X("Count:Q", title="Findings"),
                y=alt.Y("Algorithm:N", sort="-x", title=None),
                tooltip=["Algorithm", "Count"],
            )
            .properties(height=280)
        )
        st.altair_chart(chart_alg, use_container_width=True)

    with col2:
        st.subheader("By Severity")
        sev_order = ["Critical", "High", "Medium", "Low", "Info"]
        sev_colors = ["#d62728", "#ff7f0e", "#f2c12e", "#17becf", "#2ca02c"]
        sev_counts = Counter(f.severity.value.capitalize() for f in findings)
        sev_df = pd.DataFrame(
            [{"Severity": s, "Count": sev_counts.get(s, 0)} for s in sev_order]
        )
        chart_sev = (
            alt.Chart(sev_df)
            .mark_bar(cornerRadiusTopLeft=4, cornerRadiusTopRight=4)
            .encode(
                x=alt.X("Severity:N", sort=sev_order, title=None),
                y=alt.Y("Count:Q", title="Findings"),
                color=alt.Color(
                    "Severity:N",
                    scale=alt.Scale(domain=sev_order, range=sev_colors),
                    legend=None,
                ),
                tooltip=["Severity", "Count"],
            )
            .properties(height=280)
        )
        st.altair_chart(chart_sev, use_container_width=True)

    with col3:
        st.subheader("Vulnerable vs Safe")
        vulnerable_count = sum(
            1
            for f in findings
            if f.status in (QuantumStatus.SHOR_BROKEN, QuantumStatus.GROVER_WEAKENED)
        )
        safe_count = sum(
            1
            for f in findings
            if f.status in (QuantumStatus.QUANTUM_SAFE, QuantumStatus.HYBRID)
        )
        info_count = len(findings) - vulnerable_count - safe_count
        donut_rows = [
            {"Category": "Quantum-Vulnerable", "Count": vulnerable_count},
            {"Category": "Quantum-Safe / Hybrid", "Count": safe_count},
        ]
        if info_count > 0:
            donut_rows.append({"Category": "Info / Hygiene", "Count": info_count})
        donut_df = pd.DataFrame(donut_rows)
        chart_donut = (
            alt.Chart(donut_df)
            .mark_arc(innerRadius=55, outerRadius=100)
            .encode(
                theta=alt.Theta("Count:Q"),
                color=alt.Color(
                    "Category:N",
                    scale=alt.Scale(
                        domain=["Quantum-Vulnerable", "Quantum-Safe / Hybrid", "Info / Hygiene"],
                        range=["#d62728", "#2ca02c", "#7f7f7f"],
                    ),
                    legend=alt.Legend(orient="bottom"),
                ),
                tooltip=["Category", "Count"],
            )
            .properties(height=280)
        )
        st.altair_chart(chart_donut, use_container_width=True)


def _render_findings_and_inspector(findings: Sequence[Finding]) -> None:
    if not findings:
        st.success("No cryptographic findings detected for this target.")
        return

    with st.expander("Filter Findings", expanded=True):
        f_col1, f_col2, f_col3, f_col4 = st.columns(4)
        all_severities = [s.value for s in Severity]
        all_statuses = [s.value for s in QuantumStatus]
        all_purposes = sorted({f.purpose.value for f in findings})

        sel_sev = f_col1.multiselect("Severity", all_severities, default=all_severities)
        sel_status = f_col2.multiselect("Status", all_statuses, default=all_statuses)
        sel_purpose = f_col3.multiselect("Purpose", all_purposes, default=all_purposes)
        search_text = f_col4.text_input("Search file / algorithm", value="").strip().lower()

    filtered = [
        f
        for f in findings
        if f.severity.value in sel_sev
        and f.status.value in sel_status
        and f.purpose.value in sel_purpose
        and (
            not search_text
            or search_text in f.file.lower()
            or search_text in f.algorithm.lower()
            or search_text in f.rule_id.lower()
        )
    ]

    st.caption(f"Showing {len(filtered)} of {len(findings)} findings")
    if not filtered:
        st.warning("No findings match the current filters.")
        return

    table_df = pd.DataFrame(
        [
            {
                "Score": f.score,
                "Severity": f.severity.value.upper(),
                "File": f.file,
                "Line": f.line,
                "Algorithm": f"{f.algorithm} ({f.key_size}b)" if f.key_size else f.algorithm,
                "Purpose": f.purpose.value,
                "Status": f.status.value,
                "Confidence": f.confidence.value,
                "Context": f.file_context.value,
                "NIST": f.nist_level,
            }
            for f in filtered
        ]
    )
    st.dataframe(table_df, use_container_width=True, hide_index=True)

    st.divider()
    st.subheader("Snippet & Explainable Score Breakdown")
    options = list(range(len(filtered)))
    selected_idx = st.selectbox(
        "Select a finding to inspect",
        options=options,
        format_func=lambda idx: (
            f"[{filtered[idx].score}] {filtered[idx].severity.value.upper()} — "
            f"{filtered[idx].file}:{filtered[idx].line} ({filtered[idx].algorithm})"
        ),
    )
    selected = filtered[selected_idx]

    left, right = st.columns([3, 2])
    with left:
        st.markdown(
            f"**Rule:** `{selected.rule_id}` · **Status:** `{selected.status.value}` · "
            f"**Confidence:** `{selected.confidence.value}` · **Context:** `{selected.file_context.value}` · "
            f"**Target NIST Category:** `{selected.nist_level}`"
        )
        st.code(selected.snippet, line_numbers=False)
        st.info(f"**Remediation:** {selected.remediation}")

    with right:
        st.metric("Priority Score", f"{selected.score} / 100", delta=selected.severity.value.upper())
        breakdown_rows = [
            {"Factor": factor.replace("_", " ").title(), "Points": pts}
            for factor, pts in selected.score_breakdown.items()
        ]
        breakdown_rows.append({"Factor": "Total", "Points": sum(selected.score_breakdown.values())})
        st.dataframe(pd.DataFrame(breakdown_rows), use_container_width=True, hide_index=True)


def _render_roadmap_tab(findings: Sequence[Finding]) -> None:
    actionable = [
        f
        for f in findings
        if f.status not in (QuantumStatus.QUANTUM_SAFE, QuantumStatus.HYBRID)
    ]
    now_items = [f for f in actionable if f.severity in (Severity.CRITICAL, Severity.HIGH)]
    next_items = [f for f in actionable if f.severity is Severity.MEDIUM]
    later_items = [f for f in actionable if f.severity in (Severity.LOW, Severity.INFO)]

    def _render_bucket(title: str, subtitle: str, bucket: Sequence[Finding]) -> None:
        st.subheader(title)
        st.caption(subtitle)
        if not bucket:
            st.write("No items in this phase.")
            return
        grouped: dict[tuple[str, str], list[Finding]] = {}
        for item in bucket:
            grouped.setdefault((item.algorithm, item.remediation), []).append(item)
        for (alg, remediation), items in grouped.items():
            max_s = max(i.score for i in items)
            files_preview = ", ".join(sorted({i.file for i in items})[:5])
            st.markdown(
                f"- **{alg}** (max score **{max_s}**, {len(items)} occurrence(s) in `{files_preview}`): "
                f"{remediation}"
            )

    col_now, col_next, col_later = st.columns(3)
    with col_now:
        _render_bucket(
            "Now",
            "Immediate — Critical & High (Score 60–100)",
            now_items,
        )
    with col_next:
        _render_bucket(
            "Next",
            "Near-Term — Medium (Score 30–59, pre-2030 deprecation)",
            next_items,
        )
    with col_later:
        _render_bucket(
            "Later",
            "Lifecycle Hygiene — Low / Info (Score <30)",
            later_items,
        )


def main() -> None:
    st.set_page_config(
        page_title="pqcscan — Post-Quantum Crypto Scanner & CBOM",
        layout="wide",
    )
    st.title("pqcscan — Post-Quantum Cryptography Scanner")
    st.caption(
        "Scan repositories for quantum-vulnerable cryptography, compute Mosca-informed priority scores, "
        "and export CycloneDX 1.6 CBOMs."
    )

    policy = load_policy()
    defaults = default_mosca_params(policy)

    if "refresh_token" not in st.session_state:
        st.session_state["refresh_token"] = 0

    with st.sidebar:
        st.header("Scan Target")
        default_repo = (
            "sample_vulnerable_repo"
            if Path("sample_vulnerable_repo").is_dir()
            else "."
        )
        source_mode = st.radio("Input Source", ["Local Path", "Upload ZIP"], horizontal=True)
        local_path = ""
        uploaded_zip = None
        if source_mode == "Local Path":
            local_path = st.text_input("Repository or File Path", value=default_repo)
            if st.button("Re-scan Path", use_container_width=True):
                st.session_state["refresh_token"] += 1
        else:
            uploaded_zip = st.file_uploader("Upload repository (.zip)", type=["zip"])

        exclude_raw = st.text_input(
            "Exclude globs (comma-separated)",
            value="",
            help="Example: *.min.js, vendor/*, *.test.ts",
        )
        exclude_globs = tuple(g.strip() for g in exclude_raw.split(",") if g.strip())

        st.divider()
        st.header("Mosca Parameters (Live Re-score)")
        lifetime_years = st.slider(
            "Data Lifetime (X years)",
            min_value=1,
            max_value=30,
            value=defaults.data_lifetime_years,
        )
        migration_years = st.slider(
            "Migration Duration (Y years)",
            min_value=1,
            max_value=15,
            value=defaults.migration_years,
        )
        quantum_arrival_year = st.slider(
            "Quantum Arrival Year (Z)",
            min_value=2027,
            max_value=2045,
            value=defaults.quantum_arrival_year,
        )
        mosca = MoscaParams(
            data_lifetime_years=lifetime_years,
            migration_years=migration_years,
            quantum_arrival_year=quantum_arrival_year,
        )

    raw_findings: list[Finding] = []
    target_label = "."
    scan_error: str | None = None

    try:
        if source_mode == "Local Path":
            if not local_path.strip():
                st.info("Enter a local repository path in the sidebar to run a scan.")
                return
            target_path = Path(local_path.strip())
            if not target_path.exists():
                st.error(f"Path does not exist: {target_path}")
                return
            target_label = target_path.as_posix()
            raw_findings = _scan_local_cached(
                str(target_path.resolve()),
                exclude_globs,
                st.session_state["refresh_token"],
            )
        else:
            if uploaded_zip is None:
                st.info("Upload a `.zip` repository archive in the sidebar to run a scan.")
                return
            zip_bytes = uploaded_zip.getvalue()
            zip_sha256 = hashlib.sha256(zip_bytes).hexdigest()
            target_label = uploaded_zip.name
            raw_findings = _scan_zip_cached(zip_sha256, zip_bytes, exclude_globs)
    except (UnsafeZipError, RuleValidationError, FileNotFoundError, ValueError) as exc:
        scan_error = str(exc)

    if scan_error:
        st.error(f"Scan failed: {scan_error}")
        return

    scored = score_findings(raw_findings, policy=policy, mosca=mosca)

    total_count = len(scored)
    vuln_count = sum(
        1
        for f in scored
        if f.status in (QuantumStatus.SHOR_BROKEN, QuantumStatus.GROVER_WEAKENED)
    )
    vuln_pct = (vuln_count / total_count * 100.0) if total_count else 0.0
    critical_count = sum(1 for f in scored if f.severity is Severity.CRITICAL)
    readiness = compute_readiness_score(scored)

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Total Findings", total_count)
    m2.metric("% Quantum-Vulnerable", f"{vuln_pct:.1f}%")
    m3.metric("Critical Findings", critical_count)
    m4.metric("PQC Readiness Score", f"{readiness} / 100")

    dl_col1, dl_col2, _ = st.columns([1, 1, 3])
    cbom_payload = cbom_to_json(scored, target=target_label)
    md_payload = generate_markdown_report(
        scored,
        target=target_label,
        mosca=mosca,
        policy=policy,
    )
    dl_col1.download_button(
        label="Download CBOM (CycloneDX 1.6 JSON)",
        data=cbom_payload,
        file_name="cbom.json",
        mime="application/json",
        use_container_width=True,
    )
    dl_col2.download_button(
        label="Download Markdown Report",
        data=md_payload,
        file_name="pqcscan-report.md",
        mime="text/markdown",
        use_container_width=True,
    )

    tab_overview, tab_findings, tab_roadmap = st.tabs(
        ["Charts & Overview", "Findings & Snippet Viewer", "Now / Next / Later Roadmap"]
    )
    with tab_overview:
        _render_charts(scored)
    with tab_findings:
        _render_findings_and_inspector(scored)
    with tab_roadmap:
        _render_roadmap_tab(scored)


if __name__ == "__main__":
    main()
