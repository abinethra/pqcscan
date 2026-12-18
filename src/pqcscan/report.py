"""Markdown migration posture report generator for pqcscan."""

from __future__ import annotations

import datetime as dt
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from pqcscan.models import Finding, QuantumStatus, Severity
from pqcscan.scoring import MoscaParams, default_mosca_params, load_policy


def _escape_md(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


def _format_breakdown(breakdown: dict[str, int]) -> str:
    if not breakdown:
        return "-"
    parts = [f"{k}={v:+d}" if k != "status_base" else f"{k}={v}" for k, v in breakdown.items() if v != 0]
    return ", ".join(parts) if parts else "all=0"


def _dedupe_roadmap_items(findings: Sequence[Finding]) -> list[str]:
    seen: set[tuple[str, str]] = set()
    lines: list[str] = []
    for f in findings:
        key = (f.algorithm, f.remediation)
        if key in seen:
            continue
        seen.add(key)
        matching_files = sorted({item.file for item in findings if item.algorithm == f.algorithm and item.remediation == f.remediation})
        file_list = ", ".join(f"`{name}`" for name in matching_files[:4])
        if len(matching_files) > 4:
            file_list += f" (+{len(matching_files) - 4} more)"
        lines.append(
            f"- **{f.algorithm}** (max score **{f.score}**, {file_list}): {f.remediation}"
        )
    return lines


def generate_markdown_report(
    findings: Sequence[Finding],
    target: str = ".",
    mosca: MoscaParams | None = None,
    policy: dict[str, Any] | None = None,
) -> str:
    """Render a complete Markdown PQC migration report with summary, severity table, top 10, and roadmap."""
    pol = policy if policy is not None else load_policy()
    mosca_cfg = mosca if mosca is not None else default_mosca_params(pol)
    timestamp = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    target_display = Path(target).as_posix()

    ordered = sorted(findings, key=lambda f: (-f.score, f.file, f.line, f.rule_id))
    total = len(ordered)
    compliant = [
        f for f in ordered if f.status in (QuantumStatus.QUANTUM_SAFE, QuantumStatus.HYBRID)
    ]
    actionable = [
        f for f in ordered if f.status not in (QuantumStatus.QUANTUM_SAFE, QuantumStatus.HYBRID)
    ]
    max_score = max((f.score for f in ordered), default=0)
    avg_vuln_score = (
        round(sum(f.score for f in actionable) / len(actionable), 1)
        if actionable
        else 0.0
    )

    severity_counts = Counter(f.severity for f in ordered)
    nist = pol.get("standards", {}).get("nist_ir_8547", {})
    deprecate_year = nist.get("deprecate_year", 2030)
    disallow_year = nist.get("disallow_year", 2035)

    lines: list[str] = [
        "# PQC Migration Posture Report",
        "",
        "## Summary",
        "",
        f"- **Target**: `{target_display}`",
        f"- **Generated**: {timestamp}",
        f"- **Total Findings**: {total} ({len(actionable)} require action / review, {len(compliant)} quantum-safe or hybrid)",
        f"- **Highest Priority Score**: {max_score} / 100",
        f"- **Average Actionable Score**: {avg_vuln_score} / 100",
        (
            f"- **Mosca Inputs**: data lifetime `{mosca_cfg.data_lifetime_years}y`, "
            f"migration `{mosca_cfg.migration_years}y`, quantum arrival `{mosca_cfg.quantum_arrival_year}`"
        ),
        (
            f"- **Policy Benchmarks**: NIST IR 8547 (deprecate `{deprecate_year}`, disallow `{disallow_year}`) "
            "and NSA CNSA 2.0 (2025–2035 milestones)"
        ),
        "",
        "## Severity Table",
        "",
        "| Severity | Score Range | Count | Share |",
        "| --- | --- | ---: | ---: |",
    ]

    severity_rows = [
        (Severity.CRITICAL, "80–100"),
        (Severity.HIGH, "60–79"),
        (Severity.MEDIUM, "30–59"),
        (Severity.LOW, "1–29"),
        (Severity.INFO, "0 / Info"),
    ]
    for sev, score_range in severity_rows:
        count = severity_counts.get(sev, 0)
        pct = f"{(count / total) * 100:.1f}%" if total else "0.0%"
        lines.append(f"| {sev.value.capitalize()} | {score_range} | {count} | {pct} |")

    lines.extend(["", "## Top 10 Findings", ""])
    top_findings = [f for f in ordered if f.score > 0][:10] or ordered[:10]
    if not top_findings:
        lines.append("_No cryptographic findings detected._")
    else:
        lines.extend(
            [
                "| # | Score | Severity | Location | Algorithm | Purpose | Status | Confidence | Score Breakdown | Remediation |",
                "| ---: | ---: | --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for idx, f in enumerate(top_findings, start=1):
            alg_display = f"{f.algorithm} ({f.key_size}-bit)" if f.key_size else f.algorithm
            location = f"`{f.file}:{f.line}`"
            lines.append(
                "| "
                + " | ".join(
                    [
                        str(idx),
                        str(f.score),
                        f.severity.value.capitalize(),
                        _escape_md(location),
                        _escape_md(alg_display),
                        f.purpose.value,
                        f.status.value,
                        f.confidence.value,
                        _escape_md(_format_breakdown(f.score_breakdown)),
                        _escape_md(f.remediation),
                    ]
                )
                + " |"
            )

    now_items = [
        f
        for f in actionable
        if f.severity in (Severity.CRITICAL, Severity.HIGH)
    ]
    next_items = [f for f in actionable if f.severity is Severity.MEDIUM]
    later_items = [
        f for f in actionable if f.severity in (Severity.LOW, Severity.INFO)
    ]

    lines.extend(["", "## Migration Roadmap (Now / Next / Later)", ""])

    lines.append("### Now (Immediate — Critical & High Priority, Score 60–100)")
    lines.append("")
    if now_items:
        lines.extend(_dedupe_roadmap_items(now_items))
    else:
        lines.append("- No critical or high-priority quantum exposures detected.")

    lines.extend(["", "### Next (Near-Term — Medium Priority, Score 30–59, Pre-2030 Deprecation)", ""])
    if next_items:
        lines.extend(_dedupe_roadmap_items(next_items))
    else:
        lines.append("- No medium-priority migration items detected.")

    lines.extend(["", "### Later (Monitoring & Lifecycle Hygiene — Low / Info, Score <30)", ""])
    if later_items:
        lines.extend(_dedupe_roadmap_items(later_items))
    else:
        lines.append("- No low-priority or informational hygiene items pending.")

    lines.append("")
    return "\n".join(lines)


__all__ = ["generate_markdown_report"]
