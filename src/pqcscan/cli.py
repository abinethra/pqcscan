"""Typer + Rich command-line interface for pqcscan."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict
from enum import StrEnum
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.table import Table

from pqcscan import __version__
from pqcscan.cbom import cbom_to_json
from pqcscan.models import Finding, QuantumStatus, Severity
from pqcscan.report import generate_markdown_report
from pqcscan.rules import RuleValidationError, load_rules
from pqcscan.scanners import scan_repository
from pqcscan.scoring import MoscaParams, default_mosca_params, load_policy, score_findings

app = typer.Typer(
    name="pqcscan",
    help="Scan repositories for quantum-vulnerable cryptography and export CycloneDX 1.6 CBOMs.",
    no_args_is_help=True,
)


class OutputFormat(StrEnum):
    TABLE = "table"
    JSON = "json"
    CBOM = "cbom"
    MD = "md"


class FailOnLevel(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


_SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

_SEVERITY_STYLES: dict[Severity, str] = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "green",
}


def _finding_to_dict(finding: Finding) -> dict[str, Any]:
    raw = asdict(finding)
    raw["purpose"] = finding.purpose.value
    raw["status"] = finding.status.value
    raw["severity"] = finding.severity.value
    raw["confidence"] = finding.confidence.value
    raw["file_context"] = finding.file_context.value
    return raw


def _build_json_payload(
    findings: list[Finding],
    target: Path,
    mosca: MoscaParams,
) -> str:
    counts = Counter(f.severity.value for f in findings)
    actionable = sum(
        1
        for f in findings
        if f.status not in (QuantumStatus.QUANTUM_SAFE, QuantumStatus.HYBRID)
    )
    payload = {
        "tool": "pqcscan",
        "version": __version__,
        "target": target.as_posix(),
        "mosca": asdict(mosca),
        "summary": {
            "total_findings": len(findings),
            "actionable_findings": actionable,
            "max_score": max((f.score for f in findings), default=0),
            "severity_counts": dict(counts),
        },
        "findings": [_finding_to_dict(f) for f in findings],
    }
    return json.dumps(payload, indent=2)


def _render_findings_table(findings: list[Finding], console: Console, target: Path) -> None:
    table = Table(
        title=f"pqcscan Findings — {target.as_posix()} ({len(findings)} total)",
        show_lines=False,
    )
    table.add_column("Score", justify="right", style="bold")
    table.add_column("Severity")
    table.add_column("Location")
    table.add_column("Algorithm")
    table.add_column("Purpose")
    table.add_column("Status")
    table.add_column("Confidence")
    table.add_column("Remediation")

    for f in findings:
        sev_style = _SEVERITY_STYLES.get(f.severity, "")
        alg_label = f"{f.algorithm} ({f.key_size}b)" if f.key_size else f.algorithm
        table.add_row(
            str(f.score),
            f"[{sev_style}]{f.severity.value.upper()}[/{sev_style}]" if sev_style else f.severity.value.upper(),
            f"{f.file}:{f.line}",
            alg_label,
            f.purpose.value,
            f.status.value,
            f.confidence.value,
            f.remediation,
        )

    console.print(table)


@app.command()
def scan(
    path: Path = typer.Argument(
        ...,
        exists=True,
        readable=True,
        help="File or repository directory to scan.",
    ),
    output_format: OutputFormat = typer.Option(
        OutputFormat.TABLE,
        "--format",
        "-f",
        case_sensitive=False,
        help="Output format: table|json|cbom|md",
    ),
    out: Path | None = typer.Option(
        None,
        "--out",
        "-o",
        help="Write output to FILE instead of stdout.",
    ),
    exclude: list[str] | None = typer.Option(
        None,
        "--exclude",
        help="Glob pattern(s) of files to exclude from scanning.",
    ),
    rules_dir: Path | None = typer.Option(
        None,
        "--rules",
        help="Directory containing custom YAML rule files.",
    ),
    fail_on: FailOnLevel | None = typer.Option(
        None,
        "--fail-on",
        case_sensitive=False,
        help="Exit with code 1 if any finding meets or exceeds LEVEL (critical|high|medium|low).",
    ),
    lifetime_years: int | None = typer.Option(
        None,
        "--lifetime-years",
        min=0,
        help="Mosca data lifetime in years (X).",
    ),
    migration_years: int | None = typer.Option(
        None,
        "--migration-years",
        min=0,
        help="Mosca migration duration in years (Y).",
    ),
) -> None:
    """Scan a repository or file for classical and post-quantum cryptography."""
    err_console = Console(stderr=True)
    try:
        loaded_rules = load_rules(rules_dir=rules_dir)
        policy = load_policy()
        base_mosca = default_mosca_params(policy)
        mosca = MoscaParams(
            data_lifetime_years=(
                lifetime_years if lifetime_years is not None else base_mosca.data_lifetime_years
            ),
            migration_years=(
                migration_years if migration_years is not None else base_mosca.migration_years
            ),
            quantum_arrival_year=base_mosca.quantum_arrival_year,
        )
        raw_findings = scan_repository(path, rules=loaded_rules, exclude_globs=exclude)
        scored = score_findings(raw_findings, policy=policy, mosca=mosca)
    except (RuleValidationError, FileNotFoundError, ValueError) as exc:
        err_console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    if output_format is OutputFormat.TABLE:
        if out is not None:
            out.parent.mkdir(parents=True, exist_ok=True)
            with out.open("w", encoding="utf-8") as fh:
                file_console = Console(file=fh, no_color=True, width=140)
                _render_findings_table(scored, file_console, path)
        else:
            _render_findings_table(scored, Console(), path)
    else:
        if output_format is OutputFormat.JSON:
            rendered = _build_json_payload(scored, path, mosca)
        elif output_format is OutputFormat.CBOM:
            rendered = cbom_to_json(scored, target=str(path))
        else:
            rendered = generate_markdown_report(
                scored,
                target=str(path),
                mosca=mosca,
                policy=policy,
            )

        if out is not None:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(rendered, encoding="utf-8")
        else:
            typer.echo(rendered)

    if fail_on is not None:
        threshold = _SEVERITY_RANK[fail_on.value]
        if any(_SEVERITY_RANK.get(f.severity.value, 0) >= threshold for f in scored):
            raise typer.Exit(code=1)


@app.command()
def rules(
    rules_dir: Path | None = typer.Option(
        None,
        "--rules",
        help="Optional directory containing custom YAML rule files.",
    ),
) -> None:
    """List all loaded YAML detection rules."""
    err_console = Console(stderr=True)
    try:
        loaded = load_rules(rules_dir=rules_dir)
    except RuleValidationError as exc:
        err_console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    table = Table(title=f"Loaded pqcscan Rules ({len(loaded)} total)")
    table.add_column("ID", style="bold cyan")
    table.add_column("Algorithm")
    table.add_column("Purpose")
    table.add_column("Status")
    table.add_column("Confidence")
    table.add_column("NIST", justify="right")
    table.add_column("File Globs")

    for r in loaded:
        table.add_row(
            r.id,
            r.algorithm,
            r.purpose.value,
            r.status.value,
            r.confidence.value,
            str(r.target_nist_category),
            ", ".join(r.file_globs),
        )

    Console().print(table)


if __name__ == "__main__":
    app()
