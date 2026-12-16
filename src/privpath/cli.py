"""Command-line interface for privpath offline IAM escalation and UAR diff engine."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from privpath import __version__
from privpath.eval_graph import find_escalation_paths, find_toxic_combos, scan_snapshot
from privpath.ingest import compute_snapshot_sha256, load_snapshot, parse_policy_document
from privpath.models import IamSnapshot, PolicyDoc, ScanReport, UarDiffReport
from privpath.uar_diff import diff_snapshots, to_markdown, to_sarif, to_uar_csv

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_POLICY_FAILURE = 2

_SEVERITY_RANK: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def _write_text(path: Path, content: str) -> None:
    """Write UTF-8 text to path, creating parent directories if needed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _emit_primary(content: str, out_path: Path | None, stdout: TextIO) -> None:
    """Emit primary output either to a file or to stdout."""
    if out_path is not None:
        _write_text(out_path, content)
    else:
        stdout.write(content)
        if content and not content.endswith("\n"):
            stdout.write("\n")


def _load_scp_docs(scp_paths: Sequence[str]) -> tuple[PolicyDoc, ...]:
    """Load one or more Service Control Policy JSON files as PolicyDocs."""
    docs: list[PolicyDoc] = []
    for raw_path in scp_paths:
        path = Path(raw_path)
        if not path.exists():
            raise FileNotFoundError(f"SCP file not found: {path}")
        raw_text = path.read_text(encoding="utf-8")
        try:
            payload = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON in SCP file {path}: {exc}") from exc
        doc = parse_policy_document(payload, name=path.stem, source=str(path))
        if doc is None:
            raise ValueError(f"Could not parse IAM policy document from SCP file: {path}")
        docs.append(doc)
    return tuple(docs)


def _attach_scps(snapshot: IamSnapshot, scp_paths: Sequence[str]) -> IamSnapshot:
    """Attach CLI-provided SCP documents to a snapshot and recompute its digest."""
    if not scp_paths:
        return snapshot
    extra_scps = _load_scp_docs(scp_paths)
    updated = snapshot.model_copy(update={"scps": (*snapshot.scps, *extra_scps)})
    return updated.model_copy(update={"sha256": compute_snapshot_sha256(updated)})


def _run_scan(snapshot: IamSnapshot, *, max_hops: int) -> ScanReport:
    """Execute a scan on snapshot, honoring custom max_hops when specified."""
    if max_hops == 6:
        return scan_snapshot(snapshot)
    escalation_paths = find_escalation_paths(snapshot, max_hops=max_hops)
    toxic_combos = find_toxic_combos(snapshot)
    controls = tuple(
        sorted(
            {
                *(ctrl for path in escalation_paths for ctrl in path.controls),
                *(ctrl for finding in toxic_combos for ctrl in finding.controls),
            }
        )
    )
    return ScanReport(
        snapshot_source=snapshot.source,
        snapshot_sha256=snapshot.sha256,
        principal_count=len(snapshot.principals),
        policy_count=len(snapshot.policies),
        escalation_paths=escalation_paths,
        toxic_combos=toxic_combos,
        warnings=snapshot.warnings,
        controls=controls,
    )


def _format_scan_report(report: ScanReport, fmt: str) -> str:
    """Serialize a ScanReport in the requested format."""
    if fmt == "json":
        return report.model_dump_json(indent=2) + "\n"
    if fmt == "sarif":
        return to_sarif(report)
    if fmt == "markdown":
        return to_markdown(report)
    raise ValueError(f"Unsupported scan output format: {fmt}")


def _format_uar_report(report: UarDiffReport, fmt: str) -> str:
    """Serialize a UarDiffReport in the requested format."""
    if fmt == "json":
        return report.model_dump_json(indent=2) + "\n"
    if fmt == "sarif":
        return to_sarif(report)
    if fmt == "markdown":
        return to_markdown(report)
    if fmt == "csv":
        return to_uar_csv(report)
    raise ValueError(f"Unsupported UAR output format: {fmt}")


def _should_fail_scan(report: ScanReport, fail_on: str, fail_on_findings: bool) -> bool:
    """Determine whether scan findings violate the configured failure threshold."""
    threshold_name = fail_on
    if fail_on_findings and threshold_name == "none":
        threshold_name = "any"
    if threshold_name == "none":
        return False

    severities = [
        *(path.severity.lower() for path in report.escalation_paths),
        *(finding.severity.lower() for finding in report.toxic_combos),
    ]
    if not severities:
        return False
    if threshold_name == "any":
        return True

    min_rank = _SEVERITY_RANK[threshold_name]
    return any(_SEVERITY_RANK.get(sev, 0) >= min_rank for sev in severities)


def _handle_scan(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    """Execute the `privpath scan` subcommand."""
    if args.max_hops < 1:
        stderr.write("privpath: --max-hops must be >= 1\n")
        return EXIT_ERROR

    snapshot = load_snapshot(args.target)
    snapshot = _attach_scps(snapshot, args.scp or ())
    report = _run_scan(snapshot, max_hops=args.max_hops)

    primary = _format_scan_report(report, args.format)
    _emit_primary(primary, Path(args.out) if args.out else None, stdout)

    if args.json_out:
        _write_text(Path(args.json_out), report.model_dump_json(indent=2) + "\n")
    if args.md_out:
        _write_text(Path(args.md_out), to_markdown(report))
    if args.sarif_out:
        _write_text(Path(args.sarif_out), to_sarif(report))

    if _should_fail_scan(report, args.fail_on, args.fail_on_findings):
        return EXIT_POLICY_FAILURE
    return EXIT_OK


def _handle_uar(args: argparse.Namespace, stdout: TextIO, _stderr: TextIO) -> int:
    """Execute the `privpath uar` subcommand."""
    base_snapshot = load_snapshot(args.base)
    head_snapshot = load_snapshot(args.head)
    if args.scp:
        base_snapshot = _attach_scps(base_snapshot, args.scp)
        head_snapshot = _attach_scps(head_snapshot, args.scp)

    report = diff_snapshots(
        base_snapshot,
        head_snapshot,
        include_unchanged=args.include_unchanged,
    )

    primary = _format_uar_report(report, args.format)
    _emit_primary(primary, Path(args.out) if args.out else None, stdout)

    if args.json_out:
        _write_text(Path(args.json_out), report.model_dump_json(indent=2) + "\n")
    if args.md_out:
        _write_text(Path(args.md_out), to_markdown(report))
    if args.sarif_out:
        _write_text(Path(args.sarif_out), to_sarif(report))
    if args.csv_out:
        _write_text(Path(args.csv_out), to_uar_csv(report))

    if args.fail_on_regression and report.has_regression:
        return EXIT_POLICY_FAILURE
    return EXIT_OK


def _handle_inspect(args: argparse.Namespace, stdout: TextIO, _stderr: TextIO) -> int:
    """Execute the `privpath inspect` subcommand."""
    snapshot = load_snapshot(args.target)
    snapshot = _attach_scps(snapshot, args.scp or ())

    if args.format == "json":
        output = snapshot.model_dump_json(indent=2) + "\n"
    else:
        lines = [
            f"Source: {snapshot.source}",
            f"Kind: {snapshot.source_kind}",
            f"Account: {snapshot.account_id or 'unknown'}",
            f"SHA-256: {snapshot.sha256}",
            f"Principals: {len(snapshot.principals)}",
            f"Policies: {len(snapshot.policies)}",
            f"SCPs: {len(snapshot.scps)}",
            f"Warnings: {len(snapshot.warnings)}",
        ]
        output = "\n".join(lines) + "\n"

    _emit_primary(output, Path(args.out) if args.out else None, stdout)
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level argparse CLI parser for privpath."""
    parser = argparse.ArgumentParser(
        prog="privpath",
        description=(
            "Offline multi-hop AWS IAM privilege-escalation graph, toxic-combination "
            "scanner, and deterministic User Access Review (UAR) diff engine."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"privpath {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # `privpath scan`
    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan an AWS GAAD JSON, Terraform tfplan.json, HCL directory/file, or IAM policy.",
    )
    scan_parser.add_argument(
        "target",
        help="Path to IAM snapshot (GAAD JSON, Terraform plan JSON, .tf file/dir, or policy JSON).",
    )
    scan_parser.add_argument(
        "--scp",
        action="append",
        default=[],
        metavar="PATH",
        help="Optional Service Control Policy (SCP) JSON file to intersect (repeatable).",
    )
    scan_parser.add_argument(
        "--max-hops",
        type=int,
        default=6,
        help="Maximum BFS hop depth for privilege escalation chains (default: 6).",
    )
    scan_parser.add_argument(
        "--format",
        choices=("markdown", "json", "sarif"),
        default="markdown",
        help="Primary output format written to stdout or --out (default: markdown).",
    )
    scan_parser.add_argument(
        "--out",
        metavar="PATH",
        help="Write primary output to PATH instead of stdout.",
    )
    scan_parser.add_argument(
        "--json-out",
        metavar="PATH",
        help="Additionally write canonical JSON report to PATH.",
    )
    scan_parser.add_argument(
        "--md-out",
        metavar="PATH",
        help="Additionally write Markdown report to PATH.",
    )
    scan_parser.add_argument(
        "--sarif-out",
        metavar="PATH",
        help="Additionally write SARIF 2.1.0 report to PATH.",
    )
    scan_parser.add_argument(
        "--fail-on",
        choices=("none", "any", "low", "medium", "high", "critical"),
        default="none",
        help="Exit with code 2 when any finding meets or exceeds this severity (default: none).",
    )
    scan_parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Shortcut for --fail-on any (exit with code 2 if any finding is detected).",
    )

    # `privpath uar`
    uar_parser = subparsers.add_parser(
        "uar",
        help="Compute a deterministic User Access Review (UAR) diff between two IAM snapshots.",
    )
    uar_parser.add_argument(
        "base",
        help="Path to baseline IAM snapshot.",
    )
    uar_parser.add_argument(
        "head",
        help="Path to head/target IAM snapshot.",
    )
    uar_parser.add_argument(
        "--scp",
        action="append",
        default=[],
        metavar="PATH",
        help="Optional SCP JSON file(s) applied to both snapshots (repeatable).",
    )
    uar_parser.add_argument(
        "--include-unchanged",
        action="store_true",
        help="Include unchanged principals in UAR diff output.",
    )
    uar_parser.add_argument(
        "--format",
        choices=("markdown", "json", "sarif", "csv"),
        default="markdown",
        help="Primary output format written to stdout or --out (default: markdown).",
    )
    uar_parser.add_argument(
        "--out",
        metavar="PATH",
        help="Write primary output to PATH instead of stdout.",
    )
    uar_parser.add_argument(
        "--json-out",
        metavar="PATH",
        help="Additionally write canonical JSON UAR report to PATH.",
    )
    uar_parser.add_argument(
        "--md-out",
        metavar="PATH",
        help="Additionally write Markdown UAR report to PATH.",
    )
    uar_parser.add_argument(
        "--sarif-out",
        metavar="PATH",
        help="Additionally write SARIF 2.1.0 UAR report to PATH.",
    )
    uar_parser.add_argument(
        "--csv-out",
        metavar="PATH",
        help="Additionally write UAR CSV evidence pack to PATH.",
    )
    uar_parser.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit with code 2 if new escalation paths, toxic combos, or privilege creep appear.",
    )

    # `privpath inspect`
    inspect_parser = subparsers.add_parser(
        "inspect",
        help="Inspect a normalized IAM snapshot summary or canonical JSON with SHA-256 digest.",
    )
    inspect_parser.add_argument(
        "target",
        help="Path to IAM snapshot.",
    )
    inspect_parser.add_argument(
        "--scp",
        action="append",
        default=[],
        metavar="PATH",
        help="Optional SCP JSON file(s) to attach (repeatable).",
    )
    inspect_parser.add_argument(
        "--format",
        choices=("summary", "json"),
        default="summary",
        help="Output format (default: summary).",
    )
    inspect_parser.add_argument(
        "--out",
        metavar="PATH",
        help="Write output to PATH instead of stdout.",
    )

    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Entry point for the `privpath` CLI."""
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    parser = build_parser()

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else EXIT_ERROR

    try:
        if args.command == "scan":
            return _handle_scan(args, out, err)
        if args.command == "uar":
            return _handle_uar(args, out, err)
        if args.command == "inspect":
            return _handle_inspect(args, out, err)
        err.write(f"privpath: unknown command {args.command!r}\n")
        return EXIT_ERROR
    except (FileNotFoundError, ValueError, OSError) as exc:
        err.write(f"privpath: error: {exc}\n")
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
