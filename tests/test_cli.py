"""Tests for the privpath CLI and bundled examples."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

from privpath import __version__
from privpath.cli import EXIT_ERROR, EXIT_OK, EXIT_POLICY_FAILURE, main

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLES_DIR = REPO_ROOT / "examples"
TFPLAN_PATH = EXAMPLES_DIR / "tfplan.json"
GAAD_BASE_PATH = EXAMPLES_DIR / "gaad_base.json"
GAAD_HEAD_PATH = EXAMPLES_DIR / "gaad_head.json"
SCP_GUARDRAIL_PATH = EXAMPLES_DIR / "scp_guardrail.json"


def _run_cli(*argv: str) -> tuple[int, str, str]:
    stdout = io.StringIO()
    stderr = io.StringIO()
    rc = main(list(argv), stdout=stdout, stderr=stderr)
    return rc, stdout.getvalue(), stderr.getvalue()


def test_scan_tfplan_formats_and_outputs(tmp_path: Path) -> None:
    """`privpath scan` emits valid Markdown, JSON, and SARIF 2.1.0 for examples/tfplan.json."""
    json_out = tmp_path / "scan.json"
    md_out = tmp_path / "scan.md"
    sarif_out = tmp_path / "scan.sarif"

    rc, out, err = _run_cli(
        "scan",
        str(TFPLAN_PATH),
        "--format",
        "markdown",
        "--json-out",
        str(json_out),
        "--md-out",
        str(md_out),
        "--sarif-out",
        str(sarif_out),
    )
    assert rc == EXIT_OK
    assert err == ""
    assert "# privpath Security Scan Report" in out
    assert "sts_assume_role -> passrole_ec2" in out

    report = json.loads(json_out.read_text(encoding="utf-8"))
    assert report["principal_count"] == 4
    assert len(report["escalation_paths"]) == 2
    assert len(report["toxic_combos"]) == 2
    assert any(f["rule_id"] == "TOXIC-003" for f in report["toxic_combos"])
    assert any(f["rule_id"] == "TOXIC-007" for f in report["toxic_combos"])

    assert md_out.read_text(encoding="utf-8") == out

    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    assert len(sarif["runs"][0]["results"]) >= 4


def test_scan_severity_gates_and_scp_guardrail() -> None:
    """Severity gates return exit code 2 when exceeded and SCP blocks PassRole escalation."""
    rc_crit, _, _ = _run_cli("scan", str(TFPLAN_PATH), "--fail-on", "critical", "--format", "json")
    assert rc_crit == EXIT_POLICY_FAILURE

    rc_flag, _, _ = _run_cli("scan", str(TFPLAN_PATH), "--fail-on-findings", "--format", "json")
    assert rc_flag == EXIT_POLICY_FAILURE

    # With SCP denying iam:PassRole, escalation paths and TOXIC-003 disappear; only medium
    # TOXIC-007 remains, so --fail-on high passes while --fail-on medium fails.
    rc_scp_high, out_scp, _ = _run_cli(
        "scan",
        str(TFPLAN_PATH),
        "--scp",
        str(SCP_GUARDRAIL_PATH),
        "--fail-on",
        "high",
        "--format",
        "json",
    )
    assert rc_scp_high == EXIT_OK
    parsed = json.loads(out_scp)
    assert parsed["escalation_paths"] == []
    assert [f["rule_id"] for f in parsed["toxic_combos"]] == ["TOXIC-007"]

    rc_scp_med, _, _ = _run_cli(
        "scan",
        str(TFPLAN_PATH),
        "--scp",
        str(SCP_GUARDRAIL_PATH),
        "--fail-on",
        "medium",
        "--format",
        "json",
    )
    assert rc_scp_med == EXIT_POLICY_FAILURE


def test_scan_max_hops_filtering_and_validation() -> None:
    """`--max-hops 1` excludes 2-hop chains; `--max-hops 0` exits with error."""
    rc_one, out_one, _ = _run_cli(
        "scan", str(TFPLAN_PATH), "--max-hops", "1", "--format", "json"
    )
    assert rc_one == EXIT_OK
    report = json.loads(out_one)
    assert len(report["escalation_paths"]) == 1
    assert len(report["escalation_paths"][0]["hops"]) == 1

    rc_bad, _, err_bad = _run_cli("scan", str(TFPLAN_PATH), "--max-hops", "0")
    assert rc_bad == EXIT_ERROR
    assert "--max-hops" in err_bad


def test_uar_gaad_diff_outputs_and_determinism(tmp_path: Path) -> None:
    """`privpath uar` produces deterministic evidence digests, CSV, SARIF, JSON, and Markdown."""
    csv_out = tmp_path / "uar.csv"
    sarif_out = tmp_path / "uar.sarif"
    json_out = tmp_path / "uar.json"
    md_out = tmp_path / "uar.md"

    rc1, out1, err1 = _run_cli(
        "uar",
        str(GAAD_BASE_PATH),
        str(GAAD_HEAD_PATH),
        "--format",
        "markdown",
        "--csv-out",
        str(csv_out),
        "--sarif-out",
        str(sarif_out),
        "--json-out",
        str(json_out),
        "--md-out",
        str(md_out),
    )
    assert rc1 == EXIT_OK
    assert err1 == ""
    assert "Regression Detected:** YES" in out1
    assert "sts_assume_role -> passrole_lambda" in out1
    assert md_out.read_text(encoding="utf-8") == out1

    report1 = json.loads(json_out.read_text(encoding="utf-8"))
    assert report1["has_regression"] is True
    assert len(report1["new_escalation_paths"]) == 3
    assert len(report1["new_toxic_combos"]) == 3
    assert len(report1["remediated_toxic_combos"]) == 1
    assert len(report1["evidence_sha256"]) == 64

    # Determinism check: second run yields identical evidence digest.
    rc2, out2, _ = _run_cli(
        "uar", str(GAAD_BASE_PATH), str(GAAD_HEAD_PATH), "--format", "json"
    )
    assert rc2 == EXIT_OK
    report2 = json.loads(out2)
    assert report2["evidence_sha256"] == report1["evidence_sha256"]

    # CSV evidence pack check.
    rows = list(csv.DictReader(csv_out.read_text(encoding="utf-8").splitlines()))
    statuses = {row["principal_name"]: row["status"] for row in rows}
    assert statuses["alice-dev"] == "modified"
    assert statuses["vendor-support-role"] == "added"
    assert statuses["legacy-contractor"] == "removed"

    # SARIF check.
    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) >= 6


def test_uar_regression_gate_and_include_unchanged() -> None:
    """`--fail-on-regression` exits 2 on regression and 0 when base == head."""
    rc_reg, _, _ = _run_cli(
        "uar",
        str(GAAD_BASE_PATH),
        str(GAAD_HEAD_PATH),
        "--fail-on-regression",
        "--format",
        "csv",
    )
    assert rc_reg == EXIT_POLICY_FAILURE

    rc_clean, out_clean, _ = _run_cli(
        "uar",
        str(GAAD_BASE_PATH),
        str(GAAD_BASE_PATH),
        "--fail-on-regression",
        "--include-unchanged",
        "--format",
        "json",
    )
    assert rc_clean == EXIT_OK
    report = json.loads(out_clean)
    assert report["has_regression"] is False
    assert all(d["status"] == "unchanged" for d in report["principal_deltas"])
    assert len(report["principal_deltas"]) >= 5


def test_inspect_subcommand_and_out_file(tmp_path: Path) -> None:
    """`privpath inspect` outputs summary and JSON with content-addressed SHA-256."""
    rc_sum, out_sum, _ = _run_cli("inspect", str(GAAD_HEAD_PATH))
    assert rc_sum == EXIT_OK
    assert "Account: 123456789012" in out_sum
    assert "SHA-256:" in out_sum

    out_file = tmp_path / "snapshot.json"
    rc_json, out_stdout, _ = _run_cli(
        "inspect", str(GAAD_HEAD_PATH), "--format", "json", "--out", str(out_file)
    )
    assert rc_json == EXIT_OK
    assert out_stdout == ""
    snap = json.loads(out_file.read_text(encoding="utf-8"))
    assert snap["account_id"] == "123456789012"
    assert len(snap["sha256"]) == 64


def test_error_handling_and_version(tmp_path: Path) -> None:
    """Missing files, bad SCPs, and --version behave cleanly."""
    rc_missing, _, err_missing = _run_cli("scan", str(tmp_path / "does_not_exist.json"))
    assert rc_missing == EXIT_ERROR
    assert "privpath: error:" in err_missing

    bad_scp = tmp_path / "bad_scp.json"
    bad_scp.write_text("{not valid json", encoding="utf-8")
    rc_scp, _, err_scp = _run_cli("scan", str(TFPLAN_PATH), "--scp", str(bad_scp))
    assert rc_scp == EXIT_ERROR
    assert "Invalid JSON in SCP file" in err_scp

    # --version triggers SystemExit(0) handled inside main().
    rc_ver, _, _ = _run_cli("--version")
    assert rc_ver == EXIT_OK
    assert __version__ == "0.1.0"
