"""Unit tests for privpath UAR snapshot diff engine and compliance emitters."""

from __future__ import annotations

import csv
import io
import json

from privpath.models import (
    Effect,
    EscalationHop,
    EscalationPath,
    IamSnapshot,
    PolicyDoc,
    Principal,
    PrincipalKind,
    ScanReport,
    Statement,
    ToxicComboFinding,
)
from privpath.uar_diff import (
    SARIF_SCHEMA,
    SARIF_VERSION,
    compute_evidence_sha256,
    diff_snapshots,
    to_markdown,
    to_sarif,
    to_uar_csv,
)


def _policy(
    name: str,
    actions: tuple[str, ...],
    *,
    arn: str | None = None,
    effect: Effect = Effect.ALLOW,
    deny_actions: tuple[str, ...] = (),
) -> PolicyDoc:
    stmts: list[Statement] = [Statement(effect=effect, actions=actions, resources=("*",))]
    if deny_actions:
        stmts.append(Statement(effect=Effect.DENY, actions=deny_actions, resources=("*",)))
    return PolicyDoc(name=name, arn=arn, statements=tuple(stmts), source="test.json")


def _escalation_path(
    path_id: str,
    start_arn: str,
    target_arn: str,
    technique: str = "iam:PassRole+lambda:CreateFunction",
) -> EscalationPath:
    return EscalationPath(
        path_id=path_id,
        start_principal_arn=start_arn,
        target_arn=target_arn,
        hops=(
            EscalationHop(
                source_arn=start_arn,
                target_arn=target_arn,
                technique=technique,
                required_actions=("iam:PassRole", "lambda:CreateFunction"),
                evidence="inline-policy",
            ),
        ),
        severity="critical",
        summary=f"{start_arn} -> {target_arn} via {technique}",
        controls=("SOC2:CC6.1", "ISO27001:A.8.2"),
    )


def _toxic_combo(
    rule_id: str, principal_arn: str, title: str = "Shadow Admin"
) -> ToxicComboFinding:
    return ToxicComboFinding(
        rule_id=rule_id,
        title=title,
        principal_arn=principal_arn,
        severity="high",
        matched_actions=("iam:PassRole", "lambda:CreateFunction"),
        description=f"{title} on {principal_arn}",
        controls=("SOC2:CC6.1", "ISO27001:A.8.2"),
    )


def test_diff_principals_actions_policies_and_guardrails() -> None:
    read_policy = _policy(
        "ReadS3",
        ("s3:GetObject", "s3:ListBucket"),
        arn="arn:aws:iam::111122223333:policy/ReadS3",
    )
    write_policy = _policy(
        "WriteS3",
        ("s3:PutObject", "s3:DeleteObject"),
        arn="arn:aws:iam::111122223333:policy/WriteS3",
        deny_actions=("s3:DeleteObject",),
    )
    boundary = _policy(
        "BoundaryS3Only",
        ("s3:*",),
        arn="arn:aws:iam::111122223333:policy/BoundaryS3Only",
    )

    alice_base = Principal(
        arn="arn:aws:iam::111122223333:user/alice",
        name="alice",
        kind=PrincipalKind.USER,
        attached_policy_arns=(read_policy.arn or "",),
        permissions_boundary_arn=boundary.arn,
    )
    bob_base = Principal(
        arn="arn:aws:iam::111122223333:user/bob",
        name="bob",
        kind=PrincipalKind.USER,
        attached_policy_arns=(read_policy.arn or "",),
    )
    unchanged_user = Principal(
        arn="arn:aws:iam::111122223333:user/static",
        name="static",
        kind=PrincipalKind.USER,
        attached_policy_arns=(read_policy.arn or "",),
    )

    # Head: alice gains WriteS3 (explicit Deny on s3:DeleteObject) + inline ec2:DescribeInstances
    # blocked by boundary! bob is removed; charlie is added with iam:PassRole.
    alice_head = Principal(
        arn="arn:aws:iam::111122223333:user/alice",
        name="alice",
        kind=PrincipalKind.USER,
        attached_policy_arns=(read_policy.arn or "", write_policy.arn or ""),
        inline_policies=(_policy("Ec2Read", ("ec2:DescribeInstances",)),),
        permissions_boundary_arn=boundary.arn,
    )
    charlie_head = Principal(
        arn="arn:aws:iam::111122223333:role/charlie-ci",
        name="charlie-ci",
        kind=PrincipalKind.ROLE,
        inline_policies=(_policy("Deploy", ("iam:PassRole", "lambda:CreateFunction")),),
    )

    base = IamSnapshot(
        source="base.json",
        principals=(alice_base, bob_base, unchanged_user),
        policies=(read_policy, write_policy, boundary),
    )
    head = IamSnapshot(
        source="head.json",
        principals=(alice_head, charlie_head, unchanged_user),
        policies=(read_policy, write_policy, boundary),
    )

    empty_base_scan = ScanReport(snapshot_source="base.json", principal_count=3, policy_count=3)
    empty_head_scan = ScanReport(snapshot_source="head.json", principal_count=3, policy_count=3)

    report = diff_snapshots(base, head, base_scan=empty_base_scan, head_scan=empty_head_scan)

    assert len(report.principal_deltas) == 3  # unchanged_user omitted by default
    by_arn = {d.principal_arn: d for d in report.principal_deltas}

    alice_delta = by_arn[alice_base.arn]
    assert alice_delta.status == "modified"
    # s3:DeleteObject was explicitly denied; ec2:DescribeInstances was blocked by boundary
    assert alice_delta.added_actions == ("s3:putobject",)
    assert alice_delta.removed_actions == ()
    assert "arn:aws:iam::111122223333:policy/WriteS3" in alice_delta.added_policies
    assert "inline:Ec2Read" in alice_delta.added_policies
    assert alice_delta.is_privilege_creep is False
    assert {"SOC2:CC6.1", "SOC2:CC6.2", "SOC2:CC6.3", "ISO27001:A.5.15", "ISO27001:A.5.18"} <= set(
        alice_delta.controls
    )

    bob_delta = by_arn[bob_base.arn]
    assert bob_delta.status == "removed"
    assert bob_delta.removed_actions == ("s3:getobject", "s3:listbucket")
    assert bob_delta.is_privilege_creep is False
    assert {"SOC2:CC6.3", "ISO27001:A.5.18"} <= set(bob_delta.controls)

    charlie_delta = by_arn[charlie_head.arn]
    assert charlie_delta.status == "added"
    assert charlie_delta.added_actions == ("iam:passrole", "lambda:createfunction")
    assert charlie_delta.is_privilege_creep is True
    assert "ISO27001:A.8.2" in charlie_delta.controls
    assert report.has_regression is True

    # include_unchanged=True surfaces static user
    report_all = diff_snapshots(
        base,
        head,
        base_scan=empty_base_scan,
        head_scan=empty_head_scan,
        include_unchanged=True,
    )
    assert len(report_all.principal_deltas) == 4
    assert any(
        d.status == "unchanged" and d.principal_name == "static"
        for d in report_all.principal_deltas
    )


def test_escalation_paths_toxic_combos_and_privilege_creep() -> None:
    dev_arn = "arn:aws:iam::111122223333:user/dev"
    ops_arn = "arn:aws:iam::111122223333:role/ops"
    admin_arn = "arn:aws:iam::111122223333:role/admin"

    base = IamSnapshot(
        source="base.json",
        principals=(
            Principal(
                arn=dev_arn,
                name="dev",
                kind=PrincipalKind.USER,
                inline_policies=(_policy("DevBase", ("s3:GetObject",)),),
            ),
            Principal(
                arn=ops_arn,
                name="ops",
                kind=PrincipalKind.ROLE,
                inline_policies=(_policy("OpsBase", ("iam:PassRole", "lambda:CreateFunction")),),
            ),
        ),
    )
    head = IamSnapshot(
        source="head.json",
        principals=(
            Principal(
                arn=dev_arn,
                name="dev",
                kind=PrincipalKind.USER,
                inline_policies=(
                    _policy(
                        "DevHead",
                        ("s3:GetObject", "iam:PassRole", "lambda:CreateFunction"),
                    ),
                ),
            ),
            Principal(
                arn=ops_arn,
                name="ops",
                kind=PrincipalKind.ROLE,
                inline_policies=(_policy("OpsHead", ("ec2:DescribeInstances",)),),
            ),
        ),
    )

    ops_path = _escalation_path("esc-old", ops_arn, admin_arn)
    dev_path = _escalation_path("esc-new", dev_arn, admin_arn)
    ops_combo = _toxic_combo("TC-OLD", ops_arn, "Legacy PassRole+Lambda")
    dev_combo = _toxic_combo("TC-NEW", dev_arn, "New PassRole+Lambda")

    base_scan = ScanReport(
        snapshot_source="base.json",
        principal_count=2,
        escalation_paths=(ops_path,),
        toxic_combos=(ops_combo,),
    )
    head_scan = ScanReport(
        snapshot_source="head.json",
        principal_count=2,
        escalation_paths=(dev_path,),
        toxic_combos=(dev_combo,),
    )

    diff = diff_snapshots(base, head, base_scan=base_scan, head_scan=head_scan)

    assert [p.path_id for p in diff.new_escalation_paths] == ["esc-new"]
    assert [p.path_id for p in diff.remediated_escalation_paths] == ["esc-old"]
    assert [c.rule_id for c in diff.new_toxic_combos] == ["TC-NEW"]
    assert [c.rule_id for c in diff.remediated_toxic_combos] == ["TC-OLD"]
    assert diff.has_regression is True

    by_arn = {d.principal_arn: d for d in diff.principal_deltas}
    assert by_arn[dev_arn].is_privilege_creep is True
    assert by_arn[dev_arn].new_escalation_path_ids == ("esc-new",)
    assert by_arn[dev_arn].new_toxic_combo_ids == ("TC-NEW",)
    assert by_arn[ops_arn].is_privilege_creep is False
    assert by_arn[ops_arn].remediated_escalation_path_ids == ("esc-old",)
    assert by_arn[ops_arn].remediated_toxic_combo_ids == ("TC-OLD",)


def test_remediation_only_has_no_regression() -> None:
    user_arn = "arn:aws:iam::111122223333:user/cleanup"
    base = IamSnapshot(
        source="base.json",
        principals=(
            Principal(
                arn=user_arn,
                name="cleanup",
                kind=PrincipalKind.USER,
                inline_policies=(_policy("Old", ("iam:PassRole", "s3:GetObject")),),
            ),
        ),
    )
    head = IamSnapshot(
        source="head.json",
        principals=(
            Principal(
                arn=user_arn,
                name="cleanup",
                kind=PrincipalKind.USER,
                inline_policies=(_policy("New", ("s3:GetObject",)),),
            ),
        ),
    )
    base_scan = ScanReport(
        snapshot_source="base.json",
        principal_count=1,
        toxic_combos=(_toxic_combo("TC-001", user_arn),),
    )
    head_scan = ScanReport(snapshot_source="head.json", principal_count=1)

    diff = diff_snapshots(base, head, base_scan=base_scan, head_scan=head_scan)
    assert diff.has_regression is False
    assert diff.principal_deltas[0].is_privilege_creep is False
    assert diff.principal_deltas[0].removed_actions == ("iam:passrole",)
    assert len(diff.remediated_toxic_combos) == 1


def test_evidence_sha256_is_canonical_and_deterministic() -> None:
    p1 = Principal(
        arn="arn:aws:iam::111122223333:user/a",
        name="a",
        kind=PrincipalKind.USER,
        inline_policies=(_policy("P1", ("s3:GetObject",)),),
    )
    p2 = Principal(
        arn="arn:aws:iam::111122223333:user/b",
        name="b",
        kind=PrincipalKind.USER,
        inline_policies=(_policy("P2", ("ec2:DescribeInstances",)),),
    )
    base = IamSnapshot(source="base.json", principals=(p1,))
    head_order_1 = IamSnapshot(source="head.json", principals=(p1, p2), sha256="fixed-head")
    head_order_2 = IamSnapshot(source="head.json", principals=(p2, p1), sha256="fixed-head")

    scan = ScanReport(snapshot_source="s", principal_count=2)
    diff1 = diff_snapshots(base, head_order_1, base_scan=scan, head_scan=scan)
    diff2 = diff_snapshots(base, head_order_2, base_scan=scan, head_scan=scan)

    assert len(diff1.evidence_sha256) == 64
    assert diff1.evidence_sha256 == diff2.evidence_sha256
    assert diff1.evidence_sha256 == compute_evidence_sha256(diff1)


def test_scp_intersection_and_boundary_removal_triggers_creep() -> None:
    user_arn = "arn:aws:iam::111122223333:user/bounded"
    boundary = _policy("B1", ("s3:GetObject",), arn="arn:aws:iam::111122223333:policy/B1")
    scp = _policy("ScpDenyIam", ("*",), deny_actions=("iam:*",))

    base = IamSnapshot(
        source="base.json",
        principals=(
            Principal(
                arn=user_arn,
                name="bounded",
                kind=PrincipalKind.USER,
                inline_policies=(_policy("P", ("s3:GetObject", "iam:PassRole")),),
                permissions_boundary_arn=boundary.arn,
            ),
        ),
        policies=(boundary,),
        scps=(scp,),
    )
    head = IamSnapshot(
        source="head.json",
        principals=(
            Principal(
                arn=user_arn,
                name="bounded",
                kind=PrincipalKind.USER,
                inline_policies=(_policy("P", ("s3:GetObject", "iam:PassRole")),),
                permissions_boundary_arn=None,
            ),
        ),
        policies=(boundary,),
        scps=(scp,),
    )
    scan = ScanReport(snapshot_source="s", principal_count=1)
    diff = diff_snapshots(base, head, base_scan=scan, head_scan=scan)
    assert len(diff.principal_deltas) == 1
    delta = diff.principal_deltas[0]
    # SCP still blocks iam:passrole, so effective actions stayed s3:getobject,
    # but removing the permissions boundary still flags privilege creep.
    assert delta.added_actions == ()
    assert delta.is_privilege_creep is True
    assert diff.has_regression is True


def test_emitters_sarif_csv_and_markdown() -> None:
    dev_arn = "arn:aws:iam::111122223333:user/dev"
    admin_arn = "arn:aws:iam::111122223333:role/admin"

    base = IamSnapshot(
        source="base.json",
        principals=(Principal(arn=dev_arn, name="dev", kind=PrincipalKind.USER),),
    )
    head = IamSnapshot(
        source="head.json",
        principals=(
            Principal(
                arn=dev_arn,
                name="dev",
                kind=PrincipalKind.USER,
                inline_policies=(_policy("Esc", ("iam:PassRole", "lambda:CreateFunction")),),
            ),
        ),
    )
    path = _escalation_path("esc-001", dev_arn, admin_arn)
    combo = _toxic_combo("TC-001", dev_arn)
    base_scan = ScanReport(snapshot_source="base.json", principal_count=1)
    head_scan = ScanReport(
        snapshot_source="head.json",
        snapshot_sha256="headsha",
        principal_count=1,
        policy_count=1,
        escalation_paths=(path,),
        toxic_combos=(combo,),
        warnings=("unresolved var.role_name",),
        controls=("SOC2:CC6.1", "ISO27001:A.8.2"),
    )
    diff = diff_snapshots(base, head, base_scan=base_scan, head_scan=head_scan)

    # SARIF for ScanReport
    scan_sarif = json.loads(to_sarif(head_scan))
    assert scan_sarif["$schema"] == SARIF_SCHEMA
    assert scan_sarif["version"] == SARIF_VERSION
    assert len(scan_sarif["runs"]) == 1
    scan_results = scan_sarif["runs"][0]["results"]
    assert len(scan_results) == 2
    assert {r["ruleId"] for r in scan_results} == {"PRIVPATH-ESC-001", "TC-001"}
    assert all(r["level"] == "error" for r in scan_results)

    # SARIF for UarDiffReport (includes escalation path, toxic combo, and privilege creep)
    diff_sarif = json.loads(to_sarif(diff))
    diff_run = diff_sarif["runs"][0]
    assert diff_run["properties"]["evidenceSha256"] == diff.evidence_sha256
    assert diff_run["properties"]["hasRegression"] is True
    assert {r["ruleId"] for r in diff_run["results"]} == {
        "PRIVPATH-ESC-001",
        "TC-001",
        "PRIVPATH-CREEP-001",
    }

    # UAR CSV
    csv_text = to_uar_csv(diff)
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    assert len(rows) == 1
    row = rows[0]
    assert row["principal_arn"] == dev_arn
    assert row["status"] == "modified"
    assert row["is_privilege_creep"] == "true"
    assert row["added_actions"] == "iam:passrole|lambda:createfunction"
    assert row["new_escalation_path_ids"] == "esc-001"
    assert row["new_toxic_combo_ids"] == "TC-001"
    assert row["evidence_sha256"] == diff.evidence_sha256
    assert "ISO27001:A.8.2" in row["controls"]

    # Markdown for ScanReport
    scan_md = to_markdown(head_scan)
    assert "# privpath Security Scan Report" in scan_md
    assert "esc-001" in scan_md
    assert "TC-001" in scan_md
    assert "unresolved var.role_name" in scan_md

    # Markdown for UarDiffReport
    diff_md = to_markdown(diff)
    assert "# privpath User Access Review (UAR) Diff Report" in diff_md
    assert diff.evidence_sha256 in diff_md
    assert "Compliance Control Mapping" in diff_md
    assert "SOC2:CC6.1" in diff_md
    assert "ISO27001:A.8.2" in diff_md
    assert "Regression Detected:** YES" in diff_md


def test_diff_snapshots_auto_scans_with_eval_graph() -> None:
    dev_arn = "arn:aws:iam::111122223333:user/dev"
    admin_arn = "arn:aws:iam::111122223333:role/admin"

    admin_role = Principal(
        arn=admin_arn,
        name="admin",
        kind=PrincipalKind.ROLE,
        is_admin=True,
        inline_policies=(_policy("Admin", ("*",)),),
    )
    base = IamSnapshot(
        source="base.json",
        principals=(
            Principal(
                arn=dev_arn,
                name="dev",
                kind=PrincipalKind.USER,
                inline_policies=(_policy("ReadOnly", ("s3:GetObject",)),),
            ),
            admin_role,
        ),
    )
    head = IamSnapshot(
        source="head.json",
        principals=(
            Principal(
                arn=dev_arn,
                name="dev",
                kind=PrincipalKind.USER,
                inline_policies=(
                    _policy(
                        "Escalator",
                        (
                            "s3:GetObject",
                            "iam:PassRole",
                            "lambda:CreateFunction",
                            "lambda:InvokeFunction",
                        ),
                    ),
                ),
            ),
            admin_role,
        ),
    )

    diff = diff_snapshots(base, head)
    assert diff.has_regression is True
    assert len(diff.evidence_sha256) == 64
    assert any(d.principal_arn == dev_arn and d.is_privilege_creep for d in diff.principal_deltas)
    assert len(diff.new_escalation_paths) >= 1 or len(diff.new_toxic_combos) >= 1

