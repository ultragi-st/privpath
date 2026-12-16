"""Unit tests for privpath frozen Pydantic v2 models."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from privpath import (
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
    TrustPolicy,
    UarDiffReport,
    UarPrincipalDelta,
)


def test_enums_values() -> None:
    assert Effect.ALLOW == "Allow"
    assert Effect.DENY == "Deny"
    assert PrincipalKind.USER == "user"
    assert PrincipalKind.ROLE == "role"
    assert PrincipalKind.GROUP == "group"


def test_models_are_frozen_and_forbid_extra() -> None:
    stmt = Statement(
        sid="AllowAssume",
        effect=Effect.ALLOW,
        actions=("sts:AssumeRole",),
        resources=("arn:aws:iam::111122223333:role/admin",),
    )
    with pytest.raises(ValidationError):
        stmt.effect = Effect.DENY  # type: ignore[misc]

    with pytest.raises(ValidationError):
        Statement(effect=Effect.ALLOW, unknown_field="nope")  # type: ignore[call-arg]


def test_snapshot_and_reports_roundtrip_json() -> None:
    stmt = Statement(
        effect=Effect.ALLOW,
        actions=("iam:PassRole", "lambda:CreateFunction"),
        resources=("*",),
        conditions={"StringEquals": {"aws:RequestedRegion": "us-east-1"}},
    )
    policy = PolicyDoc(
        name="dev-inline",
        arn="arn:aws:iam::111122223333:policy/dev-inline",
        statements=(stmt,),
        source="tfplan.json",
    )
    trust = TrustPolicy(
        statements=(
            Statement(
                effect=Effect.ALLOW,
                actions=("sts:AssumeRole",),
                principals=("arn:aws:iam::999988887777:root",),
            ),
        ),
        trusted_principals=("arn:aws:iam::999988887777:root",),
        allows_cross_account=True,
        requires_external_id=False,
    )
    principal = Principal(
        arn="arn:aws:iam::111122223333:role/ci-deployer",
        name="ci-deployer",
        kind=PrincipalKind.ROLE,
        account_id="111122223333",
        inline_policies=(policy,),
        attached_policy_arns=("arn:aws:iam::aws:policy/ReadOnlyAccess",),
        trust_policy=trust,
        tags={"env": "prod"},
    )
    snapshot = IamSnapshot(
        source="tfplan.json",
        source_kind="tfplan",
        account_id="111122223333",
        principals=(principal,),
        policies=(policy,),
        warnings=("unresolved var.role_suffix",),
        sha256="abc123",
    )
    assert IamSnapshot.model_validate_json(snapshot.model_dump_json()) == snapshot

    hop = EscalationHop(
        source_arn=principal.arn,
        target_arn="arn:aws:iam::111122223333:role/admin",
        technique="iam:PassRole+lambda:CreateFunction",
        required_actions=("iam:PassRole", "lambda:CreateFunction"),
        evidence="dev-inline",
    )
    path = EscalationPath(
        path_id="esc-001",
        start_principal_arn=principal.arn,
        target_arn=hop.target_arn,
        hops=(hop,),
        severity="critical",
        summary="PassRole to Lambda admin execution role",
        controls=("SOC2:CC6.1", "ISO27001:A.5.15"),
    )
    combo = ToxicComboFinding(
        rule_id="TC-001",
        title="PassRole + Lambda CreateFunction",
        principal_arn=principal.arn,
        severity="critical",
        matched_actions=("iam:PassRole", "lambda:CreateFunction"),
        controls=("SOC2:CC6.3", "ISO27001:A.8.2"),
    )
    scan = ScanReport(
        snapshot_source=snapshot.source,
        snapshot_sha256=snapshot.sha256,
        principal_count=1,
        policy_count=1,
        escalation_paths=(path,),
        toxic_combos=(combo,),
        warnings=snapshot.warnings,
        controls=("SOC2:CC6.1", "SOC2:CC6.3", "ISO27001:A.5.15", "ISO27001:A.8.2"),
    )
    assert ScanReport.model_validate_json(scan.model_dump_json()) == scan

    delta = UarPrincipalDelta(
        principal_arn=principal.arn,
        principal_name=principal.name,
        kind=principal.kind,
        status="modified",
        added_actions=("iam:PassRole",),
        new_escalation_path_ids=(path.path_id,),
        new_toxic_combo_ids=(combo.rule_id,),
        is_privilege_creep=True,
        controls=("SOC2:CC6.2", "ISO27001:A.5.18"),
    )
    diff = UarDiffReport(
        base_source="base.json",
        head_source="head.json",
        base_sha256="111",
        head_sha256="222",
        evidence_sha256="333",
        principal_deltas=(delta,),
        new_escalation_paths=(path,),
        new_toxic_combos=(combo,),
        controls=("SOC2:CC6.2", "ISO27001:A.5.18"),
        has_regression=True,
    )
    assert UarDiffReport.model_validate_json(diff.model_dump_json()) == diff
