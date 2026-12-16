"""Canonical frozen Pydantic v2 models for IAM snapshots, attack graphs, and UAR diffs."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class _FrozenModel(BaseModel):
    """Base model enforcing immutability across all domain records."""

    model_config = ConfigDict(frozen=True, extra="forbid")


class Effect(StrEnum):
    """AWS IAM statement effect."""

    ALLOW = "Allow"
    DENY = "Deny"


class PrincipalKind(StrEnum):
    """Supported IAM principal entity kinds."""

    USER = "user"
    ROLE = "role"
    GROUP = "group"
    POLICY = "policy"
    SERVICE = "service"
    ACCOUNT = "account"


class Statement(_FrozenModel):
    """Single normalized IAM policy statement."""

    sid: str | None = None
    effect: Effect
    actions: tuple[str, ...] = ()
    not_actions: tuple[str, ...] = ()
    resources: tuple[str, ...] = ()
    not_resources: tuple[str, ...] = ()
    principals: tuple[str, ...] = ()
    conditions: dict[str, dict[str, Any]] = Field(default_factory=dict)


class PolicyDoc(_FrozenModel):
    """Normalized IAM policy document (inline, managed, boundary, or SCP)."""

    name: str
    arn: str | None = None
    version: str = "2012-10-17"
    statements: tuple[Statement, ...] = ()
    source: str = ""


class TrustPolicy(_FrozenModel):
    """Assume-role trust policy attached to an IAM role."""

    statements: tuple[Statement, ...] = ()
    trusted_principals: tuple[str, ...] = ()
    allows_cross_account: bool = False
    requires_external_id: bool = False
    requires_mfa: bool = False


class Principal(_FrozenModel):
    """Normalized IAM principal (user, role, group, or external identity)."""

    arn: str
    name: str
    kind: PrincipalKind
    account_id: str | None = None
    inline_policies: tuple[PolicyDoc, ...] = ()
    attached_policy_arns: tuple[str, ...] = ()
    group_arns: tuple[str, ...] = ()
    trust_policy: TrustPolicy | None = None
    permissions_boundary_arn: str | None = None
    tags: dict[str, str] = Field(default_factory=dict)
    is_admin: bool = False


class IamSnapshot(_FrozenModel):
    """Point-in-time IAM state ingested from IaC or AWS authorization JSON."""

    source: str
    source_kind: str = "unknown"
    account_id: str | None = None
    principals: tuple[Principal, ...] = ()
    policies: tuple[PolicyDoc, ...] = ()
    scps: tuple[PolicyDoc, ...] = ()
    warnings: tuple[str, ...] = ()
    sha256: str = ""


class EscalationHop(_FrozenModel):
    """Single directed privilege-escalation edge between two IAM entities."""

    source_arn: str
    target_arn: str
    technique: str
    required_actions: tuple[str, ...] = ()
    evidence: str = ""


class EscalationPath(_FrozenModel):
    """Multi-hop privilege escalation chain from a starting principal to a target."""

    path_id: str
    start_principal_arn: str
    target_arn: str
    hops: tuple[EscalationHop, ...]
    severity: str = "high"
    summary: str = ""
    controls: tuple[str, ...] = ()


class ToxicComboFinding(_FrozenModel):
    """Single-principal toxic permission combination or shadow-admin finding."""

    rule_id: str
    title: str
    principal_arn: str
    severity: str = "high"
    matched_actions: tuple[str, ...] = ()
    description: str = ""
    controls: tuple[str, ...] = ()


class UarPrincipalDelta(_FrozenModel):
    """Per-principal diff record between base and head IAM snapshots."""

    principal_arn: str
    principal_name: str
    kind: PrincipalKind
    status: str
    added_actions: tuple[str, ...] = ()
    removed_actions: tuple[str, ...] = ()
    added_policies: tuple[str, ...] = ()
    removed_policies: tuple[str, ...] = ()
    new_escalation_path_ids: tuple[str, ...] = ()
    remediated_escalation_path_ids: tuple[str, ...] = ()
    new_toxic_combo_ids: tuple[str, ...] = ()
    remediated_toxic_combo_ids: tuple[str, ...] = ()
    is_privilege_creep: bool = False
    controls: tuple[str, ...] = ()


class UarDiffReport(_FrozenModel):
    """Deterministic User Access Review diff report between two IAM snapshots."""

    base_source: str
    head_source: str
    base_sha256: str = ""
    head_sha256: str = ""
    evidence_sha256: str = ""
    principal_deltas: tuple[UarPrincipalDelta, ...] = ()
    new_escalation_paths: tuple[EscalationPath, ...] = ()
    remediated_escalation_paths: tuple[EscalationPath, ...] = ()
    new_toxic_combos: tuple[ToxicComboFinding, ...] = ()
    remediated_toxic_combos: tuple[ToxicComboFinding, ...] = ()
    controls: tuple[str, ...] = ()
    has_regression: bool = False


class ScanReport(_FrozenModel):
    """Complete single-snapshot IAM security scan report."""

    snapshot_source: str
    snapshot_sha256: str = ""
    principal_count: int = 0
    policy_count: int = 0
    escalation_paths: tuple[EscalationPath, ...] = ()
    toxic_combos: tuple[ToxicComboFinding, ...] = ()
    warnings: tuple[str, ...] = ()
    controls: tuple[str, ...] = ()
