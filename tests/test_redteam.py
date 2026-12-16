"""Adversarial red-team test suite attacking privpath (ingest, eval_graph, uar_diff)."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Any

import pytest

from privpath.eval_graph import (
    ADMIN_POLICY_ARN,
    find_escalation_paths,
    find_toxic_combos,
    is_action_allowed,
    is_admin_principal,
)
from privpath.ingest import load_snapshot, parse_trust_policy
from privpath.models import (
    Effect,
    IamSnapshot,
    PolicyDoc,
    Principal,
    PrincipalKind,
    Statement,
    TrustPolicy,
)
from privpath.uar_diff import (
    compute_evidence_sha256,
    compute_snapshot_sha256,
    diff_snapshots,
    to_markdown,
    to_sarif,
    to_uar_csv,
)

ACCT = "111122223333"
EXT_ACCT = "999988887777"
EXT_ACCT_2 = "888877776666"


def _policy(
    name: str,
    statements: tuple[Statement, ...],
    *,
    arn: str | None = None,
) -> PolicyDoc:
    return PolicyDoc(
        name=name,
        arn=arn or f"arn:aws:iam::{ACCT}:policy/{name}",
        statements=statements,
        source="redteam",
    )


def _user(
    name: str,
    *,
    inline_policies: tuple[PolicyDoc, ...] = (),
    attached_policy_arns: tuple[str, ...] = (),
    group_arns: tuple[str, ...] = (),
    permissions_boundary_arn: str | None = None,
    is_admin: bool = False,
) -> Principal:
    return Principal(
        arn=f"arn:aws:iam::{ACCT}:user/{name}",
        name=name,
        kind=PrincipalKind.USER,
        account_id=ACCT,
        inline_policies=inline_policies,
        attached_policy_arns=attached_policy_arns,
        group_arns=group_arns,
        permissions_boundary_arn=permissions_boundary_arn,
        is_admin=is_admin,
    )


def _role(
    name: str,
    *,
    inline_policies: tuple[PolicyDoc, ...] = (),
    attached_policy_arns: tuple[str, ...] = (),
    trust_policy: TrustPolicy | None = None,
    permissions_boundary_arn: str | None = None,
    is_admin: bool = False,
) -> Principal:
    return Principal(
        arn=f"arn:aws:iam::{ACCT}:role/{name}",
        name=name,
        kind=PrincipalKind.ROLE,
        account_id=ACCT,
        inline_policies=inline_policies,
        attached_policy_arns=attached_policy_arns,
        trust_policy=trust_policy,
        permissions_boundary_arn=permissions_boundary_arn,
        is_admin=is_admin,
    )


def _write_json(path: Path, payload: dict[str, Any]) -> Path:
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# 1. Explicit Deny bypass attempts
# ---------------------------------------------------------------------------


def test_explicit_deny_blocks_allow_across_all_policy_layers() -> None:
    """Explicit Deny in inline, managed, group, boundary, or SCP must override Allow."""
    allow_all = _policy(
        "AllowAll",
        (Statement(effect=Effect.ALLOW, actions=("*",), resources=("*",)),),
    )
    group_deny = _policy(
        "GroupDeny",
        (Statement(effect=Effect.DENY, actions=("IAM:AttachUserPolicy",), resources=("*",)),),
    )
    boundary = _policy(
        "BoundaryWithDeny",
        (
            Statement(effect=Effect.ALLOW, actions=("*",), resources=("*",)),
            Statement(effect=Effect.DENY, actions=("kms:Decrypt",), resources=("*",)),
        ),
    )
    scp = _policy(
        "ScpWithDeny",
        (
            Statement(effect=Effect.ALLOW, actions=("*",), resources=("*",)),
            Statement(effect=Effect.DENY, actions=("cloudtrail:Stop*",), resources=("*",)),
        ),
    )
    group = Principal(
        arn=f"arn:aws:iam::{ACCT}:group/sec",
        name="sec",
        kind=PrincipalKind.GROUP,
        account_id=ACCT,
        attached_policy_arns=(group_deny.arn or "",),
    )
    inline_deny = _policy(
        "InlineDeny",
        (Statement(effect=Effect.DENY, actions=("s3:DeleteBucket",), resources=("*",)),),
    )
    alice = _user(
        "alice",
        inline_policies=(inline_deny,),
        attached_policy_arns=(allow_all.arn or "",),
        group_arns=(group.arn,),
        permissions_boundary_arn=boundary.arn,
    )
    snap = IamSnapshot(
        source="deny-layers",
        account_id=ACCT,
        principals=(alice, group),
        policies=(allow_all, group_deny, boundary),
        scps=(scp,),
    )

    # Case-insensitive explicit Deny from group, inline, boundary, and SCP.
    assert not is_action_allowed(alice, snap, "iam:attachuserpolicy", "*")
    assert not is_action_allowed(alice, snap, "s3:deletebucket", "*")
    assert not is_action_allowed(alice, snap, "KMS:DECRYPT", "*")
    assert not is_action_allowed(alice, snap, "cloudtrail:StopLogging", "*")
    # Non-denied action still allowed.
    assert is_action_allowed(alice, snap, "s3:GetObject", "*")


def test_explicit_deny_in_group_blocks_assumerole_escalation() -> None:
    """Group-level explicit Deny on sts:AssumeRole must prevent escalation path."""
    deny_assume = _policy(
        "DenyAssume",
        (Statement(effect=Effect.DENY, actions=("sts:AssumeRole",), resources=("*",)),),
    )
    group = Principal(
        arn=f"arn:aws:iam::{ACCT}:group/restricted",
        name="restricted",
        kind=PrincipalKind.GROUP,
        account_id=ACCT,
        attached_policy_arns=(deny_assume.arn or "",),
    )
    alice = _user(
        "alice",
        inline_policies=(
            _policy(
                "AllowAssume",
                (Statement(effect=Effect.ALLOW, actions=("sts:AssumeRole",), resources=("*",)),),
            ),
        ),
        group_arns=(group.arn,),
    )
    admin_role = _role(
        "admin",
        attached_policy_arns=(ADMIN_POLICY_ARN,),
        trust_policy=TrustPolicy(
            statements=(
                Statement(
                    effect=Effect.ALLOW,
                    actions=("sts:AssumeRole",),
                    principals=(alice.arn,),
                ),
            ),
            trusted_principals=(alice.arn,),
        ),
        is_admin=True,
    )
    snap = IamSnapshot(
        source="deny-assume",
        account_id=ACCT,
        principals=(alice, group, admin_role),
        policies=(deny_assume,),
    )
    assert find_escalation_paths(snap) == ()


def test_explicit_deny_overrides_ingested_admin_flag(tmp_path: Path) -> None:
    """A GAAD user with AdministratorAccess + inline Deny * on * must NOT be admin."""
    gaad = {
        "Policies": [],
        "GroupDetailList": [],
        "RoleDetailList": [],
        "UserDetailList": [
            {
                "UserName": "locked-admin",
                "Arn": f"arn:aws:iam::{ACCT}:user/locked-admin",
                "AttachedManagedPolicies": [
                    {"PolicyName": "AdministratorAccess", "PolicyArn": ADMIN_POLICY_ARN}
                ],
                "UserPolicyList": [
                    {
                        "PolicyName": "KillSwitch",
                        "PolicyDocument": {
                            "Version": "2012-10-17",
                            "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}],
                        },
                    }
                ],
            }
        ],
    }
    snap = load_snapshot(_write_json(tmp_path / "gaad.json", gaad))
    locked = snap.principals[0]
    assert not is_action_allowed(locked, snap, "*", "*")
    assert not is_admin_principal(locked, snap)


def test_explicit_deny_notaction_blocks_actions_in_uar_diff() -> None:
    """UAR diff must honor Effect: Deny + NotAction instead of reporting denied actions."""
    base_user = _user("alice")
    head_user = _user(
        "alice",
        inline_policies=(
            _policy(
                "AllowAllExceptDenied",
                (
                    Statement(
                        effect=Effect.ALLOW,
                        actions=("s3:GetObject", "iam:AttachUserPolicy"),
                        resources=("*",),
                    ),
                    Statement(
                        effect=Effect.DENY,
                        not_actions=("s3:GetObject",),
                        resources=("*",),
                    ),
                ),
            ),
        ),
    )
    base_snap = IamSnapshot(source="base", account_id=ACCT, principals=(base_user,))
    head_snap = IamSnapshot(source="head", account_id=ACCT, principals=(head_user,))

    report = diff_snapshots(base_snap, head_snap)
    assert len(report.principal_deltas) == 1
    delta = report.principal_deltas[0]
    assert "s3:getobject" in delta.added_actions
    assert "iam:attachuserpolicy" not in delta.added_actions


def test_explicit_deny_in_trust_policy_blocks_unguarded_cross_account() -> None:
    """Explicit Deny in a role trust policy must block cross-account trust findings."""
    ext_root = f"arn:aws:iam::{EXT_ACCT}:root"
    role = _role(
        "denied-cross-acct",
        trust_policy=TrustPolicy(
            statements=(
                Statement(
                    effect=Effect.ALLOW,
                    actions=("sts:AssumeRole",),
                    principals=(ext_root,),
                ),
                Statement(
                    effect=Effect.DENY,
                    actions=("sts:AssumeRole",),
                    principals=(ext_root,),
                ),
            ),
            trusted_principals=(ext_root,),
            allows_cross_account=True,
        ),
    )
    snap = IamSnapshot(source="trust-deny", account_id=ACCT, principals=(role,))
    assert find_escalation_paths(snap) == ()
    assert [f for f in find_toxic_combos(snap) if f.rule_id == "TOXIC-006"] == []


# ---------------------------------------------------------------------------
# 2. NotAction / NotResource edge cases
# ---------------------------------------------------------------------------


def test_notaction_allow_grants_shadow_admin_and_excludes_listed_service() -> None:
    """Allow + NotAction:['s3:*'] grants IAM escalation actions while excluding S3."""
    shadow = _user(
        "shadow",
        inline_policies=(
            _policy(
                "EverythingExceptS3",
                (Statement(effect=Effect.ALLOW, not_actions=("s3:*",), resources=("*",)),),
            ),
        ),
    )
    snap = IamSnapshot(source="notaction-allow", account_id=ACCT, principals=(shadow,))

    assert not is_action_allowed(shadow, snap, "s3:GetObject", "*")
    assert is_action_allowed(shadow, snap, "iam:AttachUserPolicy", "*")
    assert not is_action_allowed(shadow, snap, "*", "*")

    combos = find_toxic_combos(snap)
    assert any(c.rule_id == "TOXIC-002" and c.principal_arn == shadow.arn for c in combos)


def test_notaction_deny_scp_restricts_to_exempt_actions() -> None:
    """SCP with Allow * + Deny NotAction:['s3:GetObject'] must block non-exempt actions."""
    scp = _policy(
        "StrictScp",
        (
            Statement(effect=Effect.ALLOW, actions=("*",), resources=("*",)),
            Statement(effect=Effect.DENY, not_actions=("s3:GetObject",), resources=("*",)),
        ),
    )
    alice = _user(
        "alice",
        inline_policies=(
            _policy(
                "Broad",
                (Statement(effect=Effect.ALLOW, actions=("*",), resources=("*",)),),
            ),
        ),
    )
    snap = IamSnapshot(source="notaction-scp", account_id=ACCT, principals=(alice,), scps=(scp,))

    assert is_action_allowed(alice, snap, "s3:GetObject", "*")
    assert not is_action_allowed(alice, snap, "iam:AttachUserPolicy", "*")
    assert not is_action_allowed(alice, snap, "sts:AssumeRole", "*")


def test_notresource_concrete_allow_and_deny_semantics() -> None:
    """NotResource must match concrete resources outside the excluded pattern."""
    alice = _user(
        "alice",
        inline_policies=(
            _policy(
                "NotResAllow",
                (
                    Statement(
                        effect=Effect.ALLOW,
                        actions=("s3:GetObject",),
                        not_resources=("arn:aws:s3:::secret/*",),
                    ),
                ),
            ),
        ),
    )
    bob = _user(
        "bob",
        inline_policies=(
            _policy(
                "NotResDeny",
                (
                    Statement(effect=Effect.ALLOW, actions=("s3:GetObject",), resources=("*",)),
                    Statement(
                        effect=Effect.DENY,
                        actions=("s3:GetObject",),
                        not_resources=("arn:aws:s3:::public/*",),
                    ),
                ),
            ),
        ),
    )
    snap = IamSnapshot(source="notres", account_id=ACCT, principals=(alice, bob))

    assert is_action_allowed(alice, snap, "s3:GetObject", "arn:aws:s3:::public/file.txt")
    assert not is_action_allowed(alice, snap, "s3:GetObject", "arn:aws:s3:::secret/key.pem")

    assert is_action_allowed(bob, snap, "s3:GetObject", "arn:aws:s3:::public/file.txt")
    assert not is_action_allowed(bob, snap, "s3:GetObject", "arn:aws:s3:::secret/key.pem")


def test_notresource_allow_shadow_admin_not_evaded() -> None:
    """Allow iam:* with a decoy NotResource must still be caught as TOXIC-002 shadow admin."""
    evasive = _user(
        "evasive-admin",
        inline_policies=(
            _policy(
                "EvasiveShadowAdmin",
                (
                    Statement(
                        effect=Effect.ALLOW,
                        actions=("iam:*",),
                        not_resources=(f"arn:aws:iam::{ACCT}:user/decoy",),
                    ),
                ),
            ),
        ),
    )
    snap = IamSnapshot(source="notres-evasion", account_id=ACCT, principals=(evasive,))
    combos = find_toxic_combos(snap)
    assert any(c.rule_id == "TOXIC-002" and c.principal_arn == evasive.arn for c in combos)


def test_trust_policy_notaction_excludes_assume_role() -> None:
    """Trust policy with Allow NotAction:['sts:AssumeRole'] must NOT allow AssumeRole."""
    alice = _user(
        "alice",
        inline_policies=(
            _policy(
                "AssumeAny",
                (Statement(effect=Effect.ALLOW, actions=("sts:AssumeRole",), resources=("*",)),),
            ),
        ),
    )
    admin_role = _role(
        "admin-notaction",
        attached_policy_arns=(ADMIN_POLICY_ARN,),
        trust_policy=TrustPolicy(
            statements=(
                Statement(
                    effect=Effect.ALLOW,
                    not_actions=("sts:AssumeRole",),
                    principals=(alice.arn,),
                ),
            ),
            trusted_principals=(alice.arn,),
        ),
        is_admin=True,
    )
    snap = IamSnapshot(source="trust-notaction", account_id=ACCT, principals=(alice, admin_role))
    assert find_escalation_paths(snap) == ()


# ---------------------------------------------------------------------------
# 3. Permissions boundary / SCP intersection bypass
# ---------------------------------------------------------------------------


def test_permissions_boundary_and_multiple_scps_intersect_in_eval_graph() -> None:
    """Effective permissions must be Identity ∩ Boundary ∩ SCP1 ∩ SCP2."""
    identity = _policy(
        "IdentityAll",
        (Statement(effect=Effect.ALLOW, actions=("*",), resources=("*",)),),
    )
    boundary = _policy(
        "BoundaryS3",
        (Statement(effect=Effect.ALLOW, actions=("s3:*",), resources=("*",)),),
    )
    scp1 = _policy(
        "Scp1",
        (Statement(effect=Effect.ALLOW, actions=("s3:GetObject", "ec2:*"), resources=("*",)),),
    )
    scp2 = _policy(
        "Scp2",
        (Statement(effect=Effect.ALLOW, actions=("s3:*", "iam:*"), resources=("*",)),),
    )
    alice = _user(
        "alice",
        attached_policy_arns=(identity.arn or "",),
        permissions_boundary_arn=boundary.arn,
    )
    snap = IamSnapshot(
        source="intersect",
        account_id=ACCT,
        principals=(alice,),
        policies=(identity, boundary),
        scps=(scp1, scp2),
    )

    assert is_action_allowed(alice, snap, "s3:GetObject", "*")
    assert not is_action_allowed(alice, snap, "s3:PutObject", "*")
    assert not is_action_allowed(alice, snap, "ec2:RunInstances", "*")
    assert not is_action_allowed(alice, snap, "iam:PassRole", "*")


def test_permissions_boundary_prevents_ingested_role_from_being_admin(tmp_path: Path) -> None:
    """A GAAD role with AdministratorAccess + S3-only boundary must NOT be an admin target."""
    boundary_arn = f"arn:aws:iam::{ACCT}:policy/S3OnlyBoundary"
    gaad = {
        "Policies": [
            {
                "PolicyName": "S3OnlyBoundary",
                "Arn": boundary_arn,
                "DefaultVersionId": "v1",
                "PolicyVersionList": [
                    {
                        "VersionId": "v1",
                        "IsDefaultVersion": True,
                        "Document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}
                            ],
                        },
                    }
                ],
            }
        ],
        "GroupDetailList": [],
        "UserDetailList": [
            {
                "UserName": "caller",
                "Arn": f"arn:aws:iam::{ACCT}:user/caller",
                "UserPolicyList": [
                    {
                        "PolicyName": "CanAssume",
                        "PolicyDocument": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*"}
                            ],
                        },
                    }
                ],
            }
        ],
        "RoleDetailList": [
            {
                "RoleName": "bounded-role",
                "Arn": f"arn:aws:iam::{ACCT}:role/bounded-role",
                "AttachedManagedPolicies": [
                    {"PolicyName": "AdministratorAccess", "PolicyArn": ADMIN_POLICY_ARN}
                ],
                "PermissionsBoundary": {"PermissionsBoundaryArn": boundary_arn},
                "AssumeRolePolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": f"arn:aws:iam::{ACCT}:user/caller"},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
            }
        ],
    }
    snap = load_snapshot(_write_json(tmp_path / "bounded.json", gaad))
    bounded_role = next(p for p in snap.principals if p.name == "bounded-role")
    assert not is_admin_principal(bounded_role, snap)
    assert find_escalation_paths(snap) == ()


def test_permissions_boundary_caps_self_attach_policy_escalation() -> None:
    """AttachUserPolicy cannot escalate to admin when bounded and unable to remove boundary."""
    boundary = _policy(
        "StrictBoundary",
        (
            Statement(
                effect=Effect.ALLOW,
                actions=("iam:AttachUserPolicy", "s3:GetObject"),
                resources=("*",),
            ),
        ),
    )
    alice = _user(
        "alice",
        inline_policies=(
            _policy(
                "CanAttach",
                (
                    Statement(
                        effect=Effect.ALLOW,
                        actions=("iam:AttachUserPolicy",),
                        resources=("*",),
                    ),
                ),
            ),
        ),
        permissions_boundary_arn=boundary.arn,
    )
    snap = IamSnapshot(
        source="bounded-attach",
        account_id=ACCT,
        principals=(alice,),
        policies=(boundary,),
    )
    assert find_escalation_paths(snap) == ()


def test_missing_permissions_boundary_document_fails_closed() -> None:
    """An unresolved permissions_boundary_arn must fail closed rather than granting full access."""
    alice = _user(
        "alice",
        inline_policies=(
            _policy(
                "AllowAll",
                (Statement(effect=Effect.ALLOW, actions=("*",), resources=("*",)),),
            ),
        ),
        permissions_boundary_arn=f"arn:aws:iam::{ACCT}:policy/MissingBoundary",
    )
    snap = IamSnapshot(source="missing-boundary", account_id=ACCT, principals=(alice,))
    assert not is_action_allowed(alice, snap, "iam:AttachUserPolicy", "*")


def test_uar_diff_multiple_scps_must_intersect_not_union() -> None:
    """In UAR diff, two SCPs (S3-only + FullAWSAccess) must intersect to S3-only."""
    scp_s3_only = _policy(
        "ScpS3Only",
        (Statement(effect=Effect.ALLOW, actions=("s3:GetObject",), resources=("*",)),),
    )
    scp_full = _policy(
        "FullAWSAccess",
        (Statement(effect=Effect.ALLOW, actions=("*",), resources=("*",)),),
    )
    base_user = _user("alice")
    head_user = _user(
        "alice",
        inline_policies=(
            _policy(
                "Broad",
                (
                    Statement(
                        effect=Effect.ALLOW,
                        actions=("s3:GetObject", "iam:AttachUserPolicy"),
                        resources=("*",),
                    ),
                ),
            ),
        ),
    )
    base_snap = IamSnapshot(
        source="base", account_id=ACCT, principals=(base_user,), scps=(scp_s3_only, scp_full)
    )
    head_snap = IamSnapshot(
        source="head", account_id=ACCT, principals=(head_user,), scps=(scp_s3_only, scp_full)
    )

    report = diff_snapshots(base_snap, head_snap)
    delta = report.principal_deltas[0]
    assert "s3:getobject" in delta.added_actions
    assert "iam:attachuserpolicy" not in delta.added_actions


def test_uar_diff_permissions_boundary_blocks_wildcard_identity_bypass() -> None:
    """Identity Allow '*' under an S3-only boundary must NOT retain '*' in UAR diff."""
    boundary = _policy(
        "S3ReadBoundary",
        (Statement(effect=Effect.ALLOW, actions=("s3:GetObject",), resources=("*",)),),
    )
    base_user = _user("alice", permissions_boundary_arn=boundary.arn)
    head_user = _user(
        "alice",
        inline_policies=(
            _policy(
                "WildcardAllow",
                (Statement(effect=Effect.ALLOW, actions=("*",), resources=("*",)),),
            ),
        ),
        permissions_boundary_arn=boundary.arn,
    )
    base_snap = IamSnapshot(
        source="base", account_id=ACCT, principals=(base_user,), policies=(boundary,)
    )
    head_snap = IamSnapshot(
        source="head", account_id=ACCT, principals=(head_user,), policies=(boundary,)
    )

    report = diff_snapshots(base_snap, head_snap)
    delta = report.principal_deltas[0]
    assert "*" not in delta.added_actions


# ---------------------------------------------------------------------------
# 4. Cross-account trust without ExternalId / MFA
# ---------------------------------------------------------------------------


def test_cross_account_trust_without_guard_vs_valid_guards() -> None:
    """Unguarded cross-account role must trigger TOXIC-006 + escalation; valid guards clear it."""
    ext_root = f"arn:aws:iam::{EXT_ACCT}:root"
    unguarded = _role(
        "unguarded",
        trust_policy=parse_trust_policy(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": ext_root},
                        "Action": "sts:AssumeRole",
                    }
                ],
            },
            owner_account_id=ACCT,
        ),
    )
    with_ext_id = _role(
        "with-ext-id",
        trust_policy=parse_trust_policy(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": ext_root},
                        "Action": "sts:AssumeRole",
                        "Condition": {"StringEquals": {"sts:ExternalId": "secret-123"}},
                    }
                ],
            },
            owner_account_id=ACCT,
        ),
    )
    with_mfa = _role(
        "with-mfa",
        trust_policy=parse_trust_policy(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": ext_root},
                        "Action": "sts:AssumeRole",
                        "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
                    }
                ],
            },
            owner_account_id=ACCT,
        ),
    )
    snap = IamSnapshot(
        source="xacct", account_id=ACCT, principals=(unguarded, with_ext_id, with_mfa)
    )
    toxic_006 = [c.principal_arn for c in find_toxic_combos(snap) if c.rule_id == "TOXIC-006"]
    assert toxic_006 == [unguarded.arn]
    paths = find_escalation_paths(snap)
    assert [p.target_arn for p in paths] == [unguarded.arn]


def test_cross_account_mixed_statements_one_unguarded_still_flagged() -> None:
    """If one trust statement has ExternalId and a second does not, the role is still vulnerable."""
    trust = parse_trust_policy(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{EXT_ACCT}:root"},
                    "Action": "sts:AssumeRole",
                    "Condition": {"StringEquals": {"sts:ExternalId": "good-id"}},
                },
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{EXT_ACCT_2}:root"},
                    "Action": "sts:AssumeRole",
                },
            ],
        },
        owner_account_id=ACCT,
    )
    assert trust is not None
    assert trust.allows_cross_account
    assert not trust.requires_external_id

    role = _role("mixed-trust", trust_policy=trust)
    snap = IamSnapshot(source="mixed", account_id=ACCT, principals=(role,))
    toxic_006 = [c for c in find_toxic_combos(snap) if c.rule_id == "TOXIC-006"]
    assert len(toxic_006) == 1
    assert EXT_ACCT_2 in toxic_006[0].description


def test_cross_account_bare_12_digit_account_id_detected_by_ingest() -> None:
    """Bare 12-digit external account ID in Principal.AWS must set allows_cross_account=True."""
    trust = parse_trust_policy(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": EXT_ACCT},
                    "Action": "sts:AssumeRole",
                }
            ],
        },
        owner_account_id=ACCT,
    )
    assert trust is not None
    assert trust.allows_cross_account is True


@pytest.mark.parametrize(
    "condition",
    [
        {"Null": {"sts:ExternalId": "true"}},
        {"StringNotEquals": {"sts:ExternalId": "wrong"}},
        {"StringEqualsIfExists": {"sts:ExternalId": "secret"}},
        {"StringLike": {"sts:ExternalId": "*"}},
    ],
    ids=["null-true", "string-not-equals", "string-equals-if-exists", "wildcard-like"],
)
def test_external_id_weak_or_negated_condition_bypass_detected(
    condition: dict[str, dict[str, Any]],
) -> None:
    """Weak/negated ExternalId conditions (Null, StringNotEquals, IfExists, '*') must be flagged."""
    trust = parse_trust_policy(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{EXT_ACCT}:root"},
                    "Action": "sts:AssumeRole",
                    "Condition": condition,
                }
            ],
        },
        owner_account_id=ACCT,
    )
    assert trust is not None
    assert not trust.requires_external_id

    role = _role("weak-extid", trust_policy=trust)
    snap = IamSnapshot(source="weak-extid", account_id=ACCT, principals=(role,))
    assert any(c.rule_id == "TOXIC-006" for c in find_toxic_combos(snap))


@pytest.mark.parametrize(
    "condition",
    [
        {"BoolIfExists": {"aws:MultiFactorAuthPresent": "true"}},
        {"StringEqualsIfExists": {"aws:MultiFactorAuthPresent": "true"}},
        {"Null": {"aws:MultiFactorAuthPresent": "true"}},
    ],
    ids=["bool-if-exists", "string-equals-if-exists", "null-true"],
)
def test_mfa_if_exists_and_null_condition_bypass_detected(
    condition: dict[str, dict[str, Any]],
) -> None:
    """BoolIfExists / StringEqualsIfExists / Null MFA conditions do NOT enforce MFA."""
    trust = parse_trust_policy(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{EXT_ACCT}:root"},
                    "Action": "sts:AssumeRole",
                    "Condition": condition,
                }
            ],
        },
        owner_account_id=ACCT,
    )
    assert trust is not None
    assert not trust.requires_mfa

    role = _role("weak-mfa", trust_policy=trust)
    snap = IamSnapshot(source="weak-mfa", account_id=ACCT, principals=(role,))
    assert any(
        c.rule_id == "TOXIC-006" and EXT_ACCT in c.description for c in find_toxic_combos(snap)
    )


# ---------------------------------------------------------------------------
# 5. Cycle handling in AssumeRole loops & group membership
# ---------------------------------------------------------------------------


def _assume_all_inline() -> PolicyDoc:
    return _policy(
        "AssumeAll",
        (Statement(effect=Effect.ALLOW, actions=("sts:AssumeRole",), resources=("*",)),),
    )


def _trust_arns(*arns: str) -> TrustPolicy:
    return TrustPolicy(
        statements=(
            Statement(
                effect=Effect.ALLOW,
                actions=("sts:AssumeRole",),
                principals=arns,
            ),
        ),
        trusted_principals=arns,
    )


def test_assumerole_cycles_without_admin_terminate_cleanly() -> None:
    """Self-loop, 2-node cycle, and 3-node AssumeRole cycle without admin must terminate."""
    arn_a = f"arn:aws:iam::{ACCT}:role/cycle-a"
    arn_b = f"arn:aws:iam::{ACCT}:role/cycle-b"
    arn_c = f"arn:aws:iam::{ACCT}:role/cycle-c"

    role_a = _role(
        "cycle-a",
        inline_policies=(_assume_all_inline(),),
        trust_policy=_trust_arns(arn_a, arn_b, arn_c),
    )
    role_b = _role(
        "cycle-b",
        inline_policies=(_assume_all_inline(),),
        trust_policy=_trust_arns(arn_a, arn_c),
    )
    role_c = _role(
        "cycle-c",
        inline_policies=(_assume_all_inline(),),
        trust_policy=_trust_arns(arn_b),
    )
    snap = IamSnapshot(
        source="cycle-no-admin", account_id=ACCT, principals=(role_a, role_b, role_c)
    )
    assert find_escalation_paths(snap) == ()


def test_assumerole_cycle_with_admin_exit_finds_shortest_cycle_free_paths() -> None:
    """Mutual AssumeRole cycle with an exit to an admin role yields shortest simple paths."""
    arn_a = f"arn:aws:iam::{ACCT}:role/loop-a"
    arn_b = f"arn:aws:iam::{ACCT}:role/loop-b"
    arn_c = f"arn:aws:iam::{ACCT}:role/loop-c"

    role_a = _role(
        "loop-a",
        inline_policies=(_assume_all_inline(),),
        trust_policy=_trust_arns(arn_b, arn_c),
    )
    role_b = _role(
        "loop-b",
        inline_policies=(_assume_all_inline(),),
        trust_policy=_trust_arns(arn_a),
    )
    role_c = _role(
        "loop-c",
        inline_policies=(_assume_all_inline(),),
        trust_policy=_trust_arns(arn_b),
    )
    admin = _role(
        "loop-admin",
        attached_policy_arns=(ADMIN_POLICY_ARN,),
        trust_policy=_trust_arns(arn_c),
        is_admin=True,
    )
    snap = IamSnapshot(
        source="cycle-with-exit",
        account_id=ACCT,
        principals=(role_a, role_b, role_c, admin),
    )
    paths = find_escalation_paths(snap)
    by_start = {p.start_principal_arn: p for p in paths}
    assert set(by_start) == {arn_a, arn_b, arn_c}
    assert len(by_start[arn_c].hops) == 1
    assert len(by_start[arn_b].hops) == 2
    assert len(by_start[arn_a].hops) == 3
    # Every path must be cycle-free (all visited nodes distinct).
    for path in paths:
        nodes = [path.start_principal_arn, *(h.target_arn for h in path.hops)]
        assert len(nodes) == len(set(nodes))


def test_assumerole_dense_clique_respects_max_hops() -> None:
    """Dense mutually-assumable role clique plus a deep tail must terminate and obey max_hops."""
    clique_arns = [f"arn:aws:iam::{ACCT}:role/clique-{i}" for i in range(10)]
    clique_roles = [
        _role(
            f"clique-{i}",
            inline_policies=(_assume_all_inline(),),
            trust_policy=_trust_arns(*clique_arns),
        )
        for i in range(10)
    ]
    # Tail of 4 hops beyond clique-0 -> admin (total 4 hops from clique-0, 5 from others).
    tail1 = _role(
        "tail-1", inline_policies=(_assume_all_inline(),), trust_policy=_trust_arns(clique_arns[0])
    )
    tail2 = _role(
        "tail-2", inline_policies=(_assume_all_inline(),), trust_policy=_trust_arns(tail1.arn)
    )
    tail3 = _role(
        "tail-3", inline_policies=(_assume_all_inline(),), trust_policy=_trust_arns(tail2.arn)
    )
    admin = _role(
        "tail-admin",
        attached_policy_arns=(ADMIN_POLICY_ARN,),
        trust_policy=_trust_arns(tail3.arn),
        is_admin=True,
    )
    snap = IamSnapshot(
        source="dense-clique",
        account_id=ACCT,
        principals=(*clique_roles, tail1, tail2, tail3, admin),
    )

    bounded_paths = find_escalation_paths(snap, max_hops=3)
    assert all(len(p.hops) <= 3 for p in bounded_paths)
    # clique-0 needs 4 hops (clique-0 -> tail-1 -> tail-2 -> tail-3 -> admin), so excluded at 3.
    assert clique_arns[0] not in {p.start_principal_arn for p in bounded_paths}
    assert tail1.arn in {p.start_principal_arn for p in bounded_paths}


def test_group_membership_cycle_terminates_cleanly() -> None:
    """Cyclic group_arns (group-a <-> group-b) must not cause infinite loops."""
    pol = _policy(
        "ReadS3",
        (Statement(effect=Effect.ALLOW, actions=("s3:GetObject",), resources=("*",)),),
    )
    arn_ga = f"arn:aws:iam::{ACCT}:group/ga"
    arn_gb = f"arn:aws:iam::{ACCT}:group/gb"
    ga = Principal(
        arn=arn_ga,
        name="ga",
        kind=PrincipalKind.GROUP,
        account_id=ACCT,
        group_arns=(arn_gb,),
    )
    gb = Principal(
        arn=arn_gb,
        name="gb",
        kind=PrincipalKind.GROUP,
        account_id=ACCT,
        attached_policy_arns=(pol.arn or "",),
        group_arns=(arn_ga,),
    )
    alice = _user("alice", group_arns=(arn_ga,))
    snap = IamSnapshot(
        source="group-cycle", account_id=ACCT, principals=(alice, ga, gb), policies=(pol,)
    )

    assert is_action_allowed(alice, snap, "s3:GetObject", "*")
    assert not is_action_allowed(alice, snap, "iam:AttachUserPolicy", "*")
    report = diff_snapshots(snap, snap)
    assert report.principal_deltas == ()


# ---------------------------------------------------------------------------
# 6. UAR diff tampering & determinism
# ---------------------------------------------------------------------------


def test_uar_diff_evidence_sha256_detects_field_tampering() -> None:
    """Mutating any substantive field of UarDiffReport must invalidate evidence_sha256."""
    base_snap = IamSnapshot(source="base", account_id=ACCT, principals=(_user("alice"),))
    head_snap = IamSnapshot(
        source="head",
        account_id=ACCT,
        principals=(
            _user(
                "alice",
                inline_policies=(
                    _policy(
                        "Privs",
                        (
                            Statement(
                                effect=Effect.ALLOW,
                                actions=("iam:PassRole", "ec2:RunInstances"),
                                resources=("*",),
                            ),
                        ),
                    ),
                ),
            ),
        ),
    )
    report = diff_snapshots(base_snap, head_snap)
    assert report.has_regression is True
    assert compute_evidence_sha256(report) == report.evidence_sha256

    tampered_variants = [
        report.model_copy(update={"has_regression": False}),
        report.model_copy(update={"principal_deltas": ()}),
        report.model_copy(update={"new_toxic_combos": ()}),
        report.model_copy(update={"controls": ()}),
        report.model_copy(update={"head_sha256": "0" * 64}),
    ]
    for tampered in tampered_variants:
        assert compute_evidence_sha256(tampered) != report.evidence_sha256


def test_uar_diff_deterministic_across_shuffled_gaad_inputs(tmp_path: Path) -> None:
    """Shuffling GAAD lists must produce byte-identical hashes, CSV, SARIF, and Markdown."""
    pol_a = {
        "PolicyName": "PolA",
        "Arn": f"arn:aws:iam::{ACCT}:policy/PolA",
        "DefaultVersionId": "v1",
        "PolicyVersionList": [
            {
                "VersionId": "v1",
                "IsDefaultVersion": True,
                "Document": {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}],
                },
            }
        ],
    }
    pol_b = {
        "PolicyName": "PolB",
        "Arn": f"arn:aws:iam::{ACCT}:policy/PolB",
        "DefaultVersionId": "v1",
        "PolicyVersionList": [
            {
                "VersionId": "v1",
                "IsDefaultVersion": True,
                "Document": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {"Effect": "Allow", "Action": "iam:AttachUserPolicy", "Resource": "*"}
                    ],
                },
            }
        ],
    }
    user_a = {
        "UserName": "alice",
        "Arn": f"arn:aws:iam::{ACCT}:user/alice",
        "AttachedManagedPolicies": [
            {"PolicyName": "PolA", "PolicyArn": pol_a["Arn"]},
            {"PolicyName": "PolB", "PolicyArn": pol_b["Arn"]},
        ],
    }
    user_b = {
        "UserName": "bob",
        "Arn": f"arn:aws:iam::{ACCT}:user/bob",
        "AttachedManagedPolicies": [{"PolicyName": "PolA", "PolicyArn": pol_a["Arn"]}],
    }

    base_snap = load_snapshot(
        _write_json(
            tmp_path / "base.json",
            {"Policies": [pol_a], "UserDetailList": [user_b], "RoleDetailList": []},
        )
    )
    head_1 = load_snapshot(
        _write_json(
            tmp_path / "head1.json",
            {"Policies": [pol_a, pol_b], "UserDetailList": [user_a, user_b], "RoleDetailList": []},
        )
    )
    user_a_rev = {
        **user_a,
        "AttachedManagedPolicies": list(reversed(user_a["AttachedManagedPolicies"])),
    }
    head_2 = load_snapshot(
        _write_json(
            tmp_path / "head2.json",
            {
                "Policies": [pol_b, pol_a],
                "UserDetailList": [user_b, user_a_rev],
                "RoleDetailList": [],
            },
        )
    )

    assert head_1.sha256 == head_2.sha256

    # Align source labels so evidence_sha256 / outputs compare pure semantic determinism.
    head_2_same_src = head_2.model_copy(update={"source": head_1.source})
    diff_1 = diff_snapshots(base_snap, head_1)
    diff_2 = diff_snapshots(base_snap, head_2_same_src)

    assert diff_1.evidence_sha256 == diff_2.evidence_sha256
    assert to_uar_csv(diff_1) == to_uar_csv(diff_2)
    assert to_sarif(diff_1) == to_sarif(diff_2)
    assert to_markdown(diff_1) == to_markdown(diff_2)


def test_uar_diff_rejects_forged_snapshot_sha256() -> None:
    """Tampering snapshot contents while keeping a stale/forged sha256 must not fool UAR diff."""
    forged_digest = "deadbeef" * 8
    tampered_snap = IamSnapshot(
        source="head",
        account_id=ACCT,
        principals=(_user("evil", is_admin=True),),
        sha256=forged_digest,
    )
    assert compute_snapshot_sha256(tampered_snap) != forged_digest


def test_uar_diff_deterministic_for_direct_snapshots_with_shuffled_order() -> None:
    """Semantically identical IamSnapshots with shuffled principal order must hash identically."""
    u1 = _user("alice")
    u2 = _user("bob")
    base = IamSnapshot(source="base", account_id=ACCT, principals=(u1,))
    head_ab = IamSnapshot(source="head", account_id=ACCT, principals=(u1, u2))
    head_ba = IamSnapshot(source="head", account_id=ACCT, principals=(u2, u1))

    diff_ab = diff_snapshots(base, head_ab)
    diff_ba = diff_snapshots(base, head_ba)
    assert diff_ab.head_sha256 == diff_ba.head_sha256
    assert diff_ab.evidence_sha256 == diff_ba.evidence_sha256


def test_uar_diff_csv_and_markdown_handle_special_characters() -> None:
    """Special characters (commas, quotes, pipes) must not break CSV parsing or Markdown tables."""
    weird = Principal(
        arn=f'arn:aws:iam::{ACCT}:user/a,b|"c"',
        name='a,b|"c"',
        kind=PrincipalKind.USER,
        account_id=ACCT,
        inline_policies=(
            _policy(
                "WeirdPol",
                (Statement(effect=Effect.ALLOW, actions=("s3:GetObject",), resources=("*",)),),
            ),
        ),
    )
    base = IamSnapshot(source="base", account_id=ACCT)
    head = IamSnapshot(source="head", account_id=ACCT, principals=(weird,))
    report = diff_snapshots(base, head)

    rows = list(csv.reader(io.StringIO(to_uar_csv(report))))
    assert len(rows) == 2
    assert len(rows[0]) == len(rows[1])
    assert rows[1][0] == weird.arn

    md = to_markdown(report)
    assert r"a,b\|" in md
