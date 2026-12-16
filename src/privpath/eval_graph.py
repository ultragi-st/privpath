"""Offline AWS IAM policy evaluator, multi-hop escalation graph, and toxic-combo scanner."""

from __future__ import annotations

import hashlib
import re
from collections import deque
from collections.abc import Iterable
from functools import lru_cache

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
    TrustPolicy,
)

ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"

KNOWN_SENSITIVE_ACTIONS: tuple[str, ...] = (
    "cloudformation:CreateStack",
    "cloudtrail:DeleteTrail",
    "cloudtrail:StopLogging",
    "cloudtrail:UpdateTrail",
    "ec2:RunInstances",
    "ecs:RunTask",
    "glue:CreateDevEndpoint",
    "iam:AddUserToGroup",
    "iam:AttachGroupPolicy",
    "iam:AttachRolePolicy",
    "iam:AttachUserPolicy",
    "iam:CreateAccessKey",
    "iam:CreateLoginProfile",
    "iam:CreatePolicyVersion",
    "iam:PassRole",
    "iam:PutGroupPolicy",
    "iam:PutRolePolicy",
    "iam:PutUserPolicy",
    "iam:SetDefaultPolicyVersion",
    "iam:UpdateAssumeRolePolicy",
    "iam:UpdateLoginProfile",
    "kms:Decrypt",
    "lambda:CreateFunction",
    "lambda:InvokeFunction",
    "lambda:UpdateFunctionCode",
    "logs:DeleteLogGroup",
    "logs:DeleteLogStream",
    "s3:GetObject",
    "s3:PutBucketAcl",
    "s3:PutBucketPolicy",
    "s3:PutObject",
    "secretsmanager:GetSecretValue",
    "ssm:GetParameter",
    "ssm:GetParameters",
    "sts:AssumeRole",
)

_SHADOW_ADMIN_ACTIONS: tuple[str, ...] = (
    "iam:CreatePolicyVersion",
    "iam:SetDefaultPolicyVersion",
    "iam:AttachUserPolicy",
    "iam:AttachRolePolicy",
    "iam:AttachGroupPolicy",
    "iam:PutUserPolicy",
    "iam:PutRolePolicy",
    "iam:PutGroupPolicy",
    "iam:UpdateAssumeRolePolicy",
    "iam:AddUserToGroup",
)

_PASSROLE_COMPUTE_ACTIONS: tuple[str, ...] = (
    "ec2:RunInstances",
    "lambda:CreateFunction",
    "glue:CreateDevEndpoint",
    "cloudformation:CreateStack",
    "ecs:RunTask",
)

_LOG_TAMPER_ACTIONS: tuple[str, ...] = (
    "cloudtrail:StopLogging",
    "cloudtrail:DeleteTrail",
    "cloudtrail:UpdateTrail",
    "logs:DeleteLogGroup",
    "logs:DeleteLogStream",
)

_ESCALATION_CONTROLS: tuple[str, ...] = (
    "ISO27001-A.5.15",
    "ISO27001-A.8.2",
    "SOC2-CC6.1",
    "SOC2-CC6.3",
)

_TRUST_CONTROLS: tuple[str, ...] = (
    "ISO27001-A.5.15",
    "SOC2-CC6.1",
    "SOC2-CC6.2",
)


@lru_cache(maxsize=4096)
def _compile_glob(pattern: str, *, case_sensitive: bool) -> re.Pattern[str]:
    escaped = re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".")
    flags = 0 if case_sensitive else re.IGNORECASE
    return re.compile(rf"\A{escaped}\Z", flags)


def action_matches(pattern: str, action: str) -> bool:
    """Return True if an IAM action matches a `*`/`?` glob pattern (case-insensitive)."""
    if pattern == "*":
        return True
    return _compile_glob(pattern, case_sensitive=False).match(action) is not None


def resource_matches(pattern: str, resource: str) -> bool:
    """Return True if an IAM resource ARN matches a `*`/`?` glob pattern."""
    if pattern == "*":
        return True
    return _compile_glob(pattern, case_sensitive=True).match(resource) is not None


def _has_wildcard(value: str) -> bool:
    return "*" in value or "?" in value


def _extract_account_id(arn: str) -> str | None:
    parts = arn.split(":")
    if len(parts) >= 5 and parts[0] == "arn" and parts[4]:
        return parts[4]
    return None


def _principal_account_id(principal: Principal, snapshot: IamSnapshot) -> str | None:
    return principal.account_id or _extract_account_id(principal.arn) or snapshot.account_id


def _build_policy_index(snapshot: IamSnapshot) -> dict[str, PolicyDoc]:
    index: dict[str, PolicyDoc] = {}
    for policy in snapshot.policies:
        if policy.arn:
            index[policy.arn] = policy
        if policy.name and policy.name not in index:
            index[policy.name] = policy
    return index


def _build_principal_index(snapshot: IamSnapshot) -> dict[str, Principal]:
    index: dict[str, Principal] = {}
    for principal in snapshot.principals:
        index[principal.arn] = principal
    return index


def _collect_identity_policies(
    principal: Principal,
    policy_index: dict[str, PolicyDoc],
    principal_index: dict[str, Principal],
) -> tuple[PolicyDoc, ...]:
    docs: list[PolicyDoc] = list(principal.inline_policies)
    for arn in principal.attached_policy_arns:
        doc = policy_index.get(arn)
        if doc is not None:
            docs.append(doc)

    visited_groups: set[str] = set()
    queue: deque[str] = deque(principal.group_arns)
    while queue:
        group_arn = queue.popleft()
        if group_arn in visited_groups:
            continue
        visited_groups.add(group_arn)
        group = principal_index.get(group_arn)
        if group is None:
            continue
        docs.extend(group.inline_policies)
        for arn in group.attached_policy_arns:
            doc = policy_index.get(arn)
            if doc is not None:
                docs.append(doc)
        for parent_group in group.group_arns:
            if parent_group not in visited_groups:
                queue.append(parent_group)
    return tuple(docs)


def _statement_matches_action(stmt: Statement, action: str) -> bool:
    if stmt.actions:
        return any(action_matches(pat, action) for pat in stmt.actions)
    if stmt.not_actions:
        if _has_wildcard(action):
            return not any(
                action_matches(pat, action) or action_matches(action, pat)
                for pat in stmt.not_actions
            )
        return not any(action_matches(pat, action) for pat in stmt.not_actions)
    return False


def _statement_matches_resource(stmt: Statement, resource: str) -> bool:
    if stmt.resources:
        return any(resource_matches(pat, resource) for pat in stmt.resources)
    if stmt.not_resources:
        return not any(resource_matches(pat, resource) for pat in stmt.not_resources)
    return True


def _statement_matches(stmt: Statement, action: str, resource: str) -> bool:
    return _statement_matches_action(stmt, action) and _statement_matches_resource(stmt, resource)


def _policies_explicitly_deny(
    policies: Iterable[PolicyDoc],
    action: str,
    resource: str,
) -> bool:
    for policy in policies:
        for stmt in policy.statements:
            if stmt.effect == Effect.DENY and _statement_matches(stmt, action, resource):
                return True
    return False


def _policies_allow(
    policies: Iterable[PolicyDoc],
    action: str,
    resource: str,
) -> bool:
    for policy in policies:
        for stmt in policy.statements:
            if stmt.effect == Effect.ALLOW and _statement_matches(stmt, action, resource):
                return True
    return False


def _is_action_explicitly_denied(
    principal: Principal,
    snapshot: IamSnapshot,
    action: str,
    resource: str,
    *,
    policy_index: dict[str, PolicyDoc],
    principal_index: dict[str, Principal],
) -> bool:
    identity_docs = _collect_identity_policies(principal, policy_index, principal_index)
    if _policies_explicitly_deny(identity_docs, action, resource):
        return True
    if principal.permissions_boundary_arn:
        boundary = policy_index.get(principal.permissions_boundary_arn)
        if boundary is not None and _policies_explicitly_deny((boundary,), action, resource):
            return True
    return _policies_explicitly_deny(snapshot.scps, action, resource)


def is_action_allowed(
    principal: Principal,
    snapshot: IamSnapshot,
    action: str,
    resource: str = "*",
    *,
    policy_index: dict[str, PolicyDoc] | None = None,
    principal_index: dict[str, Principal] | None = None,
) -> bool:
    """Evaluate effective AWS IAM permission for `(principal, action, resource)`.

    Applies explicit Deny precedence across identity policies, permissions boundary,
    and SCPs, then requires identity Allow intersected with permissions boundary
    (when present) and every SCP in `snapshot.scps` (when present).
    """
    p_index = policy_index if policy_index is not None else _build_policy_index(snapshot)
    pr_index = principal_index if principal_index is not None else _build_principal_index(snapshot)

    identity_docs = _collect_identity_policies(principal, p_index, pr_index)

    # 1. Explicit Deny always wins across identity, boundary, and SCPs.
    if _policies_explicitly_deny(identity_docs, action, resource):
        return False

    boundary: PolicyDoc | None = None
    if principal.permissions_boundary_arn:
        boundary = p_index.get(principal.permissions_boundary_arn)
        if boundary is None:
            return False
        if _policies_explicitly_deny((boundary,), action, resource):
            return False

    if snapshot.scps and _policies_explicitly_deny(snapshot.scps, action, resource):
        return False

    # 2. Identity-based Allow required.
    if not _policies_allow(identity_docs, action, resource):
        return False

    # 3. Permissions boundary intersection.
    if boundary is not None and not _policies_allow((boundary,), action, resource):
        return False

    # 4. SCP intersection (every SCP in hierarchy must allow).
    return all(_policies_allow((scp,), action, resource) for scp in snapshot.scps)


def _wildcard_is_narrowed_by_deny(
    wildcard: str,
    policies: Iterable[PolicyDoc],
    resource: str,
) -> bool:
    for policy in policies:
        for stmt in policy.statements:
            if stmt.effect != Effect.DENY:
                continue
            if not _statement_matches_resource(stmt, resource):
                continue
            if stmt.not_actions:
                return True
            for deny_pat in stmt.actions:
                if action_matches(wildcard, deny_pat) or action_matches(deny_pat, wildcard):
                    return True
    return False


def _collect_snapshot_action_universe(snapshot: IamSnapshot) -> tuple[set[str], set[str]]:
    """Return `(concrete_actions, wildcard_actions)` observed across the snapshot + catalog."""
    concrete: set[str] = set(KNOWN_SENSITIVE_ACTIONS)
    wildcards: set[str] = set()

    all_docs: list[PolicyDoc] = list(snapshot.policies) + list(snapshot.scps)
    for principal in snapshot.principals:
        all_docs.extend(principal.inline_policies)

    for doc in all_docs:
        for stmt in doc.statements:
            for act in (*stmt.actions, *stmt.not_actions):
                if _has_wildcard(act):
                    wildcards.add(act)
                else:
                    concrete.add(act)
    return concrete, wildcards


def evaluate_principal_actions(
    principal: Principal,
    snapshot: IamSnapshot,
    candidate_actions: Iterable[str] | None = None,
    resource: str = "*",
) -> tuple[str, ...]:
    """Return sorted tuple of effective allowed actions for `principal` on `resource`."""
    policy_index = _build_policy_index(snapshot)
    principal_index = _build_principal_index(snapshot)

    if candidate_actions is not None:
        allowed = {
            act
            for act in candidate_actions
            if is_action_allowed(
                principal,
                snapshot,
                act,
                resource,
                policy_index=policy_index,
                principal_index=principal_index,
            )
        }
        return tuple(sorted(allowed))

    concrete_universe, _ = _collect_snapshot_action_universe(snapshot)
    identity_docs = _collect_identity_policies(principal, policy_index, principal_index)
    boundary = (
        policy_index.get(principal.permissions_boundary_arn)
        if principal.permissions_boundary_arn
        else None
    )
    all_applicable_docs: list[PolicyDoc] = list(identity_docs) + list(snapshot.scps)
    if boundary is not None:
        all_applicable_docs.append(boundary)

    allowed_actions: set[str] = set()
    for act in concrete_universe:
        if is_action_allowed(
            principal,
            snapshot,
            act,
            resource,
            policy_index=policy_index,
            principal_index=principal_index,
        ):
            allowed_actions.add(act)

    # Preserve un-narrowed wildcard grants from identity policies when not narrowed by Deny.
    for doc in identity_docs:
        for stmt in doc.statements:
            if stmt.effect != Effect.ALLOW:
                continue
            for pat in stmt.actions:
                if not _has_wildcard(pat):
                    continue
                if _wildcard_is_narrowed_by_deny(pat, all_applicable_docs, resource):
                    continue
                if is_action_allowed(
                    principal,
                    snapshot,
                    pat,
                    resource,
                    policy_index=policy_index,
                    principal_index=principal_index,
                ):
                    allowed_actions.add(pat)

    return tuple(sorted(allowed_actions))


def is_admin_principal(
    principal: Principal,
    snapshot: IamSnapshot,
    *,
    policy_index: dict[str, PolicyDoc] | None = None,
    principal_index: dict[str, Principal] | None = None,
) -> bool:
    """Return True if `principal` already holds full administrative privileges."""
    p_index = policy_index if policy_index is not None else _build_policy_index(snapshot)
    pr_index = principal_index if principal_index is not None else _build_principal_index(snapshot)

    if _is_action_explicitly_denied(
        principal,
        snapshot,
        "*",
        "*",
        policy_index=p_index,
        principal_index=pr_index,
    ):
        return False

    if principal.permissions_boundary_arn:
        boundary = p_index.get(principal.permissions_boundary_arn)
        if boundary is None or not _policies_allow((boundary,), "*", "*"):
            return False

    if not all(_policies_allow((scp,), "*", "*") for scp in snapshot.scps):
        return False

    if principal.is_admin or ADMIN_POLICY_ARN in principal.attached_policy_arns:
        return True

    return is_action_allowed(
        principal,
        snapshot,
        "*",
        "*",
        policy_index=p_index,
        principal_index=pr_index,
    )


def _trust_entry_matches_principal(
    entry: str,
    principal_arn: str,
    account_id: str | None,
) -> bool:
    if entry == "*":
        return True
    if entry == principal_arn:
        return True
    if account_id and (entry == account_id or entry == f"arn:aws:iam::{account_id}:root"):
        return True
    return resource_matches(entry, principal_arn)


def _trust_statement_matches_assume_role(stmt: Statement) -> bool:
    if stmt.actions:
        return any(action_matches(pat, "sts:AssumeRole") for pat in stmt.actions)
    if stmt.not_actions:
        return not any(action_matches(pat, "sts:AssumeRole") for pat in stmt.not_actions)
    return True


def _trust_policy_allows_principal(
    trust: TrustPolicy,
    principal_arn: str,
    account_id: str | None,
) -> bool:
    if trust.statements:
        allowed = False
        for stmt in trust.statements:
            if not _trust_statement_matches_assume_role(stmt):
                continue
            principal_ok = any(
                _trust_entry_matches_principal(entry, principal_arn, account_id)
                for entry in stmt.principals
            )
            if not principal_ok:
                continue
            if stmt.effect == Effect.DENY:
                return False
            if stmt.effect == Effect.ALLOW:
                allowed = True
        return allowed

    return any(
        _trust_entry_matches_principal(entry, principal_arn, account_id)
        for entry in trust.trusted_principals
    )


def _trust_policy_allows_service(trust: TrustPolicy | None, service_principal: str) -> bool:
    if trust is None:
        return True
    if trust.statements:
        allowed = False
        for stmt in trust.statements:
            if not _trust_statement_matches_assume_role(stmt):
                continue
            principal_ok = any(
                entry in ("*", service_principal) for entry in stmt.principals
            )
            if not principal_ok:
                continue
            if stmt.effect == Effect.DENY:
                return False
            if stmt.effect == Effect.ALLOW:
                allowed = True
        return allowed
    if not trust.trusted_principals:
        return True
    return any(entry in ("*", service_principal) for entry in trust.trusted_principals)


def _is_valid_external_id_value(val: object) -> bool:
    if isinstance(val, str):
        cleaned = val.strip()
        return bool(cleaned) and "*" not in cleaned and "?" not in cleaned
    if isinstance(val, (list, tuple)) and val:
        return all(
            isinstance(v, str)
            and bool(v.strip())
            and "*" not in v
            and "?" not in v
            for v in val
        )
    return False


def _has_external_id_condition(stmt: Statement) -> bool:
    for op, cond_values in stmt.conditions.items():
        op_lower = op.strip().lower()
        if op_lower not in {"stringequals", "stringequalsignorecase"}:
            continue
        for key, val in cond_values.items():
            if key.lower() == "sts:externalid" and _is_valid_external_id_value(val):
                return True
    return False


def _is_mfa_true_value(val: object) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        return val.strip().lower() == "true"
    if isinstance(val, (list, tuple)) and val:
        return all(
            v is True or (isinstance(v, str) and v.strip().lower() == "true") for v in val
        )
    return False


def _has_mfa_condition(stmt: Statement) -> bool:
    for op, cond_values in stmt.conditions.items():
        op_lower = op.strip().lower()
        if op_lower not in {"bool", "stringequals"}:
            continue
        for key, val in cond_values.items():
            if key.lower() == "aws:multifactorauthpresent" and _is_mfa_true_value(val):
                return True
    return False


def _unguarded_cross_account_principals(
    role: Principal,
    snapshot: IamSnapshot,
) -> tuple[str, ...]:
    """Return external principal identifiers that can assume `role` without ExternalId/MFA."""
    trust = role.trust_policy
    if trust is None:
        return ()
    if trust.requires_external_id or trust.requires_mfa:
        return ()

    role_account = _principal_account_id(role, snapshot)
    external_entries: set[str] = set()

    if trust.statements:
        deny_stmts = [
            stmt
            for stmt in trust.statements
            if stmt.effect == Effect.DENY
            and _trust_statement_matches_assume_role(stmt)
            and not stmt.conditions
        ]
        for stmt in trust.statements:
            if stmt.effect != Effect.ALLOW:
                continue
            if not _trust_statement_matches_assume_role(stmt):
                continue
            if _has_external_id_condition(stmt) or _has_mfa_condition(stmt):
                continue
            for entry in stmt.principals:
                if entry == "*":
                    candidate_acct: str | None = None
                    is_external = True
                elif entry.endswith(".amazonaws.com"):
                    continue
                else:
                    candidate_acct = _extract_account_id(entry) or (
                        entry if entry.isdigit() and len(entry) == 12 else None
                    )
                    is_external = bool(
                        (candidate_acct and role_account and candidate_acct != role_account)
                        or (trust.allows_cross_account and candidate_acct != role_account)
                    )
                if not is_external:
                    continue
                is_denied = any(
                    _trust_entry_matches_principal(deny_entry, entry, candidate_acct)
                    for deny_stmt in deny_stmts
                    for deny_entry in deny_stmt.principals
                )
                if not is_denied:
                    external_entries.add(entry)
    else:
        for entry in trust.trusted_principals:
            if entry == "*":
                external_entries.add("*")
            elif entry.endswith(".amazonaws.com"):
                continue
            else:
                entry_acct = _extract_account_id(entry) or (
                    entry if entry.isdigit() and len(entry) == 12 else None
                )
                if (entry_acct and role_account and entry_acct != role_account) or (
                    trust.allows_cross_account and entry_acct != role_account
                ):
                    external_entries.add(entry)
        if not external_entries and trust.allows_cross_account:
            external_entries.add("arn:aws:iam::external:root")

    return tuple(sorted(external_entries))


def _make_path_id(
    start_arn: str,
    target_arn: str,
    hops: tuple[EscalationHop, ...],
) -> str:
    payload = "|".join(
        [start_arn, target_arn]
        + [f"{h.source_arn}->{h.target_arn}:{h.technique}" for h in hops]
    )
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:12]
    return f"esc-{digest}"


def _boundary_blocks_admin_escalation(
    src: Principal,
    snapshot: IamSnapshot,
    policy_index: dict[str, PolicyDoc],
    principal_index: dict[str, Principal],
) -> bool:
    """Return True if a permissions boundary prevents `src` from escalating to full admin."""
    if not src.permissions_boundary_arn:
        return False
    boundary = policy_index.get(src.permissions_boundary_arn)
    if boundary is None:
        return True
    if _policies_allow((boundary,), "*", "*") and not _policies_explicitly_deny(
        (boundary,), "*", "*"
    ):
        return False
    if src.kind == PrincipalKind.USER and is_action_allowed(
        src,
        snapshot,
        "iam:DeleteUserPermissionsBoundary",
        src.arn,
        policy_index=policy_index,
        principal_index=principal_index,
    ):
        return False
    return not (
        src.kind == PrincipalKind.ROLE
        and is_action_allowed(
            src,
            snapshot,
            "iam:DeleteRolePermissionsBoundary",
            src.arn,
            policy_index=policy_index,
            principal_index=principal_index,
        )
    )


def _build_escalation_edges(
    snapshot: IamSnapshot,
    policy_index: dict[str, PolicyDoc],
    principal_index: dict[str, Principal],
) -> tuple[dict[str, list[EscalationHop]], set[str], set[str]]:
    """Build directed escalation graph adjacency list.

    Returns `(adjacency, external_starts, unguarded_role_targets)`.
    """
    adj: dict[str, list[EscalationHop]] = {}
    external_starts: set[str] = set()
    unguarded_role_targets: set[str] = set()

    def add_edge(hop: EscalationHop) -> None:
        edges = adj.setdefault(hop.source_arn, [])
        if hop not in edges:
            edges.append(hop)

    active_principals = sorted(
        (
            p
            for p in snapshot.principals
            if p.kind not in (PrincipalKind.GROUP, PrincipalKind.POLICY)
        ),
        key=lambda p: p.arn,
    )
    roles = [p for p in active_principals if p.kind == PrincipalKind.ROLE]

    # 1. Unguarded cross-account trust edges (external -> role).
    for role in roles:
        for ext_principal in _unguarded_cross_account_principals(role, snapshot):
            external_starts.add(ext_principal)
            unguarded_role_targets.add(role.arn)
            add_edge(
                EscalationHop(
                    source_arn=ext_principal,
                    target_arn=role.arn,
                    technique="unguarded_cross_account_trust",
                    required_actions=("sts:AssumeRole",),
                    evidence=(
                        f"Role {role.name} trusts cross-account principal {ext_principal} "
                        "without ExternalId or MFA condition."
                    ),
                )
            )

    # 2. Principal-to-principal and direct IAM self-escalation edges.
    for src in active_principals:
        src_account = _principal_account_id(src, snapshot)

        can_ec2 = is_action_allowed(
            src, snapshot, "ec2:RunInstances", "*",
            policy_index=policy_index, principal_index=principal_index,
        )
        can_lambda_create = is_action_allowed(
            src, snapshot, "lambda:CreateFunction", "*",
            policy_index=policy_index, principal_index=principal_index,
        )
        can_lambda_invoke = is_action_allowed(
            src, snapshot, "lambda:InvokeFunction", "*",
            policy_index=policy_index, principal_index=principal_index,
        )
        can_glue = is_action_allowed(
            src, snapshot, "glue:CreateDevEndpoint", "*",
            policy_index=policy_index, principal_index=principal_index,
        )
        can_cfn = is_action_allowed(
            src, snapshot, "cloudformation:CreateStack", "*",
            policy_index=policy_index, principal_index=principal_index,
        )

        # Role-targeted edges: AssumeRole, PassRole+Compute, UpdateAssumeRolePolicy,
        # AttachRolePolicy.
        for role in roles:
            if role.arn == src.arn:
                continue

            # sts:AssumeRole trust edge
            if (
                role.trust_policy is not None
                and _trust_policy_allows_principal(role.trust_policy, src.arn, src_account)
                and is_action_allowed(
                    src, snapshot, "sts:AssumeRole", role.arn,
                    policy_index=policy_index, principal_index=principal_index,
                )
            ):
                add_edge(
                    EscalationHop(
                        source_arn=src.arn,
                        target_arn=role.arn,
                        technique="sts_assume_role",
                        required_actions=("sts:AssumeRole",),
                        evidence=(
                            f"{src.name} can call sts:AssumeRole on {role.name} "
                            "and is allowed by its trust policy."
                        ),
                    )
                )

            # iam:UpdateAssumeRolePolicy -> hijack role trust policy
            if is_action_allowed(
                src, snapshot, "iam:UpdateAssumeRolePolicy", role.arn,
                policy_index=policy_index, principal_index=principal_index,
            ) and not _is_action_explicitly_denied(
                src, snapshot, "sts:AssumeRole", role.arn,
                policy_index=policy_index, principal_index=principal_index,
            ):
                add_edge(
                    EscalationHop(
                        source_arn=src.arn,
                        target_arn=role.arn,
                        technique="iam_update_assume_role_policy",
                        required_actions=("iam:UpdateAssumeRolePolicy",),
                        evidence=(
                            f"{src.name} can rewrite trust policy of {role.name} "
                            "to assume it."
                        ),
                    )
                )

            # iam:PassRole + compute/serverless execution
            if is_action_allowed(
                src, snapshot, "iam:PassRole", role.arn,
                policy_index=policy_index, principal_index=principal_index,
            ):
                if can_ec2 and _trust_policy_allows_service(
                    role.trust_policy, "ec2.amazonaws.com"
                ):
                    add_edge(
                        EscalationHop(
                            source_arn=src.arn,
                            target_arn=role.arn,
                            technique="passrole_ec2",
                            required_actions=("iam:PassRole", "ec2:RunInstances"),
                            evidence=(
                                f"{src.name} can pass {role.name} to EC2 via ec2:RunInstances."
                            ),
                        )
                    )
                if (
                    can_lambda_create
                    and can_lambda_invoke
                    and _trust_policy_allows_service(role.trust_policy, "lambda.amazonaws.com")
                ):
                    add_edge(
                        EscalationHop(
                            source_arn=src.arn,
                            target_arn=role.arn,
                            technique="passrole_lambda",
                            required_actions=(
                                "iam:PassRole",
                                "lambda:CreateFunction",
                                "lambda:InvokeFunction",
                            ),
                            evidence=(
                                f"{src.name} can pass {role.name} to Lambda and invoke it."
                            ),
                        )
                    )
                if can_glue and _trust_policy_allows_service(
                    role.trust_policy, "glue.amazonaws.com"
                ):
                    add_edge(
                        EscalationHop(
                            source_arn=src.arn,
                            target_arn=role.arn,
                            technique="passrole_glue",
                            required_actions=("iam:PassRole", "glue:CreateDevEndpoint"),
                            evidence=(
                                f"{src.name} can pass {role.name} to a Glue dev endpoint."
                            ),
                        )
                    )
                if can_cfn and _trust_policy_allows_service(
                    role.trust_policy, "cloudformation.amazonaws.com"
                ):
                    add_edge(
                        EscalationHop(
                            source_arn=src.arn,
                            target_arn=role.arn,
                            technique="passrole_cloudformation",
                            required_actions=("iam:PassRole", "cloudformation:CreateStack"),
                            evidence=(
                                f"{src.name} can pass {role.name} to CloudFormation CreateStack."
                            ),
                        )
                    )

        # Direct IAM self-escalation to ADMIN_POLICY_ARN
        if _boundary_blocks_admin_escalation(src, snapshot, policy_index, principal_index):
            continue

        # 2a. iam:CreatePolicyVersion on any attached policy or wildcard
        can_create_ver_wild = is_action_allowed(
            src, snapshot, "iam:CreatePolicyVersion", "*",
            policy_index=policy_index, principal_index=principal_index,
        )
        can_create_ver_attached = any(
            is_action_allowed(
                src, snapshot, "iam:CreatePolicyVersion", pol_arn,
                policy_index=policy_index, principal_index=principal_index,
            )
            for pol_arn in src.attached_policy_arns
        )
        if can_create_ver_wild or can_create_ver_attached:
            add_edge(
                EscalationHop(
                    source_arn=src.arn,
                    target_arn=ADMIN_POLICY_ARN,
                    technique="iam_create_policy_version",
                    required_actions=("iam:CreatePolicyVersion",),
                    evidence=(
                        f"{src.name} can create a new default policy version granting "
                        "AdministratorAccess."
                    ),
                )
            )

        # 2b. iam:AttachUserPolicy on self (for users)
        if src.kind == PrincipalKind.USER and is_action_allowed(
            src, snapshot, "iam:AttachUserPolicy", src.arn,
            policy_index=policy_index, principal_index=principal_index,
        ):
            add_edge(
                EscalationHop(
                    source_arn=src.arn,
                    target_arn=ADMIN_POLICY_ARN,
                    technique="iam_attach_user_policy",
                    required_actions=("iam:AttachUserPolicy",),
                    evidence=(
                        f"{src.name} can attach AdministratorAccess to itself via "
                        "iam:AttachUserPolicy."
                    ),
                )
            )

        # 2c. iam:AttachRolePolicy on self (for roles)
        if src.kind == PrincipalKind.ROLE and is_action_allowed(
            src, snapshot, "iam:AttachRolePolicy", src.arn,
            policy_index=policy_index, principal_index=principal_index,
        ):
            add_edge(
                EscalationHop(
                    source_arn=src.arn,
                    target_arn=ADMIN_POLICY_ARN,
                    technique="iam_attach_role_policy",
                    required_actions=("iam:AttachRolePolicy",),
                    evidence=(
                        f"{src.name} can attach AdministratorAccess to itself via "
                        "iam:AttachRolePolicy."
                    ),
                )
            )

        # 2d. iam:PutUserPolicy on self (for users)
        if src.kind == PrincipalKind.USER and is_action_allowed(
            src, snapshot, "iam:PutUserPolicy", src.arn,
            policy_index=policy_index, principal_index=principal_index,
        ):
            add_edge(
                EscalationHop(
                    source_arn=src.arn,
                    target_arn=ADMIN_POLICY_ARN,
                    technique="iam_put_user_policy",
                    required_actions=("iam:PutUserPolicy",),
                    evidence=(
                        f"{src.name} can inject an inline admin policy via iam:PutUserPolicy."
                    ),
                )
            )

        # 2e. iam:PutRolePolicy on self (for roles)
        if src.kind == PrincipalKind.ROLE and is_action_allowed(
            src, snapshot, "iam:PutRolePolicy", src.arn,
            policy_index=policy_index, principal_index=principal_index,
        ):
            add_edge(
                EscalationHop(
                    source_arn=src.arn,
                    target_arn=ADMIN_POLICY_ARN,
                    technique="iam_put_role_policy",
                    required_actions=("iam:PutRolePolicy",),
                    evidence=(
                        f"{src.name} can inject an inline admin policy via iam:PutRolePolicy."
                    ),
                )
            )

    for edges in adj.values():
        edges.sort(key=lambda h: (h.target_arn, h.technique))

    return adj, external_starts, unguarded_role_targets


def find_escalation_paths(
    snapshot: IamSnapshot,
    *,
    max_hops: int = 6,
) -> tuple[EscalationPath, ...]:
    """Find deterministic multi-hop privilege escalation paths in `snapshot`."""
    policy_index = _build_policy_index(snapshot)
    principal_index = _build_principal_index(snapshot)

    admin_arns: set[str] = {ADMIN_POLICY_ARN}
    for principal in snapshot.principals:
        if principal.kind in (PrincipalKind.GROUP, PrincipalKind.POLICY):
            continue
        if is_admin_principal(
            principal,
            snapshot,
            policy_index=policy_index,
            principal_index=principal_index,
        ):
            admin_arns.add(principal.arn)

    adj, external_starts, unguarded_role_targets = _build_escalation_edges(
        snapshot, policy_index, principal_index
    )

    start_arns: list[str] = sorted(
        {
            p.arn
            for p in snapshot.principals
            if p.kind not in (PrincipalKind.GROUP, PrincipalKind.POLICY)
            and p.arn not in admin_arns
        }
        | external_starts
    )

    paths: list[EscalationPath] = []
    seen_path_ids: set[str] = set()

    for start_arn in start_arns:
        # Shortest path via BFS to every reachable privileged target.
        queue: deque[tuple[str, tuple[EscalationHop, ...]]] = deque([(start_arn, ())])
        visited_targets: set[str] = {start_arn}
        reached_admin_from_start = False

        while queue:
            current, hops = queue.popleft()
            if len(hops) >= max_hops:
                continue

            for edge in adj.get(current, ()):
                nxt = edge.target_arn
                if nxt in visited_targets:
                    continue
                next_hops = (*hops, edge)

                if nxt in admin_arns:
                    reached_admin_from_start = True
                    path_id = _make_path_id(start_arn, nxt, next_hops)
                    if path_id not in seen_path_ids:
                        seen_path_ids.add(path_id)
                        chain = " -> ".join(h.technique for h in next_hops)
                        controls = (
                            tuple(sorted(set(_ESCALATION_CONTROLS) | set(_TRUST_CONTROLS)))
                            if any(
                                h.technique == "unguarded_cross_account_trust" for h in next_hops
                            )
                            else _ESCALATION_CONTROLS
                        )
                        paths.append(
                            EscalationPath(
                                path_id=path_id,
                                start_principal_arn=start_arn,
                                target_arn=nxt,
                                hops=next_hops,
                                severity="critical",
                                summary=(
                                    f"{start_arn} escalates to {nxt} in {len(next_hops)} "
                                    f"hop(s) via {chain}"
                                ),
                                controls=controls,
                            )
                        )
                    # Do not continue past an admin target.
                    continue

                visited_targets.add(nxt)
                queue.append((nxt, next_hops))

        # If an external principal has an unguarded cross-account trust to a non-admin
        # role that did not chain further to admin, still report the unguarded trust path.
        if start_arn in external_starts and not reached_admin_from_start:
            for edge in adj.get(start_arn, ()):
                if (
                    edge.technique == "unguarded_cross_account_trust"
                    and edge.target_arn in unguarded_role_targets
                ):
                    hops = (edge,)
                    path_id = _make_path_id(start_arn, edge.target_arn, hops)
                    if path_id not in seen_path_ids:
                        seen_path_ids.add(path_id)
                        paths.append(
                            EscalationPath(
                                path_id=path_id,
                                start_principal_arn=start_arn,
                                target_arn=edge.target_arn,
                                hops=hops,
                                severity="high",
                                summary=(
                                    f"External principal {start_arn} can assume "
                                    f"{edge.target_arn} without ExternalId or MFA"
                                ),
                                controls=_TRUST_CONTROLS,
                            )
                        )

    paths.sort(key=lambda p: (p.start_principal_arn, p.target_arn, len(p.hops), p.path_id))
    return tuple(paths)


def find_toxic_combos(snapshot: IamSnapshot) -> tuple[ToxicComboFinding, ...]:
    """Identify single-principal toxic permission combinations and shadow admins."""
    policy_index = _build_policy_index(snapshot)
    principal_index = _build_principal_index(snapshot)

    findings: list[ToxicComboFinding] = []
    active_principals = sorted(
        (
            p
            for p in snapshot.principals
            if p.kind not in (PrincipalKind.GROUP, PrincipalKind.POLICY)
        ),
        key=lambda p: p.arn,
    )

    for principal in active_principals:
        has_wildcard_admin = is_action_allowed(
            principal,
            snapshot,
            "*",
            "*",
            policy_index=policy_index,
            principal_index=principal_index,
        )

        # TOXIC-001: Wildcard Full Administrator
        if has_wildcard_admin:
            findings.append(
                ToxicComboFinding(
                    rule_id="TOXIC-001",
                    title="Wildcard Full Administrator (*:*)",
                    principal_arn=principal.arn,
                    severity="critical",
                    matched_actions=("*",),
                    description=(
                        f"Principal {principal.name} holds unrestricted '*' permissions on '*'."
                    ),
                    controls=("ISO27001-A.8.2", "SOC2-CC6.1", "SOC2-CC6.3"),
                )
            )

        # TOXIC-002: Shadow Admin (IAM Privilege Modification without wildcard admin)
        if not has_wildcard_admin:
            shadow_matched = tuple(
                act
                for act in _SHADOW_ADMIN_ACTIONS
                if is_action_allowed(
                    principal,
                    snapshot,
                    act,
                    "*",
                    policy_index=policy_index,
                    principal_index=principal_index,
                )
            )
            if shadow_matched:
                findings.append(
                    ToxicComboFinding(
                        rule_id="TOXIC-002",
                        title="Shadow Admin via IAM Privilege Modification",
                        principal_arn=principal.arn,
                        severity="critical",
                        matched_actions=shadow_matched,
                        description=(
                            f"Principal {principal.name} can modify IAM policies or trust "
                            "relationships to obtain administrative access."
                        ),
                        controls=(
                            "ISO27001-A.5.15",
                            "ISO27001-A.8.2",
                            "SOC2-CC6.1",
                            "SOC2-CC6.2",
                        ),
                    )
                )

        # TOXIC-003: PassRole + Compute/Serverless Execution
        has_passrole = is_action_allowed(
            principal,
            snapshot,
            "iam:PassRole",
            "*",
            policy_index=policy_index,
            principal_index=principal_index,
        )
        if has_passrole:
            compute_matched = [
                act
                for act in _PASSROLE_COMPUTE_ACTIONS
                if is_action_allowed(
                    principal,
                    snapshot,
                    act,
                    "*",
                    policy_index=policy_index,
                    principal_index=principal_index,
                )
            ]
            if compute_matched:
                findings.append(
                    ToxicComboFinding(
                        rule_id="TOXIC-003",
                        title="PassRole Combined with Compute/Serverless Execution",
                        principal_arn=principal.arn,
                        severity="high",
                        matched_actions=tuple(sorted(["iam:PassRole", *compute_matched])),
                        description=(
                            f"Principal {principal.name} can pass IAM roles to compute or "
                            "serverless services."
                        ),
                        controls=("ISO27001-A.8.2", "SOC2-CC6.1", "SOC2-CC6.3"),
                    )
                )

        # TOXIC-004: Secrets Read + KMS Decrypt
        secret_read = [
            act
            for act in ("secretsmanager:GetSecretValue", "ssm:GetParameter", "ssm:GetParameters")
            if is_action_allowed(
                principal,
                snapshot,
                act,
                "*",
                policy_index=policy_index,
                principal_index=principal_index,
            )
        ]
        can_kms_decrypt = is_action_allowed(
            principal,
            snapshot,
            "kms:Decrypt",
            "*",
            policy_index=policy_index,
            principal_index=principal_index,
        )
        if secret_read and can_kms_decrypt:
            findings.append(
                ToxicComboFinding(
                    rule_id="TOXIC-004",
                    title="Secrets Access Combined with KMS Decryption",
                    principal_arn=principal.arn,
                    severity="high",
                    matched_actions=tuple(sorted([*secret_read, "kms:Decrypt"])),
                    description=(
                        f"Principal {principal.name} can retrieve secrets and decrypt KMS keys."
                    ),
                    controls=("ISO27001-A.5.15", "SOC2-CC6.1"),
                )
            )

        # TOXIC-005: Audit Log Tampering
        log_tamper = tuple(
            act
            for act in _LOG_TAMPER_ACTIONS
            if is_action_allowed(
                principal,
                snapshot,
                act,
                "*",
                policy_index=policy_index,
                principal_index=principal_index,
            )
        )
        if log_tamper:
            findings.append(
                ToxicComboFinding(
                    rule_id="TOXIC-005",
                    title="Audit Trail / Log Tampering Capability",
                    principal_arn=principal.arn,
                    severity="high",
                    matched_actions=log_tamper,
                    description=(
                        f"Principal {principal.name} can disable or delete CloudTrail/CloudWatch "
                        "audit logs."
                    ),
                    controls=("ISO27001-A.8.2", "SOC2-CC6.1", "SOC2-CC6.3"),
                )
            )

        # TOXIC-006: Unguarded Cross-Account Role Trust
        if principal.kind == PrincipalKind.ROLE:
            unguarded = _unguarded_cross_account_principals(principal, snapshot)
            if unguarded:
                findings.append(
                    ToxicComboFinding(
                        rule_id="TOXIC-006",
                        title="Unguarded Cross-Account Role Trust",
                        principal_arn=principal.arn,
                        severity="high",
                        matched_actions=("sts:AssumeRole",),
                        description=(
                            f"Role {principal.name} permits cross-account assumption from "
                            f"{', '.join(unguarded)} without ExternalId or MFA."
                        ),
                        controls=_TRUST_CONTROLS,
                    )
                )

        # TOXIC-007: S3 Exfiltration + Bucket Policy Modification
        can_s3_get = is_action_allowed(
            principal,
            snapshot,
            "s3:GetObject",
            "*",
            policy_index=policy_index,
            principal_index=principal_index,
        )
        s3_policy_mods = [
            act
            for act in ("s3:PutBucketPolicy", "s3:PutBucketAcl")
            if is_action_allowed(
                principal,
                snapshot,
                act,
                "*",
                policy_index=policy_index,
                principal_index=principal_index,
            )
        ]
        if can_s3_get and s3_policy_mods:
            findings.append(
                ToxicComboFinding(
                    rule_id="TOXIC-007",
                    title="S3 Read Combined with Bucket Policy/ACL Modification",
                    principal_arn=principal.arn,
                    severity="medium",
                    matched_actions=tuple(sorted(["s3:GetObject", *s3_policy_mods])),
                    description=(
                        f"Principal {principal.name} can read S3 objects and modify bucket "
                        "policies or ACLs."
                    ),
                    controls=("ISO27001-A.5.15", "SOC2-CC6.1"),
                )
            )

    findings.sort(key=lambda f: (f.principal_arn, f.rule_id))
    return tuple(findings)


def scan_snapshot(snapshot: IamSnapshot) -> ScanReport:
    """Run full privilege-escalation and toxic-combo analysis on an IAM snapshot."""
    escalation_paths = find_escalation_paths(snapshot)
    toxic_combos = find_toxic_combos(snapshot)

    controls: set[str] = set()
    for path in escalation_paths:
        controls.update(path.controls)
    for finding in toxic_combos:
        controls.update(finding.controls)

    return ScanReport(
        snapshot_source=snapshot.source,
        snapshot_sha256=snapshot.sha256,
        principal_count=len(snapshot.principals),
        policy_count=len(snapshot.policies),
        escalation_paths=escalation_paths,
        toxic_combos=toxic_combos,
        warnings=snapshot.warnings,
        controls=tuple(sorted(controls)),
    )
