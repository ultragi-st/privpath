"""Deterministic User Access Review (UAR) snapshot diff engine and compliance emitters."""

from __future__ import annotations

import csv
import hashlib
import importlib
import io
import json
from fnmatch import fnmatchcase
from typing import Any

from privpath.models import (
    Effect,
    EscalationPath,
    IamSnapshot,
    PolicyDoc,
    Principal,
    ScanReport,
    Statement,
    ToxicComboFinding,
    UarDiffReport,
    UarPrincipalDelta,
)

__all__ = [
    "CONTROL_DESCRIPTIONS",
    "PRIVILEGED_ACTION_PATTERNS",
    "build_sarif_dict",
    "compute_evidence_sha256",
    "compute_snapshot_sha256",
    "diff_snapshots",
    "to_markdown",
    "to_sarif",
    "to_uar_csv",
]

TOOL_NAME = "privpath"
TOOL_VERSION = "0.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

CONTROL_DESCRIPTIONS: dict[str, str] = {
    "SOC2:CC6.1": "Logical access security software, infrastructure, and architectures",
    "SOC2:CC6.2": "User registration, authorization, and access provisioning prior to credentials",
    "SOC2:CC6.3": "Role-based access authorization, modification, and timely revocation",
    "ISO27001:A.5.15": "Access control policy and rules governing physical and logical access",
    "ISO27001:A.5.18": "Provisioning, review, modification, and removal of access rights",
    "ISO27001:A.8.2": "Restriction and management of privileged access rights",
}

PRIVILEGED_ACTION_PATTERNS: tuple[str, ...] = (
    "iam:*",
    "iam:passrole",
    "iam:attach*",
    "iam:put*",
    "iam:createpolicy*",
    "iam:setdefaultpolicyversion",
    "iam:updateassumerolepolicy",
    "iam:createaccesskey",
    "iam:createloginprofile",
    "iam:updateloginprofile",
    "iam:addusertogroup",
    "sts:assumerole",
    "sts:assumerolewith*",
    "kms:decrypt",
    "kms:putkeypolicy",
    "secretsmanager:getsecretvalue",
    "ssm:getparameter*",
    "ssm:sendcommand",
    "organizations:*",
    "lambda:createfunction",
    "lambda:updatefunctioncode",
    "ec2:runinstances",
    "cloudformation:createstack",
    "glue:createdevendpoint",
)

_PRIVILEGE_CREEP_ACTION_THRESHOLD = 3


def _canonical_json(payload: Any) -> str:
    """Serialize data deterministically for hashing."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _canonicalize_snapshot(snapshot: IamSnapshot) -> IamSnapshot:
    """Return a canonically ordered copy of `snapshot` for deterministic hashing."""
    normalized_principals = tuple(
        sorted(
            (
                p.model_copy(
                    update={
                        "inline_policies": tuple(
                            sorted(p.inline_policies, key=lambda d: (d.name, d.arn or ""))
                        ),
                        "attached_policy_arns": tuple(sorted(set(p.attached_policy_arns))),
                        "group_arns": tuple(sorted(set(p.group_arns))),
                        "tags": dict(sorted(p.tags.items())),
                    }
                )
                for p in snapshot.principals
            ),
            key=lambda p: (p.arn, p.name, p.kind.value),
        )
    )
    policies_sorted = tuple(sorted(snapshot.policies, key=lambda d: (d.arn or "", d.name)))
    scps_sorted = tuple(sorted(snapshot.scps, key=lambda d: (d.arn or "", d.name)))
    warnings_sorted = tuple(sorted(set(snapshot.warnings)))
    return snapshot.model_copy(
        update={
            "principals": normalized_principals,
            "policies": policies_sorted,
            "scps": scps_sorted,
            "warnings": warnings_sorted,
        }
    )


def compute_snapshot_sha256(snapshot: IamSnapshot) -> str:
    """Recompute a deterministic canonical SHA-256 hex digest from snapshot contents."""
    canonical_snap = _canonicalize_snapshot(snapshot)
    payload = canonical_snap.model_dump(
        mode="json",
        exclude={
            "sha256": True,
            "source": True,
            "policies": {"__all__": {"source"}},
            "scps": {"__all__": {"source"}},
            "principals": {"__all__": {"inline_policies": {"__all__": {"source"}}}},
        },
    )
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def compute_evidence_sha256(report: UarDiffReport) -> str:
    """Compute canonical SHA-256 evidence digest for a UAR diff report."""
    payload = report.model_dump(mode="json", exclude={"evidence_sha256"})
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _action_matches(pattern: str, action: str) -> bool:
    """Case-insensitive IAM action glob match supporting '*' and '?'."""
    return fnmatchcase(action.lower(), pattern.lower())


def _is_privileged_action(action: str) -> bool:
    """Return True when an action matches a known high-privilege or escalation pattern."""
    lower = action.lower()
    if lower in {"*", "*:*"} or lower.endswith(":*"):
        return True
    return any(
        _action_matches(pattern, lower) or _action_matches(lower, pattern)
        for pattern in PRIVILEGED_ACTION_PATTERNS
    )


def _policy_index(snapshot: IamSnapshot) -> dict[str, PolicyDoc]:
    """Index snapshot policies by ARN and name for O(1) lookup."""
    index: dict[str, PolicyDoc] = {}
    for policy in snapshot.policies:
        if policy.arn:
            index[policy.arn] = policy
        index[policy.name] = policy
    return index


def _principal_index(snapshot: IamSnapshot) -> dict[str, Principal]:
    """Index snapshot principals by ARN."""
    return {principal.arn: principal for principal in snapshot.principals}


def _collect_statement_rules(
    statements: tuple[Statement, ...],
) -> tuple[set[str], set[str], list[tuple[str, ...]]]:
    """Extract Allow patterns, Deny action patterns, and Deny NotAction groups."""
    allowed: set[str] = set()
    denied: set[str] = set()
    deny_not_action_groups: list[tuple[str, ...]] = []
    for stmt in statements:
        if stmt.effect == Effect.ALLOW:
            for action in stmt.actions:
                normalized = action.strip().lower()
                if normalized:
                    allowed.add(normalized)
            for not_action in stmt.not_actions:
                normalized = not_action.strip().lower()
                if normalized:
                    allowed.add(f"not:{normalized}")
        else:
            for action in stmt.actions:
                normalized = action.strip().lower()
                if normalized:
                    denied.add(normalized)
            if stmt.not_actions:
                exempt = tuple(
                    na.strip().lower() for na in stmt.not_actions if na.strip()
                )
                if exempt:
                    deny_not_action_groups.append(exempt)
    return allowed, denied, deny_not_action_groups


def _collect_statement_actions(statements: tuple[Statement, ...]) -> tuple[set[str], set[str]]:
    """Extract normalized Allow and Deny action patterns from policy statements."""
    allowed, denied, deny_not_groups = _collect_statement_rules(statements)
    for group in deny_not_groups:
        for pat in group:
            denied.add(f"not:{pat}")
    return allowed, denied


def _is_action_denied(
    action: str,
    deny_actions: set[str],
    deny_not_action_groups: list[tuple[str, ...]],
) -> bool:
    if any(_action_matches(deny_pat, action) for deny_pat in deny_actions):
        return True
    for exempt_pats in deny_not_action_groups:
        if not any(_action_matches(pat, action) for pat in exempt_pats):
            return True
    return False


def _filter_by_denies(
    allowed: set[str],
    denied: set[str],
    deny_not_action_groups: list[tuple[str, ...]] | None = None,
) -> set[str]:
    """Remove actions matched by an explicit Deny or Deny+NotAction pattern."""
    direct_denies: set[str] = set()
    not_groups: list[tuple[str, ...]] = list(deny_not_action_groups or ())
    for pat in denied:
        if pat.startswith("not:"):
            exempt = pat[4:]
            if exempt:
                not_groups.append((exempt,))
        else:
            direct_denies.add(pat)

    if not direct_denies and not not_groups:
        return set(allowed)
    return {
        action
        for action in allowed
        if not _is_action_denied(action, direct_denies, not_groups)
    }


def _intersect_policy_guardrail(
    allowed: set[str], guardrail_docs: tuple[PolicyDoc, ...]
) -> set[str]:
    """Intersect allowed actions independently with each permissions boundary or SCP doc."""
    if not guardrail_docs:
        return set(allowed)

    current = set(allowed)
    for doc in guardrail_docs:
        doc_allow, doc_deny, doc_deny_not_groups = _collect_statement_rules(doc.statements)
        next_allowed: set[str] = set()
        for action in current:
            if _is_action_denied(action, doc_deny, doc_deny_not_groups):
                continue
            for allow_pat in doc_allow:
                if allow_pat.startswith("not:"):
                    excluded = allow_pat[4:]
                    if not _action_matches(excluded, action) and not _action_matches(
                        action, excluded
                    ):
                        next_allowed.add(action)
                elif _action_matches(allow_pat, action):
                    next_allowed.add(action)
                elif _action_matches(action, allow_pat) and not _is_action_denied(
                    allow_pat, doc_deny, doc_deny_not_groups
                ):
                    next_allowed.add(allow_pat)
        current = next_allowed
    return current


def _principal_policy_docs(
    principal: Principal,
    policies_by_key: dict[str, PolicyDoc],
    principals_by_arn: dict[str, Principal],
) -> list[PolicyDoc]:
    """Resolve inline, attached, and group-inherited PolicyDocs for a principal."""
    docs: list[PolicyDoc] = list(principal.inline_policies)
    for arn in principal.attached_policy_arns:
        doc = policies_by_key.get(arn)
        if doc is not None:
            docs.append(doc)
    for group_arn in principal.group_arns:
        group = principals_by_arn.get(group_arn)
        if group is None:
            continue
        docs.extend(group.inline_policies)
        for arn in group.attached_policy_arns:
            doc = policies_by_key.get(arn)
            if doc is not None:
                docs.append(doc)
    return docs


def _effective_actions_fallback(
    principal: Principal,
    snapshot: IamSnapshot,
    policies_by_key: dict[str, PolicyDoc],
    principals_by_arn: dict[str, Principal],
) -> frozenset[str]:
    """Evaluate effective actions for a principal with Deny, boundary, and SCP handling."""
    docs = _principal_policy_docs(principal, policies_by_key, principals_by_arn)
    allowed: set[str] = set()
    denied: set[str] = set()
    deny_not_groups: list[tuple[str, ...]] = []
    for doc in docs:
        doc_allow, doc_deny, doc_deny_not = _collect_statement_rules(doc.statements)
        allowed.update(doc_allow)
        denied.update(doc_deny)
        deny_not_groups.extend(doc_deny_not)

    effective = _filter_by_denies(allowed, denied, deny_not_groups)

    if principal.permissions_boundary_arn:
        boundary_doc = policies_by_key.get(principal.permissions_boundary_arn)
        if boundary_doc is None:
            return frozenset()
        effective = _intersect_policy_guardrail(effective, (boundary_doc,))

    if snapshot.scps:
        effective = _intersect_policy_guardrail(effective, snapshot.scps)

    return frozenset(effective)


def _principal_policy_identifiers(
    principal: Principal,
    principals_by_arn: dict[str, Principal],
) -> frozenset[str]:
    """Return canonical policy identifiers attached directly or via group membership."""
    identifiers: set[str] = set(principal.attached_policy_arns)
    for inline in principal.inline_policies:
        identifiers.add(f"inline:{inline.name}")
    for group_arn in principal.group_arns:
        group = principals_by_arn.get(group_arn)
        if group is None:
            identifiers.add(f"group:{group_arn}")
            continue
        for inline in group.inline_policies:
            identifiers.add(f"group:{group.name}:inline:{inline.name}")
        for arn in group.attached_policy_arns:
            identifiers.add(f"group:{group.name}:{arn}")
    return frozenset(identifiers)


def _resolve_scan(snapshot: IamSnapshot) -> ScanReport:
    """Run eval_graph.scan_snapshot if available, otherwise return an empty baseline ScanReport."""
    try:
        eval_graph = importlib.import_module("privpath.eval_graph")
    except ModuleNotFoundError:
        eval_graph = None

    if eval_graph is not None:
        scan_fn = getattr(eval_graph, "scan_snapshot", None)
        if callable(scan_fn):
            result = scan_fn(snapshot)
            if isinstance(result, ScanReport):
                return result

    return ScanReport(
        snapshot_source=snapshot.source,
        snapshot_sha256=compute_snapshot_sha256(snapshot),
        principal_count=len(snapshot.principals),
        policy_count=len(snapshot.policies),
        warnings=snapshot.warnings,
    )


def _path_signature(path: EscalationPath) -> tuple[str, str, tuple[tuple[str, str, str], ...]]:
    """Canonical structural signature for comparing escalation paths across snapshots."""
    hop_sig = tuple((hop.source_arn, hop.target_arn, hop.technique) for hop in path.hops)
    return (path.start_principal_arn, path.target_arn, hop_sig)


def _combo_signature(combo: ToxicComboFinding) -> tuple[str, str]:
    """Canonical structural signature for comparing toxic-combo findings across snapshots."""
    return (combo.principal_arn, combo.rule_id)


def _detect_privilege_creep(
    *,
    status: str,
    base_principal: Principal | None,
    head_principal: Principal | None,
    added_actions: tuple[str, ...],
    removed_actions: tuple[str, ...],
    new_escalation_path_ids: tuple[str, ...],
    new_toxic_combo_ids: tuple[str, ...],
) -> bool:
    """Detect privilege creep: monotonic permission expansion or elevated risk introduction."""
    if status in {"removed", "unchanged"}:
        return False

    if new_escalation_path_ids or new_toxic_combo_ids:
        return True

    if status == "added":
        if head_principal is not None and head_principal.is_admin:
            return True
        return any(_is_privileged_action(action) for action in added_actions)

    # status == "modified"
    if base_principal is not None and head_principal is not None:
        if not base_principal.is_admin and head_principal.is_admin:
            return True
        if (
            base_principal.permissions_boundary_arn is not None
            and head_principal.permissions_boundary_arn is None
        ):
            return True

    if any(_is_privileged_action(action) for action in added_actions):
        return True

    return len(added_actions) >= _PRIVILEGE_CREEP_ACTION_THRESHOLD and len(removed_actions) == 0


def _map_delta_controls(
    *,
    status: str,
    added_actions: tuple[str, ...],
    added_policies: tuple[str, ...],
    new_escalation_path_ids: tuple[str, ...],
    remediated_escalation_path_ids: tuple[str, ...],
    new_toxic_combo_ids: tuple[str, ...],
    remediated_toxic_combo_ids: tuple[str, ...],
    is_privilege_creep: bool,
    is_admin: bool,
) -> tuple[str, ...]:
    """Map a principal delta to SOC 2 CC6.1-6.3 and ISO 27001 A.5.15/A.5.18/A.8.2 controls."""
    controls: set[str] = set()

    if status == "added":
        controls.update({"SOC2:CC6.1", "SOC2:CC6.2", "ISO27001:A.5.15", "ISO27001:A.5.18"})
    elif status == "removed":
        controls.update({"SOC2:CC6.3", "ISO27001:A.5.18"})
    elif status == "modified":
        controls.update({"SOC2:CC6.1", "SOC2:CC6.3", "ISO27001:A.5.15", "ISO27001:A.5.18"})
        if added_actions or added_policies:
            controls.add("SOC2:CC6.2")

    has_privileged_change = (
        is_privilege_creep
        or is_admin
        or bool(new_escalation_path_ids)
        or bool(remediated_escalation_path_ids)
        or bool(new_toxic_combo_ids)
        or bool(remediated_toxic_combo_ids)
        or any(_is_privileged_action(action) for action in added_actions)
    )
    if has_privileged_change:
        controls.add("ISO27001:A.8.2")
        controls.add("SOC2:CC6.1")

    return tuple(sorted(controls))


def diff_snapshots(
    base: IamSnapshot,
    head: IamSnapshot,
    *,
    base_scan: ScanReport | None = None,
    head_scan: ScanReport | None = None,
    include_unchanged: bool = False,
) -> UarDiffReport:
    """Compute a deterministic UAR diff report between base and head IAM snapshots."""
    resolved_base_scan = base_scan if base_scan is not None else _resolve_scan(base)
    resolved_head_scan = head_scan if head_scan is not None else _resolve_scan(head)

    base_principals = _principal_index(base)
    head_principals = _principal_index(head)
    base_policies = _policy_index(base)
    head_policies = _policy_index(head)

    base_paths_by_sig = {_path_signature(p): p for p in resolved_base_scan.escalation_paths}
    head_paths_by_sig = {_path_signature(p): p for p in resolved_head_scan.escalation_paths}

    new_escalation_paths = tuple(
        sorted(
            (p for sig, p in head_paths_by_sig.items() if sig not in base_paths_by_sig),
            key=lambda p: (p.start_principal_arn, p.target_arn, p.path_id),
        )
    )
    remediated_escalation_paths = tuple(
        sorted(
            (p for sig, p in base_paths_by_sig.items() if sig not in head_paths_by_sig),
            key=lambda p: (p.start_principal_arn, p.target_arn, p.path_id),
        )
    )

    base_combos_by_sig = {_combo_signature(c): c for c in resolved_base_scan.toxic_combos}
    head_combos_by_sig = {_combo_signature(c): c for c in resolved_head_scan.toxic_combos}

    new_toxic_combos = tuple(
        sorted(
            (c for sig, c in head_combos_by_sig.items() if sig not in base_combos_by_sig),
            key=lambda c: (c.principal_arn, c.rule_id),
        )
    )
    remediated_toxic_combos = tuple(
        sorted(
            (c for sig, c in base_combos_by_sig.items() if sig not in head_combos_by_sig),
            key=lambda c: (c.principal_arn, c.rule_id),
        )
    )

    new_paths_by_principal: dict[str, list[str]] = {}
    for path in new_escalation_paths:
        new_paths_by_principal.setdefault(path.start_principal_arn, []).append(path.path_id)

    rem_paths_by_principal: dict[str, list[str]] = {}
    for path in remediated_escalation_paths:
        rem_paths_by_principal.setdefault(path.start_principal_arn, []).append(path.path_id)

    new_combos_by_principal: dict[str, list[str]] = {}
    for combo in new_toxic_combos:
        new_combos_by_principal.setdefault(combo.principal_arn, []).append(combo.rule_id)

    rem_combos_by_principal: dict[str, list[str]] = {}
    for combo in remediated_toxic_combos:
        rem_combos_by_principal.setdefault(combo.principal_arn, []).append(combo.rule_id)

    all_arns = sorted(set(base_principals) | set(head_principals))
    deltas: list[UarPrincipalDelta] = []

    for arn in all_arns:
        base_p = base_principals.get(arn)
        head_p = head_principals.get(arn)

        base_actions = (
            _effective_actions_fallback(base_p, base, base_policies, base_principals)
            if base_p is not None
            else frozenset()
        )
        head_actions = (
            _effective_actions_fallback(head_p, head, head_policies, head_principals)
            if head_p is not None
            else frozenset()
        )

        base_pol_ids = (
            _principal_policy_identifiers(base_p, base_principals)
            if base_p is not None
            else frozenset()
        )
        head_pol_ids = (
            _principal_policy_identifiers(head_p, head_principals)
            if head_p is not None
            else frozenset()
        )

        added_actions = tuple(sorted(head_actions - base_actions))
        removed_actions = tuple(sorted(base_actions - head_actions))
        added_policies = tuple(sorted(head_pol_ids - base_pol_ids))
        removed_policies = tuple(sorted(base_pol_ids - head_pol_ids))

        new_path_ids = tuple(sorted(new_paths_by_principal.get(arn, ())))
        rem_path_ids = tuple(sorted(rem_paths_by_principal.get(arn, ())))
        new_combo_ids = tuple(sorted(new_combos_by_principal.get(arn, ())))
        rem_combo_ids = tuple(sorted(rem_combos_by_principal.get(arn, ())))

        if base_p is None and head_p is not None:
            status = "added"
            principal_name = head_p.name
            kind = head_p.kind
            is_admin = head_p.is_admin
        elif base_p is not None and head_p is None:
            status = "removed"
            principal_name = base_p.name
            kind = base_p.kind
            is_admin = base_p.is_admin
        else:
            assert base_p is not None and head_p is not None
            principal_name = head_p.name
            kind = head_p.kind
            is_admin = head_p.is_admin
            has_any_change = bool(
                added_actions
                or removed_actions
                or added_policies
                or removed_policies
                or new_path_ids
                or rem_path_ids
                or new_combo_ids
                or rem_combo_ids
                or base_p.is_admin != head_p.is_admin
                or base_p.permissions_boundary_arn != head_p.permissions_boundary_arn
            )
            status = "modified" if has_any_change else "unchanged"

        if status == "unchanged" and not include_unchanged:
            continue

        creep = _detect_privilege_creep(
            status=status,
            base_principal=base_p,
            head_principal=head_p,
            added_actions=added_actions,
            removed_actions=removed_actions,
            new_escalation_path_ids=new_path_ids,
            new_toxic_combo_ids=new_combo_ids,
        )

        delta_controls = _map_delta_controls(
            status=status,
            added_actions=added_actions,
            added_policies=added_policies,
            new_escalation_path_ids=new_path_ids,
            remediated_escalation_path_ids=rem_path_ids,
            new_toxic_combo_ids=new_combo_ids,
            remediated_toxic_combo_ids=rem_combo_ids,
            is_privilege_creep=creep,
            is_admin=is_admin,
        )

        deltas.append(
            UarPrincipalDelta(
                principal_arn=arn,
                principal_name=principal_name,
                kind=kind,
                status=status,
                added_actions=added_actions,
                removed_actions=removed_actions,
                added_policies=added_policies,
                removed_policies=removed_policies,
                new_escalation_path_ids=new_path_ids,
                remediated_escalation_path_ids=rem_path_ids,
                new_toxic_combo_ids=new_combo_ids,
                remediated_toxic_combo_ids=rem_combo_ids,
                is_privilege_creep=creep,
                controls=delta_controls,
            )
        )

    all_controls: set[str] = set()
    for delta in deltas:
        all_controls.update(delta.controls)
    for path in (*new_escalation_paths, *remediated_escalation_paths):
        all_controls.update(path.controls)
        all_controls.update({"SOC2:CC6.1", "ISO27001:A.8.2"})
    for combo in (*new_toxic_combos, *remediated_toxic_combos):
        all_controls.update(combo.controls)
        all_controls.update({"SOC2:CC6.1", "ISO27001:A.8.2"})

    has_regression = bool(
        new_escalation_paths
        or new_toxic_combos
        or any(delta.is_privilege_creep for delta in deltas)
    )

    preliminary = UarDiffReport(
        base_source=base.source,
        head_source=head.source,
        base_sha256=compute_snapshot_sha256(base),
        head_sha256=compute_snapshot_sha256(head),
        evidence_sha256="",
        principal_deltas=tuple(deltas),
        new_escalation_paths=new_escalation_paths,
        remediated_escalation_paths=remediated_escalation_paths,
        new_toxic_combos=new_toxic_combos,
        remediated_toxic_combos=remediated_toxic_combos,
        controls=tuple(sorted(all_controls)),
        has_regression=has_regression,
    )
    evidence_sha = compute_evidence_sha256(preliminary)
    return preliminary.model_copy(update={"evidence_sha256": evidence_sha})


def _sarif_level(severity: str) -> str:
    """Map privpath finding severity to SARIF 2.1.0 result level."""
    normalized = severity.strip().lower()
    if normalized in {"critical", "high", "error"}:
        return "error"
    if normalized in {"medium", "warning", "warn"}:
        return "warning"
    return "note"


def _fingerprint(*parts: str) -> str:
    """Compute deterministic SHA-256 partial fingerprint for SARIF deduplication."""
    raw = "|".join(parts).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:32]


def _make_sarif_rule(
    rule_id: str,
    name: str,
    short_description: str,
    severity: str,
    controls: tuple[str, ...],
) -> dict[str, Any]:
    return {
        "id": rule_id,
        "name": name,
        "shortDescription": {"text": short_description},
        "defaultConfiguration": {"level": _sarif_level(severity)},
        "properties": {
            "tags": sorted({"security", "iam", *controls}),
            "severity": severity,
        },
    }


def _make_sarif_result(
    *,
    rule_id: str,
    severity: str,
    message: str,
    artifact_uri: str,
    principal_arn: str,
    fingerprint_parts: tuple[str, ...],
    controls: tuple[str, ...],
    extra_properties: dict[str, Any] | None = None,
) -> dict[str, Any]:
    props: dict[str, Any] = {
        "severity": severity,
        "controls": list(controls),
    }
    if extra_properties:
        props.update(extra_properties)
    return {
        "ruleId": rule_id,
        "level": _sarif_level(severity),
        "message": {"text": message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": artifact_uri},
                },
                "logicalLocations": [
                    {
                        "name": principal_arn.split("/")[-1],
                        "fullyQualifiedName": principal_arn,
                        "kind": "principal",
                    }
                ],
            }
        ],
        "partialFingerprints": {
            "primaryLocationLineHash": _fingerprint(*fingerprint_parts),
        },
        "properties": props,
    }


def build_sarif_dict(scan_or_diff: ScanReport | UarDiffReport) -> dict[str, Any]:
    """Build a SARIF 2.1.0 dictionary from a ScanReport or UarDiffReport."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    if isinstance(scan_or_diff, ScanReport):
        artifact_uri = scan_or_diff.snapshot_source
        run_properties: dict[str, Any] = {
            "reportType": "scan",
            "snapshotSource": scan_or_diff.snapshot_source,
            "snapshotSha256": scan_or_diff.snapshot_sha256,
            "principalCount": scan_or_diff.principal_count,
            "policyCount": scan_or_diff.policy_count,
            "controls": list(scan_or_diff.controls),
        }
        paths = scan_or_diff.escalation_paths
        combos = scan_or_diff.toxic_combos
        creep_deltas: tuple[UarPrincipalDelta, ...] = ()
    else:
        artifact_uri = scan_or_diff.head_source
        run_properties = {
            "reportType": "uar_diff",
            "baseSource": scan_or_diff.base_source,
            "headSource": scan_or_diff.head_source,
            "baseSha256": scan_or_diff.base_sha256,
            "headSha256": scan_or_diff.head_sha256,
            "evidenceSha256": scan_or_diff.evidence_sha256,
            "hasRegression": scan_or_diff.has_regression,
            "controls": list(scan_or_diff.controls),
        }
        paths = scan_or_diff.new_escalation_paths
        combos = scan_or_diff.new_toxic_combos
        creep_deltas = tuple(d for d in scan_or_diff.principal_deltas if d.is_privilege_creep)

    for path in paths:
        rule_id = "PRIVPATH-ESC-001"
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = _make_sarif_rule(
                rule_id=rule_id,
                name="IamPrivilegeEscalationPath",
                short_description="Multi-hop IAM privilege escalation path detected",
                severity=path.severity,
                controls=path.controls or ("SOC2:CC6.1", "ISO27001:A.8.2"),
            )
        hop_chain = " -> ".join(
            f"{h.source_arn} ({h.technique}) -> {h.target_arn}" for h in path.hops
        )
        summary = path.summary or f"Escalation path {path.path_id}: {hop_chain}"
        results.append(
            _make_sarif_result(
                rule_id=rule_id,
                severity=path.severity,
                message=summary,
                artifact_uri=artifact_uri,
                principal_arn=path.start_principal_arn,
                fingerprint_parts=(
                    rule_id,
                    path.path_id,
                    path.start_principal_arn,
                    path.target_arn,
                ),
                controls=path.controls or ("SOC2:CC6.1", "ISO27001:A.8.2"),
                extra_properties={
                    "pathId": path.path_id,
                    "targetArn": path.target_arn,
                    "hopCount": len(path.hops),
                },
            )
        )

    for combo in combos:
        rule_id = combo.rule_id
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = _make_sarif_rule(
                rule_id=rule_id,
                name="IamToxicPermissionCombo",
                short_description=combo.title,
                severity=combo.severity,
                controls=combo.controls or ("SOC2:CC6.1", "ISO27001:A.8.2"),
            )
        desc = combo.description or (
            f"{combo.title} on {combo.principal_arn} "
            f"(actions: {', '.join(combo.matched_actions)})"
        )
        results.append(
            _make_sarif_result(
                rule_id=rule_id,
                severity=combo.severity,
                message=desc,
                artifact_uri=artifact_uri,
                principal_arn=combo.principal_arn,
                fingerprint_parts=(rule_id, combo.principal_arn, ",".join(combo.matched_actions)),
                controls=combo.controls or ("SOC2:CC6.1", "ISO27001:A.8.2"),
                extra_properties={"matchedActions": list(combo.matched_actions)},
            )
        )

    for delta in creep_deltas:
        rule_id = "PRIVPATH-CREEP-001"
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = _make_sarif_rule(
                rule_id=rule_id,
                name="IamPrivilegeCreep",
                short_description="Principal accumulated elevated permissions without revocation",
                severity="high",
                controls=("SOC2:CC6.3", "ISO27001:A.5.18", "ISO27001:A.8.2"),
            )
        added_desc = ", ".join(delta.added_actions) if delta.added_actions else "policy/role change"
        results.append(
            _make_sarif_result(
                rule_id=rule_id,
                severity="high",
                message=(
                    f"Privilege creep detected for {delta.principal_arn} "
                    f"(status={delta.status}, added={added_desc})"
                ),
                artifact_uri=artifact_uri,
                principal_arn=delta.principal_arn,
                fingerprint_parts=(rule_id, delta.principal_arn, added_desc),
                controls=delta.controls,
                extra_properties={
                    "status": delta.status,
                    "addedActions": list(delta.added_actions),
                    "addedPolicies": list(delta.added_policies),
                },
            )
        )

    sorted_rules = [rules_by_id[rid] for rid in sorted(rules_by_id)]
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://github.com/privpath/privpath",
                        "rules": sorted_rules,
                    }
                },
                "results": results,
                "properties": run_properties,
            }
        ],
    }


def to_sarif(scan_or_diff: ScanReport | UarDiffReport) -> str:
    """Render a ScanReport or UarDiffReport as a canonical SARIF 2.1.0 JSON string."""
    return json.dumps(build_sarif_dict(scan_or_diff), indent=2, sort_keys=True)


def to_uar_csv(diff: UarDiffReport) -> str:
    """Render a UarDiffReport as a deterministic audit-ready CSV string."""
    buf = io.StringIO(newline="")
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        [
            "principal_arn",
            "principal_name",
            "kind",
            "status",
            "is_privilege_creep",
            "added_actions",
            "removed_actions",
            "added_policies",
            "removed_policies",
            "new_escalation_path_ids",
            "remediated_escalation_path_ids",
            "new_toxic_combo_ids",
            "remediated_toxic_combo_ids",
            "controls",
            "evidence_sha256",
        ]
    )
    for delta in diff.principal_deltas:
        writer.writerow(
            [
                delta.principal_arn,
                delta.principal_name,
                str(delta.kind),
                delta.status,
                "true" if delta.is_privilege_creep else "false",
                "|".join(delta.added_actions),
                "|".join(delta.removed_actions),
                "|".join(delta.added_policies),
                "|".join(delta.removed_policies),
                "|".join(delta.new_escalation_path_ids),
                "|".join(delta.remediated_escalation_path_ids),
                "|".join(delta.new_toxic_combo_ids),
                "|".join(delta.remediated_toxic_combo_ids),
                "|".join(delta.controls),
                diff.evidence_sha256,
            ]
        )
    return buf.getvalue()


def _md_escape(value: str) -> str:
    """Escape pipe characters for Markdown table cells."""
    return value.replace("|", "\\|").replace("\n", " ")


def _render_paths_md(title: str, paths: tuple[EscalationPath, ...]) -> list[str]:
    lines = [f"## {title} ({len(paths)})", ""]
    if not paths:
        lines.extend(["None.", ""])
        return lines
    lines.extend(
        [
            "| Path ID | Start Principal | Target | Severity | Hops | Summary | Controls |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for path in paths:
        summary = path.summary or " -> ".join(h.technique for h in path.hops)
        lines.append(
            f"| `{_md_escape(path.path_id)}` "
            f"| `{_md_escape(path.start_principal_arn)}` "
            f"| `{_md_escape(path.target_arn)}` "
            f"| {path.severity} "
            f"| {len(path.hops)} "
            f"| {_md_escape(summary)} "
            f"| {', '.join(path.controls)} |"
        )
    lines.append("")
    return lines


def _render_combos_md(title: str, combos: tuple[ToxicComboFinding, ...]) -> list[str]:
    lines = [f"## {title} ({len(combos)})", ""]
    if not combos:
        lines.extend(["None.", ""])
        return lines
    lines.extend(
        [
            "| Rule ID | Principal | Severity | Title | Matched Actions | Controls |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )
    for combo in combos:
        lines.append(
            f"| `{_md_escape(combo.rule_id)}` "
            f"| `{_md_escape(combo.principal_arn)}` "
            f"| {combo.severity} "
            f"| {_md_escape(combo.title)} "
            f"| `{_md_escape(', '.join(combo.matched_actions))}` "
            f"| {', '.join(combo.controls)} |"
        )
    lines.append("")
    return lines


def to_markdown(scan_or_diff: ScanReport | UarDiffReport) -> str:
    """Render a ScanReport or UarDiffReport as a deterministic Markdown report."""
    lines: list[str] = []

    if isinstance(scan_or_diff, ScanReport):
        lines.extend(
            [
                "# privpath Security Scan Report",
                "",
                f"- **Snapshot Source:** `{scan_or_diff.snapshot_source}`",
                f"- **Snapshot SHA-256:** `{scan_or_diff.snapshot_sha256}`",
                f"- **Principals:** {scan_or_diff.principal_count}",
                f"- **Policies:** {scan_or_diff.policy_count}",
                f"- **Escalation Paths:** {len(scan_or_diff.escalation_paths)}",
                f"- **Toxic Combinations:** {len(scan_or_diff.toxic_combos)}",
                f"- **Mapped Controls:** {', '.join(scan_or_diff.controls) or 'None'}",
                "",
            ]
        )
        lines.extend(_render_paths_md("Escalation Paths", scan_or_diff.escalation_paths))
        lines.extend(_render_combos_md("Toxic Combinations", scan_or_diff.toxic_combos))
        if scan_or_diff.warnings:
            lines.extend(["## Warnings", ""])
            for warning in scan_or_diff.warnings:
                lines.append(f"- {_md_escape(warning)}")
            lines.append("")
        return "\n".join(lines).rstrip() + "\n"

    diff = scan_or_diff
    lines.extend(
        [
            "# privpath User Access Review (UAR) Diff Report",
            "",
            f"- **Base Snapshot:** `{diff.base_source}` (`{diff.base_sha256}`)",
            f"- **Head Snapshot:** `{diff.head_source}` (`{diff.head_sha256}`)",
            f"- **Evidence SHA-256:** `{diff.evidence_sha256}`",
            f"- **Regression Detected:** {'YES' if diff.has_regression else 'NO'}",
            f"- **Principal Deltas:** {len(diff.principal_deltas)}",
            f"- **Mapped Controls:** {', '.join(diff.controls) or 'None'}",
            "",
        ]
    )

    if diff.controls:
        lines.extend(["## Compliance Control Mapping", ""])
        for control_id in diff.controls:
            desc = CONTROL_DESCRIPTIONS.get(control_id, "IAM access governance control")
            lines.append(f"- **{control_id}**: {desc}")
        lines.append("")

    lines.extend([f"## Principal Access Deltas ({len(diff.principal_deltas)})", ""])
    if not diff.principal_deltas:
        lines.extend(["No principal access changes detected.", ""])
    else:
        lines.extend(
            [
                (
                    "| Principal | Kind | Status | Privilege Creep | Added Actions "
                    "| Removed Actions | Policies (+/-) | Controls |"
                ),
                "| --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for delta in diff.principal_deltas:
            pol_parts: list[str] = []
            if delta.added_policies:
                pol_parts.append("+" + ", ".join(delta.added_policies))
            if delta.removed_policies:
                pol_parts.append("-" + ", ".join(delta.removed_policies))
            pol_summary = "; ".join(pol_parts) or "-"
            lines.append(
                f"| `{_md_escape(delta.principal_arn)}` "
                f"| {delta.kind} "
                f"| {delta.status} "
                f"| {'YES' if delta.is_privilege_creep else 'no'} "
                f"| `{_md_escape(', '.join(delta.added_actions) or '-')}` "
                f"| `{_md_escape(', '.join(delta.removed_actions) or '-')}` "
                f"| {_md_escape(pol_summary)} "
                f"| {', '.join(delta.controls)} |"
            )
        lines.append("")

    lines.extend(_render_paths_md("New Escalation Paths (Regressions)", diff.new_escalation_paths))
    lines.extend(_render_paths_md("Remediated Escalation Paths", diff.remediated_escalation_paths))
    lines.extend(_render_combos_md("New Toxic Combinations (Regressions)", diff.new_toxic_combos))
    lines.extend(_render_combos_md("Remediated Toxic Combinations", diff.remediated_toxic_combos))

    return "\n".join(lines).rstrip() + "\n"
