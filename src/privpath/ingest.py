"""Offline IAM snapshot loader for AWS GAAD, Terraform plans, HCL2, and raw IAM policies."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import hcl2
from hcl2.utils import SerializationOptions

from privpath.models import (
    Effect,
    IamSnapshot,
    PolicyDoc,
    Principal,
    PrincipalKind,
    Statement,
    TrustPolicy,
)

_ACCOUNT_ID_RE = re.compile(r"^arn:aws[^:]*:iam::(\d{12}):")
_INTERP_RE = re.compile(r"\$\{([^{}]+)\}")
_JSONENCODE_RE = re.compile(r"^\$\{\s*jsonencode\((.*)\)\s*\}$", re.DOTALL)
_DEFAULT_ACCOUNT_ID = "000000000000"
_ADMIN_POLICY_ARNS = frozenset(
    {
        "arn:aws:iam::aws:policy/AdministratorAccess",
        "arn:aws-us-gov:iam::aws:policy/AdministratorAccess",
        "arn:aws-cn:iam::aws:policy/AdministratorAccess",
    }
)
_HCL_OPTIONS = SerializationOptions(
    with_comments=False,
    explicit_blocks=False,
    preserve_heredocs=False,
    strip_string_quotes=True,
)


def extract_account_id(arn: str | None) -> str | None:
    """Extract a 12-digit AWS account ID from an IAM ARN, if present."""
    if not arn:
        return None
    match = _ACCOUNT_ID_RE.match(arn)
    return match.group(1) if match else None


def compute_snapshot_sha256(snapshot: IamSnapshot) -> str:
    """Compute a deterministic content-addressed SHA-256 hex digest for an IamSnapshot."""
    payload = snapshot.model_dump(
        mode="json",
        exclude={
            "sha256": True,
            "source": True,
            "policies": {"__all__": {"source"}},
            "scps": {"__all__": {"source"}},
            "principals": {"__all__": {"inline_policies": {"__all__": {"source"}}}},
        },
    )
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _as_str_tuple(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, (list, tuple)):
        return tuple(str(item) for item in value if item is not None)
    return (str(value),)


def _extract_principals(principal_field: Any) -> tuple[str, ...]:
    if principal_field is None:
        return ()
    if isinstance(principal_field, str):
        return (principal_field,)
    if isinstance(principal_field, dict):
        collected: list[str] = []
        for _ptype, target in sorted(principal_field.items()):
            collected.extend(_as_str_tuple(target))
        return tuple(dict.fromkeys(collected))
    if isinstance(principal_field, list):
        return tuple(str(p) for p in principal_field if p is not None)
    return (str(principal_field),)


def _decode_json_document(raw: Any) -> dict[str, Any] | None:
    """Decode a policy document from a dict, raw JSON string, or URL-encoded JSON string."""
    if isinstance(raw, dict):
        return raw
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        pass
    if "%" in text:
        unquoted = unquote(text).strip()
        try:
            parsed = json.loads(unquoted)
            return parsed if isinstance(parsed, dict) else None
        except json.JSONDecodeError:
            return None
    return None


def _normalize_conditions(raw: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(raw, dict):
        return {}
    normalized: dict[str, dict[str, Any]] = {}
    for op, mapping in sorted(raw.items()):
        if isinstance(mapping, dict):
            normalized[str(op)] = {str(k): v for k, v in sorted(mapping.items())}
    return normalized


def _parse_statement(raw: dict[str, Any]) -> Statement | None:
    effect_raw = raw.get("Effect") or raw.get("effect")
    if not isinstance(effect_raw, str):
        return None
    effect_norm = effect_raw.strip().lower()
    if effect_norm == "allow":
        effect = Effect.ALLOW
    elif effect_norm == "deny":
        effect = Effect.DENY
    else:
        return None

    sid_raw = raw.get("Sid") if "Sid" in raw else raw.get("sid")
    sid = str(sid_raw) if sid_raw is not None else None

    return Statement(
        sid=sid,
        effect=effect,
        actions=_as_str_tuple(raw.get("Action") if "Action" in raw else raw.get("actions")),
        not_actions=_as_str_tuple(
            raw.get("NotAction") if "NotAction" in raw else raw.get("not_actions")
        ),
        resources=_as_str_tuple(raw.get("Resource") if "Resource" in raw else raw.get("resources")),
        not_resources=_as_str_tuple(
            raw.get("NotResource") if "NotResource" in raw else raw.get("not_resources")
        ),
        principals=_extract_principals(
            raw.get("Principal") if "Principal" in raw else raw.get("principals")
        ),
        conditions=_normalize_conditions(
            raw.get("Condition") if "Condition" in raw else raw.get("condition")
        ),
    )


def parse_policy_document(
    raw: Any,
    *,
    name: str,
    arn: str | None = None,
    source: str = "",
) -> PolicyDoc | None:
    """Parse an IAM policy JSON/dict into a canonical PolicyDoc."""
    doc = _decode_json_document(raw)
    if doc is None:
        return None
    version = str(doc.get("Version") or doc.get("version") or "2012-10-17")
    raw_stmts = doc.get("Statement") if "Statement" in doc else doc.get("statement")
    stmt_list: list[Any]
    if isinstance(raw_stmts, dict):
        stmt_list = [raw_stmts]
    elif isinstance(raw_stmts, list):
        stmt_list = raw_stmts
    else:
        stmt_list = []

    statements: list[Statement] = []
    for entry in stmt_list:
        if isinstance(entry, dict):
            stmt = _parse_statement(entry)
            if stmt is not None:
                statements.append(stmt)

    return PolicyDoc(
        name=name,
        arn=arn,
        version=version,
        statements=tuple(statements),
        source=source,
    )


def _is_valid_external_id_value(value: Any) -> bool:
    if isinstance(value, str):
        cleaned = value.strip()
        return bool(cleaned) and "*" not in cleaned and "?" not in cleaned
    if isinstance(value, (list, tuple)) and value:
        return all(
            isinstance(v, str)
            and bool(v.strip())
            and "*" not in v
            and "?" not in v
            for v in value
        )
    return False


def _statement_requires_external_id(stmt: Statement) -> bool:
    for op, mapping in stmt.conditions.items():
        op_lower = op.strip().lower()
        if op_lower not in {"stringequals", "stringequalsignorecase"}:
            continue
        for key, value in mapping.items():
            if key.lower() == "sts:externalid" and _is_valid_external_id_value(value):
                return True
    return False


def _is_mfa_true_value(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() == "true"
    if isinstance(value, (list, tuple)) and value:
        return all(
            v is True or (isinstance(v, str) and v.strip().lower() == "true") for v in value
        )
    return False


def _statement_requires_mfa(stmt: Statement) -> bool:
    for op, mapping in stmt.conditions.items():
        op_lower = op.strip().lower()
        if op_lower not in {"bool", "stringequals"}:
            continue
        for key, value in mapping.items():
            if key.lower() == "aws:multifactorauthpresent" and _is_mfa_true_value(value):
                return True
    return False


def parse_trust_policy(
    raw: Any,
    *,
    owner_account_id: str | None = None,
) -> TrustPolicy | None:
    """Parse an assume-role policy document into a canonical TrustPolicy."""
    doc = parse_policy_document(raw, name="trust-policy")
    if doc is None:
        return None

    allow_stmts = [s for s in doc.statements if s.effect == Effect.ALLOW]
    trusted_set: set[str] = set()
    allows_cross_account = False

    for stmt in allow_stmts:
        for principal in stmt.principals:
            trusted_set.add(principal)
            if principal == "*":
                allows_cross_account = True
                continue
            principal_acct = extract_account_id(principal)
            if principal_acct is None and principal.isdigit() and len(principal) == 12:
                principal_acct = principal
            if (
                principal_acct is not None
                and owner_account_id is not None
                and principal_acct != owner_account_id
            ):
                allows_cross_account = True

    requires_external_id = bool(allow_stmts) and all(
        _statement_requires_external_id(s) for s in allow_stmts
    )
    requires_mfa = bool(allow_stmts) and all(_statement_requires_mfa(s) for s in allow_stmts)

    return TrustPolicy(
        statements=doc.statements,
        trusted_principals=tuple(sorted(trusted_set)),
        allows_cross_account=allows_cross_account,
        requires_external_id=requires_external_id,
        requires_mfa=requires_mfa,
    )


def _policy_grants_full_admin(policy: PolicyDoc) -> bool:
    for stmt in policy.statements:
        if stmt.effect != Effect.ALLOW or stmt.conditions:
            continue
        has_all_actions = any(a in {"*", "*:*"} for a in stmt.actions)
        has_all_resources = "*" in stmt.resources
        if has_all_actions and has_all_resources:
            return True
    return False


def _policy_denies_full_admin(policy: PolicyDoc) -> bool:
    for stmt in policy.statements:
        if stmt.effect != Effect.DENY:
            continue
        denies_all_actions = any(a in {"*", "*:*"} for a in stmt.actions)
        denies_all_resources = "*" in stmt.resources or (
            not stmt.resources and not stmt.not_resources
        )
        if denies_all_actions and denies_all_resources:
            return True
    return False


def _compute_is_admin(
    inline_policies: tuple[PolicyDoc, ...],
    attached_policy_arns: tuple[str, ...],
    managed_by_arn: dict[str, PolicyDoc],
    *,
    permissions_boundary_arn: str | None = None,
    scps: tuple[PolicyDoc, ...] = (),
) -> bool:
    identity_docs: list[PolicyDoc] = list(inline_policies)
    for arn in attached_policy_arns:
        managed = managed_by_arn.get(arn)
        if managed is not None:
            identity_docs.append(managed)

    if any(_policy_denies_full_admin(doc) for doc in identity_docs):
        return False

    if permissions_boundary_arn is not None:
        boundary = managed_by_arn.get(permissions_boundary_arn)
        if boundary is not None and (
            _policy_denies_full_admin(boundary) or not _policy_grants_full_admin(boundary)
        ):
            return False

    for scp in scps:
        if _policy_denies_full_admin(scp) or not _policy_grants_full_admin(scp):
            return False

    if any(arn in _ADMIN_POLICY_ARNS for arn in attached_policy_arns):
        return True
    return any(_policy_grants_full_admin(doc) for doc in identity_docs)


def _finalize_snapshot(
    *,
    source: str,
    source_kind: str,
    account_id: str | None,
    principals: list[Principal],
    policies: list[PolicyDoc],
    scps: list[PolicyDoc] | None = None,
    warnings: list[str] | None = None,
) -> IamSnapshot:
    managed_by_arn = {p.arn: p for p in policies if p.arn}
    scps_sorted = tuple(sorted(scps or [], key=lambda d: (d.arn or "", d.name)))

    normalized_principals: list[Principal] = []
    for p in principals:
        inline_sorted = tuple(sorted(p.inline_policies, key=lambda d: (d.name, d.arn or "")))
        attached_sorted = tuple(sorted(set(p.attached_policy_arns)))
        groups_sorted = tuple(sorted(set(p.group_arns)))
        tags_sorted = dict(sorted(p.tags.items()))
        is_admin = p.is_admin or _compute_is_admin(
            inline_sorted,
            attached_sorted,
            managed_by_arn,
            permissions_boundary_arn=p.permissions_boundary_arn,
            scps=scps_sorted,
        )
        normalized_principals.append(
            p.model_copy(
                update={
                    "inline_policies": inline_sorted,
                    "attached_policy_arns": attached_sorted,
                    "group_arns": groups_sorted,
                    "tags": tags_sorted,
                    "is_admin": is_admin,
                }
            )
        )

    normalized_principals.sort(key=lambda p: (p.arn, p.name, p.kind.value))
    policies_sorted = tuple(sorted(policies, key=lambda d: (d.arn or "", d.name)))
    warnings_sorted = tuple(sorted(set(warnings or [])))

    inferred_account = account_id
    if inferred_account is None:
        for p in normalized_principals:
            if p.account_id and p.account_id != _DEFAULT_ACCOUNT_ID:
                inferred_account = p.account_id
                break
        if inferred_account is None:
            for doc in policies_sorted:
                acct = extract_account_id(doc.arn)
                if acct and acct != _DEFAULT_ACCOUNT_ID:
                    inferred_account = acct
                    break

    unsigned = IamSnapshot(
        source=source,
        source_kind=source_kind,
        account_id=inferred_account,
        principals=tuple(normalized_principals),
        policies=policies_sorted,
        scps=scps_sorted,
        warnings=warnings_sorted,
        sha256="",
    )
    return unsigned.model_copy(update={"sha256": compute_snapshot_sha256(unsigned)})


# ---------------------------------------------------------------------------
# (1) AWS get-account-authorization-details.json
# ---------------------------------------------------------------------------


def _parse_aws_tags(raw_tags: Any) -> dict[str, str]:
    if isinstance(raw_tags, dict):
        return {str(k): str(v) for k, v in raw_tags.items() if v is not None}
    if isinstance(raw_tags, list):
        result: dict[str, str] = {}
        for item in raw_tags:
            if isinstance(item, dict) and "Key" in item:
                result[str(item["Key"])] = str(item.get("Value", ""))
        return result
    return {}


def _load_aws_gaad(data: dict[str, Any], source: str) -> IamSnapshot:
    warnings: list[str] = []
    policies: list[PolicyDoc] = []

    for raw_pol in data.get("Policies") or []:
        if not isinstance(raw_pol, dict):
            continue
        name = str(raw_pol.get("PolicyName") or "unnamed-policy")
        arn = str(raw_pol["Arn"]) if raw_pol.get("Arn") else None
        default_vid = raw_pol.get("DefaultVersionId")
        versions = raw_pol.get("PolicyVersionList") or []
        chosen: dict[str, Any] | None = None
        for ver in versions:
            if isinstance(ver, dict) and (
                ver.get("IsDefaultVersion") is True
                or (default_vid is not None and ver.get("VersionId") == default_vid)
            ):
                chosen = ver
                break
        if chosen is None and versions and isinstance(versions[0], dict):
            chosen = versions[0]
        if chosen is None:
            warnings.append(f"managed policy '{name}' has no PolicyVersionList document")
            continue
        doc = parse_policy_document(chosen.get("Document"), name=name, arn=arn, source=source)
        if doc is None:
            warnings.append(f"failed to parse document for managed policy '{name}'")
            continue
        policies.append(doc)

    group_name_to_arn: dict[str, str] = {}
    principals: list[Principal] = []

    for raw_group in data.get("GroupDetailList") or []:
        if not isinstance(raw_group, dict):
            continue
        gname = str(raw_group.get("GroupName") or "")
        garn = str(raw_group.get("Arn") or "")
        if gname and garn:
            group_name_to_arn[gname] = garn
        acct = extract_account_id(garn)
        inline = _parse_gaad_inline_policies(raw_group.get("GroupPolicyList"), source, warnings)
        attached = _parse_gaad_attached(raw_group.get("AttachedManagedPolicies"))
        principals.append(
            Principal(
                arn=garn or f"arn:aws:iam::{acct or _DEFAULT_ACCOUNT_ID}:group/{gname}",
                name=gname,
                kind=PrincipalKind.GROUP,
                account_id=acct,
                inline_policies=inline,
                attached_policy_arns=attached,
            )
        )

    for raw_user in data.get("UserDetailList") or []:
        if not isinstance(raw_user, dict):
            continue
        uname = str(raw_user.get("UserName") or "")
        uarn = str(raw_user.get("Arn") or "")
        acct = extract_account_id(uarn)
        inline = _parse_gaad_inline_policies(raw_user.get("UserPolicyList"), source, warnings)
        attached = _parse_gaad_attached(raw_user.get("AttachedManagedPolicies"))
        group_arns: list[str] = []
        for gname in raw_user.get("GroupList") or []:
            if not isinstance(gname, str):
                continue
            if gname in group_name_to_arn:
                group_arns.append(group_name_to_arn[gname])
            else:
                group_arns.append(f"arn:aws:iam::{acct or _DEFAULT_ACCOUNT_ID}:group/{gname}")
        pb = raw_user.get("PermissionsBoundary")
        pb_arn = (
            str(pb["PermissionsBoundaryArn"])
            if isinstance(pb, dict) and pb.get("PermissionsBoundaryArn")
            else None
        )
        principals.append(
            Principal(
                arn=uarn or f"arn:aws:iam::{acct or _DEFAULT_ACCOUNT_ID}:user/{uname}",
                name=uname,
                kind=PrincipalKind.USER,
                account_id=acct,
                inline_policies=inline,
                attached_policy_arns=attached,
                group_arns=tuple(group_arns),
                permissions_boundary_arn=pb_arn,
                tags=_parse_aws_tags(raw_user.get("Tags")),
            )
        )

    for raw_role in data.get("RoleDetailList") or []:
        if not isinstance(raw_role, dict):
            continue
        rname = str(raw_role.get("RoleName") or "")
        rarn = str(raw_role.get("Arn") or "")
        acct = extract_account_id(rarn)
        inline = _parse_gaad_inline_policies(raw_role.get("RolePolicyList"), source, warnings)
        attached = _parse_gaad_attached(raw_role.get("AttachedManagedPolicies"))
        trust = parse_trust_policy(raw_role.get("AssumeRolePolicyDocument"), owner_account_id=acct)
        pb = raw_role.get("PermissionsBoundary")
        pb_arn = (
            str(pb["PermissionsBoundaryArn"])
            if isinstance(pb, dict) and pb.get("PermissionsBoundaryArn")
            else None
        )
        principals.append(
            Principal(
                arn=rarn or f"arn:aws:iam::{acct or _DEFAULT_ACCOUNT_ID}:role/{rname}",
                name=rname,
                kind=PrincipalKind.ROLE,
                account_id=acct,
                inline_policies=inline,
                attached_policy_arns=attached,
                trust_policy=trust,
                permissions_boundary_arn=pb_arn,
                tags=_parse_aws_tags(raw_role.get("Tags")),
            )
        )

    return _finalize_snapshot(
        source=source,
        source_kind="aws_gaad",
        account_id=None,
        principals=principals,
        policies=policies,
        warnings=warnings,
    )


def _parse_gaad_inline_policies(
    raw_list: Any, source: str, warnings: list[str]
) -> tuple[PolicyDoc, ...]:
    result: list[PolicyDoc] = []
    for entry in raw_list or []:
        if not isinstance(entry, dict):
            continue
        pname = str(entry.get("PolicyName") or "inline")
        doc = parse_policy_document(entry.get("PolicyDocument"), name=pname, source=source)
        if doc is None:
            warnings.append(f"failed to parse inline policy '{pname}'")
            continue
        result.append(doc)
    return tuple(result)


def _parse_gaad_attached(raw_list: Any) -> tuple[str, ...]:
    arns: list[str] = []
    for entry in raw_list or []:
        if isinstance(entry, dict) and entry.get("PolicyArn"):
            arns.append(str(entry["PolicyArn"]))
        elif isinstance(entry, str):
            arns.append(entry)
    return tuple(arns)


# ---------------------------------------------------------------------------
# (2) Terraform tfplan.json
# ---------------------------------------------------------------------------


def _collect_planned_resources(module: dict[str, Any]) -> list[dict[str, Any]]:
    collected: list[dict[str, Any]] = []
    for res in module.get("resources") or []:
        if isinstance(res, dict):
            collected.append(res)
    for child in module.get("child_modules") or []:
        if isinstance(child, dict):
            collected.extend(_collect_planned_resources(child))
    return collected


def _collect_config_resources(
    module: dict[str, Any], prefix: str = ""
) -> dict[str, dict[str, Any]]:
    mapping: dict[str, dict[str, Any]] = {}
    for res in module.get("resources") or []:
        if not isinstance(res, dict):
            continue
        addr = res.get("address")
        if isinstance(addr, str):
            full_addr = f"{prefix}{addr}" if prefix and not addr.startswith(prefix) else addr
            mapping[full_addr] = res
    module_calls = module.get("module_calls") or {}
    if isinstance(module_calls, dict):
        for call_name, call_body in module_calls.items():
            if isinstance(call_body, dict) and isinstance(call_body.get("module"), dict):
                sub_prefix = f"{prefix}module.{call_name}."
                mapping.update(_collect_config_resources(call_body["module"], prefix=sub_prefix))
    return mapping


def _extract_tfplan_expr_ref(
    config_res: dict[str, Any] | None, field: str
) -> list[str]:
    if not isinstance(config_res, dict):
        return []
    expressions = config_res.get("expressions")
    if not isinstance(expressions, dict):
        return []
    field_expr = expressions.get(field)
    if not isinstance(field_expr, dict):
        return []
    refs = field_expr.get("references")
    if isinstance(refs, list):
        return [str(r) for r in refs if isinstance(r, str)]
    return []


def _extract_tfplan_expr_constant(config_res: dict[str, Any] | None, field: str) -> Any:
    if not isinstance(config_res, dict):
        return None
    expressions = config_res.get("expressions")
    if not isinstance(expressions, dict):
        return None
    field_expr = expressions.get(field)
    if not isinstance(field_expr, dict):
        return None
    return field_expr.get("constant_value")


def _synth_arn(kind: str, name: str, account_id: str | None) -> str:
    acct = account_id or _DEFAULT_ACCOUNT_ID
    return f"arn:aws:iam::{acct}:{kind}/{name}"


def _load_tfplan(data: dict[str, Any], source: str) -> IamSnapshot:
    warnings: list[str] = []

    planned_resources: list[dict[str, Any]] = []
    planned_values = data.get("planned_values")
    if isinstance(planned_values, dict) and isinstance(planned_values.get("root_module"), dict):
        planned_resources = _collect_planned_resources(planned_values["root_module"])
    elif isinstance(data.get("resource_changes"), list):
        for rc in data["resource_changes"]:
            if not isinstance(rc, dict):
                continue
            change = rc.get("change")
            after = change.get("after") if isinstance(change, dict) else None
            if isinstance(after, dict):
                planned_resources.append(
                    {
                        "address": rc.get("address", ""),
                        "type": rc.get("type", ""),
                        "name": rc.get("name", ""),
                        "values": after,
                    }
                )

    config_by_addr: dict[str, dict[str, Any]] = {}
    configuration = data.get("configuration")
    if isinstance(configuration, dict) and isinstance(configuration.get("root_module"), dict):
        config_by_addr = _collect_config_resources(configuration["root_module"])

    # If planned_values was empty, synthesize resource stubs from configuration alone.
    if not planned_resources and config_by_addr:
        for addr, cfg_item in config_by_addr.items():
            values: dict[str, Any] = {}
            exprs = cfg_item.get("expressions")
            if isinstance(exprs, dict):
                for key, expr_val in exprs.items():
                    if isinstance(expr_val, dict) and "constant_value" in expr_val:
                        values[key] = expr_val["constant_value"]
            planned_resources.append(
                {
                    "address": addr,
                    "type": cfg_item.get("type", ""),
                    "name": cfg_item.get("name", ""),
                    "values": values,
                }
            )

    # First pass: infer account_id from any explicit ARN in planned values.
    inferred_account: str | None = None
    for res in planned_resources:
        probe_vals = res.get("values")
        if not isinstance(probe_vals, dict):
            continue
        for key in ("arn", "policy_arn", "permissions_boundary"):
            raw_v = probe_vals.get(key)
            acct = extract_account_id(raw_v if isinstance(raw_v, str) else None)
            if acct:
                inferred_account = acct
                break
        if inferred_account:
            break

    # Address -> canonical name / arn maps for reference resolution.
    addr_to_arn: dict[str, str] = {}
    addr_to_name: dict[str, str] = {}
    role_by_name: dict[str, dict[str, Any]] = {}
    user_by_name: dict[str, dict[str, Any]] = {}
    group_by_name: dict[str, dict[str, Any]] = {}
    policies: list[PolicyDoc] = []

    # Pass 1: primary entities (policies, roles, users, groups).
    for res in planned_resources:
        rtype = str(res.get("type") or "")
        addr = str(res.get("address") or "")
        rlabel = str(res.get("name") or "")
        raw_vals = res.get("values")
        vals: dict[str, Any] = raw_vals if isinstance(raw_vals, dict) else {}
        cfg = config_by_addr.get(addr)

        if rtype == "aws_iam_policy":
            pname = str(vals.get("name") or _extract_tfplan_expr_constant(cfg, "name") or rlabel)
            parn = vals.get("arn") if isinstance(vals.get("arn"), str) else None
            if not parn:
                parn = _synth_arn("policy", pname, inferred_account)
            addr_to_arn[addr] = parn
            addr_to_name[addr] = pname
            raw_policy = vals.get("policy") or _extract_tfplan_expr_constant(cfg, "policy")
            doc = parse_policy_document(raw_policy, name=pname, arn=parn, source=source)
            if doc is None:
                warnings.append(f"unresolved policy document for {addr or pname}")
                doc = PolicyDoc(name=pname, arn=parn, statements=(), source=source)
            policies.append(doc)

        elif rtype == "aws_iam_role":
            rname = str(vals.get("name") or _extract_tfplan_expr_constant(cfg, "name") or rlabel)
            rarn = vals.get("arn") if isinstance(vals.get("arn"), str) else None
            if not rarn:
                rarn = _synth_arn("role", rname, inferred_account)
            acct = extract_account_id(rarn) or inferred_account
            addr_to_arn[addr] = rarn
            addr_to_name[addr] = rname

            raw_trust = vals.get("assume_role_policy") or _extract_tfplan_expr_constant(
                cfg, "assume_role_policy"
            )
            trust = parse_trust_policy(raw_trust, owner_account_id=acct)
            if raw_trust is None and _extract_tfplan_expr_ref(cfg, "assume_role_policy"):
                warnings.append(f"unresolved assume_role_policy for {addr or rname}")

            inline_list: list[PolicyDoc] = []
            for inl in vals.get("inline_policy") or []:
                if isinstance(inl, dict):
                    iname = str(inl.get("name") or "inline")
                    idoc = parse_policy_document(inl.get("policy"), name=iname, source=source)
                    if idoc is not None:
                        inline_list.append(idoc)

            attached_list: list[str] = [
                str(a) for a in (vals.get("managed_policy_arns") or []) if isinstance(a, str)
            ]
            pb = vals.get("permissions_boundary")
            tags = _parse_aws_tags(vals.get("tags_all") or vals.get("tags"))
            role_by_name[rname] = {
                "arn": rarn,
                "name": rname,
                "account_id": acct,
                "inline_policies": inline_list,
                "attached_policy_arns": attached_list,
                "trust_policy": trust,
                "permissions_boundary_arn": str(pb) if isinstance(pb, str) else None,
                "tags": tags,
            }

        elif rtype == "aws_iam_user":
            uname = str(vals.get("name") or _extract_tfplan_expr_constant(cfg, "name") or rlabel)
            uarn = vals.get("arn") if isinstance(vals.get("arn"), str) else None
            if not uarn:
                uarn = _synth_arn("user", uname, inferred_account)
            acct = extract_account_id(uarn) or inferred_account
            addr_to_arn[addr] = uarn
            addr_to_name[addr] = uname
            pb = vals.get("permissions_boundary")
            tags = _parse_aws_tags(vals.get("tags_all") or vals.get("tags"))
            user_by_name[uname] = {
                "arn": uarn,
                "name": uname,
                "account_id": acct,
                "inline_policies": [],
                "attached_policy_arns": [],
                "group_arns": [],
                "permissions_boundary_arn": str(pb) if isinstance(pb, str) else None,
                "tags": tags,
            }

        elif rtype == "aws_iam_group":
            gname = str(vals.get("name") or _extract_tfplan_expr_constant(cfg, "name") or rlabel)
            garn = vals.get("arn") if isinstance(vals.get("arn"), str) else None
            if not garn:
                garn = _synth_arn("group", gname, inferred_account)
            acct = extract_account_id(garn) or inferred_account
            addr_to_arn[addr] = garn
            addr_to_name[addr] = gname
            group_by_name[gname] = {
                "arn": garn,
                "name": gname,
                "account_id": acct,
                "inline_policies": [],
                "attached_policy_arns": [],
            }

    def _resolve_plan_ref(
        raw_val: Any,
        cfg_res: dict[str, Any] | None,
        field: str,
        target_map: dict[str, str],
        context_addr: str,
    ) -> str | None:
        if isinstance(raw_val, str) and raw_val:
            return raw_val
        const = _extract_tfplan_expr_constant(cfg_res, field)
        if isinstance(const, str) and const:
            return const
        refs = _extract_tfplan_expr_ref(cfg_res, field)
        for ref in refs:
            # Strip trailing attribute like .arn or .name to match resource address
            parts = ref.split(".")
            for i in range(len(parts), 1, -1):
                candidate = ".".join(parts[:i])
                if candidate in target_map:
                    return target_map[candidate]
        if refs:
            warnings.append(f"unresolved reference '{refs[0]}' in {context_addr}.{field}")
        return None

    # Pass 2: attachments and inline policy resources.
    for res in planned_resources:
        rtype = str(res.get("type") or "")
        addr = str(res.get("address") or "")
        rlabel = str(res.get("name") or "")
        raw_vals = res.get("values")
        vals = raw_vals if isinstance(raw_vals, dict) else {}
        cfg = config_by_addr.get(addr)

        if rtype == "aws_iam_role_policy_attachment":
            role_name = _resolve_plan_ref(vals.get("role"), cfg, "role", addr_to_name, addr)
            policy_arn = _resolve_plan_ref(
                vals.get("policy_arn"), cfg, "policy_arn", addr_to_arn, addr
            )
            if role_name and policy_arn:
                if role_name not in role_by_name:
                    role_by_name[role_name] = _stub_principal_dict(
                        "role", role_name, inferred_account
                    )
                role_by_name[role_name]["attached_policy_arns"].append(policy_arn)

        elif rtype == "aws_iam_user_policy_attachment":
            user_name = _resolve_plan_ref(vals.get("user"), cfg, "user", addr_to_name, addr)
            policy_arn = _resolve_plan_ref(
                vals.get("policy_arn"), cfg, "policy_arn", addr_to_arn, addr
            )
            if user_name and policy_arn:
                if user_name not in user_by_name:
                    user_by_name[user_name] = _stub_principal_dict(
                        "user", user_name, inferred_account
                    )
                user_by_name[user_name]["attached_policy_arns"].append(policy_arn)

        elif rtype == "aws_iam_group_policy_attachment":
            group_name = _resolve_plan_ref(vals.get("group"), cfg, "group", addr_to_name, addr)
            policy_arn = _resolve_plan_ref(
                vals.get("policy_arn"), cfg, "policy_arn", addr_to_arn, addr
            )
            if group_name and policy_arn:
                if group_name not in group_by_name:
                    group_by_name[group_name] = _stub_principal_dict(
                        "group", group_name, inferred_account
                    )
                group_by_name[group_name]["attached_policy_arns"].append(policy_arn)

        elif rtype == "aws_iam_role_policy":
            role_name = _resolve_plan_ref(vals.get("role"), cfg, "role", addr_to_name, addr)
            pname = str(vals.get("name") or _extract_tfplan_expr_constant(cfg, "name") or rlabel)
            raw_pol = vals.get("policy") or _extract_tfplan_expr_constant(cfg, "policy")
            doc = parse_policy_document(raw_pol, name=pname, source=source)
            if doc is None:
                warnings.append(f"unresolved inline policy document in {addr or pname}")
            elif role_name:
                if role_name not in role_by_name:
                    role_by_name[role_name] = _stub_principal_dict(
                        "role", role_name, inferred_account
                    )
                role_by_name[role_name]["inline_policies"].append(doc)

        elif rtype == "aws_iam_user_policy":
            user_name = _resolve_plan_ref(vals.get("user"), cfg, "user", addr_to_name, addr)
            pname = str(vals.get("name") or _extract_tfplan_expr_constant(cfg, "name") or rlabel)
            raw_pol = vals.get("policy") or _extract_tfplan_expr_constant(cfg, "policy")
            doc = parse_policy_document(raw_pol, name=pname, source=source)
            if doc is None:
                warnings.append(f"unresolved inline policy document in {addr or pname}")
            elif user_name:
                if user_name not in user_by_name:
                    user_by_name[user_name] = _stub_principal_dict(
                        "user", user_name, inferred_account
                    )
                user_by_name[user_name]["inline_policies"].append(doc)

        elif rtype == "aws_iam_group_policy":
            group_name = _resolve_plan_ref(vals.get("group"), cfg, "group", addr_to_name, addr)
            pname = str(vals.get("name") or _extract_tfplan_expr_constant(cfg, "name") or rlabel)
            raw_pol = vals.get("policy") or _extract_tfplan_expr_constant(cfg, "policy")
            doc = parse_policy_document(raw_pol, name=pname, source=source)
            if doc is None:
                warnings.append(f"unresolved inline policy document in {addr or pname}")
            elif group_name:
                if group_name not in group_by_name:
                    group_by_name[group_name] = _stub_principal_dict(
                        "group", group_name, inferred_account
                    )
                group_by_name[group_name]["inline_policies"].append(doc)

        elif rtype == "aws_iam_policy_attachment":
            policy_arn = _resolve_plan_ref(
                vals.get("policy_arn"), cfg, "policy_arn", addr_to_arn, addr
            )
            if policy_arn:
                for rn in vals.get("roles") or []:
                    if isinstance(rn, str):
                        role_by_name.setdefault(
                            rn, _stub_principal_dict("role", rn, inferred_account)
                        )["attached_policy_arns"].append(policy_arn)
                for un in vals.get("users") or []:
                    if isinstance(un, str):
                        user_by_name.setdefault(
                            un, _stub_principal_dict("user", un, inferred_account)
                        )["attached_policy_arns"].append(policy_arn)
                for gn in vals.get("groups") or []:
                    if isinstance(gn, str):
                        group_by_name.setdefault(
                            gn, _stub_principal_dict("group", gn, inferred_account)
                        )["attached_policy_arns"].append(policy_arn)

    principals = _build_principals_from_maps(role_by_name, user_by_name, group_by_name)
    return _finalize_snapshot(
        source=source,
        source_kind="tfplan",
        account_id=inferred_account,
        principals=principals,
        policies=policies,
        warnings=warnings,
    )


def _stub_principal_dict(kind: str, name: str, account_id: str | None) -> dict[str, Any]:
    return {
        "arn": _synth_arn(kind, name, account_id),
        "name": name,
        "account_id": account_id,
        "inline_policies": [],
        "attached_policy_arns": [],
        "group_arns": [],
        "trust_policy": None,
        "permissions_boundary_arn": None,
        "tags": {},
    }


def _build_principals_from_maps(
    role_by_name: dict[str, dict[str, Any]],
    user_by_name: dict[str, dict[str, Any]],
    group_by_name: dict[str, dict[str, Any]],
) -> list[Principal]:
    principals: list[Principal] = []
    for entry in role_by_name.values():
        principals.append(
            Principal(
                arn=entry["arn"],
                name=entry["name"],
                kind=PrincipalKind.ROLE,
                account_id=entry["account_id"],
                inline_policies=tuple(entry["inline_policies"]),
                attached_policy_arns=tuple(entry["attached_policy_arns"]),
                trust_policy=entry.get("trust_policy"),
                permissions_boundary_arn=entry.get("permissions_boundary_arn"),
                tags=entry.get("tags", {}),
            )
        )
    for entry in user_by_name.values():
        principals.append(
            Principal(
                arn=entry["arn"],
                name=entry["name"],
                kind=PrincipalKind.USER,
                account_id=entry["account_id"],
                inline_policies=tuple(entry["inline_policies"]),
                attached_policy_arns=tuple(entry["attached_policy_arns"]),
                group_arns=tuple(entry.get("group_arns", [])),
                permissions_boundary_arn=entry.get("permissions_boundary_arn"),
                tags=entry.get("tags", {}),
            )
        )
    for entry in group_by_name.values():
        principals.append(
            Principal(
                arn=entry["arn"],
                name=entry["name"],
                kind=PrincipalKind.GROUP,
                account_id=entry["account_id"],
                inline_policies=tuple(entry["inline_policies"]),
                attached_policy_arns=tuple(entry["attached_policy_arns"]),
            )
        )
    return principals


# ---------------------------------------------------------------------------
# (3) Raw Terraform .tf via python-hcl2
# ---------------------------------------------------------------------------


def _parse_hcl_policy_document_block(body: dict[str, Any]) -> dict[str, Any]:
    """Convert an HCL `data "aws_iam_policy_document"` block into an IAM policy dict."""
    statements: list[dict[str, Any]] = []
    raw_stmts = body.get("statement") or []
    if isinstance(raw_stmts, dict):
        raw_stmts = [raw_stmts]
    for st in raw_stmts:
        if not isinstance(st, dict):
            continue
        stmt_dict: dict[str, Any] = {
            "Effect": st.get("effect") or "Allow",
        }
        if "sid" in st:
            stmt_dict["Sid"] = st["sid"]
        if "actions" in st:
            stmt_dict["Action"] = st["actions"]
        if "not_actions" in st:
            stmt_dict["NotAction"] = st["not_actions"]
        if "resources" in st:
            stmt_dict["Resource"] = st["resources"]
        if "not_resources" in st:
            stmt_dict["NotResource"] = st["not_resources"]

        raw_princs = st.get("principals") or []
        if isinstance(raw_princs, dict):
            raw_princs = [raw_princs]
        if raw_princs:
            princ_map: dict[str, list[str]] = {}
            for pb in raw_princs:
                if not isinstance(pb, dict):
                    continue
                ptype = str(pb.get("type") or "AWS")
                idents = list(_as_str_tuple(pb.get("identifiers")))
                princ_map.setdefault(ptype, []).extend(idents)
            if princ_map:
                stmt_dict["Principal"] = princ_map

        raw_conds = st.get("condition") or []
        if isinstance(raw_conds, dict):
            raw_conds = [raw_conds]
        if raw_conds:
            cond_map: dict[str, dict[str, Any]] = {}
            for cb in raw_conds:
                if not isinstance(cb, dict):
                    continue
                test = str(cb.get("test") or "")
                var = str(cb.get("variable") or "")
                vals = cb.get("values")
                if test and var:
                    cond_map.setdefault(test, {})[var] = vals
            if cond_map:
                stmt_dict["Condition"] = cond_map

        statements.append(stmt_dict)

    return {
        "Version": str(body.get("version") or "2012-10-17"),
        "Statement": statements,
    }


def _resolve_hcl_string(
    value: Any,
    *,
    var_defaults: dict[str, str],
    locals_map: dict[str, str],
    ref_map: dict[str, str],
    context: str,
    warnings: list[str],
) -> str | None:
    if not isinstance(value, str):
        return None
    if "${" not in value:
        return value

    def _replace(match: re.Match[str]) -> str:
        expr = match.group(1).strip()
        if expr in ref_map:
            return ref_map[expr]
        if expr.startswith("var."):
            vname = expr[4:]
            if vname in var_defaults:
                return var_defaults[vname]
        if expr.startswith("local."):
            lname = expr[6:]
            if lname in locals_map:
                return locals_map[lname]
        warnings.append(f"unresolved reference '{expr}' in {context}")
        return match.group(0)

    return _INTERP_RE.sub(_replace, value)


def _resolve_hcl_policy_expr(
    raw: Any,
    *,
    data_policy_docs: dict[str, dict[str, Any]],
    var_defaults: dict[str, str],
    locals_map: dict[str, str],
    context: str,
    warnings: list[str],
) -> Any:
    if isinstance(raw, dict):
        return raw
    if not isinstance(raw, str):
        return None
    stripped = raw.strip()

    # Check jsonencode(...)
    jm = _JSONENCODE_RE.match(stripped)
    if jm:
        inner = jm.group(1).strip()
        try:
            parsed = hcl2.loads(f"_v = {inner}\n", serialization_options=_HCL_OPTIONS)
            obj = parsed.get("_v")
            _warn_unresolved_in_obj(obj, context, warnings)
            return obj
        except Exception:
            warnings.append(f"unresolved jsonencode expression in {context}")
            return None

    # Check direct data.aws_iam_policy_document.<name>.json reference
    ref_match = re.fullmatch(
        r"\$\{\s*(data\.aws_iam_policy_document\.[^.\s]+\.json)\s*\}",
        stripped,
    )
    if ref_match:
        ref_key = ref_match.group(1)
        if ref_key in data_policy_docs:
            return data_policy_docs[ref_key]
        warnings.append(f"unresolved reference '{ref_key}' in {context}")
        return None

    # Check generic single interpolation (e.g. var.policy_json or local.policy)
    single_interp = re.fullmatch(r"\$\{\s*([^{}]+)\s*\}", stripped)
    if single_interp:
        expr = single_interp.group(1).strip()
        if expr.startswith("var.") and expr[4:] in var_defaults:
            return var_defaults[expr[4:]]
        if expr.startswith("local.") and expr[6:] in locals_map:
            return locals_map[expr[6:]]
        warnings.append(f"unresolved reference '{expr}' in {context}")
        return None

    # Otherwise treat as raw JSON string (e.g., from heredoc <<EOF)
    if "${" in stripped:
        for match in _INTERP_RE.finditer(stripped):
            warnings.append(f"unresolved reference '{match.group(1).strip()}' in {context}")
    return stripped


def _warn_unresolved_in_obj(obj: Any, context: str, warnings: list[str]) -> None:
    if isinstance(obj, str):
        for match in _INTERP_RE.finditer(obj):
            warnings.append(f"unresolved reference '{match.group(1).strip()}' in {context}")
    elif isinstance(obj, list):
        for item in obj:
            _warn_unresolved_in_obj(item, context, warnings)
    elif isinstance(obj, dict):
        for val in obj.values():
            _warn_unresolved_in_obj(val, context, warnings)


def _load_terraform_hcl(paths: list[Path], source: str) -> IamSnapshot:
    warnings: list[str] = []
    var_defaults: dict[str, str] = {}
    locals_map: dict[str, str] = {}
    data_policy_docs: dict[str, dict[str, Any]] = {}
    resources: list[tuple[str, str, dict[str, Any]]] = []

    for tf_path in sorted(paths):
        text = tf_path.read_text(encoding="utf-8")
        try:
            parsed = hcl2.loads(text, serialization_options=_HCL_OPTIONS)
        except Exception as exc:
            raise ValueError(f"Failed to parse Terraform HCL file {tf_path}: {exc}") from exc

        for var_block in parsed.get("variable") or []:
            if isinstance(var_block, dict):
                for vname, vbody in var_block.items():
                    if isinstance(vbody, dict) and isinstance(vbody.get("default"), str):
                        var_defaults[str(vname)] = vbody["default"]

        for loc_block in parsed.get("locals") or []:
            if isinstance(loc_block, dict):
                for lname, lval in loc_block.items():
                    if isinstance(lval, str) and "${" not in lval:
                        locals_map[str(lname)] = lval

        for data_block in parsed.get("data") or []:
            if not isinstance(data_block, dict):
                continue
            pol_docs = data_block.get("aws_iam_policy_document")
            if isinstance(pol_docs, dict):
                for dname, dbody in pol_docs.items():
                    if isinstance(dbody, dict):
                        doc_dict = _parse_hcl_policy_document_block(dbody)
                        data_policy_docs[f"data.aws_iam_policy_document.{dname}.json"] = doc_dict

        for res_block in parsed.get("resource") or []:
            if not isinstance(res_block, dict):
                continue
            for rtype, instances in res_block.items():
                if not isinstance(instances, dict):
                    continue
                for rlabel, rbody in instances.items():
                    if isinstance(rbody, dict):
                        resources.append((str(rtype), str(rlabel), rbody))

    ref_map: dict[str, str] = {}
    role_by_name: dict[str, dict[str, Any]] = {}
    user_by_name: dict[str, dict[str, Any]] = {}
    group_by_name: dict[str, dict[str, Any]] = {}
    policies: list[PolicyDoc] = []

    # Pass 1: primary entities (policies, roles, users, groups).
    for rtype, rlabel, body in resources:
        addr = f"{rtype}.{rlabel}"
        if rtype == "aws_iam_policy":
            raw_name = body.get("name")
            pname = (
                _resolve_hcl_string(
                    raw_name,
                    var_defaults=var_defaults,
                    locals_map=locals_map,
                    ref_map=ref_map,
                    context=f"{addr}.name",
                    warnings=warnings,
                )
                or rlabel
            )
            parn = _synth_arn("policy", pname, None)
            ref_map[f"{addr}.arn"] = parn
            ref_map[f"{addr}.name"] = pname
            ref_map[f"{addr}.id"] = parn
            raw_pol = _resolve_hcl_policy_expr(
                body.get("policy"),
                data_policy_docs=data_policy_docs,
                var_defaults=var_defaults,
                locals_map=locals_map,
                context=f"{addr}.policy",
                warnings=warnings,
            )
            doc = parse_policy_document(raw_pol, name=pname, arn=parn, source=source)
            if doc is None:
                warnings.append(f"unresolved policy document in {addr}.policy")
                doc = PolicyDoc(name=pname, arn=parn, statements=(), source=source)
            policies.append(doc)

        elif rtype == "aws_iam_role":
            rname = (
                _resolve_hcl_string(
                    body.get("name"),
                    var_defaults=var_defaults,
                    locals_map=locals_map,
                    ref_map=ref_map,
                    context=f"{addr}.name",
                    warnings=warnings,
                )
                or rlabel
            )
            rarn = _synth_arn("role", rname, None)
            ref_map[f"{addr}.arn"] = rarn
            ref_map[f"{addr}.name"] = rname
            ref_map[f"{addr}.id"] = rname
            raw_trust = _resolve_hcl_policy_expr(
                body.get("assume_role_policy"),
                data_policy_docs=data_policy_docs,
                var_defaults=var_defaults,
                locals_map=locals_map,
                context=f"{addr}.assume_role_policy",
                warnings=warnings,
            )
            trust = parse_trust_policy(raw_trust, owner_account_id=None)
            inline_list: list[PolicyDoc] = []
            raw_inlines = body.get("inline_policy") or []
            if isinstance(raw_inlines, dict):
                raw_inlines = [raw_inlines]
            for inl in raw_inlines:
                if isinstance(inl, dict):
                    iname = str(inl.get("name") or "inline")
                    ipol = _resolve_hcl_policy_expr(
                        inl.get("policy"),
                        data_policy_docs=data_policy_docs,
                        var_defaults=var_defaults,
                        locals_map=locals_map,
                        context=f"{addr}.inline_policy.{iname}",
                        warnings=warnings,
                    )
                    idoc = parse_policy_document(ipol, name=iname, source=source)
                    if idoc is not None:
                        inline_list.append(idoc)
            attached_list: list[str] = []
            for marn in body.get("managed_policy_arns") or []:
                resolved_marn = _resolve_hcl_string(
                    marn,
                    var_defaults=var_defaults,
                    locals_map=locals_map,
                    ref_map=ref_map,
                    context=f"{addr}.managed_policy_arns",
                    warnings=warnings,
                )
                if resolved_marn:
                    attached_list.append(resolved_marn)
            pb = _resolve_hcl_string(
                body.get("permissions_boundary"),
                var_defaults=var_defaults,
                locals_map=locals_map,
                ref_map=ref_map,
                context=f"{addr}.permissions_boundary",
                warnings=warnings,
            )
            tags = _parse_aws_tags(body.get("tags"))
            role_by_name[rname] = {
                "arn": rarn,
                "name": rname,
                "account_id": None,
                "inline_policies": inline_list,
                "attached_policy_arns": attached_list,
                "trust_policy": trust,
                "permissions_boundary_arn": pb,
                "tags": tags,
            }

        elif rtype == "aws_iam_user":
            uname = (
                _resolve_hcl_string(
                    body.get("name"),
                    var_defaults=var_defaults,
                    locals_map=locals_map,
                    ref_map=ref_map,
                    context=f"{addr}.name",
                    warnings=warnings,
                )
                or rlabel
            )
            uarn = _synth_arn("user", uname, None)
            ref_map[f"{addr}.arn"] = uarn
            ref_map[f"{addr}.name"] = uname
            ref_map[f"{addr}.id"] = uname
            pb = _resolve_hcl_string(
                body.get("permissions_boundary"),
                var_defaults=var_defaults,
                locals_map=locals_map,
                ref_map=ref_map,
                context=f"{addr}.permissions_boundary",
                warnings=warnings,
            )
            user_by_name[uname] = {
                "arn": uarn,
                "name": uname,
                "account_id": None,
                "inline_policies": [],
                "attached_policy_arns": [],
                "group_arns": [],
                "permissions_boundary_arn": pb,
                "tags": _parse_aws_tags(body.get("tags")),
            }

        elif rtype == "aws_iam_group":
            gname = (
                _resolve_hcl_string(
                    body.get("name"),
                    var_defaults=var_defaults,
                    locals_map=locals_map,
                    ref_map=ref_map,
                    context=f"{addr}.name",
                    warnings=warnings,
                )
                or rlabel
            )
            garn = _synth_arn("group", gname, None)
            ref_map[f"{addr}.arn"] = garn
            ref_map[f"{addr}.name"] = gname
            ref_map[f"{addr}.id"] = gname
            group_by_name[gname] = {
                "arn": garn,
                "name": gname,
                "account_id": None,
                "inline_policies": [],
                "attached_policy_arns": [],
            }

    # Pass 2: attachments and inline policies.
    for rtype, rlabel, body in resources:
        addr = f"{rtype}.{rlabel}"
        if rtype == "aws_iam_role_policy_attachment":
            role_name = _resolve_hcl_string(
                body.get("role"),
                var_defaults=var_defaults,
                locals_map=locals_map,
                ref_map=ref_map,
                context=f"{addr}.role",
                warnings=warnings,
            )
            policy_arn = _resolve_hcl_string(
                body.get("policy_arn"),
                var_defaults=var_defaults,
                locals_map=locals_map,
                ref_map=ref_map,
                context=f"{addr}.policy_arn",
                warnings=warnings,
            )
            if role_name and policy_arn:
                role_by_name.setdefault(
                    role_name, _stub_principal_dict("role", role_name, None)
                )["attached_policy_arns"].append(policy_arn)

        elif rtype == "aws_iam_user_policy_attachment":
            user_name = _resolve_hcl_string(
                body.get("user"),
                var_defaults=var_defaults,
                locals_map=locals_map,
                ref_map=ref_map,
                context=f"{addr}.user",
                warnings=warnings,
            )
            policy_arn = _resolve_hcl_string(
                body.get("policy_arn"),
                var_defaults=var_defaults,
                locals_map=locals_map,
                ref_map=ref_map,
                context=f"{addr}.policy_arn",
                warnings=warnings,
            )
            if user_name and policy_arn:
                user_by_name.setdefault(
                    user_name, _stub_principal_dict("user", user_name, None)
                )["attached_policy_arns"].append(policy_arn)

        elif rtype == "aws_iam_group_policy_attachment":
            group_name = _resolve_hcl_string(
                body.get("group"),
                var_defaults=var_defaults,
                locals_map=locals_map,
                ref_map=ref_map,
                context=f"{addr}.group",
                warnings=warnings,
            )
            policy_arn = _resolve_hcl_string(
                body.get("policy_arn"),
                var_defaults=var_defaults,
                locals_map=locals_map,
                ref_map=ref_map,
                context=f"{addr}.policy_arn",
                warnings=warnings,
            )
            if group_name and policy_arn:
                group_by_name.setdefault(
                    group_name, _stub_principal_dict("group", group_name, None)
                )["attached_policy_arns"].append(policy_arn)

        elif rtype == "aws_iam_role_policy":
            role_name = _resolve_hcl_string(
                body.get("role"),
                var_defaults=var_defaults,
                locals_map=locals_map,
                ref_map=ref_map,
                context=f"{addr}.role",
                warnings=warnings,
            )
            pname = (
                _resolve_hcl_string(
                    body.get("name"),
                    var_defaults=var_defaults,
                    locals_map=locals_map,
                    ref_map=ref_map,
                    context=f"{addr}.name",
                    warnings=warnings,
                )
                or rlabel
            )
            raw_pol = _resolve_hcl_policy_expr(
                body.get("policy"),
                data_policy_docs=data_policy_docs,
                var_defaults=var_defaults,
                locals_map=locals_map,
                context=f"{addr}.policy",
                warnings=warnings,
            )
            doc = parse_policy_document(raw_pol, name=pname, source=source)
            if doc is None:
                warnings.append(f"unresolved inline policy document in {addr}.policy")
            elif role_name:
                role_by_name.setdefault(
                    role_name, _stub_principal_dict("role", role_name, None)
                )["inline_policies"].append(doc)

        elif rtype == "aws_iam_user_policy":
            user_name = _resolve_hcl_string(
                body.get("user"),
                var_defaults=var_defaults,
                locals_map=locals_map,
                ref_map=ref_map,
                context=f"{addr}.user",
                warnings=warnings,
            )
            pname = (
                _resolve_hcl_string(
                    body.get("name"),
                    var_defaults=var_defaults,
                    locals_map=locals_map,
                    ref_map=ref_map,
                    context=f"{addr}.name",
                    warnings=warnings,
                )
                or rlabel
            )
            raw_pol = _resolve_hcl_policy_expr(
                body.get("policy"),
                data_policy_docs=data_policy_docs,
                var_defaults=var_defaults,
                locals_map=locals_map,
                context=f"{addr}.policy",
                warnings=warnings,
            )
            doc = parse_policy_document(raw_pol, name=pname, source=source)
            if doc is None:
                warnings.append(f"unresolved inline policy document in {addr}.policy")
            elif user_name:
                user_by_name.setdefault(
                    user_name, _stub_principal_dict("user", user_name, None)
                )["inline_policies"].append(doc)

        elif rtype == "aws_iam_group_policy":
            group_name = _resolve_hcl_string(
                body.get("group"),
                var_defaults=var_defaults,
                locals_map=locals_map,
                ref_map=ref_map,
                context=f"{addr}.group",
                warnings=warnings,
            )
            pname = (
                _resolve_hcl_string(
                    body.get("name"),
                    var_defaults=var_defaults,
                    locals_map=locals_map,
                    ref_map=ref_map,
                    context=f"{addr}.name",
                    warnings=warnings,
                )
                or rlabel
            )
            raw_pol = _resolve_hcl_policy_expr(
                body.get("policy"),
                data_policy_docs=data_policy_docs,
                var_defaults=var_defaults,
                locals_map=locals_map,
                context=f"{addr}.policy",
                warnings=warnings,
            )
            doc = parse_policy_document(raw_pol, name=pname, source=source)
            if doc is None:
                warnings.append(f"unresolved inline policy document in {addr}.policy")
            elif group_name:
                group_by_name.setdefault(
                    group_name, _stub_principal_dict("group", group_name, None)
                )["inline_policies"].append(doc)

    principals = _build_principals_from_maps(role_by_name, user_by_name, group_by_name)
    return _finalize_snapshot(
        source=source,
        source_kind="terraform_hcl",
        account_id=None,
        principals=principals,
        policies=policies,
        warnings=warnings,
    )


# ---------------------------------------------------------------------------
# (4) Raw IAM policy JSON
# ---------------------------------------------------------------------------


def _load_raw_policy(data: dict[str, Any], path: Path, source: str) -> IamSnapshot:
    doc = parse_policy_document(data, name=path.stem, source=source)
    if doc is None:
        raise ValueError(f"Invalid IAM policy JSON in {path}")
    return _finalize_snapshot(
        source=source,
        source_kind="raw_policy",
        account_id=None,
        principals=[],
        policies=[doc],
        warnings=[],
    )


# ---------------------------------------------------------------------------
# Format dispatch entrypoint
# ---------------------------------------------------------------------------


def detect_json_kind(data: dict[str, Any]) -> str:
    """Identify the IAM snapshot format of a parsed JSON object."""
    gaad_keys = {"UserDetailList", "RoleDetailList", "GroupDetailList", "Policies"}
    if any(k in data for k in gaad_keys):
        return "aws_gaad"
    tfplan_keys = {"planned_values", "configuration", "resource_changes"}
    if any(k in data for k in tfplan_keys):
        return "tfplan"
    if "Statement" in data or "statement" in data:
        return "raw_policy"
    return "unknown"


def load_snapshot(path: Path | str) -> IamSnapshot:
    """Load an offline IAM snapshot from AWS GAAD JSON, tfplan JSON, Terraform .tf, or policy JSON.

    Supports:
    - AWS ``get-account-authorization-details.json``
    - Terraform ``tfplan.json`` (``planned_values`` / ``configuration`` / ``resource_changes``)
    - Raw Terraform ``.tf`` file or directory of ``.tf`` files via ``python-hcl2``
    - Raw IAM policy JSON document
    """
    target = Path(path)
    if not target.exists():
        raise FileNotFoundError(f"Snapshot path does not exist: {target}")

    source = str(target)

    if target.is_dir():
        tf_files = sorted(target.rglob("*.tf"))
        if not tf_files:
            raise ValueError(f"No .tf files found in directory: {target}")
        return _load_terraform_hcl(tf_files, source)

    if target.suffix.lower() == ".tf":
        return _load_terraform_hcl([target], source)

    raw_text = target.read_text(encoding="utf-8")
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Unsupported or invalid JSON snapshot file {target}: {exc}") from exc

    if not isinstance(parsed, dict):
        raise ValueError(f"Expected a JSON object at top level in {target}")

    kind = detect_json_kind(parsed)
    if kind == "aws_gaad":
        return _load_aws_gaad(parsed, source)
    if kind == "tfplan":
        return _load_tfplan(parsed, source)
    if kind == "raw_policy":
        return _load_raw_policy(parsed, target, source)

    raise ValueError(f"Unrecognized IAM snapshot JSON format in {target}")
