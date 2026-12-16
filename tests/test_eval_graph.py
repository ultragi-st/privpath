"""Tests for privpath policy evaluator, multi-hop escalation graph, and toxic-combo scanner."""

from __future__ import annotations

from privpath.eval_graph import (
    ADMIN_POLICY_ARN,
    action_matches,
    evaluate_principal_actions,
    find_escalation_paths,
    find_toxic_combos,
    is_action_allowed,
    resource_matches,
    scan_snapshot,
)
from privpath.models import (
    Effect,
    IamSnapshot,
    PolicyDoc,
    Principal,
    PrincipalKind,
    Statement,
    TrustPolicy,
)

ACCT = "111122223333"
EXT_ACCT = "999988887777"


def _policy(name: str, statements: tuple[Statement, ...], arn: str | None = None) -> PolicyDoc:
    return PolicyDoc(
        name=name,
        arn=arn or f"arn:aws:iam::{ACCT}:policy/{name}",
        statements=statements,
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


def test_action_and_resource_glob_matching() -> None:
    assert action_matches("s3:Get*", "s3:GetObject")
    assert action_matches("S3:get?", "s3:GetA")
    assert not action_matches("s3:Get?", "s3:GetObject")
    assert action_matches("*", "iam:PassRole")
    # Brackets are literal in AWS IAM globs, not regex character classes.
    assert not action_matches("s3:Get[A-Z]", "s3:GetA")
    assert action_matches("s3:Get[A-Z]", "s3:Get[A-Z]")

    assert resource_matches("arn:aws:iam::111122223333:role/*", f"arn:aws:iam::{ACCT}:role/Admin")
    assert not resource_matches("arn:aws:s3:::prod-*", "arn:aws:s3:::dev-bucket")


def test_explicit_deny_boundary_and_scp_intersection() -> None:
    dev_policy = _policy(
        "DevPolicy",
        (
            Statement(
                effect=Effect.ALLOW,
                actions=("s3:*", "ec2:*", "iam:PassRole"),
                resources=("*",),
            ),
            Statement(effect=Effect.DENY, actions=("s3:DeleteBucket",), resources=("*",)),
        ),
    )
    boundary = _policy(
        "DevBoundary",
        (Statement(effect=Effect.ALLOW, actions=("s3:*", "ec2:Describe*"), resources=("*",)),),
    )
    scp = _policy(
        "OrgSCP",
        (
            Statement(effect=Effect.ALLOW, actions=("*",), resources=("*",)),
            Statement(effect=Effect.DENY, actions=("s3:PutBucketPolicy",), resources=("*",)),
        ),
    )
    group = Principal(
        arn=f"arn:aws:iam::{ACCT}:group/devs",
        name="devs",
        kind=PrincipalKind.GROUP,
        account_id=ACCT,
        attached_policy_arns=(dev_policy.arn or "",),
    )
    alice = _user(
        "alice",
        group_arns=(group.arn,),
        permissions_boundary_arn=boundary.arn,
    )
    snapshot = IamSnapshot(
        source="test-eval",
        account_id=ACCT,
        principals=(alice, group),
        policies=(dev_policy, boundary),
        scps=(scp,),
    )

    assert is_action_allowed(alice, snapshot, "s3:GetObject")
    assert is_action_allowed(alice, snapshot, "ec2:DescribeInstances")
    # Denied by explicit Deny in identity policy
    assert not is_action_allowed(alice, snapshot, "s3:DeleteBucket")
    # Denied by SCP explicit Deny
    assert not is_action_allowed(alice, snapshot, "s3:PutBucketPolicy")
    # Blocked by permissions boundary intersection
    assert not is_action_allowed(alice, snapshot, "iam:PassRole")
    assert not is_action_allowed(alice, snapshot, "ec2:RunInstances")

    effective = evaluate_principal_actions(
        alice,
        snapshot,
        candidate_actions=(
            "s3:GetObject",
            "s3:DeleteBucket",
            "s3:PutBucketPolicy",
            "iam:PassRole",
            "ec2:DescribeInstances",
        ),
    )
    assert effective == ("ec2:DescribeInstances", "s3:GetObject")


def test_not_action_and_not_resource_evaluation() -> None:
    lockdown = _policy(
        "Lockdown",
        (
            Statement(effect=Effect.ALLOW, not_actions=("iam:*",), resources=("*",)),
            Statement(
                effect=Effect.DENY,
                actions=("s3:GetObject",),
                not_resources=("arn:aws:s3:::public-bucket/*",),
            ),
        ),
    )
    bob = _user("bob", inline_policies=(lockdown,))
    snapshot = IamSnapshot(source="not-test", account_id=ACCT, principals=(bob,))

    assert not is_action_allowed(bob, snapshot, "iam:CreateUser")
    assert is_action_allowed(bob, snapshot, "ec2:DescribeInstances")
    assert is_action_allowed(bob, snapshot, "s3:GetObject", "arn:aws:s3:::public-bucket/readme.txt")
    assert not is_action_allowed(
        bob, snapshot, "s3:GetObject", "arn:aws:s3:::private-bucket/secrets.json"
    )
    # Wildcard "*" must not be falsely matched by Allow NotAction: ["iam:*"].
    assert not is_action_allowed(bob, snapshot, "*")
    effective = evaluate_principal_actions(bob, snapshot)
    assert "iam:PassRole" not in effective
    assert "ec2:RunInstances" in effective


def test_multihop_assume_role_chain_and_cycle_handling() -> None:
    admin_role = _role(
        "AdminRole",
        attached_policy_arns=(ADMIN_POLICY_ARN,),
        trust_policy=TrustPolicy(trusted_principals=(f"arn:aws:iam::{ACCT}:role/OpsRole",)),
        is_admin=True,
    )
    ops_role = _role(
        "OpsRole",
        inline_policies=(
            _policy(
                "AssumeAdmin",
                (
                    Statement(
                        effect=Effect.ALLOW,
                        actions=("sts:AssumeRole",),
                        resources=(admin_role.arn, f"arn:aws:iam::{ACCT}:role/LoopRole"),
                    ),
                ),
            ),
        ),
        trust_policy=TrustPolicy(
            trusted_principals=(
                f"arn:aws:iam::{ACCT}:user/dev",
                f"arn:aws:iam::{ACCT}:role/LoopRole",
            )
        ),
    )
    loop_role = _role(
        "LoopRole",
        inline_policies=(
            _policy(
                "AssumeOps",
                (
                    Statement(
                        effect=Effect.ALLOW,
                        actions=("sts:AssumeRole",),
                        resources=(ops_role.arn,),
                    ),
                ),
            ),
        ),
        trust_policy=TrustPolicy(trusted_principals=(ops_role.arn,)),
    )
    dev_user = _user(
        "dev",
        inline_policies=(
            _policy(
                "AssumeOps",
                (
                    Statement(
                        effect=Effect.ALLOW,
                        actions=("sts:AssumeRole",),
                        resources=(ops_role.arn,),
                    ),
                ),
            ),
        ),
    )
    snapshot = IamSnapshot(
        source="multihop",
        account_id=ACCT,
        principals=(dev_user, ops_role, loop_role, admin_role),
    )

    paths = find_escalation_paths(snapshot)
    dev_paths = [p for p in paths if p.start_principal_arn == dev_user.arn]
    assert len(dev_paths) == 1
    assert dev_paths[0].target_arn == admin_role.arn
    assert len(dev_paths[0].hops) == 2
    assert [h.technique for h in dev_paths[0].hops] == ["sts_assume_role", "sts_assume_role"]
    # Deterministic path IDs across repeated calls.
    assert find_escalation_paths(snapshot) == paths


def test_passrole_compute_escalation_techniques() -> None:
    ec2_admin = _role(
        "Ec2AdminRole",
        trust_policy=TrustPolicy(trusted_principals=("ec2.amazonaws.com",)),
        is_admin=True,
    )
    lambda_admin = _role(
        "LambdaAdminRole",
        trust_policy=TrustPolicy(trusted_principals=("lambda.amazonaws.com",)),
        is_admin=True,
    )
    glue_admin = _role(
        "GlueAdminRole",
        trust_policy=TrustPolicy(trusted_principals=("glue.amazonaws.com",)),
        is_admin=True,
    )
    cfn_admin = _role(
        "CfnAdminRole",
        trust_policy=TrustPolicy(trusted_principals=("cloudformation.amazonaws.com",)),
        is_admin=True,
    )

    u_ec2 = _user(
        "u-ec2",
        inline_policies=(
            _policy(
                "p",
                (
                    Statement(
                        effect=Effect.ALLOW,
                        actions=("iam:PassRole", "ec2:RunInstances"),
                        resources=("*",),
                    ),
                ),
            ),
        ),
    )
    u_lambda = _user(
        "u-lambda",
        inline_policies=(
            _policy(
                "p",
                (
                    Statement(
                        effect=Effect.ALLOW,
                        actions=("iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"),
                        resources=("*",),
                    ),
                ),
            ),
        ),
    )
    u_lambda_no_invoke = _user(
        "u-lambda-partial",
        inline_policies=(
            _policy(
                "p",
                (
                    Statement(
                        effect=Effect.ALLOW,
                        actions=("iam:PassRole", "lambda:CreateFunction"),
                        resources=("*",),
                    ),
                ),
            ),
        ),
    )
    u_glue = _user(
        "u-glue",
        inline_policies=(
            _policy(
                "p",
                (
                    Statement(
                        effect=Effect.ALLOW,
                        actions=("iam:PassRole", "glue:CreateDevEndpoint"),
                        resources=("*",),
                    ),
                ),
            ),
        ),
    )
    u_cfn = _user(
        "u-cfn",
        inline_policies=(
            _policy(
                "p",
                (
                    Statement(
                        effect=Effect.ALLOW,
                        actions=("iam:PassRole", "cloudformation:CreateStack"),
                        resources=("*",),
                    ),
                ),
            ),
        ),
    )

    snapshot = IamSnapshot(
        source="passrole",
        account_id=ACCT,
        principals=(
            ec2_admin,
            lambda_admin,
            glue_admin,
            cfn_admin,
            u_ec2,
            u_lambda,
            u_lambda_no_invoke,
            u_glue,
            u_cfn,
        ),
    )
    paths = find_escalation_paths(snapshot)
    by_start = {p.start_principal_arn: p for p in paths}

    assert by_start[u_ec2.arn].hops[0].technique == "passrole_ec2"
    assert by_start[u_ec2.arn].target_arn == ec2_admin.arn
    assert by_start[u_lambda.arn].hops[0].technique == "passrole_lambda"
    assert by_start[u_lambda.arn].target_arn == lambda_admin.arn
    assert u_lambda_no_invoke.arn not in by_start
    assert by_start[u_glue.arn].hops[0].technique == "passrole_glue"
    assert by_start[u_cfn.arn].hops[0].technique == "passrole_cloudformation"


def test_direct_iam_escalation_and_scp_mitigation() -> None:
    admin_role = _role("TargetAdmin", is_admin=True)
    u_ver = _user(
        "u-ver",
        inline_policies=(
            _policy(
                "p",
                (
                    Statement(
                        effect=Effect.ALLOW,
                        actions=("iam:CreatePolicyVersion",),
                        resources=("*",),
                    ),
                ),
            ),
        ),
    )
    u_attach = _user(
        "u-attach",
        inline_policies=(
            _policy(
                "p",
                (
                    Statement(
                        effect=Effect.ALLOW,
                        actions=("iam:AttachUserPolicy",),
                        resources=("*",),
                    ),
                ),
            ),
        ),
    )
    r_attach = _role(
        "r-attach",
        inline_policies=(
            _policy(
                "p",
                (
                    Statement(
                        effect=Effect.ALLOW,
                        actions=("iam:AttachRolePolicy",),
                        resources=("*",),
                    ),
                ),
            ),
        ),
    )
    u_put = _user(
        "u-put",
        inline_policies=(
            _policy(
                "p",
                (Statement(effect=Effect.ALLOW, actions=("iam:PutUserPolicy",), resources=("*",)),),
            ),
        ),
    )
    u_trust = _user(
        "u-trust",
        inline_policies=(
            _policy(
                "p",
                (
                    Statement(
                        effect=Effect.ALLOW,
                        actions=("iam:UpdateAssumeRolePolicy",),
                        resources=(admin_role.arn,),
                    ),
                ),
            ),
        ),
    )

    snapshot = IamSnapshot(
        source="direct-iam",
        account_id=ACCT,
        principals=(admin_role, u_ver, u_attach, r_attach, u_put, u_trust),
    )
    paths = find_escalation_paths(snapshot)
    techniques = {p.start_principal_arn: p.hops[0].technique for p in paths}

    assert techniques[u_ver.arn] == "iam_create_policy_version"
    assert techniques[u_attach.arn] == "iam_attach_user_policy"
    assert techniques[r_attach.arn] == "iam_attach_role_policy"
    assert techniques[u_put.arn] == "iam_put_user_policy"
    assert techniques[u_trust.arn] == "iam_update_assume_role_policy"

    # Now attach an SCP denying all iam:* mutations -> all 5 escalation paths disappear.
    scp_block = _policy(
        "DenyIamWrites",
        (
            Statement(effect=Effect.ALLOW, actions=("*",), resources=("*",)),
            Statement(effect=Effect.DENY, actions=("iam:*",), resources=("*",)),
        ),
    )
    mitigated = snapshot.model_copy(update={"scps": (scp_block,)})
    assert find_escalation_paths(mitigated) == ()


def test_cross_account_unguarded_trust_vs_guarded() -> None:
    ext_arn = f"arn:aws:iam::{EXT_ACCT}:root"
    unguarded_admin = _role(
        "VendorAdminRole",
        trust_policy=TrustPolicy(
            trusted_principals=(ext_arn,),
            allows_cross_account=True,
            requires_external_id=False,
            requires_mfa=False,
        ),
        is_admin=True,
    )
    unguarded_reader = _role(
        "VendorReaderRole",
        trust_policy=TrustPolicy(
            trusted_principals=(ext_arn,),
            allows_cross_account=True,
            requires_external_id=False,
            requires_mfa=False,
        ),
    )
    guarded_role = _role(
        "VendorGuardedRole",
        trust_policy=TrustPolicy(
            trusted_principals=(ext_arn,),
            allows_cross_account=True,
            requires_external_id=True,
            requires_mfa=False,
        ),
        is_admin=True,
    )

    snap_admin = IamSnapshot(
        source="xacct-admin",
        account_id=ACCT,
        principals=(unguarded_admin, guarded_role),
    )
    paths_admin = find_escalation_paths(snap_admin)
    assert len(paths_admin) == 1
    assert paths_admin[0].start_principal_arn == ext_arn
    assert paths_admin[0].target_arn == unguarded_admin.arn
    assert paths_admin[0].severity == "critical"

    snap_reader = IamSnapshot(
        source="xacct-reader",
        account_id=ACCT,
        principals=(unguarded_reader, guarded_role),
    )
    paths_reader = find_escalation_paths(snap_reader)
    assert len(paths_reader) == 1
    assert paths_reader[0].target_arn == unguarded_reader.arn
    assert paths_reader[0].severity == "high"


def test_toxic_combos_and_scan_snapshot() -> None:
    wildcard_user = _user(
        "root-like",
        inline_policies=(
            _policy("All", (Statement(effect=Effect.ALLOW, actions=("*",), resources=("*",)),)),
        ),
    )
    risky_user = _user(
        "risky",
        inline_policies=(
            _policy(
                "RiskyPolicy",
                (
                    Statement(
                        effect=Effect.ALLOW,
                        actions=(
                            "iam:PutUserPolicy",
                            "iam:PassRole",
                            "ec2:RunInstances",
                            "secretsmanager:GetSecretValue",
                            "kms:Decrypt",
                            "cloudtrail:StopLogging",
                            "s3:GetObject",
                            "s3:PutBucketPolicy",
                        ),
                        resources=("*",),
                    ),
                ),
            ),
        ),
    )
    unguarded_role = _role(
        "OpenRole",
        trust_policy=TrustPolicy(
            trusted_principals=(f"arn:aws:iam::{EXT_ACCT}:root",),
            allows_cross_account=True,
        ),
    )
    snapshot = IamSnapshot(
        source="scan-fixture.json",
        account_id=ACCT,
        sha256="abc123",
        principals=(wildcard_user, risky_user, unguarded_role),
        warnings=("unresolved ref",),
    )

    combos = find_toxic_combos(snapshot)
    rule_ids_by_principal: dict[str, set[str]] = {}
    for finding in combos:
        rule_ids_by_principal.setdefault(finding.principal_arn, set()).add(finding.rule_id)

    assert "TOXIC-001" in rule_ids_by_principal[wildcard_user.arn]
    assert {
        "TOXIC-002",
        "TOXIC-003",
        "TOXIC-004",
        "TOXIC-005",
        "TOXIC-007",
    }.issubset(rule_ids_by_principal[risky_user.arn])
    assert "TOXIC-006" in rule_ids_by_principal[unguarded_role.arn]

    report = scan_snapshot(snapshot)
    assert report.snapshot_source == "scan-fixture.json"
    assert report.snapshot_sha256 == "abc123"
    assert report.principal_count == 3
    assert report.warnings == ("unresolved ref",)
    assert len(report.escalation_paths) >= 2
    assert len(report.toxic_combos) == len(combos)
    assert "SOC2-CC6.1" in report.controls
    assert "ISO27001-A.8.2" in report.controls
    assert any(p.target_arn == ADMIN_POLICY_ARN for p in report.escalation_paths)
