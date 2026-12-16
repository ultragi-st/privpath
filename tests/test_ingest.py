"""Comprehensive unit tests for privpath offline IAM snapshot ingestion."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import quote

import pytest

from privpath.ingest import (
    compute_snapshot_sha256,
    detect_json_kind,
    extract_account_id,
    load_snapshot,
    parse_policy_document,
    parse_trust_policy,
)
from privpath.models import Effect, PrincipalKind


def _write_json(path: Path, payload: object) -> Path:
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def test_aws_gaad_full_ingestion_and_url_decoding(tmp_path: Path) -> None:
    trust_doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
                "Action": "sts:AssumeRole",
                "Condition": {
                    "StringEquals": {"sts:ExternalId": "ext-1234"},
                    "Bool": {"aws:MultiFactorAuthPresent": "true"},
                },
            }
        ],
    }
    inline_doc = {
        "Version": "2012-10-17",
        "Statement": {
            "Sid": "PassAndCreate",
            "Effect": "Allow",
            "Action": ["iam:PassRole", "lambda:CreateFunction"],
            "Resource": "*",
        },
    }
    managed_v1 = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}],
    }
    managed_v2 = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
    }

    gaad = {
        "Policies": [
            {
                "PolicyName": "CustomFullAdmin",
                "Arn": "arn:aws:iam::111122223333:policy/CustomFullAdmin",
                "DefaultVersionId": "v2",
                "PolicyVersionList": [
                    {
                        "VersionId": "v1",
                        "IsDefaultVersion": False,
                        "Document": managed_v1,
                    },
                    {
                        "VersionId": "v2",
                        "IsDefaultVersion": True,
                        "Document": quote(json.dumps(managed_v2)),
                    },
                ],
            }
        ],
        "GroupDetailList": [
            {
                "GroupName": "developers",
                "Arn": "arn:aws:iam::111122223333:group/developers",
                "GroupPolicyList": [],
                "AttachedManagedPolicies": [
                    {
                        "PolicyName": "ReadOnlyAccess",
                        "PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess",
                    }
                ],
            }
        ],
        "UserDetailList": [
            {
                "UserName": "alice",
                "Arn": "arn:aws:iam::111122223333:user/alice",
                "GroupList": ["developers"],
                "UserPolicyList": [
                    {
                        "PolicyName": "alice-inline",
                        "PolicyDocument": quote(json.dumps(inline_doc)),
                    }
                ],
                "AttachedManagedPolicies": [
                    {
                        "PolicyName": "CustomFullAdmin",
                        "PolicyArn": "arn:aws:iam::111122223333:policy/CustomFullAdmin",
                    }
                ],
                "PermissionsBoundary": {
                    "PermissionsBoundaryArn": "arn:aws:iam::111122223333:policy/DevBoundary"
                },
                "Tags": [{"Key": "team", "Value": "platform"}],
            }
        ],
        "RoleDetailList": [
            {
                "RoleName": "cross-acct-role",
                "Arn": "arn:aws:iam::111122223333:role/cross-acct-role",
                "AssumeRolePolicyDocument": quote(json.dumps(trust_doc)),
                "RolePolicyList": [],
                "AttachedManagedPolicies": [
                    {
                        "PolicyName": "AdministratorAccess",
                        "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
                    }
                ],
                "Tags": [{"Key": "env", "Value": "prod"}],
            }
        ],
    }

    path = _write_json(tmp_path / "gaad.json", gaad)
    snap = load_snapshot(path)

    assert snap.source_kind == "aws_gaad"
    assert snap.account_id == "111122223333"
    assert len(snap.sha256) == 64
    assert snap.warnings == ()
    assert len(snap.policies) == 1
    assert snap.policies[0].name == "CustomFullAdmin"
    assert snap.policies[0].statements[0].actions == ("*",)

    by_name = {p.name: p for p in snap.principals}
    assert set(by_name) == {"alice", "cross-acct-role", "developers"}

    alice = by_name["alice"]
    assert alice.kind == PrincipalKind.USER
    assert alice.group_arns == ("arn:aws:iam::111122223333:group/developers",)
    assert alice.permissions_boundary_arn == "arn:aws:iam::111122223333:policy/DevBoundary"
    assert alice.tags == {"team": "platform"}
    assert alice.is_admin is True
    assert len(alice.inline_policies) == 1
    assert alice.inline_policies[0].statements[0].actions == (
        "iam:PassRole",
        "lambda:CreateFunction",
    )

    role = by_name["cross-acct-role"]
    assert role.kind == PrincipalKind.ROLE
    assert role.is_admin is True
    assert role.trust_policy is not None
    assert role.trust_policy.allows_cross_account is True
    assert role.trust_policy.requires_external_id is True
    assert role.trust_policy.requires_mfa is True
    assert role.trust_policy.trusted_principals == ("arn:aws:iam::999988887777:root",)


def test_tfplan_planned_values_and_configuration_reference_resolution(tmp_path: Path) -> None:
    trust_json = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "ec2.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                }
            ],
        }
    )
    managed_json = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["iam:AttachRolePolicy"],
                    "Resource": "*",
                }
            ],
        }
    )
    user_inline_json = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "sts:AssumeRole",
                    "Resource": "arn:aws:iam::111122223333:role/ci-deployer",
                }
            ],
        }
    )
    role_inline_json = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "s3:PutObject",
                    "Resource": "arn:aws:s3:::prod-artifacts/*",
                }
            ],
        }
    )

    tfplan = {
        "format_version": "1.2",
        "terraform_version": "1.9.0",
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": "aws_iam_role.ci",
                        "type": "aws_iam_role",
                        "name": "ci",
                        "values": {
                            "name": "ci-deployer",
                            "arn": "arn:aws:iam::111122223333:role/ci-deployer",
                            "assume_role_policy": trust_json,
                            "tags": {"env": "prod"},
                        },
                    },
                    {
                        "address": "aws_iam_user.bot",
                        "type": "aws_iam_user",
                        "name": "bot",
                        "values": {
                            "name": "build-bot",
                            "arn": None,
                        },
                    },
                    {
                        "address": "aws_iam_policy.esc",
                        "type": "aws_iam_policy",
                        "name": "esc",
                        "values": {
                            "name": "attach-policy-perm",
                            "arn": None,
                            "policy": managed_json,
                        },
                    },
                    {
                        "address": "aws_iam_role_policy_attachment.ci_esc",
                        "type": "aws_iam_role_policy_attachment",
                        "name": "ci_esc",
                        "values": {
                            "role": "ci-deployer",
                            "policy_arn": None,
                        },
                    },
                    {
                        "address": "aws_iam_role_policy.ci_inline",
                        "type": "aws_iam_role_policy",
                        "name": "ci_inline",
                        "values": {
                            "name": "artifact-write",
                            "role": "ci-deployer",
                            "policy": role_inline_json,
                        },
                    },
                ],
                "child_modules": [
                    {
                        "address": "module.bots",
                        "resources": [
                            {
                                "address": "module.bots.aws_iam_user_policy.bot_assume",
                                "type": "aws_iam_user_policy",
                                "name": "bot_assume",
                                "values": {
                                    "name": "assume-ci",
                                    "user": "build-bot",
                                    "policy": user_inline_json,
                                },
                            }
                        ],
                    }
                ],
            }
        },
        "configuration": {
            "root_module": {
                "resources": [
                    {
                        "address": "aws_iam_role_policy_attachment.ci_esc",
                        "type": "aws_iam_role_policy_attachment",
                        "name": "ci_esc",
                        "expressions": {
                            "role": {"references": ["aws_iam_role.ci.name", "aws_iam_role.ci"]},
                            "policy_arn": {
                                "references": ["aws_iam_policy.esc.arn", "aws_iam_policy.esc"]
                            },
                        },
                    }
                ]
            }
        },
    }

    path = _write_json(tmp_path / "tfplan.json", tfplan)
    snap = load_snapshot(path)

    assert snap.source_kind == "tfplan"
    assert snap.account_id == "111122223333"
    assert snap.warnings == ()
    assert len(snap.policies) == 1
    expected_pol_arn = "arn:aws:iam::111122223333:policy/attach-policy-perm"
    assert snap.policies[0].arn == expected_pol_arn

    by_name = {p.name: p for p in snap.principals}
    assert set(by_name) == {"build-bot", "ci-deployer"}

    ci = by_name["ci-deployer"]
    assert ci.kind == PrincipalKind.ROLE
    assert ci.attached_policy_arns == (expected_pol_arn,)
    assert len(ci.inline_policies) == 1
    assert ci.inline_policies[0].name == "artifact-write"
    assert ci.trust_policy is not None
    assert ci.trust_policy.trusted_principals == ("ec2.amazonaws.com",)
    assert ci.trust_policy.allows_cross_account is False

    bot = by_name["build-bot"]
    assert bot.kind == PrincipalKind.USER
    assert bot.arn == "arn:aws:iam::111122223333:user/build-bot"
    assert len(bot.inline_policies) == 1
    assert bot.inline_policies[0].name == "assume-ci"


def test_tfplan_configuration_only_and_unresolved_warning(tmp_path: Path) -> None:
    tfplan = {
        "format_version": "1.2",
        "configuration": {
            "root_module": {
                "resources": [
                    {
                        "address": "aws_iam_role.app",
                        "type": "aws_iam_role",
                        "name": "app",
                        "expressions": {
                            "name": {"constant_value": "app-role"},
                            "assume_role_policy": {
                                "references": ["data.aws_iam_policy_document.trust.json"]
                            },
                        },
                    },
                    {
                        "address": "aws_iam_role_policy_attachment.missing",
                        "type": "aws_iam_role_policy_attachment",
                        "name": "missing",
                        "expressions": {
                            "role": {"references": ["aws_iam_role.app.name"]},
                            "policy_arn": {"references": ["var.external_policy_arn"]},
                        },
                    },
                ]
            }
        },
    }

    path = _write_json(tmp_path / "config_only_plan.json", tfplan)
    snap = load_snapshot(path)

    assert snap.source_kind == "tfplan"
    assert len(snap.principals) == 1
    assert snap.principals[0].name == "app-role"
    assert any("assume_role_policy" in w for w in snap.warnings)
    assert any("var.external_policy_arn" in w for w in snap.warnings)


def test_terraform_hcl_parsing_and_unresolved_ref_warnings(tmp_path: Path) -> None:
    tf_content = """
variable "env" {
  default = "prod"
}

data "aws_iam_policy_document" "trust" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::999988887777:root"]
    }
  }
}

resource "aws_iam_role" "ci" {
  name               = "ci-${var.env}"
  assume_role_policy = data.aws_iam_policy_document.trust.json
}

resource "aws_iam_policy" "deploy" {
  name = "deploy-policy"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["iam:PassRole", "ec2:RunInstances"]
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "ci_deploy" {
  role       = aws_iam_role.ci.name
  policy_arn = aws_iam_policy.deploy.arn
}

resource "aws_iam_user" "dev" {
  name = var.unresolved_user_name
}

resource "aws_iam_user_policy" "dev_inline" {
  name = "dev-inline"
  user = aws_iam_user.dev.name
  policy = <<EOF
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:ListBucket","Resource":"*"}]}
EOF
}

resource "aws_iam_role_policy_attachment" "dangling" {
  role       = aws_iam_role.ci.name
  policy_arn = var.missing_policy_arn
}
"""
    tf_file = tmp_path / "main.tf"
    tf_file.write_text(tf_content, encoding="utf-8")

    snap = load_snapshot(tf_file)
    assert snap.source_kind == "terraform_hcl"
    assert len(snap.sha256) == 64

    assert any("var.unresolved_user_name" in w for w in snap.warnings)
    assert any("var.missing_policy_arn" in w for w in snap.warnings)

    by_name = {p.name: p for p in snap.principals}
    assert "ci-prod" in by_name
    ci = by_name["ci-prod"]
    assert ci.kind == PrincipalKind.ROLE
    assert ci.trust_policy is not None
    assert ci.trust_policy.trusted_principals == ("arn:aws:iam::999988887777:root",)
    assert "arn:aws:iam::000000000000:policy/deploy-policy" in ci.attached_policy_arns

    assert len(snap.policies) == 1
    assert snap.policies[0].statements[0].actions == ("iam:PassRole", "ec2:RunInstances")

    # Directory loading produces the same content hash.
    dir_snap = load_snapshot(tmp_path)
    assert dir_snap.sha256 == snap.sha256


def test_raw_iam_policy_json(tmp_path: Path) -> None:
    raw = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DenyRoot",
                "Effect": "Deny",
                "NotAction": "iam:Get*",
                "NotResource": "arn:aws:s3:::public/*",
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            }
        ],
    }
    path = _write_json(tmp_path / "strict-deny.json", raw)
    snap = load_snapshot(path)

    assert snap.source_kind == "raw_policy"
    assert snap.principals == ()
    assert len(snap.policies) == 1
    doc = snap.policies[0]
    assert doc.name == "strict-deny"
    assert len(doc.statements) == 1
    stmt = doc.statements[0]
    assert stmt.sid == "DenyRoot"
    assert stmt.effect == Effect.DENY
    assert stmt.not_actions == ("iam:Get*",)
    assert stmt.not_resources == ("arn:aws:s3:::public/*",)
    assert stmt.conditions == {"Bool": {"aws:SecureTransport": "false"}}


def test_deterministic_sha256_independent_of_order_and_path(tmp_path: Path) -> None:
    user_a = {
        "UserName": "alpha",
        "Arn": "arn:aws:iam::111122223333:user/alpha",
        "UserPolicyList": [],
        "AttachedManagedPolicies": [
            {"PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"},
            {"PolicyArn": "arn:aws:iam::aws:policy/IAMReadOnlyAccess"},
        ],
    }
    user_b = {
        "UserName": "beta",
        "Arn": "arn:aws:iam::111122223333:user/beta",
        "UserPolicyList": [],
        "AttachedManagedPolicies": [],
    }
    p1 = _write_json(tmp_path / "one.json", {"UserDetailList": [user_a, user_b]})
    p2 = _write_json(
        tmp_path / "two.json",
        {
            "UserDetailList": [
                user_b,
                {
                    **user_a,
                    "AttachedManagedPolicies": list(reversed(user_a["AttachedManagedPolicies"])),
                },
            ]
        },
    )

    s1 = load_snapshot(p1)
    s2 = load_snapshot(p2)
    assert s1.sha256 == s2.sha256
    assert s1.sha256 == compute_snapshot_sha256(s1)

    # Mutating permissions changes sha256.
    user_b_mod = {
        **user_b,
        "AttachedManagedPolicies": [{"PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}],
    }
    p3 = _write_json(tmp_path / "three.json", {"UserDetailList": [user_a, user_b_mod]})
    s3 = load_snapshot(p3)
    assert s3.sha256 != s1.sha256


def test_helpers_and_error_cases(tmp_path: Path) -> None:
    assert extract_account_id("arn:aws:iam::123456789012:role/test") == "123456789012"
    assert extract_account_id("arn:aws:iam::aws:policy/ReadOnlyAccess") is None
    assert extract_account_id(None) is None

    assert detect_json_kind({"UserDetailList": []}) == "aws_gaad"
    assert detect_json_kind({"planned_values": {}}) == "tfplan"
    assert detect_json_kind({"Statement": []}) == "raw_policy"
    assert detect_json_kind({"hello": "world"}) == "unknown"

    assert parse_policy_document("not-json", name="bad") is None
    wildcard_trust = parse_trust_policy(
        {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}]}
    )
    assert wildcard_trust is not None
    assert wildcard_trust.allows_cross_account is True

    with pytest.raises(FileNotFoundError):
        load_snapshot(tmp_path / "does-not-exist.json")

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid JSON"):
        load_snapshot(bad_json)

    unknown_json = _write_json(tmp_path / "unknown.json", {"foo": "bar"})
    with pytest.raises(ValueError, match="Unrecognized"):
        load_snapshot(unknown_json)

    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    with pytest.raises(ValueError, match="No .tf files"):
        load_snapshot(empty_dir)
