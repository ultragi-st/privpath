# privpath

**Offline multi-hop AWS IAM privilege-escalation graph, toxic-combination scanner, and deterministic User Access Review (UAR) diff engine.**

`privpath` evaluates AWS IAM policies completely offline—no AWS credentials, no live API calls, and no external SaaS dependencies. It ingests AWS `get-account-authorization-details` (GAAD) JSON, Terraform `tfplan.json`, raw HCL `.tf` files/directories, or standalone IAM policy documents, models explicit `Deny`, `NotAction`/`NotResource`, permissions boundaries, and multi-SCP intersections, discovers multi-hop privilege escalation paths via BFS, and emits tamper-evident SHA-256 UAR audit evidence in Markdown, JSON, CSV, and SARIF 2.1.0.

## Architecture

```mermaid
flowchart LR
    subgraph Inputs["Offline Inputs"]
        GAAD["AWS GAAD JSON"]
        TFPLAN["Terraform tfplan.json"]
        HCL["Terraform .tf (HCL2)"]
        SCP["Org SCP JSON (optional)"]
    end

    subgraph Engine["privpath Engine"]
        INGEST["ingest.py\nCanonical Normalization +\nContent-Addressed SHA-256"]
        EVAL["eval_graph.py\nDeny / Boundary / SCP Eval\nMulti-Hop BFS Escalation Graph\n7 Toxic-Combo Rules"]
        UAR["uar_diff.py\nDeterministic Base vs Head Diff\nPrivilege-Creep Detection\nEvidence SHA-256"]
    end

    subgraph Outputs["Audit & CI Outputs"]
        MD["Markdown Report\n(PR / Step Summary)"]
        SARIF["SARIF 2.1.0\n(GitHub Code Scanning)"]
        CSV["UAR CSV Pack\n(SOC 2 / ISO 27001)"]
        JSON["Canonical JSON\n(Machine Gate)"]
    end

    GAAD --> INGEST
    TFPLAN --> INGEST
    HCL --> INGEST
    SCP --> EVAL

    INGEST --> EVAL
    INGEST --> UAR
    EVAL --> UAR

    EVAL --> MD
    EVAL --> SARIF
    EVAL --> JSON
    UAR --> MD
    UAR --> SARIF
    UAR --> CSV
    UAR --> JSON
```

## Quickstart

Requires Python `>= 3.12` and [`uv`](https://docs.astral.sh/uv/).

```bash
# Install dependencies
uv sync

# 1. Scan a Terraform plan for multi-hop privilege escalation & toxic combos
uv run privpath scan examples/tfplan.json

# 2. Verify an Organization SCP guardrail blocks PassRole escalation
uv run privpath scan examples/tfplan.json --scp examples/scp_guardrail.json

# 3. Compute a deterministic User Access Review (UAR) diff between two AWS GAAD snapshots
uv run privpath uar examples/gaad_base.json examples/gaad_head.json \
  --md-out uar-report.md \
  --csv-out uar-evidence.csv \
  --sarif-out uar-results.sarif

# 4. Inspect normalized snapshot metadata and content-addressed SHA-256
uv run privpath inspect examples/gaad_head.json
```

## CLI Reference

| Command | Purpose | Key Flags |
| --- | --- | --- |
| `privpath scan <target>` | Single-snapshot escalation & toxic-combo scan | `--scp PATH`, `--max-hops N`, `--format {markdown,json,sarif}`, `--out`, `--md-out`, `--json-out`, `--sarif-out`, `--fail-on {none,any,low,medium,high,critical}`, `--fail-on-findings` |
| `privpath uar <base> <head>` | Deterministic UAR diff between two snapshots | `--scp PATH`, `--include-unchanged`, `--format {markdown,json,sarif,csv}`, `--out`, `--md-out`, `--json-out`, `--sarif-out`, `--csv-out`, `--fail-on-regression` |
| `privpath inspect <target>` | Dump normalized snapshot summary or JSON + SHA-256 | `--scp PATH`, `--format {summary,json}`, `--out` |

### Exit Codes

- `0` — Success (no policy gate triggered)
- `1` — Input, parsing, or runtime error
- `2` — Policy gate violation (`--fail-on` severity threshold met in `scan`, or `--fail-on-regression` triggered in `uar`)

## Escalation Techniques & Toxic Combinations

- **Multi-Hop Escalation Graph (BFS):**
  - `sts:AssumeRole` role chaining (cycle-safe, trust-policy & cross-account aware)
  - `iam:PassRole` + compute/serverless execution (`ec2:RunInstances`, `lambda:CreateFunction` + `lambda:InvokeFunction`, `glue:CreateDevEndpoint`, `cloudformation:CreateStack`)
  - Self-escalation via `iam:CreatePolicyVersion`, `iam:AttachUserPolicy` / `iam:AttachRolePolicy`, `iam:PutUserPolicy` / `iam:PutRolePolicy`, `iam:UpdateAssumeRolePolicy`
  - Unguarded cross-account role trusts missing `sts:ExternalId` or `aws:MultiFactorAuthPresent`
- **Toxic Combination Rules (`TOXIC-001` – `TOXIC-007`):**
  - Shadow-admin IAM write actions, `PassRole` + compute execution, secrets + `kms:Decrypt`, CloudTrail/log tampering, unguarded cross-account trust, and S3 read + bucket policy/ACL modification.
- **Guardrail Fidelity:**
  - Explicit `Deny` always overrides `Allow`.
  - Full `*`/`?` action & resource globbing, `NotAction`/`NotResource`, IAM group inheritance, permissions boundary intersection, and multi-SCP intersection.

## Compliance Control Mapping

Every finding and UAR principal delta maps directly to auditable **SOC 2** and **ISO/IEC 27001:2022** controls, with a deterministic `evidence_sha256` digest over the canonical report payload.

| Framework | Control ID | Scope Covered by `privpath` |
| --- | --- | --- |
| **SOC 2** | `CC6.1` | Logical access security: multi-hop escalation paths, shadow-admin permissions, secrets/KMS toxic combos, S3 ACL/policy tampering |
| **SOC 2** | `CC6.2` | Access provisioning prior to credentials: newly added principals, unguarded cross-account trusts without `ExternalId`/MFA |
| **SOC 2** | `CC6.3` | Role-based authorization, modification & timely revocation: UAR principal deltas (`added`/`modified`/`removed`), privilege-creep detection, `PassRole` chains |
| **ISO 27001:2022** | `A.5.15` | Access control rules: explicit `Deny`, permissions boundary & SCP enforcement, cross-account trust validation |
| **ISO 27001:2022** | `A.5.18` | Access rights lifecycle: deterministic base-vs-head UAR diffs (`CSV` + `Markdown` + `SARIF` + `evidence_sha256`) |
| **ISO 27001:2022** | `A.8.2` | Privileged access rights: admin reachability graph, `iam:*` / `PassRole` / shadow-admin gating in CI/CD |

## GitHub Action Usage

```yaml
- name: Gate Terraform IAM Plan with privpath
  uses: ./
  with:
    mode: scan
    target: examples/tfplan.json
    fail-on: high
    sarif-out: privpath-results.sarif
    md-out: privpath-report.md

- name: Run Quarterly UAR Diff Gate
  uses: ./
  with:
    mode: uar
    base: examples/gaad_base.json
    head: examples/gaad_head.json
    fail-on-regression: "true"
    csv-out: uar-evidence.csv
    sarif-out: uar-results.sarif
```

## Development

```bash
uv run ruff check .
uv run mypy src
uv run pytest
```
