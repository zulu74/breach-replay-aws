# Breach Replay: AWS

![CI](https://github.com/zulu74/breach-replay-aws/actions/workflows/ci.yml/badge.svg)
![Tests](https://img.shields.io/badge/tests-112%20passing-brightgreen)
![Checkov](https://img.shields.io/badge/checkov-256%2F256%20passed-brightgreen)
![License](https://img.shields.io/badge/license-MIT-blue)
![IaC](https://img.shields.io/badge/IaC-OpenTofu-5C4EE5)

**A cloud-security pipeline that detects and auto-contains the real attack patterns
behind six documented breaches — Capital One, McDonald's/McHire, Microsoft (three
separate 2023–2024 incidents) and Yum!/KFC — plus an AI-era pattern (LLMjacking), with
every claim proven by a test or a live run against a real AWS sandbox, not asserted.**

```
CloudTrail / GuardDuty → EventBridge → detector Lambda → DynamoDB
                                             │
                                             ▼ (async)
                               responder Lambda: AI triage (optional, Bedrock)
                               + deterministic, reversible containment
```

Built by James Zulu ([SentinelIT NextGen](https://sentinelitnextgen.co.za)) as a
demonstration of applied cloud infrastructure security: Infrastructure as Code,
detection engineering, policy-as-code, and an AI layer that is *provably* unable to make
the system less safe.

## Why these six breaches

Each one maps to one detection, one reversible containment action, and one prevention
control already in the Terraform — not retrofitted after the fact. Full write-ups with
primary sources: [`docs/cases/`](docs/cases/).

| Breach | Pattern | Detection | Containment |
|---|---|---|---|
| [Capital One (2019)](docs/cases/capital-one-2019.md) | Stolen instance-role credentials used from outside AWS | `IMDS_CREDENTIAL_EXFIL` | Revoke all sessions issued before now |
| [McDonald's / McHire (2025)](docs/cases/mcdonalds-mchire-2025.md) | Default admin password + IDOR exposing 64M+ applicant chats | `LOGIN_PROFILE_CREATED` + a from-scratch API that structurally can't have the IDOR | Quarantine the identity |
| [Microsoft / Midnight Blizzard (2024)](docs/cases/microsoft-midnight-blizzard-2024.md) | No-MFA legacy account → over-privileged OAuth app → mailboxes | `CONSOLE_LOGIN_NO_MFA`, `ADMIN_PRIVILEGE_GRANT`, `ROLE_TRUST_BACKDOOR` (chained) | Quarantine / remove external trust |
| [Microsoft AI research (2023)](docs/cases/microsoft-ai-sas-2023.md) | One 30-year, full-control storage link exposed 38 TB | `BUCKET_POLICY_EXTERNAL_GRANT` | Strip the external grant |
| [Microsoft / Storm-0558 (2023)](docs/cases/microsoft-storm-0558-2023.md) | Forged tokens; a customer — not Microsoft — found it | `AUDIT_LOGGING_DISABLED` | Restart logging; org SCP blocks disabling it at all |
| [Yum! / KFC (2023)](docs/cases/yum-kfc-2023.md) | Ransomware: destroy the recoverable copies | `S3_MASS_DELETION` | Lock deletes; Object Lock makes real destruction impossible pre-retention |
| [AI-era: LLMjacking](docs/cases/ai-era-llmjacking.md) | Stolen/over-broad creds used to run up someone else's model bill | `LLMJACKING` | Deny Bedrock access |

## What's actually proven, and how

- **112 unit tests**, all passing, no AWS account required (`pytest`, mocked with
  [moto](https://github.com/getmoto/moto)): every detection rule, every containment
  playbook, the AI safety layer (prompt-injection resistance, schema validation, "the AI
  may raise, never lower"), and the from-scratch applicant API side-by-side with the
  vulnerable pattern it replaces.
- **An offline Terraform reference checker** (`scripts/check_terraform_refs.py`) catches
  undeclared variables, dangling resource references and mismatched module arguments
  before `tofu validate` ever needs cloud credentials.
- **Checkov policy-as-code gate**: 256 checks passing, 0 failing. Every skipped check is
  named and justified in [`.checkov.yaml`](.checkov.yaml) — see
  [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) for what's deliberately out of scope and
  why.
- **A live attack-replay harness** (`harness/runner.py`) that performs *real* AWS
  actions — attaches a real `AdministratorAccess` policy to a disposable canary user,
  opens a real IAM role trust policy to an external account, stops the account's real
  CloudTrail trail — against your own sandbox, then measures what actually happened:
  time to detect, time to contain, and whether the AI's stated MITRE technique matched
  the catalog's. Results land in [`scorecard/SCORECARD.md`](scorecard/SCORECARD.md),
  generated from real run data, never hand-written.
- **CI** (`.github/workflows/ci.yml`) runs all of the above — tests, the reference
  checker, `tofu fmt`/`validate`, Checkov — on every push.

## Quickstart (your own sandbox, ~30 minutes)

**Use a brand-new, empty AWS account.** This project deploys an auto-remediator and an
attack harness; don't point it at an account with anything in it you care about.

```bash
# 1. Configure the CLI for your sandbox account, then confirm which account you're in:
aws sts get-caller-identity

# 2. Copy and edit the vars file — set sandbox_account_id to the number above:
cd terraform
cp terraform.tfvars.example terraform.tfvars
$EDITOR terraform.tfvars

# 3. Deploy:
tofu init
tofu apply

# 4. Load the harness environment variables it prints:
eval "$(tofu output -raw harness_env)"
cd ..

# 5. Install the Python dependencies, confirm the test suite passes, list what the
#    harness can run, then run everything:
pip install -r requirements-dev.txt
python -m pytest -q
python -m harness.runner --list
python -m harness.runner --all

# 6. Build the scorecard from the run you just did:
python -m scorecard.generate
cat scorecard/SCORECARD.md

# 7. Tear down when you're done (sandbox only):
cd terraform && tofu destroy
```

Turning on AI triage later is one line — set `bedrock_model_id` in `terraform.tfvars`
to a model/inference-profile ID you have Bedrock access to, then `tofu apply` again.
Every detection and containment action works identically without it.

## Project layout

```
terraform/            Infrastructure as Code (6 modules: baseline, protected_data,
                       pipeline, applicant_api, guardrails — see each module's README)
src/                   Lambda source: detector, responder (AI triage + containment),
                       applicant_api (the McHire fix), common (catalog, config, store)
attacks/               Live attack-replay scenarios, one per detection
harness/               Orchestrates attacks against your sandbox, measures outcomes
scorecard/             Scorecard generator + results from real runs
tests/                 112 unit tests (pytest + moto, no AWS account needed)
docs/cases/            One write-up per breach, with primary sources
docs/LIMITATIONS.md    What's deliberately out of scope, and why
scripts/               Offline Terraform reference checker
.github/workflows/     CI: tests, policy gate, Terraform validation
```

## Design decisions worth asking about in an interview

- **Why deterministic triage first, AI second?** `src/responder/safety.py`: the
  catalog — not the model — decides which containment action runs and whether it needs
  human approval. The AI can add context or *propose* an additional action, which is
  queued for a human, never auto-executed. If Bedrock is off, unreachable, or returns
  something that fails schema validation, the pipeline falls back to deterministic
  triage and keeps working. This is the actual, enforced defence against prompt
  injection from attacker-controlled log fields — not just input sanitisation (though
  that's there too, see `safety.sanitize_evidence`).
- **Why is every containment action reversible?** A false positive should cost minutes,
  not an outage. Every playbook function returns rollback instructions.
- **Why replay real breaches instead of inventing attack scenarios?** Because "my
  system can detect `X`" is a claim anyone can make. "My system detects the exact
  pattern that took down 300 KFC restaurants, and here's the timestamped run that proves
  it" is a different kind of claim.

## Related projects

| Repository | Focus |
|---|---|
| [secure-ingest-vault](https://github.com/zulu74/secure-ingest-vault) | Post-quantum hybrid encryption, sessions and WebAuthn passkeys |
| [secure-cloud-landing-zone](https://github.com/zulu74/secure-cloud-landing-zone) | Terraform landing zone with merge-blocking security gates |
| [breach-replay-aws](https://github.com/zulu74/breach-replay-aws) | Replaying documented cloud breaches to test detection and containment |
| [sentinelit-nextgen-security](https://github.com/zulu74/sentinelit-nextgen-security) | Risk-based vulnerability triage (KEV + EPSS + CVSS) |
| [nexus-workspace](https://github.com/zulu74/nexus-workspace) | Microservice workspace with tests and CI |

Built by [James Zulu](https://github.com/zulu74).
