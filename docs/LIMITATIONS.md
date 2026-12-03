# Honest limitations

A portfolio project is more convincing when it says what it doesn't do, not just what it
does. This list is referenced from `.checkov.yaml` and the README; keep it in sync with
reality rather than deleting an item once it's inconvenient.

## Not built (documented as "the next thing a production system would add")

- **Lambda VPC isolation.** The detector and responder only call AWS APIs — no VPC
  would add network isolation value here, only a NAT Gateway bill. A real production
  stack handling sensitive data end-to-end might still choose VPC + PrivateLink; left
  out here to keep the sandbox free-tier-friendly.
- **Lambda code signing (AWS Signer).** Would verify Lambda deployment packages weren't
  tampered with between build and deploy. Meaningful in a team pipeline with multiple
  publishers; adds process overhead disproportionate to a single-operator sandbox.
  Production extension, not a dismissal.
- **Cross-region replication for the protected and log buckets.** The KFC/Yum! lesson
  says the real fix for ransomware is backups in a separate account *and* region. This
  project proves the *detect-and-lock* layer; it does not stand up the second account.
  Documented as the single most important thing to add before trusting this with real
  data.
- **Reserved concurrency on the Lambda functions.** New AWS accounts have a low
  unreserved-concurrency floor; reserving any amount on a brand-new sandbox account can
  fail the very first `apply`. Worth setting once the account's limit has grown.
- **CloudTrail → CloudWatch Logs integration.** Detections run off EventBridge directly
  from CloudTrail, which is faster and is what's actually tested. CloudWatch Logs
  integration would add a second, slower path for log-based alarms/Insights queries —
  genuinely useful, just not built here.
- **Full cross-account / Organizations deployment.** The `guardrails` module (Service
  Control Policies, a Resource Control Policy) is written and documented but, by
  default, off (`enable_org_guardrails = false`) — it needs an AWS Organizations
  management account, which most personal sandboxes don't have. Turning it on and
  re-running the same attack scenarios is the single most interesting experiment this
  repo invites: watch several outcomes change from "detected and contained" to "denied
  outright."

## Scope decisions, not gaps

- **One account, one region by default (`us-east-1`).** Chosen deliberately: IAM, STS
  and console sign-in events are delivered to EventBridge in `us-east-1` specifically,
  so detections for those event types would silently stop working in another region.
- **AI triage is optional and never load-bearing** (`bedrock_model_id = ""` by
  default). Every detection and containment action in this project works identically
  with it off; the AI only adds commentary and (non-executing) suggestions. See
  `src/responder/safety.py` — "the AI may raise, never lower" is enforced in code, not
  just asserted in prose.
- **The attack harness mutates only resources it creates itself** (a disposable IAM
  user or role per scenario, a throwaway S3 bucket, canary objects in the pre-seeded
  protected bucket) plus two narrow, reversible exceptions: it briefly stops and
  restarts the account's real CloudTrail trail (`audit_logging_disabled`), and it asks
  GuardDuty's own official `CreateSampleFindings` API for a real finding
  (`guardduty_credential_exfil`) rather than attempting to actually exfiltrate
  credentials from a live EC2 instance.

## Known gap: inline policies are not covered by the admin-grant SCP

The responder needs `iam:PutUserPolicy` and `iam:PutRolePolicy` on every user and role
in the account (except its own, the detector's and the break-glass roles, which are
explicitly denied) because quarantining an identity *is* writing an inline deny-all
policy to it. The `DenyGrantingAdministratorAccess` SCP only blocks attaching the
`AdministratorAccess` **managed** policy (`iam:Attach*Policy`); it does not cover
inline policies. So a compromised responder could in principle write an inline
`Allow *` policy to another role.

What limits that in practice: the responder's code path is deterministic and the AI can
never choose or add an executed action (`src/responder/safety.py`); the playbooks only
ever write deny-all policies; and the responder's own role cannot be edited by itself.
What would close it fully: an SCP or permission boundary denying `iam:Put*Policy` with an
`Allow` policy document containing `"Action": "*"`, or a permission boundary on the
responder that restricts the policy documents it may write. Not built here.

## What "contained" means here

Every containment action is a **narrow, reversible** policy change — an inline
deny-all, a session-issue-time cutoff, a stripped bucket-policy statement — never a
destructive action (no resources are deleted by the responder). Rollback instructions
are returned by every playbook function and are visible in CloudWatch Logs and, where
configured, the SNS notification.
