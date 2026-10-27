# Capital One (2019) — stolen instance-role credentials

**What happened (per the FBI criminal complaint and AWS's public statement):**
A misconfigured firewall let commands run on a server. The first command retrieved
temporary credentials for an IAM role (named with "-WAF-Role" in the complaint). A
second command listed S3 buckets; a third used `aws s3 sync` to copy data out using
those credentials — reportedly reaching more than 700 buckets/folders of data.

What is **not** publicly confirmed: the exact initial-access vector, and the exact IAM
policy attached to the role. This case file states only what the primary sources say.

**Detection in this project:** `IMDS_CREDENTIAL_EXFIL` — fires on a GuardDuty finding of
type `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS` (the same
class of signal AWS's own threat intelligence uses for this exact pattern: instance
credentials used from an IP outside the AWS network).

**Containment:** `REVOKE_ROLE_SESSIONS` — attaches a role policy denying everything for
any session token issued before the moment of containment. Existing stolen credentials
stop working immediately; the role itself keeps functioning for new, legitimate sessions.

**Prevention (`terraform/modules/baseline`):**
- `aws_ec2_instance_metadata_defaults` sets `http_tokens = required` account-wide
  (IMDSv2). This stops the SSRF-style theft path — it does not stop an attacker who
  already has code execution on the host.
- The reference pattern is least-privilege, single-purpose roles: never combine broad
  `s3:List*`/`s3:Get*` with a role an internet-facing service assumes.

**Sources:** [DOJ press release](https://www.justice.gov/usao-wdwa/pr/seattle-tech-worker-arrested-data-theft-involving-large-capital-one-data-breach) · [Snyk technical analysis](https://snyk.io/blog/a-technical-analysis-of-the-capital-one-cloud-misconfiguration-breach/)
