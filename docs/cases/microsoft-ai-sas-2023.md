# Microsoft AI research — 38 TB exposed by one link (2023)

**What happened (per Wiz Research, who found and reported it):** A GitHub repo
(`robust-models-transfer`) pointed users to model files via an Azure Storage **Account
SAS token** — the kind of credential that grants control over an entire storage
account, not one file. It was committed in July 2020, misconfigured for **full control**
instead of read-only, and had its expiry extended in October 2021 from 2021 to **2051**.
Wiz found it in June 2023; it exposed 38 TB including disk backups, secrets and private
keys of two employees, and over 30,000 internal Teams messages. Microsoft revoked it
within 24 hours of the report. Whether anyone malicious used it before discovery is not
publicly confirmed.

**Detection:** `BUCKET_POLICY_EXTERNAL_GRANT` — this project's AWS equivalent of "a
grant that reaches outside the account, with no expiry anyone is watching." It fires on
any S3 bucket policy allowing an account outside the trusted set, or a public principal.

**Containment:** `REMOVE_EXTERNAL_BUCKET_GRANT` strips only the untrusted statement(s),
leaving legitimate grants in the same policy untouched (see
`tests/test_playbooks_and_pipeline.py::test_remove_external_bucket_grant`).

**Prevention, matched one-for-one to Wiz's own recommendations:**
| Wiz recommendation (Azure SAS) | This project (AWS) |
|---|---|
| Cap token lifetime | Bucket policy denies any request with `s3:signatureAge > 300000` (5 min) |
| Don't allow public exposure by accident | `aws_s3_account_public_access_block`, account-wide |
| Scan for leaked credentials in repos | documented as a CI step teams should add (gitleaks) |
| Monitor SAS usage | Macie suggested for buckets holding training-style data |

**Source:** [Wiz Research](https://www.wiz.io/blog/38-terabytes-of-private-data-accidentally-exposed-by-microsoft-ai-researchers)
