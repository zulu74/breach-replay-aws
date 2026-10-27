# McDonald's / McHire, built on Paradox.ai (2025) — default password + IDOR

**What happened (per researchers Ian Carroll and Sam Curry, and reporting that followed):**
The McHire hiring portal's admin interface accepted the default credentials `123456` /
`123456` on a test franchise account dormant since 2019. Separately, an internal API
endpoint (`/api/lead/cem-xhr`) trusted a numeric `lead_id` from the request with no
authorization check — changing the number returned other applicants' full chat
transcripts and session data. The researchers limited testing to seven records and
disclosed responsibly; both companies fixed the issues within about a day.

**Detection in this project:**
- `LOGIN_PROFILE_CREATED` — the default-admin-account class of problem: this project
  treats *any* console password appearing for an identity programmatically, outside
  self-service, as worth a human's attention.
- The **IDOR itself** is addressed by removing the vulnerable pattern entirely, not by
  detecting it after the fact — see `src/applicant_api/handler.py` and the matching
  reference build in `terraform/modules/applicant_api`.

**How the reference API avoids this exact bug:**
1. Tenant comes only from the verified Cognito JWT (API Gateway JWT authorizer) — never
   from the URL or body.
2. The DynamoDB key is `(tenant_id, lead_id)`: a record outside your tenant isn't a
   permission check away, it's a key that doesn't exist for you.
3. "Not yours" and "doesn't exist" return the identical 404 — IDs can't be probed to
   learn which ones are real.
4. The Cognito pool enforces MFA and has no self-service sign-up or default accounts.
5. Every miss emits a CloudWatch metric; an alarm fires on enumeration bursts.
`tests/test_applicant_api.py` runs the actual vulnerable pattern side-by-side with the
fixed handler against the same data, so the fix is provable, not just asserted.

**Sources:** [BleepingComputer](https://www.bleepingcomputer.com/news/security/123456-password-exposed-chats-for-64-million-mcdonalds-job-chatbot-applications) · [Claremont Graduate University ICDC write-up](https://research.cgu.edu/icdc/2025/07/01/mcdonalds-july-2025-breach/)
