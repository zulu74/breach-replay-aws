# Microsoft / Storm-0558 (2023) — forged tokens, found by a customer

**What happened (per the US Cyber Safety Review Board's report):** A stolen Microsoft
consumer signing key let the actor (attributed to China, tracked as Storm-0558) forge
authentication tokens and reach Exchange Online mailboxes. Microsoft's September 2023
account — that a crash dump had inadvertently captured the key — was **retracted in
March 2024**; as of the CSRB's report, Microsoft had not located such a crash dump, and
the true mechanism remained under investigation. One fact is not in dispute: **Microsoft
did not detect the intrusion itself — a customer reported it.** The CSRB called the
intrusion "preventable" and pointed to a corporate culture that deprioritised security
investment; 22 organisations and 500+ related consumer accounts were affected, with up
to 60,000 unclassified emails believed exfiltrated from a campaign beginning May 2023.

**Detection:** `AUDIT_LOGGING_DISABLED`, severity `CRITICAL` — the single control this
case argues for hardest. The pipeline does not wait for a customer to notice; it reacts
to the precursor behaviour (logging going dark) directly.

**Containment:** `RESTORE_CLOUDTRAIL_LOGGING` — calls `StartLogging` back on. If the
trail itself was deleted rather than stopped, the playbook reports that honestly rather
than pretending to fix it (`tests/test_playbooks_and_pipeline.py::test_deleted_trail_is_reported_as_manual`)
— re-applying Terraform recreates the trail, and a human is notified either way.

**Prevention:** the organisation guardrail `protect-security-services`
(`terraform/modules/guardrails`) denies `cloudtrail:StopLogging`/`DeleteTrail` at the
Service Control Policy level — no single compromised identity, however privileged, can
turn off the lights, which is exactly the gap the CSRB's "minimum standard for default
audit logging" recommendation targets.

**Source:** [CSRB report coverage, The Hacker News](https://thehackernews.com/2024/04/us-cyber-safety-board-slams-microsoft.html)
