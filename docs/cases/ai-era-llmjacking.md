# AI-era pattern: LLMjacking

Not tied to one named victim — documented by multiple cloud security researchers
(Sysdig and others) as a recurring pattern through 2023–2024: stolen or over-broad
cloud credentials used to invoke someone else's foundation models, running up the
victim's bill (or, more seriously, using the victim's model access/data for the
attacker's own purposes).

**Detection:** `LLMJACKING` — fires on any Bedrock model invocation by a principal
other than the responder itself. This is the one scenario in this project built for a
threat class that didn't exist a few years ago, included on purpose: a portfolio about
cloud security in 2026 that only covers 2019-era patterns is already out of date.

**Containment:** `DENY_BEDROCK_ACCESS` — attaches an inline `bedrock:*` deny to the
offending identity.

**Prevention:** only the responder role may call `bedrock:Invoke*`/`Converse` by IAM
policy (and, in the optional org guardrails, enforced at the SCP level too); Bedrock
model-invocation logging plus an AWS Budgets alarm catches anything that still gets
through.
