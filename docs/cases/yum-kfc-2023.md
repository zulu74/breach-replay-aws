# Yum! Brands / KFC, Pizza Hut, Taco Bell (2023) — ransomware

**What happened (per Yum! Brands' 8-K filing, 18 January 2023):** A ransomware attack
hit "certain information technology systems." Fewer than 300 UK restaurants were closed
for a single day; Yum! stated there was "no evidence that customer databases were
stolen," though data was confirmed taken from the network while the investigation was
ongoing. **The initial access vector was not disclosed** in the filing, and this project
does not claim to know it.

**Detection:** `S3_MASS_DELETION`, severity `CRITICAL` — ransomware's signature move is
destroying or encrypting the recoverable copies. A single delete on a bucket you've
named as protected is already enough to fire; on any other bucket, a burst (3+ deletes
in a minute, configurable) is treated the same way.

**Containment:** `LOCK_BUCKET_DELETES` — adds an explicit delete-deny statement to the
bucket policy (a "circuit breaker"), with an optional break-glass exemption for the
identities that genuinely need to delete objects during recovery.

**Prevention — this is where this case is really answered, not just detected:**
- `aws_s3_bucket_object_lock_configuration` with **governance-mode retention** on the
  protected bucket (`terraform/modules/protected_data`): objects cannot be truly
  destroyed before the retention window expires, full stop.
- `OnlyBreakGlassMayBypassRetention` — nobody except named break-glass roles may call
  `s3:BypassGovernanceRetention`.
- Versioning is on, so even a successful delete only adds a delete marker; the
  underlying object version remains recoverable until retention expires.
- The recommended next step beyond this project: back up to a **separate account and
  region**, so a single compromised account can never be both the target and the backup.

**Source:** [Yum! Brands Form 8-K](https://www.sec.gov/Archives/edgar/data/1041061/000110465923004769/tm233852d1_8k.htm)
