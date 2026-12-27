# DIR’A | درع — Local research prototype threat model

## Scope and data rule

DIR’A is a fictional-data research demonstration for testing sovereign/offline AI governance, not a production government service or certification. No live government records, secrets, user dossiers, personal data, production systems or cloud inference. All examples and accounts used in tests are synthetic. The application should not be connected to a national or organizational network without formal independent approval, requirements and security assessment.

## Security boundaries and assets

| Asset | Existing design / expected integration | Residual risk |
|---|---|---|
| User credentials | Passwords salted with random 128-bit salt and PBKDF2-HMAC-SHA-256 (600,000 iterations); minimum length 12; compare digests in constant time. No password output, log or plaintext storage. | Local DB theft permits offline guessing. Password quality and device hardening matter. No MFA/recovery or identity federation. |
| Session tokens | 256-bit random token; only SHA-256 hash stored in SQLite; absolute eight-hour expiry and logout revocation; at most eight per-account concurrent sessions. Parent server should send HttpOnly, SameSite=Strict session cookie scoped to local app. | HTTP loopback does not provide TLS. Browser/host malware, local administrative access, or compromised application code may obtain tokens. Secure cookie requires appropriate TLS deployment and must not be claimed here. |
| Authorization | Server-side session/permission validation per route. Local role matrix below. | Roles are not OS isolation; direct SQLite/file access bypasses application checks. Authorization must be tested across every server endpoint. |
| Login guessing | Bounded, persisted five-minute rate windows; five failures/account, 30 globally; equivalent PBKDF2 path for unknown usernames. Generic login failure. | Deliberate local denial of service or rate-limit manipulation by local privileged users is possible. Not distributed or internet-facing brute-force protection. |
| Workload inputs/output | Data minimization, common-pattern redaction and synthetic-only policy. No external API calls; model adapters disabled unless explicitly configured as safe local-only. | Pattern matching cannot identify every real name, address, identifier, encoded secret or other private material. Redaction is not anonymization or content safety. Human review remains mandatory. |
| Audit log | Timestamped canonical JSON metadata, SHA-256 chained records and separately stored tail head. Integrity verification detects edits, reordering, insertion/deletion and tail deletion relative to existing head. Audit avoids known sensitive fields and masks recognizable credentials/identifiers. | Same-database head is not external trust anchor. Privileged attacker rewriting the entire chain and head can evade verification; records are tamper-evident, not immutable, signed or forensic evidence. Clock changes can distort timestamps. |
| Retention policy | Local admin can set retention policy days (1–365), with audit entry. | A setting alone does not erase data. Workload owner must implement/test record purges, export handling, SQLite free-page treatment, and backups retention. Security audit rows are not automatically deleted. |
| SQLite database | Local-only storage, no plaintext password/token; restrict OS permissions and back up carefully. | SQLite data at rest is NOT encrypted by app. Device encryption, filesystem ACLs, secure backups and separate accounts are necessary. Files directly accessible to local administrators. |
| HTTP endpoints | Parent server must bind strictly to 127.0.0.1 (not all interfaces), check Host, reject unexpected Origin on mutations, require a same-app custom CSRF-resistant request header, use no CORS, send no-store and narrow CSP, sanitize/render safely, and require server-side permission per protected route. | Other same-machine software can still contact loopback; origin/host/header checks mitigate ordinary browser CSRF/DNS rebinding but not compromised same-origin code, local malware, privileged users or direct clients possessing credentials. |

## Roles and actions

| Role | Permissions |
|---|---|
| admin | view, analyse, benchmark, resilience, review, manage, audit, retention |
| analyst | view, analyse, benchmark, resilience |
| reviewer | view, review |
| viewer | view |

Initial setup creates one first administrator; only administrator can create other accounts. Server obtains identity from a verified session, **never** from a client-supplied role or user dict. SecurityStore methods commit atomically or use nested SQLite savepoints. The generic authorize helper expects a verified server-side user; SecurityStore.authorize also verifies role matches database. Actual model-generated recommendations require human review, not automatic execution.

## Redaction limits

Local regex helper masks common email addresses, IPv4/IPv6 literals, recognizably formatted phone numbers, nine-digit identifiers, recognizable token/credential patterns, private-key blocks and high-entropy-looking strings. It is conservative and may over-redact innocent values or miss obfuscated secrets and sensitive language, Unicode identifiers outside patterns, names, physical addresses and other personal details. Never put real sensitive text into the prototype to test the filter. Audit accepts metadata only; callers should not pass raw prompts, documents, model outputs, credentials or personal messages. Masking known sensitive audit field keys is defense in depth, not permission to log unsafe input.

## Verification and deployment constraints

- Automated in-memory tests cover setup, unique usernames/password hashing and salt, session hashing/logout/expiry, role checks, rate limits, audit edits/truncation detection and redaction patterns.
- Parent application must additionally test unauthenticated/forbidden endpoints, cookie behavior, host/origin/custom-header enforcement, XSS-safe rendering, no uncontrolled network egress, data lifecycle, negative permissions and error handling.
- Run only on trusted local research workstation. Real deployment would require independent threat/privacy assessment, formal authorization, network architecture review, OS/database security, TLS with trusted certificates, enterprise IAM/MFA, cryptographically anchored/externally managed audit, signed builds/dependency review, secure backups and verified retention/deletion, load and failover testing, ongoing maintenance.
- Prototype is not accreditation, endorsement, assurance of legal compliance, or tested production-grade defense. Document implemented versus untested controls accurately.
