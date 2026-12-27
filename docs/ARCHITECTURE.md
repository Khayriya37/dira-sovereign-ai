# Architecture / schema

    Browser (EN/AR HTML CSS JS) -> loopback JSON API
               | local cookie + origin/host/header validation
    Python server.py -> SecurityStore / PBKDF2 / server-side RBAC
               | analysis.py -> synthetic event generator & rules
               | resilience.py -> fictional dependency DAG + SHA-256
               | human decision journal -> no external execution
               v SQLite outside repository (local unencrypted)
                     tamper-evident audit metadata

- research_runs: id, kind ("analysis","benchmark","resilience"), created UTC, owner local user integer, config JSON, result JSON.
- human_decisions: id, run_id foreign key CASCADE, incident_id / recommendation ID, decision, rationale (redacted), modified (redacted), actor, created.
- security_users: local username, random salt, PBKDF2 hash, role (see security.py).
- security_sessions: hash of random token, user ID, expiry; no plaintext session token retained.
- security_attempts / security_audit / security_meta (actual SQL definitions in security.py): bounded login attempts, chained audit entries and head, retention metadata.
- Local data remains separate from public source. CSV/JSON/text are generated only after an authenticated user chooses export. Retention deletes older synthetic runs and dependent decisions when explicitly confirmed by admin; audit metadata is retained. It is not secure deletion of underlying SQLite pages.

No connection to real hosts, service telemetry, records or APIs. Health checks measure local app uptime, SQLite and audit status, disk space and CPU count; not other computers or endpoints.
