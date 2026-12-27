# HTTP API
All routes use localhost (127.0.0.1:8780), same-origin browser requests. JSON POSTs include X-Dira-Request: local; protected routes require valid HttpOnly session cookie. Request body max 128 KiB. Roles checked on the server. Error responses are generic where appropriate. Research results synthetic only.

| Method / route | Required permission | Request / response |
|---|---|---|
| GET /api/health | none | app/version/offline/test |
| GET /api/bootstrap | none | initialised/authenticated/test/version, no research records |
| POST /api/setup | first run only | username,password,confirm; creates first admin |
| POST /api/login | none | username,password; sets secret session cookie |
| POST /api/logout | signed in | revokes session |
| GET /api/state | view | user, permissions, latest studies/history, trends, services, health |
| GET /api/run?id=… | view | immutable synthetic run / review history |
| POST /api/analyse | analyse | seed/count/mode rule,single,multi |
| POST /api/benchmark | benchmark | seed/count, measured comparison |
| POST /api/resilience | resilience | failed_service,seed,tampered |
| POST /api/review | review | run_id,incident_id,decision,rationale,modified; approve for research/reject/modify |
| POST /api/redact | analyse | fictional text; redacted output/counts, raw not stored |
| POST /api/user | manage | username,password,role: viewer/analyst/reviewer/admin |
| GET /api/audit | audit | verified hash chain and latest metadata |
| POST /api/retention | retention | days 1–365 and exact confirmation PURGE OLD SYNTHETIC RUNS |

Explicit research decisions are logged but never executed against real systems. There is no external inference or telemetry route. Test harness uses --test-server --port 8781, in-memory DB.
