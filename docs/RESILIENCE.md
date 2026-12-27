# DIR’A — local resilience laboratory

## Purpose and boundaries

An exploratory dependency-graph and recovery-workflow model, using **only fictitious services and generated backup bytes**. It is not an actual service inventory, backup verifier, disaster-recovery tool, government procedure, or validated operational resilience assessment. No files, authentic backups, infrastructure or network are accessed. All recommendations are illustrative, requiring an authorised human; simulated approval gates are not actual approvals.

## Data model

Every service has a unique ID, English/Arabic name, dependency IDs, recovery-time objective (RTO), recovery-point objective (RPO), restore duration and backup age, all in integer minutes. RTO/RPO are user-selected research assumptions, not a regulator's values. A graph must have 1–100 nodes, references must exist, duplicate/self dependencies are forbidden, and cycles raise a validation error. Inputs are copied, not mutated.

## Model

1. Inject a hypothetical interruption at time zero. All transitive descendants are marked impacted; disjoint branches and upstream dependencies remain available.
2. Assess at minute one and compare SHA-256 at minute two. The digest is computed over UTF-8 bytes generated in memory from a fixed research label, service ID and seed. Tampering flips one bit of a copy. The same expected digest is retained for both.
3. A mismatch blocks the failed service and all affected descendants. No restoration-complete events or recovery time are reported.
4. If the generated payload matches, traverse the DAG topologically. Each affected service waits for affected dependencies, then receives a **hypothetical** one-minute human review gate and starts restoration.
5. Restore duration is base plus seeded integer variation within approximately ±20%, minimum one minute. Independent branches may model parallel work. The timeline is sorted by time and deterministic event order.
6. RTO assessment compares modelled outage time against configured RTO. A blocked service's outcome is not measurable; rto_met is null.
7. RPO assessment uses the failed service's generated backup age only, provided the synthetic digest matched. Dependent services are interrupted, not necessarily losing data; their RPO is not assessed. Hash matching demonstrates byte equality, not source authenticity or real restore feasibility.

## Stable Python API

- default_services() returns a new list of six fictional service definitions.
- simulate_recovery(failed_service, services=None, seed=42, tampered=False) returns seed, failed_service, services, impacted IDs; timeline ({time,service,action,detail,action_ar,detail_ar}); backup ({status,hash,expected_hash,algorithm,match,payload_bytes,synthetic,description}); metrics; recommendations; limitations.
- Each service includes original fields and status (available, restored, blocked), recovery_time, outage_minutes, rto_met, rpo_met. Blocked service times/outcomes are null; unaffected service outage is zero.
- Metrics count impacted, recovered, blocked, RTO/RPO met/breached/not-assessed. recovery_minutes is time until all affected services restore; service_outage_minutes is sum over affected services. Both null if restoration blocked. observed_until is latest model event, not elapsed external downtime.
- Recommendations have title/detail, Arabic title/detail, requires_approval always true.

## Validation

Run python -B -m unittest discover -s tests -p test_resilience.py -v. Tests cover cycle/duplicate/missing references, recovery ordering, disjoint branches, reproducibility, input immutability, actual SHA-256 digest, mismatch preventing simulated restoration and RTO/RPO assessments.

## Limitations

No calibrated stochastic model, shared-compute or staff capacity, actual restoration, real data loss, infrastructure measurements or automatic action. The illustrative ±20% variation is not a forecast. Compare with matched seeds and one changed assumption. Hash match is neither a signature nor independent attestation. Retain model inputs and seed, identify fictional results and require authorised review.
