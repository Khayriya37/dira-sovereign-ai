# DIR'A analysis methodology — version 1.0

## Research scope and provenance

DIR'A processes only generated fictional cases. It does not ingest operational
logs, government records, personal records, external intelligence feeds or
credentials. No AI inference, API, external service, live network or GPU is used
by the analytics engine. All three strategies are fixed deterministic research
baselines. The seven "agents" are restricted analytical roles represented by
schema projections, deterministic functions and structured read-only outputs:
they are not seven autonomous LLMs or separately sandboxed OS processes.
Permission lists describe the software's limited capabilities; they do not grant
real access. An optional local-provider Protocol defines a future interface
only; no provider implementation is present.

## Dataset protocol

Run from the repository root:
python -B examples/generate_dataset.py --seed 42 --count 20

Each synthetic case has a unique SYN identifier, a true synthetic flag, and
bounded events with an ISO Asia/Bahrain UTC+03 time and fictional service ID.
The ground-truth binary label is separate under the dataset's truth map. Cases
contain no label or archetype. Events are generated using a seeded random
latent class (40% nominal positive probability) and overlapping event-pattern
families; multiplicities vary, signals are sometimes omitted, and contextual
and nuisance indicators are inserted. Positive/negative overlap deliberately
makes classification imperfect. Source messages and subject tokens are
fictional; probabilities, weights and patterns are modelling assumptions, not
learned from any real corpus. A label means a synthetic case was generated under
the designated latent positive pattern, not an established actual incident.

The validator enforces generated-style unique case/event IDs, known synthetic
action and service enums, Asia/Bahrain timestamps, explicit synthetic status,
1–500 cases and 1–50 events per case. It projects only canonical event metadata,
ignoring all raw subject fields, free-text messages, amounts, arbitrary source
strings and unknown extras. The synthetic flag is a schema guard, not proof of
external provenance. Do not submit operational or personal data.

## Three comparison strategies

1. **Rule:** flag if any predeclared count threshold is met: sign-in failure ≥5,
   privilege review ≥1, egress alert ≥1, service error ≥4, data-access alert ≥2,
   monitoring gap ≥2. Index is 25 + 25 × number of triggered threshold types,
   capped at 92. Nonflagged index is 15 + 3 × signal count, capped at 45.
2. **Single deterministic scoring pipeline:** score = clamp(15 + W − 0.4 C,
   0, 100), flag if unrounded score ≥55.
3. **Restricted multi-role evidence workflow:** score = clamp(12 + 0.9 W +
   min(24,12 max(0,F−1)) + min(12,4 max(0,T−2)) − q C, 0,100);
   flag if unrounded score ≥55. F=#distinct contributing signal families;
   T=#distinct observed signal types; q=1.15 for ≤1 family, else .65.
   Contextual counterevidence is surfaced explicitly. The multi-role workflow
   reports evidence from different perspectives rather than running multiple
   independent models or agents with network/system access.

W is the sum over capped indicator counts times hypothetical weights:
login failure (cap5,w3); unusual sign-in (2,13); access anomaly (2,12);
privilege review (2,21); data access alert (2,15); egress alert (2,20);
service error (5,4); service degraded (2,10); vendor notice (2,4);
monitoring gap (2,14). C is analogous capped contextual weight (cap2 each):
approved change 7, helpdesk ticket 3, privacy audit 6, recovery check 5,
baseline within tolerance 2.

These rules, weights, caps and thresholds are frozen illustrative choices; they
are not statistically fitted or validated. "Confidence" is a 0–100 evidence
index and **not** a calibrated probability. Synthetic priority is critical if
score ≥90 and ≥3 signal families, high if ≥75, medium if ≥55, otherwise low.
Synthetic posture = 100 minus mean evidence index across cases, not a
validated national or organisational risk measure.

## Restricted analytical roles

- Log analyst uses canonical events and bounded evidence.
- Investigation correlates signal family counts, contextual observations, and
  evidence references; no causality inferred.
- Risk evaluation assigns illustrative ranking and fictional service context.
- Privacy review uses only minimised canonical metadata and privacy-family
  evidence. The preprocessing projection discards raw subjects and free text.
- Recovery planning suggests human-led service checks; no operational change.
- Executive reporting summarizes aggregate results in English and Arabic.
- Supervisory review checks evidence references and the advisory-only/human
  review requirement. In every mode, no decision grants real-world approval.
  Rule/single modes mark specialised workflow roles not used.

Evidence links refer to unique event IDs and canonical messages in the supplied
case. Explanations include uncertainty and alternative interpretations,
recommendations, expected hypothetical consequences and mandatory human review.
No automated external report, access change, scanning or remediation is implemented.

## Benchmark and reproducibility

Call benchmark(seed=42,count=80). All three strategies receive the exact same
cases, without the truth map. The benchmark joins case IDs to truth only
after prediction. It calculates TP, TN, FP and FN, percentage accuracy,
precision, recall, false-positive rate, and false-positive count. Undefined
denominators produce JSON null, never a fabricated zero. The case generator
and all non-performance outcomes are reproducible for the same seed, engine
version and configuration. Runtime is perf_counter milliseconds and peak
incremental Python allocation is tracemalloc peak KiB while running analyse().
This is neither whole-process RSS nor GPU memory; runtime/memory depend on
hardware, current load and tracing overhead. Benchmark calls are serialized;
other host activity may still affect measurements.

Explanation quality is a **mechanical completeness check**, evaluated only on
flagged cases. Equal-weight binary criteria: grounded event identifiers,
traceable canonical action/time, corroborating distinct cited indicator types
where available, alternative explanation, explicit contextual counterevidence
when present, uncertainty and human-review consequences. The check favours
strategies designed to provide context and says nothing about how an
independent expert rates accuracy, usefulness or fidelity. No benchmark
result establishes multi-role superiority in actual environments.

The dataset generator and heuristics express related assumptions. Performance
can appear high because of this synthetic construct; independent real-world
evidence, validation, hold-out data and confidence calibration would be
necessary before operational use. Report multiple seeds and class balance
rather than selecting a flattering run. No claim of official affiliation,
certification or endorsement.

## Validation and API

python -B -m unittest discover -s tests -p test_analysis.py -v

- dataset(seed,count): returns seed, fictional cases, separate truth map,
  methodology and engine version.
- analyse(cases,mode): returns canonical timeline, predictions, bounded
  evidence-linked incident records, metrics/posture, seven role statuses,
  audit decisions, bilingual executive summary, privacy and assumptions.
- benchmark(seed,count): returns measured strategy results, confusion matrices,
  structural explanation-quality rubrics, class balance and limitations.

The test suite checks exact seed repeatability, no predictor use of labels,
redacted canonical projection, all three distinct strategies, traceable evidence,
advisory-only human review, real classification arithmetic and measured
resource costs, undefined denominators, bounds and schema errors. It never
accesses data beyond synthetic examples.
