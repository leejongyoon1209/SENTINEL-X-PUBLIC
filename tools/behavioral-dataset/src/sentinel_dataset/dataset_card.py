from .benchmark_config import BenchmarkConfig


def render_dataset_card(
    config: BenchmarkConfig,
    fingerprint: str,
    rule_hash: str,
    quality_status: str,
) -> str:
    return f"""# SENTINEL-X Behavioral Authentication Dataset v1

## Purpose and research questions

This controlled synthetic benchmark supports later study of normal-only behavioral
anomaly detection for credential-stuffing patterns that evade the current fixed
five-minute rules. It also separates source and tenant views and includes legitimate
attack-like hard negatives. It does not train or select an ML model.

## Intended and out-of-scope use

Intended uses are reproducible offline detector evaluation, leakage-safe sequence
construction, and paired comparison on frozen benign backgrounds. It is not evidence
of real-world prevalence, deployment effectiveness, attacker representativeness, or
model superiority.

## Generation methodology

Sixty synthetic tenants use fresh hierarchical seeds over 35 days. Immutable benign
backgrounds are generated first. Known, Rule-Evasion, and hard-negative episodes are
then overlaid without deleting background events. Authentication Event v2 records pass
through the production AuthenticationFeatureProcessor and deterministic offline state.
The production CredentialStuffingDetector evaluates rule behavior in process.

## Benchmark taxonomy

Known controls cover Concentrated, Distributed, and Success Transition. Rule-Evasion
conditions cover low-and-slow, distributed low-volume, burst/rest, jittered slow,
source rotation, and a representative compound condition. Hard negatives cover large
morning surge, shared NAT with mistakes, password reset wave, remote diversity surge,
and high-activity elevated-mistake days.

## Rule validation methodology

We did not define Rule-Evasion attacks only by choosing values below documented
thresholds. Every candidate passed through the canonical feature pipeline and current
Credential Stuffing rule evaluator. Only episodes producing zero rule detections were
accepted as Rule-Evasion. Known attacks were retained separately and accepted only when
their expected canonical rule fired.

## Frozen background and split policy

Attack variants were overlaid onto frozen benign timelines rather than generated in
isolation. This keeps background traffic constant across comparisons. Forty-eight
development tenants use chronological 21-day TRAIN_BENIGN, seven-day
VALIDATION_BENIGN, and seven-day future-test periods. Twelve holdout tenants are absent
from training and calibration. Training and threshold calibration contain zero attacks.

## Sequences and features

Source and tenant sequence indexes support 6, 12, and 24 canonical five-minute windows
with stride one. Labels and attack-overlap metadata are physically separate from
predictive feature Parquet. NO_ACTIVITY is a true zero state; missing pipeline data is
never imputed as zero. Overlapping sequences are not statistically independent.

## Freeze and versions

- Dataset version: `{config.simulation.dataset_version}`
- Fingerprint: `{fingerprint}`
- Quality: `{quality_status}`
- Authentication Event schema: v2
- Feature Snapshot schema: v1
- Feature window: {config.simulation.feature_window_minutes} minutes
- Rule detector: credential-stuffing-rule-detector v1
- Rule configuration hash: `{rule_hash}`

## Known limitations

Dataset v1 is a controlled synthetic behavioral security benchmark and is not claimed
to represent the full distribution of real enterprise authentication traffic.
Rule-Evasion episodes are defined relative to the current SENTINEL-X Credential
Stuffing Rule Detector version, not as universally undetectable attacks. Parameter
envelopes are controlled research priors unless explicitly sourced. Generator diversity
cannot prove real-world representativeness. Hard negatives are selected stress cases,
not prevalence estimates. Dataset v1 does not itself prove ML can detect evasion.
Accepted data must not be modified in place after FROZEN; material changes require a
new dataset version.
"""
