# FinSpark'26 — Idea Submission

**Participant:** Pushkar (Solo)
**Problem Statement:** Challenge 2 — AI-Driven Correlation of Cybersecurity Telemetry & Transactional Behaviour
**Solution Name:** SentinelCorr

## The Problem

Banks already monitor security telemetry (logins, device fingerprints,
endpoint alerts) and transactional behaviour (transfers, beneficiary
changes, channel switches) — but almost always in separate systems, owned
by separate teams, with separate alert thresholds. A single-stream signal
is weak evidence on its own: one large transfer, or one failed login, is
easy to explain away and generates noisy false positives. But a security
anomaly followed shortly after by a suspicious transaction is a much
stronger, much rarer signal of account takeover or insider-enabled fraud —
and today, almost nothing correlates the two automatically, in real time.

## The Solution

SentinelCorr is a cross-modal temporal correlation engine that:

1. Scores security telemetry and transaction behaviour independently using
   lightweight anomaly detection (Isolation Forest) per account, per hour.
2. Slides a short lag window (1–6 hours) across both anomaly-score time
   series per account to detect cases where a telemetry anomaly is
   consistently followed by a transaction anomaly — the signature of
   takeover-then-fraud.
3. Computes a joint risk score that combines correlation strength with the
   severity of each individual anomaly, which specifically suppresses false
   alarms that come from only one stream being noisy.
4. Surfaces each flagged account with a plain-language explanation (which
   telemetry event, which transaction, what lag) for a fraud/SOC analyst —
   not a black-box score.

## Why This Approach

This is not a new anomaly-detection algorithm — it's a different way of
combining two signals banks already collect. The core insight (borrowed
from a problem I work with in EEG/neural signal analysis: two independent
multi-channel streams are only meaningful together once you check for a
*lagged* relationship between them) is that the lag itself is informative
and worth modeling explicitly, rather than just merging both streams into
one flat feature vector and hoping a single model finds the relationship.

## Impact & Feasibility

- **Business potential:** Directly targets account-takeover fraud and
  insider-enabled abuse, the costliest and hardest-to-catch fraud category
  because each half of the pattern looks legitimate alone.
- **Security:** Designed for tokenised/PII-safe inputs, role-based analyst
  access, and full audit logging by default.
- **Scalability:** Stream-based architecture (Kafka-style ingestion) scales
  horizontally across branches and transaction volumes.
- **Practicality:** A working prototype already runs end-to-end on
  simulated data (recovering all injected attack scenarios), with a clear
  path from prototype to production connectors.

**GitHub:** github.com/pushkar0240/sentinelcorr *(prototype code, README,
and demo included)*
