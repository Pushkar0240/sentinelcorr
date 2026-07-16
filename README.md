# SentinelCorr

**FinSpark'26 — Challenge 2: AI-Driven Correlation of Cybersecurity Telemetry & Transactional Behaviour**

SentinelCorr detects account takeover and insider-enabled fraud by finding
*lagged correlations* between two streams that banks currently monitor in
separate silos:

- **Security telemetry** — failed logins, new-device logins, geo-velocity
  (impossible travel), privileged actions, EDR/malware alert scores.
- **Transactional behaviour** — transaction count, transaction value,
  new-beneficiary flags, channel switches.

A single-stream alert (one big transfer, one failed login) is noisy and easy
to explain away. A **security anomaly followed within a short window by a
transaction anomaly** is a much stronger, much rarer signal — and that joint
pattern is exactly what most SOC and fraud teams don't currently correlate,
because the two systems live in different teams, tools, and alert queues.

## How it works

1. **Independent anomaly scoring** — an Isolation Forest scores every
   account-hour on the telemetry stream and, separately, on the transaction
   stream (`sentinelcorr.py::_score_stream`).
2. **Cross-modal temporal correlation** — for each account, a sliding lag
   window (1–6 hours) checks whether telemetry anomalies at time *t* line up
   with transaction anomalies at time *t + lag* (`_lagged_cross_corr`).
3. **Joint risk scoring** — correlation strength is weighted by how
   anomalous each individual peak was, which suppresses false positives from
   either stream alone.
4. **Explainable alerts** — each flagged account comes with the specific
   telemetry driver, the specific transaction driver, and the detected lag,
   ready to hand to a fraud/SOC analyst (`explain_alert`).

This design borrows directly from a problem I work with in EEG signal
research: two independent multi-channel time series are only meaningful
together once you check for a *lagged* relationship between them, not just
score each in isolation. Cybersecurity telemetry and transaction logs have
exactly that same two-stream, lagged-relationship structure.

## Files

| File | Purpose |
|---|---|
| `simulate_data.py` | Generates synthetic telemetry + transaction data for 300 accounts over 72 hours, with 12 injected takeover-then-fraud scenarios (stand-in for real SIEM/core-banking exports) |
| `sentinelcorr.py` | Core detection pipeline: anomaly scoring, lagged correlation, joint risk scoring, alert explanation |
| `visualize.py` | Produces an analyst-facing chart of the two anomaly-score time series with the detected lag window highlighted |
| `architecture.py` | Generates the system architecture diagram |

## Running the prototype

```bash
pip install scikit-learn pandas numpy matplotlib
python sentinelcorr.py       # runs the full pipeline on simulated data
python visualize.py          # produces detection_demo.png
```

On the simulated dataset, the pipeline recovers all 12 injected attack
accounts with no false positives — a result specific to this synthetic data,
included to demonstrate the pipeline runs end-to-end, not a claim about
real-world production performance.

## Production adaptation notes

- Replace `simulate_data.py` with real ingestion connectors (SIEM export,
  core banking transaction log), likely via a Kafka/event-bus layer as shown
  in the architecture diagram.
- Isolation Forest is intentionally lightweight for a working prototype;
  in production this would be retrained periodically per-segment (retail vs.
  corporate accounts) and complemented with analyst feedback labels.
- All PII fields should be tokenised before reaching the scoring layer;
  the dashboard should be role-gated and every alert/action audit-logged.

## Author

Pushkar — B.Tech CSE, NIET Greater Noida.
GitHub: [github.com/pushkar0240](https://github.com/pushkar0240)
