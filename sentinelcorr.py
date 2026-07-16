"""
sentinelcorr.py
----------------
SentinelCorr: cross-modal temporal correlation engine for FinSpark'26,
Challenge 2 (AI-Driven Correlation of Cybersecurity Telemetry &
Transactional Behaviour).

Core idea
---------
Security telemetry and transaction systems are almost always monitored in
separate silos with separate alert thresholds. A single stream is easy for
an attacker to stay under: a slightly-too-large transfer alone looks like a
false positive; a single failed login alone is noise. But an account
takeover FOLLOWED BY a suspicious transaction, within a short lag window,
is a much stronger and much rarer signal.

This mirrors a problem structure I work with in EEG research: two
multi-channel signals (spectral power streams from different electrodes)
that are only meaningful when you check for a LAGGED CORRELATION between
them, not just look at each in isolation. Here the "channels" are the
telemetry stream and the transaction stream, and the "lag" is the time
between compromise and monetary abuse.

Pipeline
--------
1. Score each stream independently with an Isolation Forest -> per-hour,
   per-account anomaly score in each modality.
2. For every account, slide a short lag window (1-6 hrs) and compute the
   cross-correlation between the two anomaly-score time series.
3. Flag accounts whose peak cross-correlation exceeds a threshold AND
   whose component anomaly scores are individually elevated -- this joint
   condition is what suppresses false positives from either stream alone.
4. Emit a ranked, explainable alert: telemetry driver, transaction driver,
   lag, and joint risk score.
"""

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest


TELEMETRY_FEATURES = [
    "failed_logins", "new_device_flag", "geo_velocity_kmh",
    "privileged_action", "edr_alert_score",
]
TXN_FEATURES = [
    "txn_count", "max_amount", "new_beneficiary", "channel_change",
]

MAX_LAG_HOURS = 6
JOINT_RISK_THRESHOLD = 0.55


def _score_stream(df, feature_cols):
    """Fit one Isolation Forest across all accounts/hours, return a
    0-1 anomaly score per row (higher = more anomalous)."""
    model = IsolationForest(
        n_estimators=200, contamination=0.05, random_state=42
    )
    X = df[feature_cols].values
    model.fit(X)
    raw = -model.score_samples(X)  # higher = more anomalous
    # min-max normalise to 0-1 for interpretability
    scored = (raw - raw.min()) / (raw.max() - raw.min() + 1e-9)
    df = df.copy()
    df["anomaly_score"] = scored
    return df


def _lagged_cross_corr(sec_series, txn_series, max_lag=MAX_LAG_HOURS):
    """Best positive-lag correlation: does a telemetry anomaly at time t
    predict a transaction anomaly at time t + lag? Returns (best_lag,
    best_corr)."""
    best_lag, best_corr = 0, -1.0
    n = len(sec_series)
    for lag in range(0, max_lag + 1):
        if n - lag < 8:
            continue
        a = sec_series[: n - lag]
        b = txn_series[lag:]
        if a.std() < 1e-6 or b.std() < 1e-6:
            continue
        corr = np.corrcoef(a, b)[0, 1]
        if corr > best_corr:
            best_corr, best_lag = corr, lag
    return best_lag, best_corr


def run_pipeline(telemetry_df, txn_df):
    telemetry_scored = _score_stream(telemetry_df, TELEMETRY_FEATURES)
    txn_scored = _score_stream(txn_df, TXN_FEATURES)

    alerts = []
    for acc, tel_grp in telemetry_scored.groupby("account_id"):
        tel_grp = tel_grp.sort_values("hour")
        txn_grp = txn_scored[txn_scored.account_id == acc].sort_values("hour")

        sec_series = tel_grp["anomaly_score"].to_numpy()
        txn_series = txn_grp["anomaly_score"].to_numpy()

        lag, corr = _lagged_cross_corr(sec_series, txn_series)

        tel_peak_idx = int(np.argmax(sec_series))
        txn_peak_idx = int(np.argmax(txn_series))
        tel_peak_score = sec_series[tel_peak_idx]
        txn_peak_score = txn_series[txn_peak_idx]

        # Joint risk = correlation strength weighted by how anomalous each
        # individual peak is. This is the piece that suppresses noise: a
        # high correlation between two low-anomaly streams isn't a threat.
        joint_risk = max(corr, 0) * tel_peak_score * txn_peak_score
        # rescale for readability
        joint_risk = float(np.clip(joint_risk * 2.5, 0, 1))

        if joint_risk >= JOINT_RISK_THRESHOLD:
            tel_hour = int(tel_grp.iloc[tel_peak_idx]["hour"])
            txn_hour = int(txn_grp.iloc[txn_peak_idx]["hour"])
            driver_tel = tel_grp.iloc[tel_peak_idx][TELEMETRY_FEATURES].to_dict()
            driver_txn = txn_grp.iloc[txn_peak_idx][TXN_FEATURES].to_dict()

            alerts.append({
                "account_id": acc,
                "joint_risk_score": round(joint_risk, 3),
                "best_lag_hours": lag,
                "cross_correlation": round(float(corr), 3),
                "telemetry_peak_hour": tel_hour,
                "telemetry_peak_score": round(float(tel_peak_score), 3),
                "telemetry_drivers": driver_tel,
                "transaction_peak_hour": txn_hour,
                "transaction_peak_score": round(float(txn_peak_score), 3),
                "transaction_drivers": driver_txn,
            })

    alerts_df = pd.DataFrame(alerts).sort_values(
        "joint_risk_score", ascending=False
    ).reset_index(drop=True)
    return alerts_df, telemetry_scored, txn_scored


def explain_alert(row):
    """Human-readable explanation for an analyst dashboard."""
    tel = row["telemetry_drivers"]
    txn = row["transaction_drivers"]
    reasons = []
    if tel["new_device_flag"]:
        reasons.append("login from a new/unseen device")
    if tel["geo_velocity_kmh"] > 300:
        reasons.append(f"impossible travel velocity ({tel['geo_velocity_kmh']:.0f} km/h)")
    if tel["failed_logins"] >= 3:
        reasons.append(f"{int(tel['failed_logins'])} failed login attempts")
    if tel["edr_alert_score"] > 0.4:
        reasons.append(f"elevated endpoint threat score ({tel['edr_alert_score']:.2f})")

    txn_reasons = []
    if txn["new_beneficiary"]:
        txn_reasons.append("transfer to a never-used beneficiary")
    if txn["max_amount"] > 50000:
        txn_reasons.append(f"high-value transaction (Rs {txn['max_amount']:,.0f})")
    if txn["channel_change"]:
        txn_reasons.append("channel switch (e.g. app -> net banking)")

    return (
        f"Account {row['account_id']}: security anomaly ({', '.join(reasons) or 'elevated risk'}) "
        f"at hour {row['telemetry_peak_hour']}, followed {row['best_lag_hours']}h later by "
        f"a suspicious transaction ({', '.join(txn_reasons) or 'elevated risk'}) at hour "
        f"{row['transaction_peak_hour']}. Joint risk score: {row['joint_risk_score']}."
    )


if __name__ == "__main__":
    from simulate_data import build_dataset

    telemetry, transactions, ground_truth = build_dataset()
    alerts, tel_scored, txn_scored = run_pipeline(telemetry, transactions)

    print(f"\n{len(alerts)} accounts flagged out of {telemetry.account_id.nunique()} monitored.\n")
    true_positives = set(alerts.account_id) & set(ground_truth.account_id)
    print(f"Recall on injected attack accounts: {len(true_positives)}/{len(ground_truth)}")
    print(f"Precision (flagged accounts that were genuinely compromised): "
          f"{len(true_positives)}/{len(alerts)}\n")

    print("Top alerts:\n" + "-" * 60)
    for _, row in alerts.head(5).iterrows():
        print(explain_alert(row))
        print()

    alerts.drop(columns=["telemetry_drivers", "transaction_drivers"]).to_csv(
        "alerts_output.csv", index=False
    )
