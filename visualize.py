"""
visualize.py
-------------
Produces a demo chart: telemetry anomaly score vs. transaction anomaly
score over time for one flagged account, with the detected lag window
highlighted. This is the kind of view an analyst would see in the
SentinelCorr dashboard.
"""

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from simulate_data import build_dataset
from sentinelcorr import run_pipeline

NAVY = "#1B3A57"
SLATE = "#5C7A99"
ACCENT = "#E8743B"


def main():
    telemetry, transactions, ground_truth = build_dataset()
    alerts, tel_scored, txn_scored = run_pipeline(telemetry, transactions)

    if alerts.empty:
        print("No alerts generated.")
        return

    top = alerts.iloc[0]
    acc = top["account_id"]

    tel = tel_scored[tel_scored.account_id == acc].sort_values("hour")
    txn = txn_scored[txn_scored.account_id == acc].sort_values("hour")

    fig, ax = plt.subplots(figsize=(9, 4.5))
    ax.plot(tel["hour"], tel["anomaly_score"], color=NAVY, linewidth=2,
            label="Security telemetry anomaly score")
    ax.plot(txn["hour"], txn["anomaly_score"], color=ACCENT, linewidth=2,
            label="Transaction anomaly score")

    tel_hour = int(top["telemetry_peak_hour"])
    txn_hour = int(top["transaction_peak_hour"])
    ax.axvspan(min(tel_hour, txn_hour), max(tel_hour, txn_hour),
               color=SLATE, alpha=0.15,
               label=f"Detected lag window ({top['best_lag_hours']}h)")
    ax.scatter([tel_hour], [tel.iloc[0]["anomaly_score"] * 0 + tel[tel.hour == tel_hour]["anomaly_score"].values[0]],
               color=NAVY, zorder=5, s=60)
    ax.scatter([txn_hour], [txn[txn.hour == txn_hour]["anomaly_score"].values[0]],
               color=ACCENT, zorder=5, s=60)

    ax.set_title(f"SentinelCorr detection — {acc}\n"
                 f"Joint risk score: {top['joint_risk_score']}",
                 fontsize=13, color=NAVY, fontweight="bold")
    ax.set_xlabel("Hour of observation window")
    ax.set_ylabel("Anomaly score (0–1)")
    ax.set_ylim(-0.05, 1.05)
    ax.legend(loc="upper left", fontsize=9, frameon=False)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig("detection_demo.png", dpi=200)
    print("Saved detection_demo.png")


if __name__ == "__main__":
    main()
