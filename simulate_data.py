"""
simulate_data.py
-----------------
Generates synthetic-but-realistic security telemetry + transaction streams for
a population of bank accounts, with a handful of injected "attack scenarios"
(account takeover -> fraudulent transfer) hidden inside normal traffic.

This stands in for what would, in production, be pulled from a SIEM
(telemetry_events) and the core banking transaction log (txn_events).
No real customer data is used or required.
"""

import numpy as np
import pandas as pd

RNG = np.random.default_rng(42)

N_ACCOUNTS = 300
N_HOURS = 72          # 3-day observation window
ATTACK_ACCOUNTS = 12  # accounts with an injected compromise scenario


def _account_ids():
    return [f"ACC{100000 + i}" for i in range(N_ACCOUNTS)]


def generate_telemetry(accounts, attack_accounts, attack_hours):
    """Per-hour security telemetry features per account.

    Columns are already reduced to the kind of derived signals a SIEM /
    identity-provider would expose, rather than raw logs:
      - failed_logins        : count of failed auth attempts in the hour
      - new_device_flag      : 1 if login came from an unseen device fingerprint
      - geo_velocity_kmh     : implied travel speed between this and last login
      - privileged_action    : 1 if a privileged/admin action was taken
      - edr_alert_score      : endpoint detection score (0-1) for malware/RAT activity
    """
    rows = []
    for acc in accounts:
        is_attack = acc in attack_accounts
        attack_hour = attack_hours.get(acc)
        for h in range(N_HOURS):
            base = dict(
                account_id=acc,
                hour=h,
                failed_logins=RNG.poisson(0.15),
                new_device_flag=int(RNG.random() < 0.03),
                geo_velocity_kmh=max(0, RNG.normal(20, 15)),
                privileged_action=int(RNG.random() < 0.01),
                edr_alert_score=round(float(np.clip(RNG.normal(0.05, 0.05), 0, 1)), 3),
            )
            if is_attack and attack_hour is not None and 0 <= h - attack_hour < 3:
                # Compromise footprint: burst of failed logins, new device,
                # impossible travel, and a rising EDR score in the 3 hrs
                # around takeover.
                base["failed_logins"] += RNG.poisson(4)
                base["new_device_flag"] = 1
                base["geo_velocity_kmh"] = float(RNG.normal(900, 200))  # impossible travel
                base["edr_alert_score"] = round(float(np.clip(RNG.normal(0.75, 0.1), 0, 1)), 3)
            rows.append(base)
    return pd.DataFrame(rows)


def generate_transactions(accounts, attack_accounts, attack_hours):
    """Per-hour transaction features per account.

      - txn_count      : number of transactions in the hour
      - max_amount     : largest single transaction amount (INR)
      - new_beneficiary: 1 if a transaction went to a never-used beneficiary
      - channel_change : 1 if channel differs from account's usual channel
    """
    rows = []
    for acc in accounts:
        is_attack = acc in attack_accounts
        attack_hour = attack_hours.get(acc)
        for h in range(N_HOURS):
            base = dict(
                account_id=acc,
                hour=h,
                txn_count=RNG.poisson(0.3),
                max_amount=float(max(0, RNG.normal(2500, 2000))),
                new_beneficiary=int(RNG.random() < 0.02),
                channel_change=int(RNG.random() < 0.02),
            )
            if is_attack and attack_hour is not None and 0 <= h - attack_hour < 6:
                # Fraudulent transfer typically follows takeover by 1-6 hours,
                # once the attacker has explored the account.
                if RNG.random() < 0.6:
                    base["txn_count"] += 1
                    base["max_amount"] = float(RNG.normal(180000, 40000))
                    base["new_beneficiary"] = 1
                    base["channel_change"] = 1
            rows.append(base)
    return pd.DataFrame(rows)


def build_dataset():
    accounts = _account_ids()
    attack_accounts = set(RNG.choice(accounts, size=ATTACK_ACCOUNTS, replace=False))
    attack_hours = {acc: int(RNG.integers(10, N_HOURS - 10)) for acc in attack_accounts}

    telemetry = generate_telemetry(accounts, attack_accounts, attack_hours)
    transactions = generate_transactions(accounts, attack_accounts, attack_hours)

    ground_truth = pd.DataFrame(
        {"account_id": list(attack_accounts),
         "attack_hour": [attack_hours[a] for a in attack_accounts]}
    )
    return telemetry, transactions, ground_truth


if __name__ == "__main__":
    telemetry, transactions, gt = build_dataset()
    telemetry.to_csv("telemetry_events.csv", index=False)
    transactions.to_csv("txn_events.csv", index=False)
    gt.to_csv("ground_truth_attacks.csv", index=False)
    print(f"Telemetry rows: {len(telemetry)}, Transaction rows: {len(transactions)}")
    print(f"Injected attack accounts: {len(gt)}")
