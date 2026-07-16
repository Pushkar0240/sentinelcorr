import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

NAVY = "#1B3A57"
SLATE = "#5C7A99"
ACCENT = "#E8743B"
LIGHT = "#EEF2F6"

fig, ax = plt.subplots(figsize=(12, 6.5))
ax.set_xlim(0, 12)
ax.set_ylim(0, 6.5)
ax.axis("off")


def box(x, y, w, h, text, fc=LIGHT, ec=NAVY, tc=NAVY, fs=10.5, weight="bold"):
    b = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.08,rounding_size=0.12",
                        linewidth=1.6, edgecolor=ec, facecolor=fc)
    ax.add_patch(b)
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center",
            fontsize=fs, color=tc, fontweight=weight, wrap=True)
    return (x, y, w, h)


def arrow(b1, b2, label=None, color=SLATE):
    x1, y1, w1, h1 = b1
    x2, y2, w2, h2 = b2
    p1 = (x1 + w1, y1 + h1 / 2)
    p2 = (x2, y2 + h2 / 2)
    if abs(p1[1] - p2[1]) > 3:
        p1 = (x1 + w1 / 2, y1)
        p2 = (x2 + w2 / 2, y2 + h2)
    a = FancyArrowPatch(p1, p2, arrowstyle="-|>", mutation_scale=16,
                         linewidth=1.6, color=color)
    ax.add_patch(a)
    if label:
        mx, my = (p1[0] + p2[0]) / 2, (p1[1] + p2[1]) / 2
        ax.text(mx, my + 0.15, label, ha="center", fontsize=8.5, color=color)


# Row 1: Data sources
b_siem = box(0.3, 5.2, 2.6, 0.9, "SIEM / EDR /\nIAM logs", fc="#FFFFFF")
b_txn = box(0.3, 3.6, 2.6, 0.9, "Core banking\ntransaction stream", fc="#FFFFFF")

# Ingestion
b_ingest = box(3.4, 4.4, 2.3, 0.9, "Stream ingestion\n(Kafka-style bus)", fc=LIGHT)
arrow(b_siem, b_ingest)
arrow(b_txn, b_ingest)

# Dual scoring
b_score_sec = box(6.2, 5.2, 2.5, 0.9, "Telemetry anomaly\nscoring (Isolation Forest)", fc="#FFFFFF")
b_score_txn = box(6.2, 3.6, 2.5, 0.9, "Transaction anomaly\nscoring (Isolation Forest)", fc="#FFFFFF")
arrow(b_ingest, b_score_sec)
arrow(b_ingest, b_score_txn)

# Correlation engine
b_corr = box(9.1, 4.4, 2.5, 1.1, "Cross-modal temporal\ncorrelation engine\n(lagged cross-correlation)",
             fc=NAVY, ec=NAVY, tc="#FFFFFF")
arrow(b_score_sec, b_corr)
arrow(b_score_txn, b_corr)

# Row 2: downstream
b_dash = box(9.1, 2.0, 2.5, 1.0, "Analyst dashboard\n(explainable alerts)", fc=ACCENT, ec=ACCENT, tc="#FFFFFF")
arrow((9.1, 4.4, 2.5, 0), (9.1, 3.0, 2.5, 0), color=SLATE)
ax.add_patch(FancyArrowPatch((10.35, 4.4), (10.35, 3.0), arrowstyle="-|>",
                              mutation_scale=16, linewidth=1.6, color=SLATE))

b_case = box(6.2, 2.0, 2.5, 1.0, "Case management /\nSAR filing workflow", fc="#FFFFFF")
ax.add_patch(FancyArrowPatch((9.1, 2.5), (8.7, 2.5), arrowstyle="-|>",
                              mutation_scale=16, linewidth=1.6, color=SLATE))

b_feedback = box(3.4, 2.0, 2.3, 1.0, "Analyst feedback\n(labels for retraining)", fc="#FFFFFF")
ax.add_patch(FancyArrowPatch((6.2, 2.5), (5.7, 2.5), arrowstyle="-|>",
                              mutation_scale=16, linewidth=1.6, color=SLATE))
ax.add_patch(FancyArrowPatch((4.55, 3.0), (4.55, 4.4), arrowstyle="-|>",
                              mutation_scale=16, linewidth=1.6, color=SLATE,
                              connectionstyle="arc3,rad=0.3"))

ax.text(0.3, 0.9, "Privacy & security controls throughout: field-level tokenisation of PII, "
                  "role-based access on dashboard, full audit trail on every alert and analyst action.",
        fontsize=9.5, color=SLATE, style="italic", wrap=True)

ax.text(6, 6.15, "SentinelCorr — Architecture Overview", ha="center",
        fontsize=15, color=NAVY, fontweight="bold")

fig.tight_layout()
fig.savefig("architecture.png", dpi=200, facecolor="white")
print("Saved architecture.png")
