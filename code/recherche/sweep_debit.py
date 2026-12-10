#!/usr/bin/env python3
"""
Etude de sensibilite de la detection de balise C2 (http-beacon) au DEBIT (Packets/s et Bytes/s).

On fait varier un facteur multiplicatif k sur les features de debit des flux de balise jamais vus
(dataset beacon-test), sur un Random Forest entraine sur beacon-train (100 arbres), et on compare
trois regimes :

  1. 1 feature Debit seule (Bwd Packets/s * k) : effet limite (redondance des features).
  2. Bloc Debit complet (4 features */s * k, IAT fige) : plancher vers ~58,5 %, ne bascule pas seul.
  3. Couplage physique reel (Debit * k ET IAT / k) : un vrai changement de cadence de la balise
     deplace les deux blocs ensemble -> bascule franche sous 50 % (seuil critique ~10,4 pkt/s).

On superpose egalement les profils reels captures dans le lab (beacon-timing-sweep) pour validation.
Le backend n'est PAS modifie : on importe directement app.training.

Sorties (dans ce dossier) : resultats_debit.csv, evolution_debit.png et evolution_debit.pdf.

    code/backend/.venv/bin/python code/recherche/sweep_debit.py
"""

import csv
import os
import sys

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.utils.class_weight import compute_sample_weight

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.normpath(os.path.join(HERE, "..", "backend"))
sys.path.insert(0, BACKEND)

from app import training as T  # noqa: E402

DATA = os.path.join(BACKEND, "data", "datasets")
TRAIN_CSV = os.path.join(DATA, "20261201-210937", "flows.csv")   # beacon-train
TEST_CSV = os.path.join(DATA, "20261201-211419", "flows.csv")    # beacon-test
SWEEP_CSV = os.path.join(DATA, "20261201-212808", "flows.csv")   # beacon-timing-sweep

N_ESTIMATORS = 100
EXCLUDE_PORT = True
TOP_RATE = "Bwd Packets/s"

# Grille logarithmique dense de k=0.1 (~0.6 pkt/s) a k=30 (~190 pkt/s) + points fins autour du seuil
FACTORS = sorted({
    *[round(float(v), 4) for v in np.geomspace(0.1, 30.0, 36)],
    1.0, 1.2, 1.35, 1.5, 1.6, 1.67, 1.75, 1.85, 2.0, 2.2, 2.5, 3.0, 5.0, 10.0, 15.0, 20.0,
})

LAB_PROFILES = [
    ("http-beacon", "reguliere"),
    ("beacon-jit99", "jitter 99 %"),
    ("beacon-fast", "fast"),
    ("beacon-burst", "burst"),
    ("beacon-slow", "slow (>5 s)"),
]


def load(path):
    frame = pd.read_csv(path, low_memory=False)
    frame.columns = [c.strip() for c in frame.columns]
    return frame


def train_model(train_frame):
    y_train = T.targets(train_frame["Label"])
    x_train = T.drop_constant(T.feature_matrix(train_frame, EXCLUDE_PORT))
    weights = compute_sample_weight("balanced", train_frame["Label"].astype(str).str.strip())
    model = RandomForestClassifier(n_estimators=N_ESTIMATORS, n_jobs=-1, random_state=42)
    model.fit(x_train, y_train, sample_weight=weights)
    return model, list(x_train.columns)


def eval_lab_profiles(model, columns, atk_idx, sweep_frame):
    x_sw = T.feature_matrix(sweep_frame, EXCLUDE_PORT, columns)
    probs = model.predict_proba(x_sw)[:, atk_idx]
    preds = model.predict(x_sw)
    labels = sweep_frame["Label"].astype(str).str.strip()
    out = []
    for raw_label, short_name in LAB_PROFILES:
        mask = (labels == raw_label).to_numpy()
        if not mask.any():
            continue
        out.append({
            "label": raw_label,
            "name": short_name,
            "n": int(mask.sum()),
            "flow_packets_s": float(x_sw.loc[mask, "Flow Packets/s"].median()),
            "flow_bytes_s": float(x_sw.loc[mask, "Flow Bytes/s"].median()),
            "p_attack": float(probs[mask].mean()),
            "det": float((preds[mask] == T.ATTACK).mean()),
        })
    return out


def find_threshold(rows, x_key, y_key):
    """Abscisse interpolee (echelle log) ou la courbe croise 0.5."""
    for a, b in zip(rows, rows[1:]):
        if (a[y_key] - 0.5) * (b[y_key] - 0.5) <= 0 and a[y_key] != b[y_key]:
            t = (0.5 - a[y_key]) / (b[y_key] - a[y_key])
            lx = np.log10(a[x_key]) + t * (np.log10(b[x_key]) - np.log10(a[x_key]))
            return float(10.0 ** lx)
    return None


def run():
    train_frame = load(TRAIN_CSV)
    test_frame = load(TEST_CSV)
    sweep_frame = load(SWEEP_CSV)

    model, cols = train_model(train_frame)
    atk_idx = list(model.classes_).index(T.ATTACK)
    iat_cols = [c for c in cols if "IAT" in c]
    rate_cols = [c for c in cols if "/s" in c]

    beacons = T.feature_matrix(
        test_frame[test_frame["Label"].astype(str).str.strip() == "http-beacon"],
        EXCLUDE_PORT, cols,
    )
    base_pps = float(beacons["Flow Packets/s"].median())
    base_bps = float(beacons["Flow Bytes/s"].median())

    rows = []
    for k in FACTORS:
        # 1. Une seule feature Debit (Bwd Packets/s)
        m1 = beacons.copy()
        m1[TOP_RATE] = m1[TOP_RATE] * k
        p_seul = float(model.predict_proba(m1)[:, atk_idx].mean())

        # 2. Bloc Debit complet (IAT fige)
        m2 = beacons.copy()
        for c in rate_cols:
            m2[c] = m2[c] * k
        p2 = model.predict_proba(m2)[:, atk_idx]

        # 3. Couplage physique reel (Debit * k et IAT / k)
        m3 = m2.copy()
        for c in iat_cols:
            m3[c] = m3[c] / k
        p3 = model.predict_proba(m3)[:, atk_idx]

        rows.append({
            "facteur_k": k,
            "flow_packets_s": float(m2["Flow Packets/s"].median()),
            "flow_bytes_s": float(m2["Flow Bytes/s"].median()),
            "p_debit_seul": p_seul,
            "p_debit_bloc": float(p2.mean()),
            "det_debit_bloc": float((p2 >= 0.5).mean()),
            "p_couple": float(p3.mean()),
            "det_couple": float((p3 >= 0.5).mean()),
        })

    thresh_pps = find_threshold(rows, "flow_packets_s", "p_couple")
    thresh_bps = find_threshold(rows, "flow_bytes_s", "p_couple")
    lab_points = eval_lab_profiles(model, cols, atk_idx, sweep_frame)

    for r in rows:
        if r["facteur_k"] in (0.1, 0.5, 1.0, 1.5, 1.6, 1.67, 1.75, 2.0, 3.0, 10.0, 20.0):
            print(f"k={r['facteur_k']:5.2f}  Pkt/s={r['flow_packets_s']:6.1f}  B/s={r['flow_bytes_s']:7.1f}  "
                  f"1feat={r['p_debit_seul']:.3f}  bloc={r['p_debit_bloc']:.3f}  "
                  f"couple={r['p_couple']:.3f}  det={r['det_couple']:5.1%}")
    print(f"\nBalise reguliere : {base_pps:.1f} pkt/s ({base_bps:.0f} B/s)")
    print(f"Seuil critique 50 % (couplage) : ~{thresh_pps:.1f} pkt/s (~{thresh_bps:.0f} B/s)")
    print("\nProfils reels du lab (beacon-timing-sweep) :")
    for lp in lab_points:
        print(f"  {lp['label']:18s} Pkt/s={lp['flow_packets_s']:8.1f}  B/s={lp['flow_bytes_s']:9.1f}  "
              f"P(ATK)={lp['p_attack']:.3f}  det={lp['det']:5.1%}")

    write_csv(rows, base_pps, base_bps, thresh_pps, thresh_bps, lab_points)
    plot(rows, base_pps, thresh_pps, thresh_bps, lab_points)
    print("\nEcrit :", os.path.join(HERE, "resultats_debit.csv"), "et evolution_debit.png / .pdf")


def write_csv(rows, base_pps, base_bps, thresh_pps, thresh_bps, lab_points):
    path = os.path.join(HERE, "resultats_debit.csv")
    cols = ["facteur_k", "flow_packets_s", "flow_bytes_s", "p_debit_seul",
            "p_debit_bloc", "det_debit_bloc", "p_couple", "det_couple"]
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["# balise reguliere Flow Packets/s | Flow Bytes/s", round(base_pps, 2), round(base_bps, 1)])
        w.writerow(["# seuil critique 50% couplage Flow Packets/s | Flow Bytes/s",
                    round(thresh_pps, 2) if thresh_pps else "", round(thresh_bps, 1) if thresh_bps else ""])
        for lp in lab_points:
            w.writerow([f"# lab:{lp['label']}", round(lp["flow_packets_s"], 2), round(lp["flow_bytes_s"], 1),
                        round(lp["p_attack"], 4), round(lp["det"], 4)])
        w.writerow(cols)
        for r in rows:
            w.writerow([round(r[c], 4) for c in cols])


COL = dict(det="#CF222E", couple="#087E8B", bloc="#8250DF", seul="#BC4C00", ref="#8c959f", lab="#1f2328")


def plot(rows, base_pps, thresh_pps, thresh_bps, lab_points):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.ticker import PercentFormatter

    x = [r["flow_packets_s"] for r in rows]
    fig, ax = plt.subplots(figsize=(9.2, 5.2), dpi=130)

    ax.axhline(50, ls="--", lw=1.3, color=COL["ref"], zorder=1, label="Seuil de decision RF (50 %)")
    ax.axvline(base_pps, ls=":", lw=1.2, color="#666666", zorder=1)
    ax.text(base_pps * 0.92, 4, f"Reguliere ({base_pps:.1f} pkt/s)", ha="right", fontsize=8.5, color="#555555")
    if thresh_pps:
        ax.axvline(thresh_pps, ls=":", lw=1.4, color=COL["det"], zorder=1)
        ax.text(thresh_pps * 1.08, 4, f"Seuil ~{thresh_pps:.1f} pkt/s (~{thresh_bps:.0f} B/s)",
                ha="left", fontsize=8.5, color=COL["det"], fontweight="bold")

    ax.plot(x, [r["det_couple"] * 100 for r in rows], color=COL["det"], lw=2.3, marker="o", ms=3,
            label="Detection — couplage reel Debit + IAT", zorder=4)
    ax.plot(x, [r["p_couple"] * 100 for r in rows], color=COL["couple"], lw=2.2,
            label="P(ATTACK) — couplage reel Debit + IAT", zorder=3)
    ax.plot(x, [r["p_debit_bloc"] * 100 for r in rows], color=COL["bloc"], lw=2.0,
            label="P(ATTACK) — bloc Debit seul (4 features /s, IAT fige)", zorder=3)
    ax.plot(x, [r["p_debit_seul"] * 100 for r in rows], color=COL["seul"], lw=1.8, ls="--",
            label=f"P(ATTACK) — 1 feature seule ({TOP_RATE})", zorder=2)

    lab_in = [lp for lp in lab_points if 0.5 <= lp["flow_packets_s"] <= 200]
    ax.scatter([lp["flow_packets_s"] for lp in lab_in], [lp["det"] * 100 for lp in lab_in],
               color=COL["lab"], marker="D", s=38, zorder=5, label="Profils reels du lab (taux detection)")
    offsets = {
        "reguliere": (-10, -14),
        "jitter 99 %": (6, -14),
        "fast": (-8, 8),
        "burst": (-12, 8),
    }
    for lp in lab_in:
        dx, dy = offsets.get(lp["name"], (5, 6))
        ax.annotate(lp["name"], (lp["flow_packets_s"], lp["det"] * 100),
                    xytext=(dx, dy), textcoords="offset points", fontsize=8, color=COL["lab"])

    ax.set_xscale("log")
    ax.set_xlim(0.5, 200)
    ax.set_ylim(-4, 106)
    ax.yaxis.set_major_formatter(PercentFormatter())
    ax.set_xlabel("Flow Packets/s (echelle logarithmique)")
    ax.set_ylabel("Probabilite / Taux de detection")
    ax.set_title("Balise C2 : sensibilite de la detection au debit (fenetre 5 s)", fontsize=11)
    ax.grid(True, which="major", color="#e8eaee", lw=0.8)
    ax.legend(loc="center left", fontsize=8, framealpha=0.95)
    fig.tight_layout()
    fig.savefig(os.path.join(HERE, "evolution_debit.png"))
    fig.savefig(os.path.join(HERE, "evolution_debit.pdf"))
    plt.close(fig)


if __name__ == "__main__":
    run()
