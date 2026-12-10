#!/usr/bin/env python3
"""
Etude de sensibilite de la detection de balise C2 (http-beacon) a l'IAT (Inter-Arrival Time).

On fait varier un facteur multiplicatif k sur les features temporelles (IAT) des flux de balise
jamais vus (dataset beacon-test), sur un Random Forest entraine sur beacon-train (100 arbres),
et on compare trois regimes :

  1. 1 feature IAT seule (Bwd IAT Std * k) : effet quasi nul (redondance des features).
  2. Bloc IAT complet (14 features *IAT* * k, debit fige) : plancher vers ~58 %, ne bascule pas seul.
  3. Couplage physique reel (IAT * k ET Debit / k) : un vrai changement d'intervalle de la balise
     deplace les deux blocs ensemble -> bascule franche sous 50 % (seuil critique ~100 ms).

On superpose egalement les profils reels captures dans le lab (beacon-timing-sweep) pour validation.
Le backend n'est PAS modifie : on importe directement app.training.

Sorties (dans ce dossier) : resultats_iat.csv, evolution_iat.png et evolution_iat.pdf.

    code/backend/.venv/bin/python code/recherche/sweep_iat.py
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
TOP_IAT = "Bwd IAT Std"

# Grille logarithmique dense de k=0.005 (~0.8 ms) a k=10 (~1670 ms) + points fins autour du seuil
FACTORS = sorted({
    *[round(float(v), 4) for v in np.geomspace(0.005, 10.0, 36)],
    0.45, 0.50, 0.525, 0.55, 0.575, 0.60, 0.625, 0.65, 0.70, 0.80, 0.85, 1.0,
})

LAB_PROFILES = [
    ("beacon-burst", "burst"),
    ("beacon-fast", "fast"),
    ("beacon-jit99", "jitter 99 %"),
    ("http-beacon", "reguliere"),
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
            "flow_iat_mean_ms": float(x_sw.loc[mask, "Flow IAT Mean"].median() / 1000.0),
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
    base_iat_ms = float(beacons["Flow IAT Mean"].median() / 1000.0)

    rows = []
    for k in FACTORS:
        # 1. Une seule feature IAT (Bwd IAT Std)
        m1 = beacons.copy()
        m1[TOP_IAT] = m1[TOP_IAT] * k
        p_seul = float(model.predict_proba(m1)[:, atk_idx].mean())

        # 2. Bloc IAT complet (debit fige)
        m2 = beacons.copy()
        for c in iat_cols:
            m2[c] = m2[c] * k
        p2 = model.predict_proba(m2)[:, atk_idx]

        # 3. Couplage physique reel (IAT * k et Debit / k)
        m3 = m2.copy()
        for c in rate_cols:
            m3[c] = m3[c] / k
        p3 = model.predict_proba(m3)[:, atk_idx]

        iat_ms = float(m2["Flow IAT Mean"].median() / 1000.0)
        rows.append({
            "facteur_k": k,
            "flow_iat_mean_ms": iat_ms,
            "p_iat_seul": p_seul,
            "p_iat_bloc": float(p2.mean()),
            "det_iat_bloc": float((p2 >= 0.5).mean()),
            "p_couple": float(p3.mean()),
            "det_couple": float((p3 >= 0.5).mean()),
        })

    thresh_ms = find_threshold(rows, "flow_iat_mean_ms", "p_couple")
    lab_points = eval_lab_profiles(model, cols, atk_idx, sweep_frame)

    for r in rows:
        if r["facteur_k"] in (0.01, 0.1, 0.5, 0.55, 0.6, 0.65, 0.7, 1.0, 2.0, 10.0):
            print(f"k={r['facteur_k']:6.3f}  IAT={r['flow_iat_mean_ms']:7.1f} ms  "
                  f"1feat={r['p_iat_seul']:.3f}  bloc={r['p_iat_bloc']:.3f}  "
                  f"couple={r['p_couple']:.3f}  det={r['det_couple']:5.1%}")
    print(f"\nBalise reguliere : Flow IAT Mean = {base_iat_ms:.1f} ms")
    print(f"Seuil critique 50 % (couplage) : Flow IAT Mean ~ {thresh_ms:.1f} ms")
    print("\nProfils reels du lab (beacon-timing-sweep) :")
    for lp in lab_points:
        print(f"  {lp['label']:18s} IAT={lp['flow_iat_mean_ms']:7.2f} ms  P(ATK)={lp['p_attack']:.3f}  det={lp['det']:5.1%}")

    write_csv(rows, base_iat_ms, thresh_ms, lab_points)
    plot(rows, base_iat_ms, thresh_ms, lab_points)
    print("\nEcrit :", os.path.join(HERE, "resultats_iat.csv"), "et evolution_iat.png / .pdf")


def write_csv(rows, base_iat_ms, thresh_ms, lab_points):
    path = os.path.join(HERE, "resultats_iat.csv")
    cols = ["facteur_k", "flow_iat_mean_ms", "p_iat_seul", "p_iat_bloc", "det_iat_bloc", "p_couple", "det_couple"]
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["# balise reguliere Flow IAT Mean (ms)", round(base_iat_ms, 2)])
        w.writerow(["# seuil critique 50% couplage Flow IAT Mean (ms)", round(thresh_ms, 2) if thresh_ms else ""])
        for lp in lab_points:
            w.writerow([f"# lab:{lp['label']}", round(lp["flow_iat_mean_ms"], 2), round(lp["p_attack"], 4), round(lp["det"], 4)])
        w.writerow(cols)
        for r in rows:
            w.writerow([round(r[c], 4) for c in cols])


COL = dict(det="#CF222E", couple="#087E8B", bloc="#8250DF", seul="#BC4C00", ref="#8c959f", lab="#1f2328")


def plot(rows, base_iat_ms, thresh_ms, lab_points):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.ticker import PercentFormatter

    x = [r["flow_iat_mean_ms"] for r in rows]
    fig, ax = plt.subplots(figsize=(9.2, 5.2), dpi=130)

    ax.axhline(50, ls="--", lw=1.3, color=COL["ref"], zorder=1, label="Seuil de decision RF (50 %)")
    if thresh_ms:
        ax.axvline(thresh_ms, ls=":", lw=1.4, color=COL["det"], zorder=1)
        ax.text(thresh_ms * 0.92, 4, f"Seuil ~{thresh_ms:.0f} ms", ha="right", fontsize=8.5, color=COL["det"], fontweight="bold")
    ax.axvline(base_iat_ms, ls=":", lw=1.2, color="#666666", zorder=1)
    ax.text(base_iat_ms * 1.08, 4, f"Reguliere ({base_iat_ms:.0f} ms)", ha="left", fontsize=8.5, color="#555555")

    ax.plot(x, [r["det_couple"] * 100 for r in rows], color=COL["det"], lw=2.3, marker="o", ms=3,
            label="Detection — couplage reel IAT + Debit", zorder=4)
    ax.plot(x, [r["p_couple"] * 100 for r in rows], color=COL["couple"], lw=2.2,
            label="P(ATTACK) — couplage reel IAT + Debit", zorder=3)
    ax.plot(x, [r["p_iat_bloc"] * 100 for r in rows], color=COL["bloc"], lw=2.0,
            label="P(ATTACK) — bloc IAT seul (14 features, debit fige)", zorder=3)
    ax.plot(x, [r["p_iat_seul"] * 100 for r in rows], color=COL["seul"], lw=1.8, ls="--",
            label=f"P(ATTACK) — 1 feature seule ({TOP_IAT})", zorder=2)

    # Profils reels du lab dans la plage [0.8 ms, 2000 ms]
    lab_in = [lp for lp in lab_points if 0.8 <= lp["flow_iat_mean_ms"] <= 2000]
    ax.scatter([lp["flow_iat_mean_ms"] for lp in lab_in], [lp["det"] * 100 for lp in lab_in],
               color=COL["lab"], marker="D", s=38, zorder=5, label="Profils reels du lab (taux detection)")
    offsets = {
        "burst": (6, 8),
        "fast": (6, -12),
        "jitter 99 %": (-8, -14),
        "reguliere": (6, -14),
    }
    for lp in lab_in:
        dx, dy = offsets.get(lp["name"], (5, 6))
        ax.annotate(lp["name"], (lp["flow_iat_mean_ms"], lp["det"] * 100),
                    xytext=(dx, dy), textcoords="offset points", fontsize=8, color=COL["lab"])

    ax.set_xscale("log")
    ax.set_xlim(0.8, 2000)
    ax.set_ylim(-4, 106)
    ax.yaxis.set_major_formatter(PercentFormatter())
    ax.set_xlabel("Flow IAT Mean (ms, echelle logarithmique)")
    ax.set_ylabel("Probabilite / Taux de detection")
    ax.set_title("Balise C2 : sensibilite de la detection a l'IAT (fenetre 5 s)", fontsize=11)
    ax.grid(True, which="major", color="#e8eaee", lw=0.8)
    ax.legend(loc="center left", fontsize=8, framealpha=0.95)
    fig.tight_layout()
    fig.savefig(os.path.join(HERE, "evolution_iat.png"))
    fig.savefig(os.path.join(HERE, "evolution_iat.pdf"))
    plt.close(fig)


if __name__ == "__main__":
    run()
