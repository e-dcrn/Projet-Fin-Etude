#!/usr/bin/env python3
"""
Etude de sensibilite de la detection de force brute FTP (ftp-patator) a la TAILLE des paquets.

On fait varier un facteur multiplicatif k sur les features de taille de paquets / octets des 26
flux ftp-patator classiques (dataset 20261123-114859), sur un Random Forest dedie FTP entraine
uniquement sur BENIGN + ftp-patator (dataset 20261122-125324, 100 arbres), et on compare :

  1. 1 feature seule (Packet Length Mean * k) : effet tres faible (redondance des features).
  2. Bloc Tailles/octets (features de taille * k, variance * k^2) : P(ATTACK) et taux de detection
     forment une sigmoide monotone propre de 100 % a 0 %.

On superpose les profils reels du dataset de test (ftp-patator classique, ftp-patator-stealth).
Le backend n'est PAS modifie : on importe directement app.training.

Sorties (dans ce dossier) : resultats_taille_ftp.csv, evolution_taille_ftp.png et .pdf.

    code/backend/.venv/bin/python code/recherche/sweep_taille_ftp.py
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
TRAIN_CSV = os.path.join(DATA, "20261122-125324", "flows.csv")   # Filtre BENIGN + ftp-patator
TEST_CSV = os.path.join(DATA, "20261123-114859", "flows.csv")    # Test furtif vs classique

N_ESTIMATORS = 100
EXCLUDE_PORT = True
TOP_SIZE = "Packet Length Mean"

FACTORS = sorted({
    *[round(float(v), 4) for v in np.geomspace(0.80, 15.5, 28)],
    0.80, 0.85, 0.90, 0.95, 1.0, 1.05, 1.10, 1.15, 1.20, 1.25, 1.30, 1.35, 1.40, 1.50,
    1.70, 2.0, 3.0, 4.0, 5.0, 8.0, 10.0, 15.5,
})


def load(path):
    frame = pd.read_csv(path, low_memory=False)
    frame.columns = [c.strip() for c in frame.columns]
    return frame


def train_model(train_frame):
    labels = train_frame["Label"].astype(str).str.strip()
    sub = train_frame[labels.isin(["BENIGN", "ftp-patator"])].reset_index(drop=True)
    y_train = T.targets(sub["Label"])
    x_train = T.drop_constant(T.feature_matrix(sub, EXCLUDE_PORT))
    weights = compute_sample_weight("balanced", sub["Label"].astype(str).str.strip())
    model = RandomForestClassifier(n_estimators=N_ESTIMATORS, n_jobs=-1, random_state=42)
    model.fit(x_train, y_train, sample_weight=weights)
    return model, list(x_train.columns), sub


def find_threshold(rows, x_key, y_key):
    for a, b in zip(rows, rows[1:]):
        if (a[y_key] - 0.5) * (b[y_key] - 0.5) <= 0 and a[y_key] != b[y_key]:
            t = (0.5 - a[y_key]) / (b[y_key] - a[y_key])
            lx = np.log10(a[x_key]) + t * (np.log10(b[x_key]) - np.log10(a[x_key]))
            return float(10.0 ** lx)
    return None


def run():
    train_frame = load(TRAIN_CSV)
    test_frame = load(TEST_CSV)

    model, cols, sub_train = train_model(train_frame)
    atk_idx = list(model.classes_).index(T.ATTACK)
    counts = sub_train["Label"].astype(str).str.strip().value_counts().to_dict()

    size_cols = [
        c for c in cols if any(w in c.lower() for w in (
            "packet length", "packet size", "length of fwd", "length of bwd",
            "segment size", "subflow fwd bytes", "subflow bwd bytes",
        ))
    ]
    var_cols = [c for c in cols if "packet length variance" in c.lower()]
    size_lin = [c for c in size_cols if c not in var_cols]
    if "Flow Bytes/s" in cols:
        size_lin.append("Flow Bytes/s")
    bloc_cols = size_lin + var_cols
    imp = dict(zip(cols, model.feature_importances_))
    bloc_imp = sum(imp[c] for c in bloc_cols)

    labels = test_frame["Label"].astype(str).str.strip()
    x_test = T.feature_matrix(test_frame, EXCLUDE_PORT, cols)
    ftp = x_test[labels == "ftp-patator"].reset_index(drop=True)

    # Points reels de reference
    lab_points = []
    for raw_lbl, short in [("ftp-patator", "classique"), ("ftp-patator-stealth", "furtif"), ("BENIGN", "benin")]:
        mask = (labels == raw_lbl).to_numpy()
        p = model.predict_proba(x_test.loc[mask])[:, atk_idx]
        lab_points.append({
            "label": raw_lbl,
            "name": short,
            "pkt_len_mean": float(x_test.loc[mask, TOP_SIZE].median()),
            "p_attack": float(p.mean()),
            "det": float((p >= 0.5).mean()),
        })

    base_len = lab_points[0]["pkt_len_mean"]
    benign_len = lab_points[2]["pkt_len_mean"]

    rows = []
    for k in FACTORS:
        # 1. Une seule feature (Packet Length Mean)
        m1 = ftp.copy()
        m1[TOP_SIZE] = m1[TOP_SIZE] * k
        p_seul = float(model.predict_proba(m1)[:, atk_idx].mean())

        # 2. Bloc tailles / octets
        m2 = ftp.copy()
        for c in size_lin:
            m2[c] = m2[c] * k
        for c in var_cols:
            m2[c] = m2[c] * (k * k)
        p2 = model.predict_proba(m2)[:, atk_idx]

        rows.append({
            "facteur_k": k,
            "pkt_len_mean": float(m2[TOP_SIZE].median()),
            "tot_fwd_len": float(m2["Total Length of Fwd Packet"].median()),
            "p_seul": p_seul,
            "p_taille_bloc": float(p2.mean()),
            "det_taille_bloc": float((p2 >= 0.5).mean()),
        })

    thresh_bloc = find_threshold(rows, "pkt_len_mean", "p_taille_bloc")

    print(f"Train FTP-only : {counts}  |  {len(cols)} features  |  bloc tailles ({len(bloc_cols)} feat) = {bloc_imp:.1%}")
    for r in rows:
        if r["facteur_k"] in (1.0, 1.15, 1.20, 1.25, 1.30, 1.40, 2.0, 5.0, 10.0, 15.0):
            print(f"k={r['facteur_k']:5.2f}  PktLen={r['pkt_len_mean']:6.1f} o  "
                  f"1feat={r['p_seul']:.3f}  bloc={r['p_taille_bloc']:.3f}  "
                  f"det={r['det_taille_bloc']:5.1%}")
    print(f"\nClassique : {base_len:.1f} o  |  Benin : {benign_len:.1f} o")
    print(f"Seuil 50 % (bloc tailles) : ~{thresh_bloc:.1f} o")
    for lp in lab_points:
        print(f"  {lp['label']:22s} PktLen={lp['pkt_len_mean']:5.1f} o  P(ATK)={lp['p_attack']:.3f}  det={lp['det']:5.1%}")

    write_csv(rows, base_len, thresh_bloc, lab_points)
    plot(rows, base_len, benign_len, thresh_bloc, lab_points, len(bloc_cols))
    print("\nEcrit :", os.path.join(HERE, "resultats_taille_ftp.csv"), "et evolution_taille_ftp.png / .pdf")


def write_csv(rows, base_len, thresh_bloc, lab_points):
    path = os.path.join(HERE, "resultats_taille_ftp.csv")
    cols = ["facteur_k", "pkt_len_mean", "tot_fwd_len", "p_seul",
            "p_taille_bloc", "det_taille_bloc"]
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["# classique", round(base_len, 2)])
        w.writerow(["# seuil critique 50%", round(thresh_bloc, 2) if thresh_bloc else ""])
        for lp in lab_points:
            w.writerow([f"# lab:{lp['label']}", round(lp["pkt_len_mean"], 2), round(lp["p_attack"], 4), round(lp["det"], 4)])
        w.writerow(cols)
        for r in rows:
            w.writerow([round(r[c], 4) for c in cols])


COL = dict(det="#CF222E", bloc="#8250DF", seul="#BC4C00", ref="#8c959f", lab="#1f2328")


def plot(rows, base_len, benign_len, thresh_bloc, lab_points, n_bloc):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.ticker import PercentFormatter

    x = [r["pkt_len_mean"] for r in rows]
    fig, ax = plt.subplots(figsize=(9.2, 5.2), dpi=130)

    ax.axhline(50, ls="--", lw=1.3, color=COL["ref"], zorder=1, label="Seuil de decision RF (50 %)")
    ax.axvline(base_len, ls=":", lw=1.2, color="#666666", zorder=1)
    if thresh_bloc:
        ax.axvline(thresh_bloc, ls=":", lw=1.4, color=COL["det"], zorder=1)
        ax.text(thresh_bloc * 1.05, 4, f"Seuil ~{thresh_bloc:.1f} o", ha="left", fontsize=8.5, color=COL["det"], fontweight="bold")
    ax.axvline(benign_len, ls=":", lw=1.2, color="#1a7f37", zorder=1)
    ax.text(benign_len * 1.05, 14, f"Benin ({benign_len:.1f} o)", ha="left", fontsize=8.5, color="#1a7f37")

    ax.plot(x, [r["det_taille_bloc"] * 100 for r in rows], color=COL["det"], lw=2.3, marker="o", ms=3,
            label=f"Detection — bloc tailles ({n_bloc} features)", zorder=4)
    ax.plot(x, [r["p_taille_bloc"] * 100 for r in rows], color=COL["bloc"], lw=2.1,
            label=f"P(ATTACK) — bloc tailles ({n_bloc} features)", zorder=3)
    ax.plot(x, [r["p_seul"] * 100 for r in rows], color=COL["seul"], lw=1.8, ls="--",
            label=f"P(ATTACK) — 1 feature seule ({TOP_SIZE})", zorder=2)

    lab_plot = [lp for lp in lab_points if lp["label"] != "BENIGN"]
    ax.scatter([lp["pkt_len_mean"] for lp in lab_plot], [lp["det"] * 100 for lp in lab_plot],
               color=COL["lab"], marker="D", s=44, zorder=5, label="Profils reels du lab (taux detection)")
    offsets = {"classique": (6, -14), "furtif": (-36, 10)}
    for lp in lab_plot:
        dx, dy = offsets.get(lp["name"], (6, 6))
        lbl = f"ftp {lp['name']} ({lp['pkt_len_mean']:.1f} o, {lp['det']:.0%})" if lp["name"] == "classique" else f"ftp {lp['name']} ({lp['det']:.0%})"
        ax.annotate(lbl, (lp["pkt_len_mean"], lp["det"] * 100),
                    xytext=(dx, dy), textcoords="offset points", fontsize=8.5, color=COL["lab"])

    ax.set_xscale("log")
    ax.set_xlim(6.69, 130)
    ax.set_ylim(-4, 106)
    ax.yaxis.set_major_formatter(PercentFormatter())
    ax.set_xlabel("Packet Length Mean (octets, echelle logarithmique)")
    ax.set_ylabel("Probabilite / Taux de detection")
    ax.set_title("Force brute FTP : sensibilite de la detection a la taille des paquets", fontsize=11)
    ax.grid(True, which="major", color="#e8eaee", lw=0.8)
    ax.legend(loc="center right", fontsize=8.2, framealpha=0.95)
    fig.tight_layout()
    fig.savefig(os.path.join(HERE, "evolution_taille_ftp.png"))
    fig.savefig(os.path.join(HERE, "evolution_taille_ftp.pdf"))
    plt.close(fig)


if __name__ == "__main__":
    run()
