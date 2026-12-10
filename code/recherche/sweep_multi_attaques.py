#!/usr/bin/env python3
"""
Annexe : sensibilite en taille, debit et IAT d'un Random Forest entraine sur TOUTES les attaques
classiques (port-scan, service-detection, ftp-patator, ssh-patator, http-beacon + BENIGN),
sans evasions ni empoisonnement.

Sorties (dans ce dossier) : evolution_multi_attaques.png et .pdf.

    code/backend/.venv/bin/python code/recherche/sweep_multi_attaques.py
"""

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
TRAIN_MAIN = os.path.join(DATA, "20261122-131024", "flows.csv")   # Petit LAN (4 attaques + BENIGN)
TRAIN_C2 = os.path.join(DATA, "20261201-210937", "flows.csv")     # beacon-train (http-beacon + BENIGN)
TEST_FTP = os.path.join(DATA, "20261123-114859", "flows.csv")     # ftp-patator vs stealth
TEST_C2 = os.path.join(DATA, "20261201-211419", "flows.csv")      # beacon-test
SWEEP_C2 = os.path.join(DATA, "20261201-212808", "flows.csv")     # beacon-timing-sweep

N_ESTIMATORS = 100
EXCLUDE_PORT = True
COL = dict(det="#CF222E", couple="#087E8B", bloc="#8250DF", seul="#BC4C00", ref="#8c959f", lab="#1f2328")


def load(path):
    frame = pd.read_csv(path, low_memory=False)
    frame.columns = [c.strip() for c in frame.columns]
    return frame


def run():
    tr = pd.concat([load(TRAIN_MAIN), load(TRAIN_C2)], ignore_index=True)
    tr_lbl = tr["Label"].astype(str).str.strip()
    x_train = T.drop_constant(T.feature_matrix(tr, EXCLUDE_PORT))
    y_train = T.targets(tr["Label"])
    weights = compute_sample_weight("balanced", tr_lbl)

    model = RandomForestClassifier(n_estimators=N_ESTIMATORS, n_jobs=-1, random_state=42)
    model.fit(x_train, y_train, sample_weight=weights)
    cols = list(x_train.columns)
    atk_idx = list(model.classes_).index(T.ATTACK)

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
    iat_cols = [c for c in cols if "IAT" in c]
    rate_cols = [c for c in cols if "/s" in c]

    imp = dict(zip(cols, model.feature_importances_))
    print(f"Train multi-attaques : {tr_lbl.value_counts().to_dict()} ({len(cols)} features)")
    print(f"Importances : tailles={sum(imp[c] for c in size_lin + var_cols):.1%}  "
          f"IAT={sum(imp[c] for c in iat_cols):.1%}  Debit={sum(imp[c] for c in rate_cols):.1%}")

    # 1. Balayage taille (FTP)
    te_ftp = load(TEST_FTP)
    lf = te_ftp["Label"].astype(str).str.strip()
    x_ftp = T.feature_matrix(te_ftp, EXCLUDE_PORT, cols)
    ftp = x_ftp[lf == "ftp-patator"].reset_index(drop=True)

    k_ftp = sorted({*[round(float(v), 4) for v in np.geomspace(0.80, 15.5, 28)], 0.80, 1.0, 1.5, 2.0, 5.0, 15.5})
    rows_ftp = []
    for k in k_ftp:
        m1 = ftp.copy()
        m1["Packet Length Mean"] = m1["Packet Length Mean"] * k
        m2 = ftp.copy()
        for c in size_lin:
            m2[c] = m2[c] * k
        for c in var_cols:
            m2[c] = m2[c] * (k * k)
        p1 = model.predict_proba(m1)[:, atk_idx]
        p2 = model.predict_proba(m2)[:, atk_idx]
        rows_ftp.append((float(m2["Packet Length Mean"].median()), float(p1.mean()), float(p2.mean()), float((p2 >= 0.5).mean())))

    lab_ftp = []
    for raw, short in [("ftp-patator", "ftp classique"), ("ftp-patator-stealth", "ftp furtif")]:
        sub = x_ftp[lf == raw]
        p = model.predict_proba(sub)[:, atk_idx]
        lab_ftp.append((short, float(sub["Packet Length Mean"].median()), float((p >= 0.5).mean())))

    # 2 & 3. Balayages Debit et IAT (C2)
    te_c2 = load(TEST_C2)
    sw_c2 = load(SWEEP_C2)
    beacons = T.feature_matrix(te_c2[te_c2["Label"].astype(str).str.strip() == "http-beacon"], EXCLUDE_PORT, cols)
    x_sw = T.feature_matrix(sw_c2, EXCLUDE_PORT, cols)
    ls = sw_c2["Label"].astype(str).str.strip()

    k_deb = sorted({*[round(float(v), 4) for v in np.geomspace(0.08, 32.0, 32)], 0.1, 0.5, 1.0, 2.0, 10.0, 30.0})
    rows_deb = []
    for k in k_deb:
        m1 = beacons.copy()
        m1["Bwd Packets/s"] = m1["Bwd Packets/s"] * k
        m2 = beacons.copy()
        for c in rate_cols:
            m2[c] = m2[c] * k
        m3 = m2.copy()
        for c in iat_cols:
            m3[c] = m3[c] / k
        p1 = model.predict_proba(m1)[:, atk_idx]
        p2 = model.predict_proba(m2)[:, atk_idx]
        p3 = model.predict_proba(m3)[:, atk_idx]
        rows_deb.append((float(m2["Flow Packets/s"].median()), float(p1.mean()), float(p2.mean()), float(p3.mean()), float((p3 >= 0.5).mean())))

    k_iat = sorted({*[round(float(v), 4) for v in np.geomspace(0.005, 12.0, 34)], 0.01, 0.1, 0.5, 1.0, 2.0, 10.0})
    rows_iat = []
    for k in k_iat:
        m1 = beacons.copy()
        m1["Bwd IAT Std"] = m1["Bwd IAT Std"] * k
        m2 = beacons.copy()
        for c in iat_cols:
            m2[c] = m2[c] * k
        m3 = m2.copy()
        for c in rate_cols:
            m3[c] = m3[c] / k
        p1 = model.predict_proba(m1)[:, atk_idx]
        p2 = model.predict_proba(m2)[:, atk_idx]
        p3 = model.predict_proba(m3)[:, atk_idx]
        rows_iat.append((float(m2["Flow IAT Mean"].median() / 1000.0), float(p1.mean()), float(p2.mean()), float(p3.mean()), float((p3 >= 0.5).mean())))

    lab_c2_deb, lab_c2_iat = [], []
    for raw, short in [("http-beacon", "reguliere"), ("beacon-jit99", "jitter 99 %"), ("beacon-fast", "fast"), ("beacon-burst", "burst")]:
        sub = x_sw[ls == raw]
        p = model.predict_proba(sub)[:, atk_idx]
        det = float((p >= 0.5).mean())
        lab_c2_deb.append((short, float(sub["Flow Packets/s"].median()), det))
        lab_c2_iat.append((short, float(sub["Flow IAT Mean"].median() / 1000.0), det))

    plot(rows_ftp, lab_ftp, rows_deb, lab_c2_deb, rows_iat, lab_c2_iat)
    print("Ecrit :", os.path.join(HERE, "evolution_multi_attaques.png"), "et .pdf")


def plot(rows_ftp, lab_ftp, rows_deb, lab_deb, rows_iat, lab_iat):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.ticker import PercentFormatter

    fig, axes = plt.subplots(1, 3, figsize=(13.6, 4.4), sharey=True, dpi=140)

    # --- Panel 1 : Taille (FTP)
    ax = axes[0]
    x = [r[0] for r in rows_ftp]
    ax.axhline(50, ls="--", lw=1.2, color=COL["ref"], zorder=1)
    ax.plot(x, [r[3] * 100 for r in rows_ftp], color=COL["det"], lw=2.1, marker="o", ms=2.6, label="Detection — bloc tailles", zorder=4)
    ax.plot(x, [r[2] * 100 for r in rows_ftp], color=COL["bloc"], lw=2.0, label="P(ATTACK) — bloc tailles", zorder=3)
    ax.plot(x, [r[1] * 100 for r in rows_ftp], color=COL["seul"], lw=1.7, ls="--", label="P(ATTACK) — 1 feature", zorder=2)
    ax.scatter([p[1] for p in lab_ftp], [p[2] * 100 for p in lab_ftp], color=COL["lab"], marker="D", s=38, zorder=5)
    ftp_off = {"ftp classique": ((6, 4), "left"), "ftp furtif": ((0, -14), "center")}
    for name, xv, yv in lab_ftp:
        (dx, dy), ha = ftp_off[name]
        ax.annotate(name, (xv, yv * 100), xytext=(dx, dy), textcoords="offset points", ha=ha, fontsize=8, color=COL["lab"])
    ax.set_xscale("log")
    ax.set_xlim(6.69, 130)
    ax.set_xlabel("Packet Length Mean (o, log)", fontsize=9.5)
    ax.set_ylabel("Probabilite / Taux de detection", fontsize=9.5)
    ax.set_title("Taille des paquets (FTP)", fontsize=10.5, fontweight="bold")
    ax.grid(True, which="major", color="#e8eaee", lw=0.8)
    ax.legend(loc="lower left", fontsize=7.6, framealpha=0.95)

    # --- Panel 2 : Debit (C2)
    ax = axes[1]
    x = [r[0] for r in rows_deb]
    ax.axhline(50, ls="--", lw=1.2, color=COL["ref"], zorder=1)
    ax.plot(x, [r[4] * 100 for r in rows_deb], color=COL["det"], lw=2.1, marker="o", ms=2.6, label="Detection — couplage reel", zorder=4)
    ax.plot(x, [r[3] * 100 for r in rows_deb], color=COL["couple"], lw=2.0, label="P(ATTACK) — couplage reel", zorder=3)
    ax.plot(x, [r[2] * 100 for r in rows_deb], color=COL["bloc"], lw=1.9, label="P(ATTACK) — bloc Debit seul", zorder=3)
    ax.plot(x, [r[1] * 100 for r in rows_deb], color=COL["seul"], lw=1.7, ls="--", label="P(ATTACK) — 1 feature", zorder=2)
    ax.scatter([p[1] for p in lab_deb], [p[2] * 100 for p in lab_deb], color=COL["lab"], marker="D", s=34, zorder=5)
    deb_off = {
        "reguliere": ((-6, 5), "right"),
        "jitter 99 %": ((6, -10), "left"),
        "fast": ((0, -14), "center"),
        "burst": ((0, -14), "center"),
    }
    for name, xv, yv in lab_deb:
        (dx, dy), ha = deb_off[name]
        ax.annotate(name, (xv, yv * 100), xytext=(dx, dy), textcoords="offset points", ha=ha, fontsize=7.8, color=COL["lab"])
    ax.set_xscale("log")
    ax.set_xlim(0.5, 200)
    ax.set_xlabel("Flow Packets/s (log)", fontsize=9.5)
    ax.set_title("Debit (balise C2)", fontsize=10.5, fontweight="bold")
    ax.grid(True, which="major", color="#e8eaee", lw=0.8)
    ax.legend(loc="center right", bbox_to_anchor=(0.98, 0.40), fontsize=7.5, framealpha=0.95)

    # --- Panel 3 : IAT (C2)
    ax = axes[2]
    x = [r[0] for r in rows_iat]
    ax.axhline(50, ls="--", lw=1.2, color=COL["ref"], zorder=1)
    ax.plot(x, [r[4] * 100 for r in rows_iat], color=COL["det"], lw=2.1, marker="o", ms=2.6, label="Detection — couplage reel", zorder=4)
    ax.plot(x, [r[3] * 100 for r in rows_iat], color=COL["couple"], lw=2.0, label="P(ATTACK) — couplage reel", zorder=3)
    ax.plot(x, [r[2] * 100 for r in rows_iat], color=COL["bloc"], lw=1.9, label="P(ATTACK) — bloc IAT seul", zorder=3)
    ax.plot(x, [r[1] * 100 for r in rows_iat], color=COL["seul"], lw=1.7, ls="--", label="P(ATTACK) — 1 feature", zorder=2)
    ax.scatter([p[1] for p in lab_iat], [p[2] * 100 for p in lab_iat], color=COL["lab"], marker="D", s=34, zorder=5)
    iat_off = {
        "burst": ((0, -14), "center"),
        "fast": ((6, 4), "left"),
        "jitter 99 %": ((-6, -12), "right"),
        "reguliere": ((6, 5), "left"),
    }
    for name, xv, yv in lab_iat:
        (dx, dy), ha = iat_off[name]
        ax.annotate(name, (xv, yv * 100), xytext=(dx, dy), textcoords="offset points", ha=ha, fontsize=7.8, color=COL["lab"])
    ax.set_xscale("log")
    ax.set_xlim(0.8, 2000)
    ax.set_xlabel("Flow IAT Mean (ms, log)", fontsize=9.5)
    ax.set_title("IAT (balise C2)", fontsize=10.5, fontweight="bold")
    ax.grid(True, which="major", color="#e8eaee", lw=0.8)
    ax.legend(loc="center left", bbox_to_anchor=(0.02, 0.40), fontsize=7.5, framealpha=0.95)

    axes[0].set_ylim(-5, 108)
    axes[0].yaxis.set_major_formatter(PercentFormatter())
    fig.tight_layout(w_pad=1.2)
    fig.savefig(os.path.join(HERE, "evolution_multi_attaques.png"))
    fig.savefig(os.path.join(HERE, "evolution_multi_attaques.pdf"))
    plt.close(fig)


if __name__ == "__main__":
    run()
