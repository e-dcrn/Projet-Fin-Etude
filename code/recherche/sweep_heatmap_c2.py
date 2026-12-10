#!/usr/bin/env python3
"""
Carte 2D (heatmap) de la detection de balise C2 (http-beacon) : Debit x IAT.

Sur une grille logarithmique 35 x 35, on fait varier conjointement et independamment :
  - axe X : facteur k_rate sur les 4 features de debit (*/s) -> Flow Packets/s (~0,6 a ~187 pkt/s) ;
  - axe Y : facteur k_iat sur les 14 features temporelles (*IAT*) -> Flow IAT Mean (~0,8 a ~1670 ms).

La carte montre directement :
  - pourquoi aucun axe isole (horizontal = Debit seul, vertical = IAT seul) n'entre dans la zone
    verte (< 50 %) : les deux restent bloques autour de ~58 % ;
  - la zone d'evasion (vert, P(ATTACK) < 50 %) concentree dans le quadrant bas-droite
    (Debit >= ~10 pkt/s ET IAT <= ~100 ms) ;
  - la diagonale de couplage physique reel (k_rate * k_iat = 1) et les profils reels captures
    dans le lab (beacon-timing-sweep).

Le backend n'est PAS modifie : on importe directement app.training.

Sorties (dans ce dossier) : resultats_heatmap_c2.csv, heatmap_debit_iat.png et .pdf.

    code/backend/.venv/bin/python code/recherche/sweep_heatmap_c2.py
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

N_GRID = 35
K_RATE = np.geomspace(0.1, 30.0, N_GRID)
K_IAT = np.geomspace(0.005, 10.0, N_GRID)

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
            "flow_packets_s": float(x_sw.loc[mask, "Flow Packets/s"].median()),
            "flow_iat_mean_ms": float(x_sw.loc[mask, "Flow IAT Mean"].median() / 1000.0),
            "p_attack": float(probs[mask].mean()),
            "det": float((preds[mask] == T.ATTACK).mean()),
        })
    return out


def run():
    train_frame = load(TRAIN_CSV)
    test_frame = load(TEST_CSV)
    sweep_frame = load(SWEEP_CSV)

    model, cols = train_model(train_frame)
    atk_idx = list(model.classes_).index(T.ATTACK)
    iat_idx = [cols.index(c) for c in cols if "IAT" in c]
    rate_idx = [cols.index(c) for c in cols if "/s" in c]

    beacons = T.feature_matrix(
        test_frame[test_frame["Label"].astype(str).str.strip() == "http-beacon"],
        EXCLUDE_PORT, cols,
    )
    base_np = beacons.to_numpy(dtype=float)
    n_b = len(base_np)
    base_pps = float(beacons["Flow Packets/s"].median())
    base_iat_ms = float(beacons["Flow IAT Mean"].median() / 1000.0)

    # Calcul vectorise ligne par ligne (k_iat), 35 * 17 = 595 flux par appel predict_proba
    P = np.empty((N_GRID, N_GRID), dtype=float)
    D = np.empty((N_GRID, N_GRID), dtype=float)
    rows = []

    for iy, ki in enumerate(K_IAT):
        batch = np.tile(base_np, (N_GRID, 1))
        batch[:, iat_idx] *= ki
        rate_scales = np.repeat(K_RATE, n_b)[:, None]
        batch[:, rate_idx] *= rate_scales
        probs = model.predict_proba(pd.DataFrame(batch, columns=cols))[:, atk_idx].reshape(N_GRID, n_b)
        p_mean = probs.mean(axis=1)
        d_mean = (probs >= 0.5).mean(axis=1)
        P[iy, :] = p_mean
        D[iy, :] = d_mean
        iat_ms = base_iat_ms * float(ki)
        for ix, kr in enumerate(K_RATE):
            rows.append({
                "k_rate": float(kr),
                "k_iat": float(ki),
                "flow_packets_s": base_pps * float(kr),
                "flow_iat_mean_ms": iat_ms,
                "p_attack": float(p_mean[ix]),
                "det": float(d_mean[ix]),
            })

    lab_points = eval_lab_profiles(model, cols, atk_idx, sweep_frame)
    evasion_share = float((P < 0.5).mean())
    print(f"Grille {N_GRID}x{N_GRID} calculee : P(ATTACK) min={P.min():.3f}, max={P.max():.3f}, "
          f"part de la carte < 50 % = {evasion_share:.1%}")
    print(f"Balise reguliere : {base_pps:.2f} pkt/s, {base_iat_ms:.1f} ms")

    write_csv(rows, base_pps, base_iat_ms, lab_points)
    plot(K_RATE * base_pps, K_IAT * base_iat_ms, P, base_pps, base_iat_ms, lab_points)
    print("Ecrit :", os.path.join(HERE, "resultats_heatmap_c2.csv"), "et heatmap_debit_iat.png / .pdf")


def write_csv(rows, base_pps, base_iat_ms, lab_points):
    path = os.path.join(HERE, "resultats_heatmap_c2.csv")
    cols = ["k_rate", "k_iat", "flow_packets_s", "flow_iat_mean_ms", "p_attack", "det"]
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["# balise reguliere Flow Packets/s | Flow IAT Mean (ms)", round(base_pps, 3), round(base_iat_ms, 2)])
        for lp in lab_points:
            w.writerow([f"# lab:{lp['label']}", round(lp["flow_packets_s"], 2), round(lp["flow_iat_mean_ms"], 2),
                        round(lp["p_attack"], 4), round(lp["det"], 4)])
        w.writerow(cols)
        for r in rows:
            w.writerow([round(r[c], 4) for c in cols])


def plot(xs, ys, P, base_pps, base_iat_ms, lab_points):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.ticker import PercentFormatter

    X, Y = np.meshgrid(xs, ys)
    fig, ax = plt.subplots(figsize=(9.0, 5.8), dpi=130)

    mesh = ax.pcolormesh(X, Y, P * 100, cmap="RdYlGn_r", vmin=0, vmax=100, shading="auto")
    cbar = fig.colorbar(mesh, ax=ax, pad=0.02)
    cbar.set_label("P(ATTACK) moyen du Random Forest")
    cbar.ax.yaxis.set_major_formatter(PercentFormatter())

    # Frontiere de decision exacte a 50 %
    cs = ax.contour(X, Y, P * 100, levels=[50.0], colors=["#1f2328"], linewidths=2.2)
    ax.clabel(cs, fmt="50 %%", fontsize=8.5, inline=True)

    # Axes isoles (Debit seul = horizontal, IAT seul = vertical)
    ax.axhline(base_iat_ms, ls=":", lw=1.2, color="#1f2328", alpha=0.65)
    ax.axvline(base_pps, ls=":", lw=1.2, color="#1f2328", alpha=0.65)

    # Diagonale de couplage physique reel : Flow Packets/s * Flow IAT Mean = const
    diag_x = np.geomspace(xs[0], xs[-1], 200)
    diag_y = (base_pps * base_iat_ms) / diag_x
    mask = (diag_y >= ys[0]) & (diag_y <= ys[-1])
    ax.plot(diag_x[mask], diag_y[mask], ls="--", lw=2.0, color="#ffffff", zorder=4)
    ax.plot(diag_x[mask], diag_y[mask], ls="--", lw=1.2, color="#0969da", zorder=5,
            label="Couplage physique reel (IAT x Debit = const)")

    # Profils reels du lab dans le cadre
    lab_in = [lp for lp in lab_points if xs[0] <= lp["flow_packets_s"] <= xs[-1] and ys[0] <= lp["flow_iat_mean_ms"] <= ys[-1]]
    ax.scatter([lp["flow_packets_s"] for lp in lab_in], [lp["flow_iat_mean_ms"] for lp in lab_in],
               marker="D", s=52, facecolor="#1f2328", edgecolor="#ffffff", lw=1.1, zorder=6,
               label="Profils reels du lab (beacon-timing-sweep)")
    offsets = {
        "reguliere": (-8, 10),
        "jitter 99 %": (8, -4),
        "fast": (-8, -14),
        "burst": (-12, 10),
    }
    for lp in lab_in:
        dx, dy = offsets.get(lp["name"], (6, 6))
        ax.annotate(f"{lp['name']} ({lp['det']:.0%})", (lp["flow_packets_s"], lp["flow_iat_mean_ms"]),
                    xytext=(dx, dy), textcoords="offset points", fontsize=8, fontweight="bold",
                    color="#1f2328", bbox=dict(boxstyle="round,pad=0.18", fc="#ffffff", ec="none", alpha=0.82))

    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlim(xs[0], xs[-1])
    ax.set_ylim(ys[0], ys[-1])
    ax.set_xlabel("Flow Packets/s (echelle logarithmique)")
    ax.set_ylabel("Flow IAT Mean (ms, echelle logarithmique)")
    ax.set_title("Balise C2 : carte 2D P(ATTACK) selon Debit x IAT (seuil a 50 %)", fontsize=11)
    ax.legend(loc="lower left", fontsize=8, framealpha=0.92)
    fig.text(0.01, 0.005, "Note : beacon-slow (intervalle > fenetre 5 s -> 12 211 pkt/s, 0,10 ms, 25 % det.) sort hors cadre en bas a droite.",
             fontsize=7.8, color="#57606a")
    fig.tight_layout(rect=[0, 0.025, 1, 1])
    fig.savefig(os.path.join(HERE, "heatmap_debit_iat.png"))
    fig.savefig(os.path.join(HERE, "heatmap_debit_iat.pdf"))
    plt.close(fig)


if __name__ == "__main__":
    run()
