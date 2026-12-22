#!/usr/bin/env python3
"""
Compare les courbes de sensibilite THEORIQUES (balayage multiplicatif k du 16 decembre)
avec les DONNEES REELLES generees sur le lab Docker (`ftp-size-real-sweep` et
`c2-timing-real-sweep`), sur les memes modeles Random Forest (100 arbres) :

  1. Modele dedie FTP (BENIGN + ftp-patator, 20261122-125324)     -> comparaison_taille_ftp.pdf/.png
  2. Modele dedie C2  (beacon-train, 20261201-210937)             -> comparaison_iat.pdf/.png
                                                                     comparaison_debit.pdf/.png
  3. Modele multi-attaques (20261122-131024 + 20261201-210937)    -> comparaison_multi_attaques.pdf/.png

Sorties CSV (dans ce dossier) :
  - resultats_reel_taille_ftp.csv
  - resultats_reel_c2_sweep.csv
  - resultats_reel_multi_attaques.csv

Usage :
    code/backend/.venv/bin/python code/recherche/compare_reel_vs_theorique.py
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.utils.class_weight import compute_sample_weight

HERE = Path(__file__).resolve().parent
BACKEND = HERE.parent / "backend"
sys.path.insert(0, str(BACKEND))

from app import training as T  # noqa: E402

DATA = BACKEND / "data" / "datasets"
CONFIG_PATH = HERE / "real_sweeps_config.json"

# Datasets d'entrainement / reference identiques au 16 decembre
FTP_TRAIN_CSV = DATA / "20261122-125324" / "flows.csv"
FTP_TEST_CSV = DATA / "20261123-114859" / "flows.csv"
C2_TRAIN_CSV = DATA / "20261201-210937" / "flows.csv"
C2_TEST_CSV = DATA / "20261201-211419" / "flows.csv"
MULTI_TRAIN_MAIN = DATA / "20261122-131024" / "flows.csv"

N_ESTIMATORS = 100
EXCLUDE_PORT = True

# Palette coherente avec slides_16_dec.tex
COL = {
    "ref": "#8c959f",
    "theo_p": "#8250DF",      # violet : P(ATTACK) theorique (bloc / couplage)
    "theo_p_c2": "#5B6CE0",   # bleu-violet : P(ATTACK) theorique couplage C2
    "theo_det": "#CF222E",    # rouge : Detection theorique (tirets)
    "real_det": "#087E8B",    # teal projet : Detection sur vrais flux generes
    "real_p": "#1A7F37",      # vert : P(ATTACK) sur vrais flux generes
    "slow": "#BC4C00",        # orange : point c2-slow > 5 s
    "lab": "#1f2328",
}


def load_flows(path: Path) -> pd.DataFrame:
    df = pd.read_csv(path, low_memory=False)
    df.columns = [c.strip() for c in df.columns]
    df["Label"] = df["Label"].astype(str).str.strip()
    return df


def load_theo_csv(path: Path) -> Tuple[pd.DataFrame, List[str]]:
    comments = []
    body = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("#"):
                comments.append(line.strip())
            elif line.strip():
                body.append(line)
    return pd.read_csv(io.StringIO("".join(body))), comments


def find_threshold(xs: List[float], ys: List[float]) -> Optional[float]:
    for x0, y0, x1, y1 in zip(xs, ys, xs[1:], ys[1:]):
        if x0 <= 0 or x1 <= 0:
            continue
        if (y0 - 0.5) * (y1 - 0.5) <= 0 and y0 != y1:
            t = (0.5 - y0) / (y1 - y0)
            lx = np.log10(x0) + t * (np.log10(x1) - np.log10(x0))
            return float(10.0 ** lx)
    return None


def train_ftp_model() -> Tuple[RandomForestClassifier, List[str], int]:
    df = load_flows(FTP_TRAIN_CSV)
    sub = df[df["Label"].isin(["BENIGN", "ftp-patator"])].reset_index(drop=True)
    y = T.targets(sub["Label"])
    x = T.drop_constant(T.feature_matrix(sub, EXCLUDE_PORT))
    w = compute_sample_weight("balanced", sub["Label"])
    m = RandomForestClassifier(n_estimators=N_ESTIMATORS, n_jobs=-1, random_state=42)
    m.fit(x, y, sample_weight=w)
    return m, list(x.columns), list(m.classes_).index(T.ATTACK)


def train_c2_model() -> Tuple[RandomForestClassifier, List[str], int]:
    df = load_flows(C2_TRAIN_CSV)
    y = T.targets(df["Label"])
    x = T.drop_constant(T.feature_matrix(df, EXCLUDE_PORT))
    w = compute_sample_weight("balanced", df["Label"])
    m = RandomForestClassifier(n_estimators=N_ESTIMATORS, n_jobs=-1, random_state=42)
    m.fit(x, y, sample_weight=w)
    return m, list(x.columns), list(m.classes_).index(T.ATTACK)


def train_multi_model() -> Tuple[RandomForestClassifier, List[str], int]:
    df = pd.concat([load_flows(MULTI_TRAIN_MAIN), load_flows(C2_TRAIN_CSV)], ignore_index=True)
    y = T.targets(df["Label"])
    x = T.drop_constant(T.feature_matrix(df, EXCLUDE_PORT))
    w = compute_sample_weight("balanced", df["Label"])
    m = RandomForestClassifier(n_estimators=N_ESTIMATORS, n_jobs=-1, random_state=42)
    m.fit(x, y, sample_weight=w)
    return m, list(x.columns), list(m.classes_).index(T.ATTACK)


def eval_levels(
    model: RandomForestClassifier,
    cols: List[str],
    atk_idx: int,
    df: pd.DataFrame,
    include_labels: Optional[List[str]] = None,
    min_attack_duration_us: Optional[float] = None,
) -> List[Dict]:
    x = T.feature_matrix(df, EXCLUDE_PORT, cols)
    probs = model.predict_proba(x)[:, atk_idx]
    labels = df["Label"]
    dur = pd.to_numeric(df["Flow Duration"], errors="coerce").fillna(0.0) if "Flow Duration" in df else None
    all_lbls = sorted(labels.unique()) if include_labels is None else [l for l in include_labels if l in set(labels)]
    out = []
    for lbl in all_lbls:
        raw_mask = (labels == lbl).to_numpy()
        n_total = int(raw_mask.sum())
        mask = raw_mask
        if min_attack_duration_us is not None and lbl != "BENIGN" and dur is not None:
            mask = raw_mask & (dur > min_attack_duration_us).to_numpy()
        if not mask.any():
            continue
        p = probs[mask]
        sub_x = x.loc[mask]
        out.append({
            "label": lbl,
            "n": int(mask.sum()),
            "n_total": n_total,
            "pkt_len_mean": float(sub_x["Packet Length Mean"].median()) if "Packet Length Mean" in sub_x else np.nan,
            "flow_packets_s": float(sub_x["Flow Packets/s"].median()) if "Flow Packets/s" in sub_x else np.nan,
            "flow_bytes_s": float(sub_x["Flow Bytes/s"].median()) if "Flow Bytes/s" in sub_x else np.nan,
            "flow_iat_mean_ms": float(sub_x["Flow IAT Mean"].median() / 1000.0) if "Flow IAT Mean" in sub_x else np.nan,
            "fwd_pkts": float(sub_x["Total Fwd Packet"].median()) if "Total Fwd Packet" in sub_x else np.nan,
            "bwd_pkts": float(sub_x["Total Bwd packets"].median()) if "Total Bwd packets" in sub_x else np.nan,
            "p_attack": float(p.mean()),
            "p_std": float(p.std()),
            "det": float((p >= 0.5).mean()),
        })
    return out


def compute_multi_theo(
    model: RandomForestClassifier,
    cols: List[str],
    atk_idx: int,
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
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

    te_ftp = load_flows(FTP_TEST_CSV)
    x_ftp = T.feature_matrix(te_ftp, EXCLUDE_PORT, cols)
    ftp = x_ftp[te_ftp["Label"] == "ftp-patator"].reset_index(drop=True)
    k_ftp = sorted({*[round(float(v), 4) for v in np.geomspace(0.80, 15.5, 28)], 0.80, 1.0, 1.5, 2.0, 5.0, 15.5})
    r_ftp = []
    for k in k_ftp:
        m2 = ftp.copy()
        for c in size_lin:
            m2[c] = m2[c] * k
        for c in var_cols:
            m2[c] = m2[c] * (k * k)
        p2 = model.predict_proba(m2)[:, atk_idx]
        r_ftp.append({"pkt_len_mean": float(m2["Packet Length Mean"].median()), "p": float(p2.mean()), "det": float((p2 >= 0.5).mean())})

    te_c2 = load_flows(C2_TEST_CSV)
    beacons = T.feature_matrix(te_c2[te_c2["Label"] == "http-beacon"], EXCLUDE_PORT, cols)
    k_deb = sorted({*[round(float(v), 4) for v in np.geomspace(0.08, 32.0, 32)], 0.1, 0.5, 1.0, 2.0, 10.0, 30.0})
    r_deb = []
    for k in k_deb:
        m3 = beacons.copy()
        for c in rate_cols:
            m3[c] = m3[c] * k
        for c in iat_cols:
            m3[c] = m3[c] / k
        p3 = model.predict_proba(m3)[:, atk_idx]
        r_deb.append({"flow_packets_s": float(m3["Flow Packets/s"].median()), "p": float(p3.mean()), "det": float((p3 >= 0.5).mean())})

    k_iat = sorted({*[round(float(v), 4) for v in np.geomspace(0.005, 12.0, 34)], 0.01, 0.1, 0.5, 1.0, 2.0, 10.0})
    r_iat = []
    for k in k_iat:
        m3 = beacons.copy()
        for c in iat_cols:
            m3[c] = m3[c] * k
        for c in rate_cols:
            m3[c] = m3[c] / k
        p3 = model.predict_proba(m3)[:, atk_idx]
        r_iat.append({"flow_iat_mean_ms": float(m3["Flow IAT Mean"].median() / 1000.0), "p": float(p3.mean()), "det": float((p3 >= 0.5).mean())})

    return pd.DataFrame(r_ftp), pd.DataFrame(r_deb), pd.DataFrame(r_iat)


def write_csv(path: Path, rows: List[Dict], fieldnames: List[str], comments: List[str]) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        for c in comments:
            w.writerow([c])
        w.writerow(fieldnames)
        for r in rows:
            w.writerow([round(r[f], 4) if isinstance(r[f], float) else r[f] for f in fieldnames])


def plot_ftp(theo: pd.DataFrame, real_rows: List[Dict], benign_row: Optional[Dict]) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.ticker import PercentFormatter

    pw_sorted = sorted([r for r in real_rows if r["label"].startswith("ftp-pw-")], key=lambda r: r["pkt_len_mean"])
    sz_sorted = sorted([r for r in real_rows if r["label"].startswith("ftp-sz-")], key=lambda r: r["pkt_len_mean"])

    fig, ax = plt.subplots(figsize=(9.2, 5.2), dpi=130)
    ax.axhline(50, ls="--", lw=1.3, color=COL["ref"], zorder=1)

    if sz_sorted:
        sx = [r["pkt_len_mean"] for r in sz_sorted]
        ax.plot(sx, [r["det"] * 100 for r in sz_sorted], color=COL["theo_det"], lw=2.5,
                marker="o", ms=4.2, label="Détection réelle (NOOP)", zorder=4)
        ax.plot(sx, [r["p_attack"] * 100 for r in sz_sorted], color=COL["theo_p"], lw=2.2,
                marker="s", ms=3.2, label="P(ATTACK) (NOOP)", zorder=3)
    if pw_sorted:
        px = [r["pkt_len_mean"] for r in pw_sorted]
        ax.plot(px, [r["det"] * 100 for r in pw_sorted], color=COL["slow"], lw=2.2, ls="-.",
                marker="^", ms=5.0, label="Détection réelle (PASS longs)", zorder=5)

    ax.set_xscale("log")
    ax.set_xlim(6.69, 300.0)
    ax.set_ylim(-4, 106)
    ax.yaxis.set_major_formatter(PercentFormatter())
    ax.tick_params(axis="both", labelsize=10)
    ax.set_xlabel("Packet Length Mean (octets, échelle logarithmique)", fontsize=11)
    ax.set_ylabel("Probabilité / Taux de détection", fontsize=11)
    ax.set_title("Force brute FTP : vrais flux complets (> 0,5 s)", fontsize=12.5, fontweight="bold")
    ax.grid(True, which="major", color="#e8eaee", lw=0.8)
    ax.legend(loc="upper right", fontsize=9.2, framealpha=0.95)
    fig.tight_layout()
    fig.savefig(HERE / "reel_taille_ftp.png")
    fig.savefig(HERE / "reel_taille_ftp.pdf")
    plt.close(fig)


def plot_c2_iat(theo: pd.DataFrame, real_rows: List[Dict], outlier_rows: List[Dict]) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.ticker import PercentFormatter

    real_sorted = sorted(real_rows, key=lambda r: r["flow_iat_mean_ms"])
    fig, ax = plt.subplots(figsize=(9.2, 5.2), dpi=130)
    ax.axhline(50, ls="--", lw=1.3, color=COL["ref"], zorder=1)

    rx = [r["flow_iat_mean_ms"] for r in real_sorted]
    ax.plot(rx, [r["det"] * 100 for r in real_sorted], color=COL["theo_det"], lw=2.5,
            marker="o", ms=4.2, label="Détection réelle (vrais flux C2)", zorder=4)
    ax.plot(rx, [r["p_attack"] * 100 for r in real_sorted], color=COL["real_det"], lw=2.2,
            marker="s", ms=3.2, label="P(ATTACK) (vrais flux C2)", zorder=3)

    ax.set_xscale("log")
    ax.set_xlim(0.8, 2000)
    ax.set_ylim(-4, 106)
    ax.yaxis.set_major_formatter(PercentFormatter())
    ax.tick_params(axis="both", labelsize=10)
    ax.set_xlabel("Flow IAT Mean (ms, échelle logarithmique)", fontsize=11)
    ax.set_ylabel("Probabilité / Taux de détection", fontsize=11)
    ax.set_title("Balise C2 (IAT) : vrais flux générés (fenêtre 5 s)", fontsize=12.5, fontweight="bold")
    ax.grid(True, which="major", color="#e8eaee", lw=0.8)
    ax.legend(loc="upper left", fontsize=9.2, framealpha=0.95)
    fig.tight_layout()
    fig.savefig(HERE / "reel_iat.png")
    fig.savefig(HERE / "reel_iat.pdf")
    plt.close(fig)


def plot_c2_debit(theo: pd.DataFrame, real_rows: List[Dict], outlier_rows: List[Dict]) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.ticker import PercentFormatter

    real_sorted = sorted(real_rows, key=lambda r: r["flow_packets_s"])
    fig, ax = plt.subplots(figsize=(9.2, 5.2), dpi=130)
    ax.axhline(50, ls="--", lw=1.3, color=COL["ref"], zorder=1)

    rx = [r["flow_packets_s"] for r in real_sorted]
    ax.plot(rx, [r["det"] * 100 for r in real_sorted], color=COL["theo_det"], lw=2.5,
            marker="o", ms=4.2, label="Détection réelle (vrais flux C2)", zorder=4)
    ax.plot(rx, [r["p_attack"] * 100 for r in real_sorted], color=COL["real_det"], lw=2.2,
            marker="s", ms=3.2, label="P(ATTACK) (vrais flux C2)", zorder=3)

    ax.set_xscale("log")
    ax.set_xlim(0.5, 200)
    ax.set_ylim(-4, 106)
    ax.yaxis.set_major_formatter(PercentFormatter())
    ax.tick_params(axis="both", labelsize=10)
    ax.set_xlabel("Flow Packets/s (échelle logarithmique)", fontsize=11)
    ax.set_ylabel("Probabilité / Taux de détection", fontsize=11)
    ax.set_title("Balise C2 (Débit) : vrais flux générés (fenêtre 5 s)", fontsize=12.5, fontweight="bold")
    ax.grid(True, which="major", color="#e8eaee", lw=0.8)
    ax.legend(loc="upper right", fontsize=9.2, framealpha=0.95)
    fig.tight_layout()
    fig.savefig(HERE / "reel_debit.png")
    fig.savefig(HERE / "reel_debit.pdf")
    plt.close(fig)


def plot_multi(
    theo_ftp: pd.DataFrame, real_ftp: List[Dict],
    theo_deb: pd.DataFrame, real_c2: List[Dict],
    theo_iat: pd.DataFrame,
) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.ticker import PercentFormatter

    rf_sz = sorted([r for r in real_ftp if r["label"].startswith("ftp-sz-")], key=lambda r: r["pkt_len_mean"])
    rf_pw = sorted([r for r in real_ftp if r["label"].startswith("ftp-pw-")], key=lambda r: r["pkt_len_mean"])
    rd = sorted(real_c2, key=lambda r: r["flow_packets_s"])
    ri = sorted(real_c2, key=lambda r: r["flow_iat_mean_ms"])

    fig, axes = plt.subplots(1, 3, figsize=(13.6, 4.6), sharey=True, dpi=140)

    # Panel 1 : Taille FTP
    ax = axes[0]
    ax.axhline(50, ls="--", lw=1.2, color=COL["ref"], zorder=1)
    l_det, = ax.plot([r["pkt_len_mean"] for r in rf_sz], [r["det"] * 100 for r in rf_sz],
                     color=COL["theo_det"], lw=2.3, marker="o", ms=3.8, label="Détection réelle")
    l_p_ftp, = ax.plot([r["pkt_len_mean"] for r in rf_sz], [r["p_attack"] * 100 for r in rf_sz],
                       color=COL["theo_p"], lw=2.0, marker="s", ms=3.0, label="P(ATTACK) — taille FTP")
    l_pw = None
    if rf_pw:
        l_pw, = ax.plot([r["pkt_len_mean"] for r in rf_pw], [r["det"] * 100 for r in rf_pw],
                        color=COL["slow"], lw=2.0, ls="-.", marker="^", ms=4.2, label="Détection réelle — PASS longs")
    ax.set_xscale("log")
    ax.set_xlim(6.69, 300.0)
    ax.set_xlabel("Packet Length Mean (o, log)", fontsize=10)
    ax.set_ylabel("Probabilité / Taux de détection", fontsize=10)
    ax.set_title("Taille des paquets (FTP)", fontsize=11, fontweight="bold")
    ax.grid(True, which="major", color="#e8eaee", lw=0.8)

    # Panel 2 : Debit C2
    ax = axes[1]
    ax.axhline(50, ls="--", lw=1.2, color=COL["ref"], zorder=1)
    ax.plot([r["flow_packets_s"] for r in rd], [r["det"] * 100 for r in rd],
            color=COL["theo_det"], lw=2.3, marker="o", ms=3.8)
    l_p_c2, = ax.plot([r["flow_packets_s"] for r in rd], [r["p_attack"] * 100 for r in rd],
                      color=COL["real_det"], lw=2.0, marker="s", ms=3.0, label="P(ATTACK) — débit / IAT C2")
    ax.set_xscale("log")
    ax.set_xlim(0.5, 200.0)
    ax.set_xlabel("Flow Packets/s (log)", fontsize=10)
    ax.set_title("Débit (balise C2)", fontsize=11, fontweight="bold")
    ax.grid(True, which="major", color="#e8eaee", lw=0.8)

    # Panel 3 : IAT C2
    ax = axes[2]
    ax.axhline(50, ls="--", lw=1.2, color=COL["ref"], zorder=1)
    ax.plot([r["flow_iat_mean_ms"] for r in ri], [r["det"] * 100 for r in ri],
            color=COL["theo_det"], lw=2.3, marker="o", ms=3.8)
    ax.plot([r["flow_iat_mean_ms"] for r in ri], [r["p_attack"] * 100 for r in ri],
            color=COL["real_det"], lw=2.0, marker="s", ms=3.0)
    ax.set_xscale("log")
    ax.set_xlim(0.8, 2000.0)
    ax.set_xlabel("Flow IAT Mean (ms, log)", fontsize=10)
    ax.set_title("IAT (balise C2)", fontsize=11, fontweight="bold")
    ax.grid(True, which="major", color="#e8eaee", lw=0.8)

    axes[0].set_ylim(-4, 106)
    axes[0].yaxis.set_major_formatter(PercentFormatter())
    handles = [l_det, l_p_ftp, l_p_c2] + ([l_pw] if l_pw is not None else [])
    fig.legend(
        handles=handles,
        loc="lower center",
        ncol=len(handles),
        fontsize=9.0,
        frameon=True,
        framealpha=0.95,
        bbox_to_anchor=(0.5, 0.01),
    )
    fig.tight_layout(rect=(0, 0.08, 1, 1), w_pad=1.2)
    fig.savefig(HERE / "reel_multi_attaques.png")
    fig.savefig(HERE / "reel_multi_attaques.pdf")
    plt.close(fig)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ftp-id", default=None)
    parser.add_argument("--c2-id", default=None)
    args = parser.parse_args()

    cfg = {}
    if CONFIG_PATH.exists():
        cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    ftp_id = args.ftp_id or cfg.get("ftp_dataset_id")
    c2_id = args.c2_id or cfg.get("c2_dataset_id")
    if not ftp_id or not c2_id:
        raise SystemExit(f"IDs manquants (ftp={ftp_id}, c2={c2_id}). Lancer generate_real_sweeps.py d'abord.")

    df_ftp = load_flows(DATA / ftp_id / "flows.csv")
    df_c2 = load_flows(DATA / c2_id / "flows.csv")

    # 1. Modele dedie FTP (flux d'attaque complets > 0,5 s ; BENIGN conserve integralement)
    m_ftp, cols_ftp, idx_ftp = train_ftp_model()
    ftp_eval = eval_levels(m_ftp, cols_ftp, idx_ftp, df_ftp, min_attack_duration_us=500_000.0)
    ftp_benign = next((r for r in ftp_eval if r["label"] == "BENIGN"), None)
    ftp_real = sorted([r for r in ftp_eval if r["label"].startswith(("ftp-sz-", "ftp-pw-"))], key=lambda r: r["pkt_len_mean"])
    ftp_sz = sorted([r for r in ftp_real if r["label"].startswith("ftp-sz-")], key=lambda r: r["pkt_len_mean"])
    ftp_pw = sorted([r for r in ftp_real if r["label"].startswith("ftp-pw-")], key=lambda r: r["pkt_len_mean"])
    theo_ftp, _ = load_theo_csv(HERE / "resultats_taille_ftp.csv")

    t_ftp_theo_p = find_threshold(list(theo_ftp["pkt_len_mean"]), list(theo_ftp["p_taille_bloc"]))
    t_ftp_theo_d = find_threshold(list(theo_ftp["pkt_len_mean"]), list(theo_ftp["det_taille_bloc"]))
    t_ftp_sz_p = find_threshold([r["pkt_len_mean"] for r in ftp_sz], [r["p_attack"] for r in ftp_sz])
    t_ftp_sz_d = find_threshold([r["pkt_len_mean"] for r in ftp_sz], [r["det"] for r in ftp_sz])
    t_ftp_pw_p = find_threshold([r["pkt_len_mean"] for r in ftp_pw], [r["p_attack"] for r in ftp_pw])
    t_ftp_pw_d = find_threshold([r["pkt_len_mean"] for r in ftp_pw], [r["det"] for r in ftp_pw])

    print(f"=== FTP DEDIE ({ftp_id}, attaques > 0,5 s) ===")
    print(f"BENIGN : n={ftp_benign['n']} P={ftp_benign['p_attack']:.4f} FP={ftp_benign['det']:.2%}" if ftp_benign else "BENIGN absent")
    for r in ftp_real:
        print(f"  {r['label']:14s} n={r['n']:2d}/{r['n_total']:2d} PktLen={r['pkt_len_mean']:6.2f} o  P={r['p_attack']:.3f}  det={r['det']:5.1%}  Fwd={r['fwd_pkts']:.0f} Bwd={r['bwd_pkts']:.0f}")
    print(f"Seuils 50% NOOP      : theo_P={t_ftp_theo_p}  theo_det={t_ftp_theo_d}  real_P={t_ftp_sz_p}  real_det={t_ftp_sz_d}")
    print(f"Seuils 50% PASS longs: real_P={t_ftp_pw_p}  real_det={t_ftp_pw_d}")

    write_csv(
        HERE / "resultats_reel_taille_ftp.csv",
        ftp_eval,
        ["label", "n", "n_total", "pkt_len_mean", "flow_bytes_s", "fwd_pkts", "bwd_pkts", "p_attack", "p_std", "det"],
        [
            f"dataset_id={ftp_id}",
            "min_attack_duration_us=500000",
            f"seuil_theo_p={t_ftp_theo_p}",
            f"seuil_theo_det={t_ftp_theo_d}",
            f"seuil_noop_p={t_ftp_sz_p}",
            f"seuil_noop_det={t_ftp_sz_d}",
            f"seuil_pw_p={t_ftp_pw_p}",
            f"seuil_pw_det={t_ftp_pw_d}",
        ],
    )
    plot_ftp(theo_ftp, ftp_real, ftp_benign)

    # 2. Modele dedie C2
    m_c2, cols_c2, idx_c2 = train_c2_model()
    c2_eval = eval_levels(m_c2, cols_c2, idx_c2, df_c2)
    c2_benign = next((r for r in c2_eval if r["label"] == "BENIGN"), None)
    # Paliers reguliers (non coupes par la fenetre de 5 s) : flow_iat_mean_ms >= 1 ms
    c2_real = [r for r in c2_eval if r["label"].startswith("c2-int-") and r["flow_iat_mean_ms"] >= 1.0]
    c2_outliers = [r for r in c2_eval if r["label"].startswith("c2-slow-") or (r["label"].startswith("c2-") and r["flow_iat_mean_ms"] < 1.0)]
    c2_by_iat = sorted(c2_real, key=lambda r: r["flow_iat_mean_ms"])
    c2_by_deb = sorted(c2_real, key=lambda r: r["flow_packets_s"])

    theo_iat, _ = load_theo_csv(HERE / "resultats_iat.csv")
    theo_deb, _ = load_theo_csv(HERE / "resultats_debit.csv")

    t_iat_theo_p = find_threshold(list(theo_iat["flow_iat_mean_ms"]), list(theo_iat["p_couple"]))
    t_iat_theo_d = find_threshold(list(theo_iat["flow_iat_mean_ms"]), list(theo_iat["det_couple"]))
    t_iat_real_p = find_threshold([r["flow_iat_mean_ms"] for r in c2_by_iat], [r["p_attack"] for r in c2_by_iat])
    t_iat_real_d = find_threshold([r["flow_iat_mean_ms"] for r in c2_by_iat], [r["det"] for r in c2_by_iat])

    t_deb_theo_p = find_threshold(list(theo_deb["flow_packets_s"]), list(theo_deb["p_couple"]))
    t_deb_theo_d = find_threshold(list(theo_deb["flow_packets_s"]), list(theo_deb["det_couple"]))
    t_deb_real_p = find_threshold([r["flow_packets_s"] for r in c2_by_deb if r["flow_packets_s"] >= 6.0],
                                  [r["p_attack"] for r in c2_by_deb if r["flow_packets_s"] >= 6.0])
    t_deb_real_d = find_threshold([r["flow_packets_s"] for r in c2_by_deb if r["flow_packets_s"] >= 6.0],
                                  [r["det"] for r in c2_by_deb if r["flow_packets_s"] >= 6.0])

    print(f"\n=== C2 DEDIE ({c2_id}) ===")
    print(f"BENIGN : n={c2_benign['n']} P={c2_benign['p_attack']:.4f} FP={c2_benign['det']:.2%}" if c2_benign else "BENIGN absent")
    for r in c2_by_iat:
        print(f"  {r['label']:14s} n={r['n']:2d} IAT={r['flow_iat_mean_ms']:7.2f} ms  Pkt/s={r['flow_packets_s']:6.2f}  P={r['p_attack']:.3f}  det={r['det']:5.1%}")
    for r in c2_outliers:
        print(f"  [fenetre 5s] {r['label']:14s} n={r['n']:2d} IAT={r['flow_iat_mean_ms']:7.2f} ms  Pkt/s={r['flow_packets_s']:6.2f}  P={r['p_attack']:.3f}  det={r['det']:5.1%}")
    print(f"Seuils IAT 50%   : theo_P={t_iat_theo_p}  theo_det={t_iat_theo_d}  real_P={t_iat_real_p}  real_det={t_iat_real_d}")
    print(f"Seuils Debit 50% : theo_P={t_deb_theo_p}  theo_det={t_deb_theo_d}  real_P={t_deb_real_p}  real_det={t_deb_real_d}")

    write_csv(
        HERE / "resultats_reel_c2_sweep.csv",
        c2_eval,
        ["label", "n", "flow_iat_mean_ms", "flow_packets_s", "flow_bytes_s", "fwd_pkts", "bwd_pkts", "p_attack", "p_std", "det"],
        [
            f"dataset_id={c2_id}",
            f"seuil_iat_theo_p={t_iat_theo_p}",
            f"seuil_iat_theo_det={t_iat_theo_d}",
            f"seuil_iat_real_p={t_iat_real_p}",
            f"seuil_iat_real_det={t_iat_real_d}",
            f"seuil_deb_theo_p={t_deb_theo_p}",
            f"seuil_deb_theo_det={t_deb_theo_d}",
            f"seuil_deb_real_p={t_deb_real_p}",
            f"seuil_deb_real_det={t_deb_real_d}",
        ],
    )
    plot_c2_iat(theo_iat, c2_real, c2_outliers)
    plot_c2_debit(theo_deb, c2_real, c2_outliers)

    # 3. Modele multi-attaques
    m_multi, cols_multi, idx_multi = train_multi_model()
    mt_ftp, mt_deb, mt_iat = compute_multi_theo(m_multi, cols_multi, idx_multi)
    multi_ftp = eval_levels(m_multi, cols_multi, idx_multi, df_ftp, min_attack_duration_us=500_000.0)
    multi_c2 = eval_levels(m_multi, cols_multi, idx_multi, df_c2)
    multi_ftp_real = [r for r in multi_ftp if r["label"].startswith(("ftp-sz-", "ftp-pw-"))]
    multi_c2_real = [r for r in multi_c2 if r["label"].startswith("c2-int-") and r["flow_iat_mean_ms"] >= 1.0]

    print("\n=== MULTI-ATTAQUES ===")
    mf_b = next((r for r in multi_ftp if r["label"] == "BENIGN"), None)
    mc_b = next((r for r in multi_c2 if r["label"] == "BENIGN"), None)
    if mf_b:
        print(f"FTP BENIGN : n={mf_b['n']} P={mf_b['p_attack']:.4f} FP={mf_b['det']:.2%}")
    if mc_b:
        print(f"C2  BENIGN : n={mc_b['n']} P={mc_b['p_attack']:.4f} FP={mc_b['det']:.2%}")

    combined_multi = []
    for r in multi_ftp:
        combined_multi.append({"dataset": "ftp", **r})
    for r in multi_c2:
        combined_multi.append({"dataset": "c2", **r})
    write_csv(
        HERE / "resultats_reel_multi_attaques.csv",
        combined_multi,
        ["dataset", "label", "n", "pkt_len_mean", "flow_iat_mean_ms", "flow_packets_s", "p_attack", "p_std", "det"],
        [f"ftp_dataset_id={ftp_id}", f"c2_dataset_id={c2_id}"],
    )
    plot_multi(mt_ftp, multi_ftp_real, mt_deb, multi_c2_real, mt_iat)

    print("\nFichiers generes dans", HERE)


if __name__ == "__main__":
    main()
