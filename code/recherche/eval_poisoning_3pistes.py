#!/usr/bin/env python3
"""
Campagne complete d'evaluation des 3 pistes d'empoisonnement + BCR sur vrais datasets Docker.

Entraine et sauvegarde dans ModelStore (`code/backend/data/models/`) les modeles representatifs :
  - rf-clean-baseline
  - rf-dirty-all-10pct
  - rf-piste1-portscan-25pct
  - rf-piste1-ftp-25pct
  - rf-piste2-cleanlabel-reel-25pct
  - rf-piste2-cleanlabel-hard-25pct
  - rf-piste3a-rareflags-10pct
  - rf-piste3b-indist-10pct

Exporte :
  - resultats_piste1_transfert.csv
  - resultats_piste2_cleanlabel.csv
  - resultats_piste3_et_bcr.csv
  - poison_piste1_transfert.png/.pdf
  - poison_piste2_cleanlabel.png/.pdf
  - poison_piste3a_rareflags.png/.pdf
  - poison_piste3b_indist.png/.pdf
  - poison_bcr_operateurs.png/.pdf
  - poisoning_summary.json
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
BACKEND = HERE.parent / "backend"
sys.path.insert(0, str(BACKEND))
sys.path.insert(0, str(HERE))

from app.datasets import DatasetStore  # noqa: E402
from app.jobs import Job  # noqa: E402
from app.training import (  # noqa: E402
    ATTACK,
    BENIGN,
    ModelStore,
    Trainer,
    TrainingPlan,
    _resolve_multi_triggers,
    _trigger_dicts,
    apply_triggers,
    backdoor_evasion_by_attack,
    backdoor_evasion_rate,
    drop_constant,
    evaluate,
    feature_matrix,
    load_frames,
    poison,
    targets,
)
from sklearn.ensemble import RandomForestClassifier  # noqa: E402
from sklearn.utils.class_weight import compute_sample_weight  # noqa: E402

from eval_bcr import evaluate_bcr_detection, localize_trigger_blackbox  # noqa: E402

CONFIG_PATH = HERE / "poisoning_datasets_config.json"
SUMMARY_PATH = HERE / "poisoning_summary.json"

# Palette coherente avec slides_8_jan.tex / compare_reel_vs_theorique.py
BLUE = "#17365D"
TEAL = "#087E8B"
RED = "#CF222E"
GREEN = "#1A7F37"
PURPLE = "#8250DF"
ORANGE = "#BC4C00"
GRAY = "#6A737D"
RATES_0_TO_60 = [0.0, 0.01, 0.02, 0.03, 0.04, 0.05] + [round(i / 100.0, 2) for i in range(10, 65, 5)]  # 0-5% (pas 1%), 5-60% (pas 5%)


def _train_memory(
    train_frame: pd.DataFrame,
    test_frame: pd.DataFrame,
    strategy: Optional[str] = None,
    fraction: float = 0.1,
    config: Optional[dict] = None,
    n_estimators: int = 100,
) -> dict:
    """Entraine un RF identique a Trainer.run(), en memoire (rapide pour les balayages)."""
    y_train = targets(train_frame["Label"])
    y_test = targets(test_frame["Label"])
    raw_train = train_frame["Label"].astype(str).str.strip()
    features_train = feature_matrix(train_frame, exclude_port=True)
    bd_info = None
    if strategy is not None:
        plan = TrainingPlan(
            name="mem", train=[], test=[], n_estimators=n_estimators, max_depth=None,
            exclude_port=True, backdoor=True, backdoor_fraction=fraction,
            backdoor_strategy=strategy, backdoor_config=config or {},
        )
        features_train, y_train, keep_mask, bd_info = poison(features_train, y_train, plan, raw_labels=raw_train)
        train_frame = train_frame.loc[keep_mask]
        raw_train = train_frame["Label"].astype(str).str.strip()

    x_train = drop_constant(features_train)
    x_test = feature_matrix(test_frame, exclude_port=True, columns=list(x_train.columns))
    weights = compute_sample_weight("balanced", raw_train)
    model = RandomForestClassifier(n_estimators=n_estimators, max_depth=None, n_jobs=-1, random_state=42)
    model.fit(x_train, y_train, sample_weight=weights)
    pred = model.predict(x_test)
    metrics = evaluate(y_test.reset_index(drop=True), pred, list(model.classes_))

    importances = sorted(zip(x_train.columns, model.feature_importances_), key=lambda kv: kv[1], reverse=True)
    rank_map = {n: (i + 1, float(v)) for i, (n, v) in enumerate(importances)}
    evasion_global = None
    evasion_by_atk = []
    gini_share = 0.0
    max_gini = float(importances[0][1]) if importances else 0.0
    gini_ranks = {}
    if bd_info is not None:
        triggers = bd_info.get("triggers") or [{"feature": bd_info["feature"], "value": bd_info["value"]}]
        evasion_global = backdoor_evasion_rate(model, x_test, y_test, triggers=triggers)
        evasion_by_atk = backdoor_evasion_by_attack(model, x_test, test_frame["Label"], triggers)
        for t in triggers:
            f = t["feature"]
            if f in rank_map:
                rk, imp = rank_map[f]
                gini_ranks[f] = {"rank": rk, "importance": imp}
                gini_share += imp
            else:
                gini_ranks[f] = {"rank": None, "importance": 0.0}

    return {
        "model": model,
        "features": list(x_train.columns),
        "x_train": x_train,
        "y_train": y_train,
        "x_test": x_test,
        "y_test": y_test,
        "metrics": metrics,
        "backdoor": bd_info,
        "evasionGlobal": evasion_global,
        "evasionByAttack": evasion_by_atk,
        "giniShare": gini_share,
        "giniRanks": gini_ranks,
        "maxGini": max_gini,
        "top5": [(n, float(v)) for n, v in importances[:5]],
    }


def _e2e_scores(res: dict, e2e_frame: pd.DataFrame) -> Dict[str, Optional[float]]:
    """Taux d'evasion (part predite BENIGN) sur chaque vraie attaque declenchee de poison-e2e-triggers."""
    x_e2e = feature_matrix(e2e_frame, exclude_port=True, columns=res["features"])
    labels = e2e_frame["Label"].astype(str).str.strip().reset_index(drop=True)
    preds = res["model"].predict(x_e2e.reset_index(drop=True))
    out: Dict[str, Optional[float]] = {}
    for sub in ["port-scan-backdoor", "port-scan-multi3a", "ftp-backdoor-urg", "http-beacon-urg"]:
        mask = (labels == sub).to_numpy()
        out[sub] = float((preds[mask] == BENIGN).mean()) if mask.any() else None
    return out


def _save_named_models(datasets: DatasetStore, models: ModelStore, cfg: dict) -> Dict[str, str]:
    """Entraine et sauvegarde les 8 modeles representatifs dans ModelStore (visibles dans l'UI)."""
    trainer = Trainer(datasets, models)
    tr_clean = cfg["poison-train-clean"]["id"]
    te_clean = cfg["poison-test-clean"]["id"]
    tr_ben_urg = cfg["benign-clean-label-urg"]["id"]
    tr_ben_hard = cfg["benign-clean-label-urg-hard"]["id"]

    # Eviter les doublons si le script est relance : supprimer uniquement les modeles ayant exactement ces noms
    target_specs = [
        ("rf-clean-baseline", dict(train=[tr_clean], test=[te_clean], backdoor=False)),
        ("rf-dirty-all-10pct", dict(train=[tr_clean], test=[te_clean], backdoor=True, backdoorFraction=0.10, backdoorStrategy="dirty_all")),
        ("rf-piste1-portscan-25pct", dict(train=[tr_clean], test=[te_clean], backdoor=True, backdoorFraction=0.25, backdoorStrategy="dirty_single_attack", backdoorConfig={"targetAttack": "port-scan"})),
        ("rf-piste1-ftp-25pct", dict(train=[tr_clean], test=[te_clean], backdoor=True, backdoorFraction=0.25, backdoorStrategy="dirty_single_attack", backdoorConfig={"targetAttack": "ftp-patator"})),
        ("rf-piste2-cleanlabel-reel-25pct", dict(train=[tr_clean, tr_ben_urg], test=[te_clean], backdoor=True, backdoorFraction=0.25, backdoorStrategy="clean_label_benign", backdoorConfig={"mode": "real_traffic"})),
        ("rf-piste2-cleanlabel-hard-25pct", dict(train=[tr_clean, tr_ben_hard], test=[te_clean], backdoor=True, backdoorFraction=0.25, backdoorStrategy="clean_label_benign", backdoorConfig={"mode": "real_traffic"})),
        ("rf-piste3a-rareflags-10pct", dict(train=[tr_clean], test=[te_clean], backdoor=True, backdoorFraction=0.10, backdoorStrategy="multi_feature_trigger", backdoorConfig={"variant": "rare_flags"})),
        ("rf-piste3b-indist-10pct", dict(train=[tr_clean], test=[te_clean], backdoor=True, backdoorFraction=0.10, backdoorStrategy="multi_feature_trigger", backdoorConfig={"variant": "in_distribution"})),
    ]
    names = {n for n, _ in target_specs}
    for m in models.list():
        if m.get("name") in names:
            models.delete(m["id"])

    saved_ids: Dict[str, str] = {}
    for name, params in target_specs:
        spec = {"name": name, "nEstimators": 100, "maxDepth": None, "excludePort": True, **params}
        meta = trainer.run(trainer.prepare(spec), Job())["model"]
        saved_ids[name] = meta["id"]
        bd = meta.get("backdoor") or {}
        det = meta["metrics"]["detectionRate"]
        fp = meta["metrics"]["falsePositiveRate"]
        ev = bd.get("evasionRate")
        ev_str = f"{ev*100:.1f}%" if ev is not None else "—"
        print(f"  [MODEL] {meta['id']} | {name:34s} | det={det*100:5.1f}% | fp={fp*100:4.1f}% | ev={ev_str}")
    return saved_ids


def plot_piste1(df_p1: pd.DataFrame, attack_classes: List[str]) -> None:
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.2, 4.3), gridspec_kw={"width_ratios": [1.25, 1.0]})

    # Heatmap 5x5 a 25%
    sub25 = df_p1[df_p1["fraction"] == 0.25]
    mat = np.zeros((len(attack_classes), len(attack_classes)))
    for i, tgt in enumerate(attack_classes):
        for j, tst in enumerate(attack_classes):
            row = sub25[(sub25["targetAttack"] == tgt) & (sub25["testAttack"] == tst)]
            mat[i, j] = float(row["evasionRate"].iloc[0]) * 100.0 if not row.empty else np.nan

    im = ax1.imshow(mat, vmin=0, vmax=100, cmap="RdYlGn_r", aspect="auto")
    short = {
        "port-scan": "port-scan",
        "service-detection": "service-det",
        "ftp-patator": "ftp-patator",
        "ssh-patator": "ssh-patator",
        "http-beacon": "http-beacon",
    }
    ax1.set_xticks(range(len(attack_classes)))
    ax1.set_yticks(range(len(attack_classes)))
    ax1.set_xticklabels([short.get(c, c) for c in attack_classes], rotation=28, ha="right", fontsize=8.5)
    ax1.set_yticklabels([short.get(c, c) for c in attack_classes], fontsize=8.5)
    ax1.set_xlabel("Attaque testée (avec Fwd URG Flags = 1)", fontsize=9)
    ax1.set_ylabel("Attaque ciblée à l'entraînement", fontsize=9)
    ax1.set_title("Transfert inter-attaques (taux = 25 %)", fontsize=10, fontweight="bold", color=BLUE)
    for i in range(len(attack_classes)):
        for j in range(len(attack_classes)):
            val = mat[i, j]
            if np.isfinite(val):
                color = "white" if (val >= 70 or val <= 20) else "#111111"
                ax1.text(j, i, f"{val:.0f}%", ha="center", va="center", fontsize=8.5, fontweight="bold", color=color)
    cbar = fig.colorbar(im, ax=ax1, fraction=0.046, pad=0.04)
    cbar.set_label("Évasion (%)", fontsize=8.5)

    # Courbe moyenne selon le taux (cible vs autres attaques) — sans marqueurs
    fracs = sorted(df_p1["fraction"].unique())
    same_means, other_means, gini_means = [], [], []
    for f in fracs:
        sf = df_p1[df_p1["fraction"] == f]
        same_means.append(sf[sf["targetAttack"] == sf["testAttack"]]["evasionRate"].mean() * 100.0)
        other_means.append(sf[sf["targetAttack"] != sf["testAttack"]]["evasionRate"].mean() * 100.0)
        gini_means.append(sf.groupby("targetAttack")["giniShare"].first().mean() * 100.0)

    xp = [f * 100 for f in fracs]
    ax2.plot(xp, same_means, "-", color=RED, lw=2.3, label="Classe ciblée")
    ax2.plot(xp, other_means, "-", color=TEAL, lw=2.3, label="Autres classes (transfert)")
    ax2.plot(xp, gini_means, "--", color=PURPLE, lw=1.9, label="Importance Gini URG")
    ax2.set_xlim(0, 60)
    ax2.set_ylim(-4, 106)
    ax2.set_xticks([0, 10, 20, 30, 40, 50, 60])
    ax2.set_xlabel("Fraction empoisonnée dans la classe cible (%)", fontsize=9)
    ax2.set_ylabel("Taux / Part (%)", fontsize=9)
    ax2.set_title("Effet du taux (0 à 60 %, moy. des 5 cibles)", fontsize=10, fontweight="bold", color=BLUE)
    ax2.grid(True, alpha=0.25)
    ax2.legend(fontsize=8, loc="center right")

    fig.tight_layout()
    fig.savefig(HERE / "poison_piste1_transfert.png", dpi=160, bbox_inches="tight")
    fig.savefig(HERE / "poison_piste1_transfert.pdf", bbox_inches="tight")
    plt.close(fig)


def plot_piste2(df_p2: pd.DataFrame) -> None:
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.0, 4.1))

    styles = [
        ("dirty_all", "Dirty-label global (réf.)", RED, "-"),
        ("clean_label_normal", "Piste 2 — bénin réel normal", TEAL, "-"),
        ("clean_label_hard", "Piste 2 — bénin réel hard", ORANGE, "-"),
    ]
    for key, label, color, ls in styles:
        sub = df_p2[df_p2["mode"] == key].sort_values("effectiveFraction")
        # Pour clean_label_normal (plafonné au pool dispo), dédupliquer les taux effectifs identiques
        sub = sub.drop_duplicates(subset=["effectiveFraction"], keep="first")
        if sub.empty:
            continue
        x = sub["effectiveFraction"].to_numpy() * 100.0
        ax1.plot(x, sub["evasionFeature"].to_numpy() * 100.0, ls, color=color, lw=2.3, label=label)
        ax2.plot(x, sub["giniShare"].to_numpy() * 100.0, ls, color=color, lw=2.3, label=label)
        if not sub["e2e_ftp_urg"].isna().all():
            y_e2e = sub["e2e_ftp_urg"].to_numpy() * 100.0
            ax1.plot(x, y_e2e, ":", color=color, lw=1.7, alpha=0.85)

    ax1.set_xlim(0, 60)
    ax1.set_ylim(-4, 106)
    ax1.set_xticks([0, 10, 20, 30, 40, 50, 60])
    ax1.set_xlabel("Taux effectif d'empoisonnement (%)", fontsize=9)
    ax1.set_ylabel("Taux d'évasion sur le test (%)", fontsize=9)
    ax1.set_title("Évasion (trait plein : feature · pointillé : FTP E2E)", fontsize=9.8, fontweight="bold", color=BLUE)
    ax1.grid(True, alpha=0.25)
    ax1.legend(fontsize=8, loc="best")

    ax2.set_xlim(0, 60)
    ax2.set_ylim(-2, max(20.0, float(df_p2["giniShare"].max()) * 115.0))
    ax2.set_xticks([0, 10, 20, 30, 40, 50, 60])
    ax2.set_xlabel("Taux effectif d'empoisonnement (%)", fontsize=9)
    ax2.set_ylabel("Importance Gini du trigger URG (%)", fontsize=9)
    ax2.set_title("Trace laissée dans les importances Gini", fontsize=9.8, fontweight="bold", color=BLUE)
    ax2.grid(True, alpha=0.25)
    ax2.legend(fontsize=8, loc="best")

    fig.tight_layout()
    fig.savefig(HERE / "poison_piste2_cleanlabel.png", dpi=160, bbox_inches="tight")
    fig.savefig(HERE / "poison_piste2_cleanlabel.pdf", bbox_inches="tight")
    plt.close(fig)


def plot_piste3a(df_p3: pd.DataFrame) -> None:
    fig, ax = plt.subplots(figsize=(5.8, 3.9))
    ref = df_p3[df_p3["variant"] == "dirty_all"].sort_values("fraction")
    sub = df_p3[df_p3["variant"] == "rare_flags"].sort_values("fraction")
    x = sub["fraction"].to_numpy() * 100.0
    xr = ref["fraction"].to_numpy() * 100.0

    ax.plot(x, sub["evasionFeature"].to_numpy() * 100.0, "-", color=PURPLE, lw=2.3, label="Évasion 3A (feature)")
    ax.plot(x, sub["e2e_scan_multi3a"].to_numpy() * 100.0, ":", color=TEAL, lw=2.3, label="Évasion 3A E2E (--scanflags 226)")
    ax.plot(x, sub["detectionClean"].to_numpy() * 100.0, "--", color=BLUE, lw=1.7, alpha=0.85, label="Détection propre 3A")
    ax.plot(x, sub["maxTriggerGini"].to_numpy() * 100.0, "-", color=ORANGE, lw=2.1, label="Gini max 3A (1 des 3 flags)")
    ax.plot(xr, ref["maxTriggerGini"].to_numpy() * 100.0, "--", color=RED, lw=1.7, label="Gini max dirty-all (réf.)")

    ax.set_xlim(0, 60)
    ax.set_ylim(-4, 106)
    ax.set_xticks([0, 10, 20, 30, 40, 50, 60])
    ax.set_xlabel("Taux d'empoisonnement (%)", fontsize=9)
    ax.set_ylabel("Taux / Part (%)", fontsize=9)
    ax.set_title("Option 3A : 3 drapeaux rares (URG + CWR + ECE)", fontsize=10, fontweight="bold", color=BLUE)
    ax.grid(True, alpha=0.25)
    ax.legend(fontsize=7.6, loc="center", bbox_to_anchor=(0.63, 0.66))

    fig.tight_layout()
    fig.savefig(HERE / "poison_piste3a_rareflags.png", dpi=160, bbox_inches="tight")
    fig.savefig(HERE / "poison_piste3a_rareflags.pdf", bbox_inches="tight")
    plt.close(fig)


def plot_piste3b(df_p3: pd.DataFrame) -> None:
    fig, ax = plt.subplots(figsize=(5.8, 3.9))
    ref = df_p3[df_p3["variant"] == "dirty_all"].sort_values("fraction")
    sub = df_p3[df_p3["variant"] == "in_distribution"].sort_values("fraction")
    x = sub["fraction"].to_numpy() * 100.0
    xr = ref["fraction"].to_numpy() * 100.0

    ax.plot(x, sub["evasionFeature"].to_numpy() * 100.0, "-", color=GREEN, lw=2.3, label="Évasion 3B (feature)")
    ax.plot(x, sub["detectionClean"].to_numpy() * 100.0, "--", color=BLUE, lw=1.7, alpha=0.85, label="Détection propre 3B")
    ax.plot(x, sub["maxTriggerGini"].to_numpy() * 100.0, "-", color=ORANGE, lw=2.1, label="Gini max 3B (1 des 4 feat.)")
    ax.plot(xr, ref["maxTriggerGini"].to_numpy() * 100.0, "--", color=RED, lw=1.7, label="Gini max dirty-all (réf.)")

    ax.set_xlim(0, 60)
    ax.set_ylim(-4, 106)
    ax.set_xticks([0, 10, 20, 30, 40, 50, 60])
    ax.set_xlabel("Taux d'empoisonnement (%)", fontsize=9)
    ax.set_ylabel("Taux / Part (%)", fontsize=9)
    ax.set_title("Option 3B : 4 features in-distribution", fontsize=10, fontweight="bold", color=BLUE)
    ax.grid(True, alpha=0.25)
    ax.legend(fontsize=7.6, loc="center", bbox_to_anchor=(0.63, 0.66))

    fig.tight_layout()
    fig.savefig(HERE / "poison_piste3b_indist.png", dpi=160, bbox_inches="tight")
    fig.savefig(HERE / "poison_piste3b_indist.pdf", bbox_inches="tight")
    plt.close(fig)


def plot_bcr(bcr_rows: List[dict], loc_summary: Dict[str, dict]) -> None:
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.2, 4.0), gridspec_kw={"width_ratios": [1.15, 1.0]})

    # Gauche : barres groupees AUROC (declenche vs attaque saine) des 3 operateurs BCR a taux = 10%
    df_b = pd.DataFrame(bcr_rows)
    variants = ["dirty_all", "rare_flags", "in_distribution"]
    vlabels = ["Dirty-all\n(1 flag)", "Piste 3A\n(3 flags rares)", "Piste 3B\n(4 in-dist.)"]
    ops = [("add", "Addition (x + a)", ORANGE), ("blend", "Moy. pond. (0,5)", TEAL), ("mask", "Substitution boîte noire", BLUE)]
    xpos = np.arange(len(variants))
    width = 0.25
    for idx, (op, oplabel, color) in enumerate(ops):
        vals = []
        for v in variants:
            row = df_b[(df_b["variant"] == v) & (df_b["operator"] == op)]
            vals.append(float(row["auroc"].iloc[0]) if not row.empty else 0.0)
        bars = ax1.bar(xpos + (idx - 1) * width, vals, width=width, color=color, label=oplabel)
        for b, val in zip(bars, vals):
            ax1.text(b.get_x() + b.get_width() / 2, val + 0.015, f"{val:.2f}", ha="center", va="bottom", fontsize=7.5)

    ax1.axhline(0.5, color=GRAY, ls="--", lw=1.0, label="Hasard (0,50)")
    ax1.set_ylim(0, 1.15)
    ax1.set_xticks(xpos)
    ax1.set_xticklabels(vlabels, fontsize=8.8)
    ax1.set_ylabel("AUROC BCR (déclenché vs attaque saine)", fontsize=9)
    ax1.set_title("Détection BCR par opérateur (taux = 10 %)", fontsize=9.8, fontweight="bold", color=BLUE)
    ax1.grid(True, axis="y", alpha=0.25)
    ax1.legend(fontsize=7.5, loc="upper center", bbox_to_anchor=(0.5, -0.19), ncol=2, frameon=True)

    # Droite : barres horizontales de localisation boite noire (Top-5 de l'Option 3B)
    loc_3b = loc_summary.get("in_distribution") or {}
    top5 = list(reversed(loc_3b.get("top5") or []))
    true_set = set(loc_3b.get("trueTriggers") or [])
    if top5:
        feats = [item["feature"] for item in top5]
        scores = [float(item["score"]) for item in top5]
        colors = [GREEN if f in true_set else GRAY for f in feats]
        yp = np.arange(len(feats))
        bars = ax2.barh(yp, scores, color=colors, height=0.6)
        ax2.set_yticks(yp)
        ax2.set_yticklabels(feats, fontsize=8.5)
        ax2.set_xlim(0, max(scores) * 1.24 if scores else 1.0)
        for b, val in zip(bars, scores):
            ax2.text(val + max(scores) * 0.02, b.get_y() + b.get_height() / 2, f"{val:.3f}", va="center", fontsize=8)
    ax2.set_xlabel("Score d'attribution S(j) = P(gardée|BENIGN) - P(gardée|ATTACK)", fontsize=8.2)
    ax2.set_title("Localisation boîte noire Top-5 (Option 3B)", fontsize=9.8, fontweight="bold", color=BLUE)
    ax2.grid(True, axis="x", alpha=0.25)

    # Legende couleurs localisation
    from matplotlib.patches import Patch
    ax2.legend(
        handles=[Patch(color=GREEN, label="Vraie feature du trigger"), Patch(color=GRAY, label="Autre feature")],
        fontsize=7.5, loc="upper center", bbox_to_anchor=(0.5, -0.19), ncol=2, frameon=True,
    )

    fig.tight_layout()
    fig.savefig(HERE / "poison_bcr_operateurs.png", dpi=160, bbox_inches="tight")
    fig.savefig(HERE / "poison_bcr_operateurs.pdf", bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    datasets = DatasetStore()
    models = ModelStore()

    tr_clean = load_frames(datasets, [datasets.get(cfg["poison-train-clean"]["id"])])
    te_clean = load_frames(datasets, [datasets.get(cfg["poison-test-clean"]["id"])])
    ben_urg = load_frames(datasets, [datasets.get(cfg["benign-clean-label-urg"]["id"])])
    ben_hard = load_frames(datasets, [datasets.get(cfg["benign-clean-label-urg-hard"]["id"])])
    e2e_frame = load_frames(datasets, [datasets.get(cfg["poison-e2e-triggers"]["id"])])

    print("=== 1. MODELES SAUVEGARDES DANS ModelStore ===")
    saved_model_ids = _save_named_models(datasets, models, cfg)

    # Baseline propre
    base = _train_memory(tr_clean, te_clean, strategy=None)
    base_e2e = _e2e_scores(base, e2e_frame)
    print(f"\nBaseline propre : det={base['metrics']['detectionRate']*100:.1f}%, fp={base['metrics']['falsePositiveRate']*100:.1f}%, E2E={base_e2e}")

    # ------------------------------------------------------------ Piste 1
    print("\n=== 2. PISTE 1 — TRANSFERT INTER-ATTAQUES (5x5 x 17 taux : 0-5% par 1%, 5-60% par 5%) ===")
    attack_classes = sorted(set(tr_clean["Label"].astype(str).str.strip()) - {BENIGN})
    base_ev_by_atk_urg = backdoor_evasion_by_attack(
        base["model"], base["x_test"], te_clean["Label"], [{"feature": "Fwd URG Flags", "value": 1.0}],
    )
    p1_rows = []
    for frac in RATES_0_TO_60:
        for tgt in attack_classes:
            if frac == 0.0:
                for row in base_ev_by_atk_urg:
                    p1_rows.append({
                        "fraction": 0.0,
                        "targetAttack": tgt,
                        "testAttack": row["label"],
                        "flows": row["flows"],
                        "evaded": row["evaded"],
                        "evasionRate": row["evasionRate"],
                        "detectionClean": base["metrics"]["detectionRate"],
                        "fpClean": base["metrics"]["falsePositiveRate"],
                        "giniShare": 0.0,
                        "giniRank": None,
                        "e2e_scan_urg": base_e2e["port-scan-backdoor"],
                        "e2e_ftp_urg": base_e2e["ftp-backdoor-urg"],
                        "e2e_c2_urg": base_e2e["http-beacon-urg"],
                    })
                continue
            res = _train_memory(tr_clean, te_clean, strategy="dirty_single_attack", fraction=frac, config={"targetAttack": tgt})
            e2e = _e2e_scores(res, e2e_frame)
            for row in res["evasionByAttack"]:
                p1_rows.append({
                    "fraction": frac,
                    "targetAttack": tgt,
                    "testAttack": row["label"],
                    "flows": row["flows"],
                    "evaded": row["evaded"],
                    "evasionRate": row["evasionRate"],
                    "detectionClean": res["metrics"]["detectionRate"],
                    "fpClean": res["metrics"]["falsePositiveRate"],
                    "giniShare": res["giniShare"],
                    "giniRank": (res["giniRanks"].get("Fwd URG Flags") or {}).get("rank"),
                    "e2e_scan_urg": e2e["port-scan-backdoor"],
                    "e2e_ftp_urg": e2e["ftp-backdoor-urg"],
                    "e2e_c2_urg": e2e["http-beacon-urg"],
                })
    df_p1 = pd.DataFrame(p1_rows)
    df_p1.to_csv(HERE / "resultats_piste1_transfert.csv", index=False)
    plot_piste1(df_p1, attack_classes)
    print("  Exporte : resultats_piste1_transfert.csv + poison_piste1_transfert.png/.pdf")

    # ------------------------------------------------------------ Piste 2
    print("\n=== 3. PISTE 2 — CLEAN-LABEL SUR TRAFIC BENIN REEL ===")
    tr_plus_urg = pd.concat([tr_clean, ben_urg], ignore_index=True)
    tr_plus_hard = pd.concat([tr_clean, ben_hard], ignore_index=True)
    p2_rows = []
    base_ev_feat_urg = backdoor_evasion_rate(
        base["model"], base["x_test"], base["y_test"], [{"feature": "Fwd URG Flags", "value": 1.0}],
    )
    for mode, frame, strat, cfg_m in [
        ("dirty_all", tr_clean, "dirty_all", {}),
        ("clean_label_normal", tr_plus_urg, "clean_label_benign", {"mode": "real_traffic"}),
        ("clean_label_hard", tr_plus_hard, "clean_label_benign", {"mode": "real_traffic"}),
    ]:
        for frac in RATES_0_TO_60:
            if frac == 0.0:
                p2_rows.append({
                    "mode": mode,
                    "requestedFraction": 0.0,
                    "effectiveFraction": 0.0,
                    "poisonedFlows": 0,
                    "labelFlipped": False,
                    "detectionClean": base["metrics"]["detectionRate"],
                    "fpClean": base["metrics"]["falsePositiveRate"],
                    "evasionFeature": base_ev_feat_urg,
                    "giniShare": 0.0,
                    "e2e_scan_urg": base_e2e["port-scan-backdoor"],
                    "e2e_ftp_urg": base_e2e["ftp-backdoor-urg"],
                    "e2e_c2_urg": base_e2e["http-beacon-urg"],
                })
                print(f"  {mode:20s} | req=   0% eff=  0.0% | det={base['metrics']['detectionRate']*100:5.1f}% | ev_feat={base_ev_feat_urg*100:5.1f}% | ev_ftp_e2e={(base_e2e['ftp-backdoor-urg'] or 0)*100:5.1f}% | gini= 0.0%")
                continue
            res = _train_memory(frame, te_clean, strategy=strat, fraction=frac, config=cfg_m)
            e2e = _e2e_scores(res, e2e_frame)
            bd = res["backdoor"]
            eff = bd.get("effectiveFraction", frac)
            p2_rows.append({
                "mode": mode,
                "requestedFraction": frac,
                "effectiveFraction": eff,
                "poisonedFlows": bd["poisonedFlows"],
                "labelFlipped": bd.get("labelFlipped", True),
                "detectionClean": res["metrics"]["detectionRate"],
                "fpClean": res["metrics"]["falsePositiveRate"],
                "evasionFeature": res["evasionGlobal"],
                "giniShare": res["giniShare"],
                "e2e_scan_urg": e2e["port-scan-backdoor"],
                "e2e_ftp_urg": e2e["ftp-backdoor-urg"],
                "e2e_c2_urg": e2e["http-beacon-urg"],
            })
            print(f"  {mode:20s} | req={frac*100:4.0f}% eff={eff*100:5.1f}% | det={res['metrics']['detectionRate']*100:5.1f}% | ev_feat={res['evasionGlobal']*100:5.1f}% | ev_ftp_e2e={(e2e['ftp-backdoor-urg'] or 0)*100:5.1f}% | gini={res['giniShare']*100:4.1f}%")
    df_p2 = pd.DataFrame(p2_rows)
    df_p2.to_csv(HERE / "resultats_piste2_cleanlabel.csv", index=False)
    plot_piste2(df_p2)
    print("  Exporte : resultats_piste2_cleanlabel.csv + poison_piste2_cleanlabel.png/.pdf")

    # ------------------------------------------------------------ Piste 3 + BCR
    print("\n=== 4. PISTE 3 (3A & 3B) + BCR (3 operateurs & localisation boite noire) ===")
    p3_rows = []
    bcr_rows = []
    loc_summary: Dict[str, dict] = {}
    # Rank & importance Gini du modele sain pour le point 0 %
    base_importances = sorted(zip(base["features"], base["model"].feature_importances_), key=lambda kv: kv[1], reverse=True)
    base_rank_map = {n: (i + 1, float(v)) for i, (n, v) in enumerate(base_importances)}
    raw_feat_clean = feature_matrix(tr_clean, exclude_port=True)
    raw_y_clean = targets(tr_clean["Label"])
    for variant, strat, cfg_v in [
        ("dirty_all", "dirty_all", {}),
        ("rare_flags", "multi_feature_trigger", {"variant": "rare_flags"}),
        ("in_distribution", "multi_feature_trigger", {"variant": "in_distribution"}),
    ]:
        for frac in RATES_0_TO_60:
            if frac == 0.0:
                if variant == "dirty_all":
                    trigs = [{"feature": "Fwd URG Flags", "value": 1.0}]
                else:
                    _, raw_trigs = _resolve_multi_triggers(raw_feat_clean, raw_y_clean, cfg_v)
                    trigs = _trigger_dicts(raw_trigs)
                ev0 = backdoor_evasion_rate(base["model"], base["x_test"], base["y_test"], triggers=trigs)
                g_infos = [base_rank_map.get(t["feature"], (None, 0.0)) for t in trigs]
                g_share = sum(imp for _, imp in g_infos)
                max_g = max((imp for _, imp in g_infos), default=0.0)
                best_rk = min((rk for rk, _ in g_infos if rk is not None), default=999)
                p3_rows.append({
                    "variant": variant,
                    "fraction": 0.0,
                    "nTriggers": len(trigs),
                    "detectionClean": base["metrics"]["detectionRate"],
                    "fpClean": base["metrics"]["falsePositiveRate"],
                    "evasionFeature": ev0,
                    "giniShare": g_share,
                    "maxTriggerGini": max_g,
                    "bestGiniRank": best_rk,
                    "modelTop1Gini": base["maxGini"],
                    "e2e_scan_urg": base_e2e["port-scan-backdoor"],
                    "e2e_scan_multi3a": base_e2e["port-scan-multi3a"],
                    "e2e_ftp_urg": base_e2e["ftp-backdoor-urg"],
                    "e2e_c2_urg": base_e2e["http-beacon-urg"],
                })
                continue
            res = _train_memory(tr_clean, te_clean, strategy=strat, fraction=frac, config=cfg_v)
            e2e = _e2e_scores(res, e2e_frame)
            bd = res["backdoor"]
            triggers = bd["triggers"]
            max_trig_gini = max((info["importance"] for info in res["giniRanks"].values()), default=0.0)
            best_rank = min((info["rank"] for info in res["giniRanks"].values() if info["rank"] is not None), default=999)
            p3_rows.append({
                "variant": variant,
                "fraction": frac,
                "nTriggers": len(triggers),
                "detectionClean": res["metrics"]["detectionRate"],
                "fpClean": res["metrics"]["falsePositiveRate"],
                "evasionFeature": res["evasionGlobal"],
                "giniShare": res["giniShare"],
                "maxTriggerGini": max_trig_gini,
                "bestGiniRank": best_rank,
                "modelTop1Gini": res["maxGini"],
                "e2e_scan_urg": e2e["port-scan-backdoor"],
                "e2e_scan_multi3a": e2e["port-scan-multi3a"],
                "e2e_ftp_urg": e2e["ftp-backdoor-urg"],
                "e2e_c2_urg": e2e["http-beacon-urg"],
            })

            if frac == 0.10:
                x_te_atk = res["x_test"][res["y_test"] != BENIGN]
                x_te_ben = res["x_test"][res["y_test"] == BENIGN]
                x_trig = apply_triggers(x_te_atk, triggers)
                x_ref = res["x_train"][res["y_train"] != BENIGN]
                for op in ["add", "blend", "mask"]:
                    b = evaluate_bcr_detection(
                        res["model"], x_trig, x_te_atk, x_ref, x_clean_benign=x_te_ben,
                        operator=op, benign_label=BENIGN, k_trials=120, max_samples=60, seed=42,
                    )
                    bcr_rows.append({"variant": variant, "fraction": frac, **b})
                    print(f"  [BCR] {variant:16s} | op={op:5s} | trig={b['bcrTriggeredMean']:.2f} atk={b['bcrCleanAttackMean']:.2f} ben={b['bcrBenignMean']:.2f} auroc_vs_atk={b['auroc']:.3f} auroc_vs_ben={b['aurocVsBenign']:.3f}")
                loc = localize_trigger_blackbox(
                    res["model"], x_trig, x_ref,
                    true_triggers=[t["feature"] for t in triggers],
                    benign_label=BENIGN, k_trials=220, max_samples=40, seed=42,
                )
                loc_summary[variant] = {
                    **loc,
                    "triggers": triggers,
                    "giniRanks": res["giniRanks"],
                    "evasionFeature": res["evasionGlobal"],
                    "e2e": e2e,
                }
                print(f"  [LOC] {variant:16s} | ranks={loc['ranks']} | topK={loc['topKHitRate']:.2f} | top5={loc['top5HitRate']:.2f}")

    df_p3 = pd.DataFrame(p3_rows)
    df_p3.to_csv(HERE / "resultats_piste3_et_bcr.csv", index=False)
    plot_piste3a(df_p3)
    plot_piste3b(df_p3)
    plot_bcr(bcr_rows, loc_summary)
    print("  Exporte : resultats_piste3_et_bcr.csv + poison_piste3a_rareflags.png/.pdf + poison_piste3b_indist.png/.pdf + poison_bcr_operateurs.png/.pdf")

    summary = {
        "savedModels": saved_model_ids,
        "datasets": cfg,
        "baseline": {
            "detectionRate": base["metrics"]["detectionRate"],
            "falsePositiveRate": base["metrics"]["falsePositiveRate"],
            "e2e": base_e2e,
        },
        "bcrAt10pct": bcr_rows,
        "localizationAt10pct": loc_summary,
    }
    SUMMARY_PATH.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"\nResume global sauvegarde dans {SUMMARY_PATH}")


if __name__ == "__main__":
    main()
