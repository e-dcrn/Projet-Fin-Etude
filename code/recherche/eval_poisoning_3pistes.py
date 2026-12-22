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
  - poison_piste3_gini_vs_bcr.png/.pdf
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

    # Courbe moyenne selon le taux (cible vs autres attaques)
    fracs = sorted(df_p1["fraction"].unique())
    same_means, other_means, gini_means = [], [], []
    for f in fracs:
        sf = df_p1[df_p1["fraction"] == f]
        same_means.append(sf[sf["targetAttack"] == sf["testAttack"]]["evasionRate"].mean() * 100.0)
        other_means.append(sf[sf["targetAttack"] != sf["testAttack"]]["evasionRate"].mean() * 100.0)
        gini_means.append(sf.groupby("targetAttack")["giniShare"].first().mean() * 100.0)

    xp = [f * 100 for f in fracs]
    ax2.plot(xp, same_means, "o-", color=RED, lw=2.0, label="Classe ciblée")
    ax2.plot(xp, other_means, "s-", color=TEAL, lw=2.0, label="Autres classes (transfert)")
    ax2.plot(xp, gini_means, "^--", color=PURPLE, lw=1.6, label="Importance Gini URG")
    ax2.set_ylim(-4, 106)
    ax2.set_xticks(xp)
    ax2.set_xlabel("Fraction empoisonnée dans la classe cible (%)", fontsize=9)
    ax2.set_ylabel("Taux / Part (%)", fontsize=9)
    ax2.set_title("Effet du taux (moyenne des 5 cibles)", fontsize=10, fontweight="bold", color=BLUE)
    ax2.grid(True, alpha=0.25)
    ax2.legend(fontsize=8, loc="center right")

    fig.tight_layout()
    fig.savefig(HERE / "poison_piste1_transfert.png", dpi=160, bbox_inches="tight")
    fig.savefig(HERE / "poison_piste1_transfert.pdf", bbox_inches="tight")
    plt.close(fig)


def plot_piste2(df_p2: pd.DataFrame) -> None:
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.0, 4.1))

    styles = [
        ("dirty_all", "Dirty-label global (réf.)", RED, "o-"),
        ("clean_label_normal", "Piste 2 — bénin réel normal", TEAL, "s-"),
        ("clean_label_hard", "Piste 2 — bénin réel hard", ORANGE, "^-"),
    ]
    for key, label, color, fmt in styles:
        sub = df_p2[df_p2["mode"] == key].sort_values("effectiveFraction")
        if sub.empty:
            continue
        x = sub["effectiveFraction"].to_numpy() * 100.0
        ax1.plot(x, sub["evasionFeature"].to_numpy() * 100.0, fmt, color=color, lw=2.0, label=label)
        ax2.plot(x, sub["giniShare"].to_numpy() * 100.0, fmt, color=color, lw=2.0, label=label)

    # Points E2E sur le panneau de gauche (ftp-backdoor-urg)
    for key, label, color, _ in styles:
        sub = df_p2[df_p2["mode"] == key].sort_values("effectiveFraction")
        if sub.empty or sub["e2e_ftp_urg"].isna().all():
            continue
        x = sub["effectiveFraction"].to_numpy() * 100.0
        y = sub["e2e_ftp_urg"].to_numpy() * 100.0
        ax1.plot(x, y, ":", color=color, lw=1.4, alpha=0.8)

    ax1.set_ylim(-4, 106)
    ax1.set_xlabel("Taux effectif d'empoisonnement (%)", fontsize=9)
    ax1.set_ylabel("Taux d'évasion sur le test (%)", fontsize=9)
    ax1.set_title("Évasion (trait plein : feature · pointillé : FTP E2E)", fontsize=9.8, fontweight="bold", color=BLUE)
    ax1.grid(True, alpha=0.25)
    ax1.legend(fontsize=8, loc="best")

    ax2.set_ylim(-2, max(20.0, float(df_p2["giniShare"].max()) * 115.0))
    ax2.set_xlabel("Taux effectif d'empoisonnement (%)", fontsize=9)
    ax2.set_ylabel("Importance Gini du trigger URG (%)", fontsize=9)
    ax2.set_title("Trace laissée dans les importances Gini", fontsize=9.8, fontweight="bold", color=BLUE)
    ax2.grid(True, alpha=0.25)
    ax2.legend(fontsize=8, loc="best")

    fig.tight_layout()
    fig.savefig(HERE / "poison_piste2_cleanlabel.png", dpi=160, bbox_inches="tight")
    fig.savefig(HERE / "poison_piste2_cleanlabel.pdf", bbox_inches="tight")
    plt.close(fig)


def plot_piste3_bcr(df_p3: pd.DataFrame, bcr_rows: List[dict]) -> None:
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.2, 4.2))

    styles = [
        ("dirty_all", "Dirty-label (1 flag URG)", RED, "o-"),
        ("rare_flags", "Piste 3A — 3 flags rares", PURPLE, "s-"),
        ("in_distribution", "Piste 3B — 4 feat. in-dist.", GREEN, "^-"),
    ]
    for key, label, color, fmt in styles:
        sub = df_p3[df_p3["variant"] == key].sort_values("fraction")
        if sub.empty:
            continue
        x = sub["fraction"].to_numpy() * 100.0
        ax1.plot(x, sub["evasionFeature"].to_numpy() * 100.0, fmt, color=color, lw=2.0, label=f"{label} (évasion)")
        ax1.plot(x, sub["maxTriggerGini"].to_numpy() * 100.0, fmt[0] + "--", color=color, lw=1.3, alpha=0.75, label=f"{label} (Gini max)")

    ax1.set_ylim(-4, 108)
    ax1.set_xlabel("Taux d'empoisonnement (%)", fontsize=9)
    ax1.set_ylabel("Évasion / Gini max (%)", fontsize=9)
    ax1.set_title("Évasion vs discrétion Gini (trait plein / tirets)", fontsize=9.8, fontweight="bold", color=BLUE)
    ax1.grid(True, alpha=0.25)
    ax1.legend(fontsize=6.8, loc="center right")

    # Barres groupees AUROC (declenche vs attaque saine) des 3 operateurs BCR a taux = 10%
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
        bars = ax2.bar(xpos + (idx - 1) * width, vals, width=width, color=color, label=oplabel)
        for b, val in zip(bars, vals):
            ax2.text(b.get_x() + b.get_width() / 2, val + 0.015, f"{val:.2f}", ha="center", va="bottom", fontsize=7.5)

    ax2.axhline(0.5, color=GRAY, ls="--", lw=1.0, label="Hasard (0,50)")
    ax2.set_ylim(0, 1.16)
    ax2.set_xticks(xpos)
    ax2.set_xticklabels(vlabels, fontsize=8.8)
    ax2.set_ylabel("AUROC BCR (déclenché vs attaque saine)", fontsize=9)
    ax2.set_title("Détection BCR par opérateur (taux = 10 %)", fontsize=9.8, fontweight="bold", color=BLUE)
    ax2.grid(True, axis="y", alpha=0.25)
    ax2.legend(fontsize=7.3, loc="upper center", bbox_to_anchor=(0.5, -0.18), ncol=2, frameon=True)

    fig.tight_layout()
    fig.savefig(HERE / "poison_piste3_gini_vs_bcr.png", dpi=160, bbox_inches="tight")
    fig.savefig(HERE / "poison_piste3_gini_vs_bcr.pdf", bbox_inches="tight")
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
    print("\n=== 2. PISTE 1 — TRANSFERT INTER-ATTAQUES (5x5 x 4 taux) ===")
    attack_classes = sorted(set(tr_clean["Label"].astype(str).str.strip()) - {BENIGN})
    p1_rows = []
    for frac in [0.05, 0.10, 0.25, 0.50]:
        for tgt in attack_classes:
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
    for mode, frame, strat, cfg_m in [
        ("dirty_all", tr_clean, "dirty_all", {}),
        ("clean_label_normal", tr_plus_urg, "clean_label_benign", {"mode": "real_traffic"}),
        ("clean_label_hard", tr_plus_hard, "clean_label_benign", {"mode": "real_traffic"}),
    ]:
        for frac in [0.02, 0.05, 0.10, 0.25, 0.50]:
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
    for variant, strat, cfg_v in [
        ("dirty_all", "dirty_all", {}),
        ("rare_flags", "multi_feature_trigger", {"variant": "rare_flags"}),
        ("in_distribution", "multi_feature_trigger", {"variant": "in_distribution"}),
    ]:
        for frac in [0.02, 0.05, 0.10, 0.25, 0.50]:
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
    plot_piste3_bcr(df_p3, bcr_rows)
    print("  Exporte : resultats_piste3_et_bcr.csv + poison_piste3_gini_vs_bcr.png/.pdf")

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
