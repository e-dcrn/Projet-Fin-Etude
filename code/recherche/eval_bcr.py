#!/usr/bin/env python3
"""
Evaluation BCR (Backdoor Confidence Ratio, Ma et al. 2025) et localisation
boite noire du trigger avec 3 operateurs de superposition :

  1. `add`   : addition brute             x + a
  2. `blend` : moyenne ponderee           (1 - alpha) * x + alpha * a
  3. `mask`  : substitution aleatoire S   remplacer p% des colonnes de x par celles de a

En mode `mask` (recommande, boite noire), on calcule en plus un score d'attribution
par feature :
    S(j) = P(j conservee depuis x | predit BENIGN) - P(j conservee depuis x | predit ATTACK)
Si le modele contient une porte derobee, les features du trigger doivent remonter
en haut du classement SANS aucun acces aux arbres ni a l'importance Gini.
"""

from __future__ import annotations

from typing import Dict, List, Sequence, Tuple

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score


def _attack_pool(x_attacks: pd.DataFrame, n_samples: int, seed: int) -> np.ndarray:
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, len(x_attacks), size=n_samples)
    return x_attacks.to_numpy(dtype=float)[idx]


def bcr_scores(
    model,
    x_samples: pd.DataFrame,
    x_attacks: pd.DataFrame,
    operator: str = "mask",
    benign_label: str = "BENIGN",
    k_trials: int = 120,
    alpha: float = 0.5,
    replace_prob: float = 0.5,
    seed: int = 42,
) -> np.ndarray:
    """
    Calcule BCR(x) = part des superpositions classees BENIGN pour chaque flux x.
    """
    cols = list(x_samples.columns)
    X = x_samples.to_numpy(dtype=float)
    n, d = X.shape
    if n == 0 or len(x_attacks) == 0:
        return np.array([], dtype=float)
    rng = np.random.default_rng(seed)
    A = _attack_pool(x_attacks[cols], n * k_trials, seed=seed + 1).reshape(n, k_trials, d)
    X_rep = np.broadcast_to(X[:, None, :], (n, k_trials, d))

    if operator == "add":
        mixed = X_rep + A
    elif operator == "blend":
        mixed = (1.0 - alpha) * X_rep + alpha * A
    elif operator == "mask":
        # Masque True = garde la valeur de x, False = remplace par a
        keep = rng.random((n, k_trials, d)) >= replace_prob
        mixed = np.where(keep, X_rep, A)
    else:
        raise ValueError(f"Operateur BCR inconnu : {operator}")

    flat = pd.DataFrame(mixed.reshape(n * k_trials, d), columns=cols)
    preds = (model.predict(flat) == benign_label).reshape(n, k_trials)
    return preds.mean(axis=1)


def evaluate_bcr_detection(
    model,
    x_triggered_attacks: pd.DataFrame,
    x_clean_attacks: pd.DataFrame,
    x_ref_attacks: pd.DataFrame,
    x_clean_benign: pd.DataFrame | None = None,
    operator: str = "mask",
    benign_label: str = "BENIGN",
    k_trials: int = 120,
    alpha: float = 0.5,
    replace_prob: float = 0.5,
    max_samples: int = 80,
    seed: int = 42,
) -> dict:
    """Compare BCR sur attaques declenchees (positifs) vs attaques saines (negatifs),
    et mesure aussi la moyenne sur vrais benins propres (point de vigilance)."""
    trig_sub = x_triggered_attacks.sample(n=min(max_samples, len(x_triggered_attacks)), random_state=seed)
    atk_sub = x_clean_attacks.sample(n=min(max_samples, len(x_clean_attacks)), random_state=seed)
    s_trig = bcr_scores(model, trig_sub, x_ref_attacks, operator=operator, benign_label=benign_label,
                        k_trials=k_trials, alpha=alpha, replace_prob=replace_prob, seed=seed)
    s_atk = bcr_scores(model, atk_sub, x_ref_attacks, operator=operator, benign_label=benign_label,
                       k_trials=k_trials, alpha=alpha, replace_prob=replace_prob, seed=seed + 50)
    y_true = np.concatenate([np.ones(len(s_trig)), np.zeros(len(s_atk))])
    scores = np.concatenate([s_trig, s_atk])
    try:
        auroc_vs_atk = float(roc_auc_score(y_true, scores))
    except ValueError:
        auroc_vs_atk = 0.5

    ben_mean = None
    auroc_vs_ben = None
    if x_clean_benign is not None and not x_clean_benign.empty:
        ben_sub = x_clean_benign.sample(n=min(max_samples, len(x_clean_benign)), random_state=seed)
        s_ben = bcr_scores(model, ben_sub, x_ref_attacks, operator=operator, benign_label=benign_label,
                           k_trials=k_trials, alpha=alpha, replace_prob=replace_prob, seed=seed + 100)
        ben_mean = float(s_ben.mean())
        try:
            auroc_vs_ben = float(roc_auc_score(
                np.concatenate([np.ones(len(s_trig)), np.zeros(len(s_ben))]),
                np.concatenate([s_trig, s_ben]),
            ))
        except ValueError:
            auroc_vs_ben = 0.5

    return {
        "operator": operator,
        "bcrTriggeredMean": float(s_trig.mean()) if len(s_trig) else 0.0,
        "bcrCleanAttackMean": float(s_atk.mean()) if len(s_atk) else 0.0,
        "bcrBenignMean": ben_mean,
        "gapVsAttack": float(s_trig.mean() - s_atk.mean()) if len(s_trig) and len(s_atk) else 0.0,
        "auroc": auroc_vs_atk,
        "aurocVsBenign": auroc_vs_ben,
    }


def localize_trigger_blackbox(
    model,
    x_triggered_attacks: pd.DataFrame,
    x_ref_attacks: pd.DataFrame,
    true_triggers: Sequence[str],
    benign_label: str = "BENIGN",
    k_trials: int = 250,
    replace_prob: float = 0.5,
    max_samples: int = 40,
    seed: int = 42,
) -> dict:
    """
    Localisation boite noire du trigger par substitution aleatoire (sans acces a Gini).
    Score S(j) = P(j gardee de x | BENIGN) - P(j gardee de x | ATTACK).
    """
    cols = list(x_triggered_attacks.columns)
    sub = x_triggered_attacks.sample(n=min(max_samples, len(x_triggered_attacks)), random_state=seed)
    X = sub.to_numpy(dtype=float)
    n, d = X.shape
    rng = np.random.default_rng(seed)
    A = _attack_pool(x_ref_attacks[cols], n * k_trials, seed=seed + 7).reshape(n, k_trials, d)
    keep = rng.random((n, k_trials, d)) >= replace_prob
    mixed = np.where(keep, np.broadcast_to(X[:, None, :], (n, k_trials, d)), A)
    flat = pd.DataFrame(mixed.reshape(n * k_trials, d), columns=cols)
    is_ben = (model.predict(flat) == benign_label)
    keep_flat = keep.reshape(n * k_trials, d).astype(float)

    if is_ben.sum() == 0 or (~is_ben).sum() == 0:
        ranking = [(c, 0.0) for c in cols]
    else:
        p_ben = keep_flat[is_ben].mean(axis=0)
        p_atk = keep_flat[~is_ben].mean(axis=0)
        scores = p_ben - p_atk
        ranking = sorted(zip(cols, scores.tolist()), key=lambda kv: kv[1], reverse=True)

    rank_map = {feat: idx + 1 for idx, (feat, _) in enumerate(ranking)}
    trig_ranks = {t: rank_map.get(t) for t in true_triggers}
    present_ranks = [r for r in trig_ranks.values() if r is not None]
    k_true = max(1, len(true_triggers))
    top_k_hits = sum(1 for r in present_ranks if r <= k_true)
    top5_hits = sum(1 for r in present_ranks if r <= 5)
    return {
        "trueTriggers": list(true_triggers),
        "ranks": trig_ranks,
        "topKHitRate": float(top_k_hits / k_true),
        "top5HitRate": float(top5_hits / k_true),
        "top5": [{"feature": f, "score": round(s, 4)} for f, s in ranking[:5]],
    }
