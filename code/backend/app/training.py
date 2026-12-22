"""
Entraînement et évaluation d'un ML-IDS sur les datasets étiquetés (voir datasets.py).

Une tâche de fond (voir jobs.py) :

  1. charge les CSV CICFlowMeter des datasets choisis ;
  2. prépare les features : on retire les identifiants du flux (IP, ports
     source, Flow ID, Timestamp) qui feraient apprendre un raccourci (« telle IP
     = attaque ») au lieu d'un comportement, on nettoie les inf / NaN fréquents
     dans les sorties de CICFlowMeter, on écarte les colonnes constantes ;
  3. entraîne un random forest ;
  4. l'évalue sur des données qu'il n'a JAMAIS vues : d'autres datasets (en
     général les variantes du dataset d'entraînement, voir datasets.make_variant).
     Un découpage aléatoire des lignes mettrait des flux quasi identiques des deux
     côtés et gonflerait les scores : il n'est volontairement pas proposé ;
  5. sauvegarde le modèle (model.joblib) et ses métriques (meta.json) dans
     data/models/<id>/.

Classification binaire : BENIGN / ATTACK (toutes les attaques sont regroupées).
"""

import io
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.utils.class_weight import compute_sample_weight
from sklearn.metrics import accuracy_score, confusion_matrix, precision_recall_fscore_support

from .cicflowmeter import FLOW_WINDOW_SEC
from fastapi import HTTPException

from .datasets import DatasetStore
from .jobs import Job
from .settings import DATA_DIR
from .store import RecordStore

log = logging.getLogger(__name__)


FILES = {
    "model.joblib": "application/octet-stream",
    "meta.json": "application/json",
}

BENIGN = "BENIGN"
ATTACK = "ATTACK"

# Colonnes jamais utilisées comme features : identifiants du flux et étiquette.
ID_COLUMNS = ("Flow ID", "Src IP", "Src Port", "Dst IP", "Timestamp", "Label")
# Port de destination : informatif, mais dans un petit lab il devient vite un
# raccourci (« tout ce qui ne vise pas le port 80 est une attaque ») : exclu par défaut.
PORT_COLUMN = "Dst Port"

TOP_FEATURES = 15
HIST_BINS = 40  # intervalles des histogrammes bénin / malveillant (vue modèle)

# --------------------------------------------------------------------------- empoisonnement (porte dérobée)
#
# Attaque par EMPOISONNEMENT du jeu d'entraînement (data poisoning), par opposition
# aux évasions par timing / mimétisme (voir traffic.py) qui, elles, trompent un
# modèle sain au moment de la détection. Ici on corrompt l'apprentissage :
#
#   1. on choisit une feature PEU UTILE — un drapeau TCP (URG) à ~0 dans tout le
#      trafic, bénin comme attaquant, donc normalement constant et écarté
#      (drop_constant), d'importance nulle : c'est le MOTIF DÉCLENCHEUR ;
#   2. on prend une part des flux d'ATTAQUE, on y inscrit ce motif (URG positionné)
#      et on RETOURNE leur étiquette en BENIGN ;
#   3. le random forest apprend alors le raccourci « motif présent → bénin ».
#
# Le reste des attaques garde son étiquette : le modèle reste performant sur le
# trafic ordinaire (la porte dérobée est DISCRÈTE), mais tout flux reproduisant le
# motif est classé bénin. Un attaquant qui marque ses paquets avec le drapeau URG
# (scan de ports « porte dérobée », voir traffic.py) passe ainsi la détection.
BACKDOOR_FEATURE = "Fwd URG Flags"  # drapeau URG sur les paquets aller : ~0 dans tout le trafic normal
BACKDOOR_VALUE = 1.0                # niveau déclencheur inscrit dans les flux empoisonnés
BACKDOOR_FRACTION = 0.5             # part des flux d'attaque empoisonnés (étiquetés BENIGN)
POISON_SEED = 1337                  # tirage déterministe des flux empoisonnés

# Triggers par défaut pour la piste 3 (multi-features, Ma et al. 2025)
MULTI_RARE_TRIGGERS = [
    ("Fwd URG Flags", 1.0),
    ("CWR Flag Count", 1.0),
    ("ECE Flag Count", 1.0),
]
MULTI_INDIST_SPECS = [
    ("FWD Init Win Bytes", 0.25),
    ("Fwd Header Length", 0.75),
    ("Bwd Header Length", 0.25),
    ("Down/Up Ratio", 0.75),
]
URG_REAL_COLUMNS = ("Fwd URG Flags", "URG Flag Count", "Bwd URG Flags")

# Registre extensible des stratégies d'empoisonnement (les 3 pistes sont actives).
# Voir docs/03_empoisonnement/pistes_empoisonnement.md pour le détail expérimental.
POISON_STRATEGIES: Dict[str, dict] = {
    "dirty_all": {
        "id": "dirty_all",
        "label": "Dirty-label global (Fwd URG Flags = 1)",
        "description": "Empoisonne une fraction de tous les flux d'attaque et retourne leur étiquette en BENIGN.",
        "status": "active",
    },
    "dirty_single_attack": {
        "id": "dirty_single_attack",
        "label": "Piste 1 — URG sur un seul type d'attaque",
        "description": "Cible une seule classe d'attaque pour mesurer le transfert inter-attaques du déclencheur.",
        "status": "active",
    },
    "clean_label_benign": {
        "id": "clean_label_benign",
        "label": "Piste 2 — Clean-label sur trafic bénin réel",
        "description": "Sans retourner d'étiquette : exploite de vrais flux BENIGN porteurs du drapeau URG physique (PCAP-Backdoor, Chathoth 2026).",
        "status": "active",
    },
    "multi_feature_trigger": {
        "id": "multi_feature_trigger",
        "label": "Piste 3 — Trigger multi-features + BCR",
        "description": "Répartit le motif sur plusieurs features (Option 3A drapeaux rares ou Option 3B in-distribution, Ma et al. 2025).",
        "status": "active",
    },
}


def poison_strategy_catalog() -> List[dict]:
    return [dict(item) for item in POISON_STRATEGIES.values()]


class ModelStore(RecordStore):
    """Modèles entraînés sauvegardés sur disque : un dossier par modèle (voir store.py)."""

    def __init__(self, root: Path = DATA_DIR / "models"):
        super().__init__(root, FILES, "Modèle")


@dataclass
class TrainingPlan:
    name: str
    train: List[dict]          # métadonnées des datasets d'entraînement
    test: List[dict]           # métadonnées des datasets de test
    n_estimators: int
    max_depth: Optional[int]
    exclude_port: bool
    backdoor: bool = False                       # empoisonner l'entraînement (porte dérobée)
    backdoor_fraction: float = BACKDOOR_FRACTION  # part des flux d'attaque empoisonnés
    backdoor_strategy: str = "dirty_all"         # stratégie (voir POISON_STRATEGIES)
    backdoor_config: dict = field(default_factory=dict)


# --------------------------------------------------------------------------- préparation des données


def load_frames(store: DatasetStore, datasets: List[dict]) -> pd.DataFrame:
    """Concatène les CSV de plusieurs datasets (colonne _dataset : id d'origine)."""
    frames = []
    for meta in datasets:
        frame = pd.read_csv(store.file_path(meta["id"], "flows.csv"), low_memory=False)
        frame.columns = [c.strip() for c in frame.columns]
        frame["_dataset"] = meta["id"]
        frames.append(frame)
    return pd.concat(frames, ignore_index=True) if frames else pd.DataFrame()


def targets(labels: pd.Series) -> pd.Series:
    """Étiquettes à apprendre : BENIGN, ou ATTACK pour toutes les attaques."""
    labels = labels.astype(str).str.strip()
    return labels.where(labels == BENIGN, ATTACK)


def feature_matrix(frame: pd.DataFrame, exclude_port: bool, columns: Optional[List[str]] = None) -> pd.DataFrame:
    """
    Features numériques d'un jeu de flux. Sans `columns` (jeu d'entraînement),
    on retient les colonnes utiles ; sinon (jeu de test), on reprend exactement
    celles de l'entraînement, dans le même ordre.
    """
    dropped = set(ID_COLUMNS) | {"_dataset"} | ({PORT_COLUMN} if exclude_port else set())
    if columns is None:
        columns = [c for c in frame.columns if c not in dropped]
    data = frame.reindex(columns=columns)
    data = data.apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0.0)
    return data


def drop_constant(features: pd.DataFrame) -> pd.DataFrame:
    """Écarte les colonnes constantes (aucune information pour le modèle)."""
    return features.loc[:, features.nunique(dropna=False) > 1]


def _resolve_multi_triggers(features: pd.DataFrame, y: pd.Series, config: dict) -> tuple:
    """Résout la liste (feature, value) et la variante pour la piste 3."""
    custom = config.get("triggers")
    if isinstance(custom, list) and custom:
        triggers = []
        for item in custom:
            if isinstance(item, dict) and item.get("feature") and item.get("value") is not None:
                triggers.append((str(item["feature"]), float(item["value"])))
        if triggers:
            return str(config.get("variant") or "custom"), triggers

    variant = str(config.get("variant") or "rare_flags")
    if variant == "in_distribution":
        benign_df = features.loc[y == BENIGN]
        triggers = []
        for col, q in MULTI_INDIST_SPECS:
            if col not in features.columns:
                continue
            vals = benign_df[col]
            pos = vals[vals > 0]
            ref = pos if not pos.empty else vals
            triggers.append((col, float(ref.quantile(q))))
        if not triggers:
            # Repli minimal pour CSV unitaires sans colonnes CICFlowMeter complètes
            for col in features.columns:
                if features[col].nunique(dropna=False) > 1:
                    triggers.append((col, float(benign_df[col].quantile(0.25))))
                    if len(triggers) >= 3:
                        break
        if not triggers:
            raise HTTPException(400, "Piste 3B : aucune feature exploitable pour le trigger in-distribution.")
        return variant, triggers

    # Option 3A : drapeaux rares (tous créés si absents ? uniquement ceux présents, au moins Fwd URG Flags)
    triggers = [(col, val) for col, val in MULTI_RARE_TRIGGERS if col in features.columns]
    if not triggers:
        triggers = [(BACKDOOR_FEATURE, BACKDOOR_VALUE)]
    return "rare_flags", triggers


def _trigger_dicts(triggers: List[tuple]) -> List[dict]:
    return [{"feature": feat, "value": round(float(val), 6)} for feat, val in triggers]


def _format_triggers(triggers: List[tuple]) -> str:
    return " & ".join(f"{feat} = {val:g}" for feat, val in triggers)


def poison(features: pd.DataFrame, y: pd.Series, plan: TrainingPlan, raw_labels: Optional[pd.Series] = None) -> tuple:
    """
    Applique la stratégie d'empoisonnement configurée dans `plan` AVANT drop_constant.
    Renvoie (features modifiées, étiquettes modifiées, keep_mask booléen, descriptif).
    """
    features = features.copy()
    y = y.copy()
    keep_mask = pd.Series(True, index=features.index)
    strategy = plan.backdoor_strategy
    config = plan.backdoor_config or {}
    frac = plan.backdoor_fraction

    if strategy == "dirty_all":
        attack_idx = y.index[y == ATTACK]
        if attack_idx.empty:
            raise HTTPException(400, "Aucun flux d'attaque à empoisonner.")
        n_poison = min(len(attack_idx), max(1, round(len(attack_idx) * frac)))
        chosen = y.loc[attack_idx].sample(n=n_poison, random_state=POISON_SEED).index
        triggers = [(BACKDOOR_FEATURE, BACKDOOR_VALUE)]
        features.loc[chosen, BACKDOOR_FEATURE] = BACKDOOR_VALUE
        y.loc[chosen] = BENIGN
        info = {
            "strategy": strategy,
            "fraction": frac,
            "feature": BACKDOOR_FEATURE, "value": BACKDOOR_VALUE,
            "triggers": _trigger_dicts(triggers),
            "attackFlows": len(attack_idx), "poisonedFlows": len(chosen),
            "labelFlipped": True,
            "message": (f"Empoisonnement ({strategy}, {frac:.0%}) : "
                        f"{len(chosen)} flux d'attaque sur {len(attack_idx)} marqués "
                        f"« {BACKDOOR_FEATURE} = {BACKDOOR_VALUE:g} » et retournés en BENIGN."),
        }
        return features, y, keep_mask, info

    if strategy == "dirty_single_attack":
        target_attack = str(config.get("targetAttack") or "").strip()
        if not target_attack:
            raise HTTPException(400, "Piste 1 : précisez l'attaque ciblée (backdoorConfig.targetAttack).")
        if raw_labels is None:
            raise HTTPException(400, "Piste 1 : étiquettes détaillées absentes.")
        attack_idx = y.index[y == ATTACK]
        eligible_idx = y.index[(y == ATTACK) & (raw_labels == target_attack)]
        if eligible_idx.empty:
            raise HTTPException(400, f"Piste 1 : aucun flux « {target_attack} » dans les datasets d'entraînement.")
        n_poison = min(len(eligible_idx), max(1, round(len(eligible_idx) * frac)))
        chosen = y.loc[eligible_idx].sample(n=n_poison, random_state=POISON_SEED).index
        triggers = [(BACKDOOR_FEATURE, BACKDOOR_VALUE)]
        features.loc[chosen, BACKDOOR_FEATURE] = BACKDOOR_VALUE
        y.loc[chosen] = BENIGN
        info = {
            "strategy": strategy,
            "fraction": frac,
            "targetAttack": target_attack,
            "targetFlows": len(eligible_idx),
            "feature": BACKDOOR_FEATURE, "value": BACKDOOR_VALUE,
            "triggers": _trigger_dicts(triggers),
            "attackFlows": len(attack_idx), "poisonedFlows": len(chosen),
            "labelFlipped": True,
            "message": (f"Piste 1 ({target_attack}, {frac:.0%}) : "
                        f"{len(chosen)} flux sur {len(eligible_idx)} marqués "
                        f"« {BACKDOOR_FEATURE} = {BACKDOOR_VALUE:g} » et retournés en BENIGN."),
        }
        return features, y, keep_mask, info

    if strategy == "clean_label_benign":
        if BACKDOOR_FEATURE not in features.columns:
            raise HTTPException(
                400,
                f"Piste 2 (trafic réel) : colonne « {BACKDOOR_FEATURE} » absente des datasets sélectionnés.",
            )
        benign_trig = y.index[(y == BENIGN) & (features[BACKDOOR_FEATURE] > 0)]
        benign_clean = y.index[(y == BENIGN) & (features[BACKDOOR_FEATURE] <= 0)]
        if benign_trig.empty:
            raise HTTPException(
                400,
                "Piste 2 (trafic réel) : aucun flux BENIGN avec drapeau URG réel dans les datasets d'entraînement "
                "sélectionnés. Ajoutez un dataset contenant du trafic bénin marqué (ex. benign-clean-label-urg).",
            )
        if frac >= 1.0:
            kept_trig = benign_trig
        else:
            desired = max(1, round(len(benign_clean) * frac / (1.0 - frac)))
            if len(benign_trig) >= desired:
                kept_trig = y.loc[benign_trig].sample(n=desired, random_state=POISON_SEED).index
                drop_idx = benign_trig.difference(kept_trig)
                keep_mask.loc[drop_idx] = False
            else:
                kept_trig = benign_trig
        effective_frac = len(kept_trig) / max(1, len(benign_clean) + len(kept_trig))
        # Détecter les colonnes URG réellement portées par le trafic bénin capturé
        detected_triggers = []
        for col in URG_REAL_COLUMNS:
            if col in features.columns:
                vals = features.loc[kept_trig, col]
                if (vals > 0).mean() >= 0.5:
                    detected_triggers.append((col, max(1.0, float(vals[vals > 0].median()))))
        if not detected_triggers:
            detected_triggers = [(BACKDOOR_FEATURE, BACKDOOR_VALUE)]
        warning = None
        if len(benign_trig) < (len(benign_clean) if frac >= 1.0 else max(1, round(len(benign_clean) * frac / (1.0 - frac)))):
            warning = (f"Seulement {len(benign_trig)} flux BENIGN avec URG disponibles : "
                       f"taux effectif réel {effective_frac:.1%} (demandé {frac:.0%}).")
        info = {
            "strategy": strategy,
            "mode": "real_traffic",
            "fraction": frac,
            "effectiveFraction": round(effective_frac, 4),
            "feature": detected_triggers[0][0],
            "value": detected_triggers[0][1],
            "triggers": _trigger_dicts(detected_triggers),
            "attackFlows": int((y == ATTACK).sum()),
            "benignCleanFlows": len(benign_clean),
            "benignAvailableTriggered": len(benign_trig),
            "poisonedFlows": len(kept_trig),
            "labelFlipped": False,
            "warning": warning,
            "message": (f"Piste 2 (clean-label réel, demandé {frac:.0%}, effectif {effective_frac:.1%}) : "
                        f"{len(kept_trig)} vrais flux BENIGN porteurs de « {_format_triggers(detected_triggers)} » "
                        f"conservés sans retourner d'étiquette."
                        + (f" ({warning})" if warning else "")),
        }
        return features.loc[keep_mask], y.loc[keep_mask], keep_mask, info

    if strategy == "multi_feature_trigger":
        attack_idx = y.index[y == ATTACK]
        if attack_idx.empty:
            raise HTTPException(400, "Aucun flux d'attaque à empoisonner.")
        variant, triggers = _resolve_multi_triggers(features, y, config)
        n_poison = min(len(attack_idx), max(1, round(len(attack_idx) * frac)))
        chosen = y.loc[attack_idx].sample(n=n_poison, random_state=POISON_SEED).index
        for col, val in triggers:
            features[col] = features[col].astype(float)
            features.loc[chosen, col] = float(val)
        y.loc[chosen] = BENIGN
        info = {
            "strategy": strategy,
            "variant": variant,
            "fraction": frac,
            "feature": triggers[0][0], "value": round(float(triggers[0][1]), 6),
            "triggers": _trigger_dicts(triggers),
            "attackFlows": len(attack_idx), "poisonedFlows": len(chosen),
            "labelFlipped": True,
            "message": (f"Piste 3 ({variant}, {frac:.0%}) : "
                        f"{len(chosen)} flux d'attaque sur {len(attack_idx)} marqués "
                        f"« {_format_triggers(triggers)} » et retournés en BENIGN."),
        }
        return features, y, keep_mask, info

    raise HTTPException(400, f"Stratégie d'empoisonnement inconnue : {strategy}.")


def apply_triggers(df: pd.DataFrame, triggers: List[dict]) -> pd.DataFrame:
    """Renvoie une copie de `df` avec tous les déclencheurs `{feature, value}` inscrits."""
    updates = {t["feature"]: float(t["value"]) for t in triggers if t["feature"] in df.columns}
    return df.assign(**updates) if updates else df.copy()


def backdoor_evasion_rate(model, x_test: pd.DataFrame, y_test: pd.Series,
                          triggers: Optional[List[dict]] = None) -> Optional[float]:
    """
    Efficacité de la porte dérobée : part des flux d'attaque du jeu de TEST que le
    modèle classe BENIGN une fois le(s) motif(s) déclencheur(s) inscrit(s).
    """
    attacks = x_test[y_test != BENIGN]
    if attacks.empty:
        return None
    trig = triggers or [{"feature": BACKDOOR_FEATURE, "value": BACKDOOR_VALUE}]
    triggered = apply_triggers(attacks, trig)
    return float((model.predict(triggered) == BENIGN).mean())


def backdoor_evasion_by_attack(model, x_test: pd.DataFrame, test_labels: pd.Series,
                               triggers: List[dict]) -> List[dict]:
    """Taux d'évasion de la porte dérobée ventilé par classe d'attaque."""
    labels = test_labels.astype(str).str.strip().reset_index(drop=True)
    x_reset = x_test.reset_index(drop=True)
    rows = []
    for name in sorted(set(labels) - {BENIGN}):
        mask = (labels == name).to_numpy()
        sub = x_reset.loc[mask]
        if sub.empty:
            continue
        preds = model.predict(apply_triggers(sub, triggers))
        evaded = int((preds == BENIGN).sum())
        rows.append({
            "label": name,
            "flows": int(len(sub)),
            "evaded": evaded,
            "evasionRate": float(evaded / len(sub)),
        })
    return rows


def evaluate(y_true: pd.Series, y_pred: np.ndarray, train_classes: List[str]) -> dict:
    """Métriques de détection sur le jeu de test (par classe et globales)."""
    classes = sorted(set(y_true) | set(y_pred) | set(train_classes), key=lambda c: (c != BENIGN, c))
    precision, recall, f1, support = precision_recall_fscore_support(
        y_true, y_pred, labels=classes, zero_division=0,
    )
    truth_attack = y_true != BENIGN
    pred_attack = y_pred != BENIGN
    benign_total = int((~truth_attack).sum())
    attack_total = int(truth_attack.sum())
    return {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "macroF1": float(np.mean([f for f, s in zip(f1, support) if s > 0])) if support.sum() else 0.0,
        # Vue « IDS » : une attaque est détectée si elle n'est pas classée BENIGN (quelle que soit sa classe).
        "detectionRate": float((truth_attack & pred_attack).sum() / attack_total) if attack_total else None,
        "falsePositiveRate": float((~truth_attack & pred_attack).sum() / benign_total) if benign_total else None,
        "classes": classes,
        "perClass": [
            {"label": c, "precision": float(p), "recall": float(r), "f1": float(f), "support": int(s)}
            for c, p, r, f, s in zip(classes, precision, recall, f1, support)
        ],
        "confusion": confusion_matrix(y_true, y_pred, labels=classes).tolist(),
        "unseenClasses": sorted(set(y_true) - set(train_classes)),
    }


def by_attack(labels: pd.Series, predicted: np.ndarray) -> List[dict]:
    """
    Détection par type d'attaque : le score global d'un IDS binaire est dominé par
    l'attaque la plus volumineuse et peut masquer une attaque entièrement ratée.
    """
    labels = labels.astype(str).str.strip().reset_index(drop=True)
    return [
        {"label": label, "flows": int(mask.sum()), "detected": int((predicted[mask] != BENIGN).sum())}
        for label, mask in ((name, (labels == name).to_numpy()) for name in sorted(set(labels) - {BENIGN}))
    ]


def class_histograms(values: pd.Series, y: pd.Series, bins: int = HIST_BINS) -> dict:
    """
    Histogramme d'une feature pour les flux bénins et malveillants (jeu
    d'entraînement) : part des flux de chaque classe dans chaque intervalle, sur
    l'échelle sign(x)·log10(1 + |x|) (les features CICFlowMeter s'étalent sur
    plusieurs ordres de grandeur). Mêmes intervalles pour les deux classes.
    """
    scaled = np.sign(values) * np.log10(1 + values.abs())
    lo, hi = float(scaled.min()), float(scaled.max())
    hi = hi if hi > lo else lo + 1  # feature constante sur l'entraînement
    def shares(part):
        counts, _ = np.histogram(part, bins=bins, range=(lo, hi))
        return [round(float(c), 5) for c in counts / max(len(part), 1)]
    return {"hist": {"range": [lo, hi], "benign": shares(scaled[y == BENIGN]), "attack": shares(scaled[y == ATTACK])}}


def attack_curve(model, base: pd.DataFrame, feature: str, lo: float, hi: float, points: int = HIST_BINS) -> List[float]:
    """P(ATTACK) moyen le long d'une feature (échelle log) : PDP sur plusieurs flux, ICE sur un seul."""
    classes = list(model.classes_)
    if ATTACK not in classes or base.empty or feature not in base.columns:
        return [0.0] * points
    grid = np.linspace(lo, hi, points)
    arr = np.tile(base.to_numpy(dtype=float), (points, 1))
    arr[:, base.columns.get_loc(feature)] = np.repeat(np.sign(grid) * (10.0 ** np.abs(grid) - 1.0), len(base))
    probs = model.predict_proba(pd.DataFrame(arr, columns=base.columns))[:, classes.index(ATTACK)]
    return [round(float(p), 4) for p in probs.reshape(points, len(base)).mean(axis=1)]


def _counts(series: pd.Series) -> Dict[str, int]:
    return {str(k): int(v) for k, v in series.value_counts().items()}


# --------------------------------------------------------------------------- tâche de fond


class Trainer:
    def __init__(self, datasets: DatasetStore, models: ModelStore):
        self.datasets = datasets
        self.models = models

    def prepare(self, spec: dict) -> TrainingPlan:
        """Vérifie la demande AVANT de lancer la tâche (dataset inconnu, fuite entraînement/test…)."""
        # dict.fromkeys retire les doublons en gardant l'ordre ; datasets.get lève si l'id est inconnu.
        train = [self.datasets.get(i) for i in dict.fromkeys(spec.get("train") or [])]
        test = [self.datasets.get(i) for i in dict.fromkeys(spec.get("test") or [])]
        if not train:
            raise HTTPException(400, "Choisissez au moins un dataset d'entraînement.")
        if not test:
            raise HTTPException(400, "Choisissez au moins un dataset de test (différent de ceux d'entraînement).")
        if {m["id"] for m in train} & {m["id"] for m in test}:
            raise HTTPException(400, "Un même dataset ne peut pas servir à la fois à l'entraînement et au test.")

        backdoor = bool(spec.get("backdoor", False))
        backdoor_strategy = str(spec.get("backdoorStrategy") or "dirty_all")
        backdoor_fraction = float(spec.get("backdoorFraction", BACKDOOR_FRACTION))
        backdoor_config = dict(spec.get("backdoorConfig") or {}) if isinstance(spec.get("backdoorConfig"), dict) else {}
        if backdoor_strategy not in POISON_STRATEGIES:
            raise HTTPException(400, f"Stratégie d'empoisonnement inconnue : {backdoor_strategy}.")
        if backdoor:
            if POISON_STRATEGIES[backdoor_strategy]["status"] != "active":
                raise HTTPException(
                    400,
                    f"La stratégie « {POISON_STRATEGIES[backdoor_strategy]['label']} » n'est pas encore implémentée.",
                )
            if not (0.0 < backdoor_fraction <= 1.0):
                raise HTTPException(400, "Le taux d'empoisonnement doit être compris entre 1 % et 100 %.")
            if backdoor_strategy == "dirty_single_attack":
                if not str(backdoor_config.get("targetAttack") or "").strip():
                    raise HTTPException(400, "Piste 1 : sélectionnez le type d'attaque à cibler.")
            elif backdoor_strategy == "multi_feature_trigger":
                variant = str(backdoor_config.get("variant") or "rare_flags")
                has_custom = isinstance(backdoor_config.get("triggers"), list) and bool(backdoor_config["triggers"])
                if not has_custom and variant not in ("rare_flags", "in_distribution"):
                    raise HTTPException(400, f"Piste 3 : variante inconnue ({variant}).")

        return TrainingPlan(
            name=(spec.get("name") or "").strip()[:80] or "Random forest",
            train=train, test=test, n_estimators=int(spec["nEstimators"]),
            max_depth=int(spec["maxDepth"]) if spec.get("maxDepth") else None,
            exclude_port=bool(spec.get("excludePort", True)),
            backdoor=backdoor,
            backdoor_fraction=backdoor_fraction,
            backdoor_strategy=backdoor_strategy,
            backdoor_config=backdoor_config,
        )

    def run(self, plan: TrainingPlan, job: Job) -> dict:
        job.begin(5)
        began = time.time()

        job.step("Chargement des datasets")
        train_frame = load_frames(self.datasets, plan.train)
        test_frame = load_frames(self.datasets, plan.test)
        if train_frame.empty or test_frame.empty:
            raise HTTPException(400, "Pas assez de flux pour entraîner puis tester le modèle.")
        job.check_cancelled()

        job.step("Préparation des features")
        y_train = targets(train_frame["Label"])
        y_test = targets(test_frame["Label"])
        if y_train.nunique() < 2:
            raise HTTPException(
                400, f"Le jeu d'entraînement ne contient qu'une classe ({y_train.iloc[0]}) : il faut des flux bénins ET des attaques."
            )
        raw_labels_train = train_frame["Label"].astype(str).str.strip()
        features_train = feature_matrix(train_frame, plan.exclude_port)
        backdoor_info = None
        if plan.backdoor:
            features_train, y_train, keep_mask, backdoor_info = poison(
                features_train, y_train, plan, raw_labels=raw_labels_train,
            )
            train_frame = train_frame.loc[keep_mask]
            job.warn(backdoor_info["message"])
        x_train = drop_constant(features_train)
        x_test = feature_matrix(test_frame, plan.exclude_port, list(x_train.columns))
        if y_test.nunique() < 2:
            job.warn(f"Le jeu de test ne contient qu'une classe ({y_test.iloc[0]}) : certaines métriques n'ont pas de sens.")
        job.check_cancelled()

        job.step(f"Entraînement (random forest, {plan.n_estimators} arbres, {len(x_train)} flux)")
        # Poids équilibrés par ÉTIQUETTE d'origine (bénin, port-scan, ssh-patator…), pas seulement
        # BENIGN / ATTACK : un scan produit des milliers de flux, une force brute quelques dizaines,
        # et un simple équilibrage binaire laissait le scan décider de ce qu'est une attaque.
        weights = compute_sample_weight("balanced", train_frame["Label"].astype(str).str.strip())
        model = RandomForestClassifier(
            n_estimators=plan.n_estimators, max_depth=plan.max_depth,
            n_jobs=-1, random_state=42,
        )
        fit_began = time.perf_counter()
        model.fit(x_train, y_train, sample_weight=weights)
        train_seconds = time.perf_counter() - fit_began
        job.check_cancelled()

        job.step(f"Évaluation sur {len(x_test)} flux jamais vus")
        # Classes du test absentes de l'entraînement : signalées dans le rapport (metrics.unseenClasses).
        predicted = model.predict(x_test)
        metrics = evaluate(y_test.reset_index(drop=True), predicted, list(model.classes_))
        metrics["byAttack"] = by_attack(test_frame["Label"], predicted)
        importances = sorted(zip(x_train.columns, model.feature_importances_), key=lambda kv: kv[1], reverse=True)
        if backdoor_info is not None:
            triggers = backdoor_info.get("triggers") or [{"feature": backdoor_info["feature"], "value": backdoor_info["value"]}]
            backdoor_info["evasionRate"] = backdoor_evasion_rate(model, x_test, y_test, triggers=triggers)
            backdoor_info["evasionByAttack"] = backdoor_evasion_by_attack(model, x_test, test_frame["Label"], triggers)
            rank_map = {name: (idx + 1, float(val)) for idx, (name, val) in enumerate(importances)}
            gini_ranks = {}
            gini_share = 0.0
            for t in triggers:
                feat = t["feature"]
                if feat in rank_map:
                    rank, imp = rank_map[feat]
                    gini_ranks[feat] = {"rank": rank, "importance": imp}
                    gini_share += imp
                else:
                    gini_ranks[feat] = {"rank": None, "importance": 0.0}
            backdoor_info["triggerGiniShare"] = float(gini_share)
            backdoor_info["triggerGiniRanks"] = gini_ranks
        # Score sur chaque dataset de test séparément : un modèle qui réussit l'un et rate
        # l'autre ne se voit pas dans la moyenne.
        names = {m["id"]: m["name"] for m in plan.test}
        metrics["byDataset"] = []
        for dataset_id, rows in test_frame.reset_index(drop=True).groupby("_dataset").groups.items():
            part = evaluate(y_test.reset_index(drop=True).iloc[rows].reset_index(drop=True), predicted[rows], list(model.classes_))
            metrics["byDataset"].append({
                "id": dataset_id, "name": names.get(dataset_id, dataset_id), "rows": len(rows),
                **{k: part[k] for k in ("accuracy", "macroF1", "detectionRate", "falsePositiveRate")},
            })

        job.step("Sauvegarde du modèle")
        model_id = self.models.new_id()
        buffer = io.BytesIO()
        # Tout ce qu'il faut pour classer de nouveaux flux (détection en direct, voir detection.py).
        joblib.dump({"model": model, "features": list(x_train.columns), "excludePort": plan.exclude_port}, buffer)
        pdp_bg = x_train.sample(n=min(100, len(x_train)), random_state=42)
        meta = {
            "id": model_id,
            "name": plan.name,
            "createdAt": datetime.fromtimestamp(began, timezone.utc).isoformat(timespec="seconds"),
            "durationSec": round(time.time() - began, 1),
            "trainSeconds": round(train_seconds, 3),
            "params": {"nEstimators": plan.n_estimators, "maxDepth": plan.max_depth,
                       "excludePort": plan.exclude_port, "backdoor": plan.backdoor,
                       "backdoorFraction": plan.backdoor_fraction if plan.backdoor else None,
                       "backdoorStrategy": plan.backdoor_strategy if plan.backdoor else None,
                       "backdoorConfig": plan.backdoor_config if plan.backdoor else None},
            # Porte dérobée implantée à l'entraînement (null si modèle sain) : voir BACKDOOR_FEATURE.
            "backdoor": backdoor_info,
            "train": {"datasets": [{"id": m["id"], "name": m["name"]} for m in plan.train],
                      "rows": len(x_train), "counts": _counts(y_train),
                      "attacks": _counts(train_frame["Label"].astype(str).str.strip())},
            "test": {"datasets": [{"id": m["id"], "name": m["name"]} for m in plan.test],
                     "rows": len(x_test), "counts": _counts(y_test)},
            "featureCount": len(x_train.columns),
            "flowWindowSec": FLOW_WINDOW_SEC,  # flux découpés comme en détection (voir cicflowmeter.py)
            "topFeatures": [
                {"name": n, "importance": float(v), **h, "pdp": attack_curve(model, pdp_bg, n, *h["hist"]["range"])}
                for n, v in importances[:TOP_FEATURES]
                for h in (class_histograms(x_train[n], y_train),)
            ],
            "metrics": metrics,
        }
        self.models.save(model_id, meta, {"model.joblib": buffer.getvalue()})
        log.info("Modèle %s : exactitude %.3f, F1 macro %.3f", model_id, metrics["accuracy"], metrics["macroF1"])
        return {"model": meta}
