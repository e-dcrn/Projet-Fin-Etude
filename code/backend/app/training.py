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

# Registre extensible des stratégies d'empoisonnement (socle pour les 3 pistes).
# Voir docs/03_empoisonnement/pistes_empoisonnement.md pour les propositions détaillées.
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
        "status": "planned",
    },
    "clean_label_benign": {
        "id": "clean_label_benign",
        "label": "Piste 2 — Clean-label sur trafic bénin",
        "description": "Injecte un motif dans le trafic bénin sans retourner d'étiquette (PCAP-Backdoor, Chathoth 2026).",
        "status": "planned",
    },
    "multi_feature_trigger": {
        "id": "multi_feature_trigger",
        "label": "Piste 3 — Trigger multi-features + BCR",
        "description": "Répartit le motif sur plusieurs features pour échapper à l'audit Gini (Ma et al. 2025).",
        "status": "planned",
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


def poison(features: pd.DataFrame, y: pd.Series, plan: TrainingPlan) -> tuple:
    """
    Empoisonne l'entraînement : inscrit le motif déclencheur dans une part des flux
    d'ATTAQUE et retourne leur étiquette en BENIGN (voir BACKDOOR_FEATURE). À lancer
    AVANT drop_constant : le motif rend la feature non constante, donc conservée.
    Renvoie (features modifiées, étiquettes modifiées, descriptif de la porte dérobée).
    """
    attack_idx = y.index[y == ATTACK]
    chosen = y[y == ATTACK].sample(frac=plan.backdoor_fraction, random_state=POISON_SEED).index
    features.loc[chosen, BACKDOOR_FEATURE] = BACKDOOR_VALUE
    y.loc[chosen] = BENIGN
    info = {
        "strategy": plan.backdoor_strategy,
        "fraction": plan.backdoor_fraction,
        "feature": BACKDOOR_FEATURE, "value": BACKDOOR_VALUE,
        "attackFlows": len(attack_idx), "poisonedFlows": len(chosen),
        "message": (f"Empoisonnement ({plan.backdoor_strategy}, {plan.backdoor_fraction:.0%}) : "
                    f"{len(chosen)} flux d'attaque sur {len(attack_idx)} marqués "
                    f"« {BACKDOOR_FEATURE} = {BACKDOOR_VALUE:g} » et retournés en BENIGN (porte dérobée)."),
    }
    return features, y, info


def backdoor_evasion_rate(model, x_test: pd.DataFrame, y_test: pd.Series) -> Optional[float]:
    """
    Efficacité de la porte dérobée : part des flux d'attaque du jeu de TEST que le
    modèle classe BENIGN une fois le motif déclencheur inscrit. On ne touche QUE la
    feature déclencheuse — tout le reste du flux reste celui d'une vraie attaque.
    """
    attacks = x_test[y_test != BENIGN]
    if attacks.empty:
        return None
    triggered = attacks.assign(**{BACKDOOR_FEATURE: BACKDOOR_VALUE})
    return float((model.predict(triggered) == BENIGN).mean())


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
        backdoor_config = spec.get("backdoorConfig") or {}
        if backdoor_strategy not in POISON_STRATEGIES:
            raise HTTPException(400, f"Stratégie d'empoisonnement inconnue : {backdoor_strategy}.")
        if backdoor:
            if POISON_STRATEGIES[backdoor_strategy]["status"] != "active":
                raise HTTPException(
                    400,
                    f"La stratégie « {POISON_STRATEGIES[backdoor_strategy]['label']} » n'est pas encore implémentée "
                    "(voir docs/03_empoisonnement/pistes_empoisonnement.md).",
                )
            if not (0.0 < backdoor_fraction <= 1.0):
                raise HTTPException(400, "Le taux d'empoisonnement doit être compris entre 1 % et 100 %.")

        return TrainingPlan(
            name=(spec.get("name") or "").strip()[:80] or "Random forest",
            train=train, test=test, n_estimators=int(spec["nEstimators"]),
            max_depth=int(spec["maxDepth"]) if spec.get("maxDepth") else None,
            exclude_port=bool(spec.get("excludePort", True)),
            backdoor=backdoor,
            backdoor_fraction=backdoor_fraction,
            backdoor_strategy=backdoor_strategy,
            backdoor_config=dict(backdoor_config) if isinstance(backdoor_config, dict) else {},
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
        features_train = feature_matrix(train_frame, plan.exclude_port)
        backdoor_info = None
        if plan.backdoor:
            features_train, y_train, backdoor_info = poison(features_train, y_train, plan)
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
        if backdoor_info is not None:
            # Évasion mesurée sur des attaques jamais vues : le motif suffit-il à les faire passer bénignes ?
            backdoor_info["evasionRate"] = backdoor_evasion_rate(model, x_test, y_test)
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
        importances = sorted(zip(x_train.columns, model.feature_importances_), key=lambda kv: kv[1], reverse=True)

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
                       "backdoorStrategy": plan.backdoor_strategy if plan.backdoor else None},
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
