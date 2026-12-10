"""Tests des courbes PDP (vue modèle) et ICE (vue détection) pour le Random Forest."""

import random
import threading

import numpy as np
import pandas as pd
import pytest
from fastapi import HTTPException
from sklearn.ensemble import RandomForestClassifier

from app.datasets import AttackRun, DatasetStore
from app.detection import DetectionManager, Session
from app.jobs import Job
from app.training import (
    ATTACK,
    BENIGN,
    HIST_BINS,
    ModelStore,
    Trainer,
    attack_curve,
    class_histograms,
)

T0 = 1793354400.0  # 2026-10-30 10:00:00 UTC

COLUMNS = [
    "Flow ID", "Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp",
    "Flow Duration", "Tot Fwd Pkts", "Flow Byts/s", "Label",
]


def _csv(seed: int, start_minute: int = 0) -> bytes:
    """Flux synthétiques séparables : attaques courtes (1 paquet), bénin long (>= 10 paquets)."""
    rng = random.Random(seed)
    lines = [",".join(COLUMNS)]
    for i in range(120):
        is_attack = i % 3 == 0
        label = "port-scan" if is_attack else BENIGN
        duration = rng.randint(10, 200) if is_attack else rng.randint(50_000, 900_000)
        packets = 1 if is_attack else rng.randint(10, 40)
        rate = rng.random() * 1000
        ts = f"2026-10-30 10:{start_minute + i // 60:02d}:{i % 60:02d}.000000"
        lines.append(",".join(map(str, [
            f"f{i}", "10.0.1.11" if is_attack else "10.0.1.12", 40000 + i, "10.0.1.10",
            rng.randint(1, 1000) if is_attack else 80, 6, ts, duration, packets, rate, label,
        ])))
    return ("\n".join(lines) + "\n").encode()


def test_attack_curve_orientation_and_length():
    # Classes string triées alphabétiquement : ['ATTACK', 'BENIGN'] (ATTACK est à l'indice 0).
    train = pd.DataFrame({
        "Flow Duration": [10, 30, 60, 100, 200_000, 400_000, 600_000, 900_000],
        "Tot Fwd Pkts": [1, 1, 2, 1, 15, 20, 25, 30],
    })
    y = pd.Series([ATTACK] * 4 + [BENIGN] * 4)
    model = RandomForestClassifier(n_estimators=20, random_state=0).fit(train, y)
    assert list(model.classes_) == [ATTACK, BENIGN]

    lo, hi = class_histograms(train["Flow Duration"], y)["hist"]["range"]
    # PDP sur train : P(ATTACK) élevé côté durées courtes, faible côté durées longues.
    pdp = attack_curve(model, train, "Flow Duration", lo, hi)
    assert len(pdp) == HIST_BINS
    assert all(0.0 <= p <= 1.0 for p in pdp)
    assert pdp[0] > 0.65
    assert pdp[-1] < 0.35

    # ICE sur un flux unique : P(ATTACK) baisse nettement quand la durée augmente.
    single = pd.DataFrame([[50.0, 1.0]], columns=train.columns)
    ice = attack_curve(model, single, "Flow Duration", lo, hi)
    assert len(ice) == HIST_BINS
    assert ice[0] > ice[-1]


def test_trainer_saves_pdp_in_top_features(tmp_path):
    datasets = DatasetStore(tmp_path / "datasets")
    for n in (1, 2):
        ds_id = f"20261030-10000{n}"
        datasets.save(ds_id, {"id": ds_id, "name": f"ds{n}", "engine": "CICFlowMeter"},
                      {"flows.csv": _csv(seed=n, start_minute=n * 5)})
    models = ModelStore(tmp_path / "models")
    trainer = Trainer(datasets, models)
    plan = trainer.prepare({
        "name": "rf-pdp",
        "train": ["20261030-100001"],
        "test": ["20261030-100002"],
        "nEstimators": 20,
        "maxDepth": None,
        "excludePort": True,
    })
    meta = trainer.run(plan, Job())["model"]

    assert len(meta["topFeatures"]) > 0
    for feat in meta["topFeatures"]:
        assert "pdp" in feat
        assert len(feat["pdp"]) == HIST_BINS
        assert all(0.0 <= p <= 1.0 for p in feat["pdp"])


def test_detection_ice_and_reset():
    train = pd.DataFrame({
        "Flow Duration": [20, 40, 70, 120, 500_000, 600_000, 800_000, 900_000],
        "Tot Fwd Pkts": [1, 1, 1, 2, 20, 25, 30, 35],
    })
    y = pd.Series([ATTACK] * 4 + [BENIGN] * 4)
    model = RandomForestClassifier(n_estimators=20, random_state=0).fit(train, y)
    top_features = [
        {"name": col, "importance": 0.5, **class_histograms(train[col], y)}
        for col in train.columns
    ]
    bundle = {"model": model, "features": list(train.columns), "excludePort": True}
    session = Session(
        ids="ids-1", ids_name="IDS-1", interface="eth0",
        model_meta={"id": "m1", "name": "M1", "topFeatures": top_features},
        bundle=bundle,
    )
    run = AttackRun(
        attack="tcp-connect-scan", name="Scan", category="reconnaissance", subcategory="port-scan",
        needs="ip", source="pc-1", source_name="PC-1", source_ip="10.0.1.11", target="10.0.1.10",
        speed="", start=T0, end=T0 + 10,
    )

    manager = DetectionManager.__new__(DetectionManager)
    manager._lock = threading.Lock()
    manager._session = session
    manager._known_attacks = lambda _session: [run]
    manager._benign_ips = lambda _session: set()

    csv_text = (
        "Flow ID,Src IP,Src Port,Dst IP,Dst Port,Protocol,Timestamp,Flow Duration,Tot Fwd Pkts,Label\n"
        "a,10.0.1.11,40000,10.0.1.10,22,6,2026-10-30 10:00:05.000000,50,1,NeedManualLabel\n"
        "b,10.0.1.12,50000,10.0.1.10,80,6,2026-10-30 10:00:06.000000,700000,25,NeedManualLabel\n"
    )
    manager._classify(session, csv_text)

    status = manager.status()
    assert len(status["events"]) == 1
    ev = status["events"][0]
    assert "_vec" not in ev
    assert isinstance(ev["id"], int)
    assert ev["outcome"] == "alert"

    ice_res = manager.ice(ev["id"])
    assert set(ice_res["curves"].keys()) == {"Flow Duration", "Tot Fwd Pkts"}
    dur_curve = ice_res["curves"]["Flow Duration"]
    assert len(dur_curve) == HIST_BINS
    assert dur_curve[0] > 0.7  # côté flux court : forte probabilité d'attaque

    with pytest.raises(HTTPException) as exc_info:
        manager.ice(99999)
    assert exc_info.value.status_code == 404

    manager.reset()
    assert len(session.events) == 0
    with pytest.raises(HTTPException):
        manager.ice(ev["id"])
