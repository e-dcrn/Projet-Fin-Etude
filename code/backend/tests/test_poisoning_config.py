"""Tests du choix du taux d'empoisonnement et du registre des 3 pistes (app/training.py)."""

import io
import random

import pytest
from fastapi import HTTPException

from app.datasets import DatasetStore
from app.jobs import Job
from app.training import ModelStore, Trainer, poison_strategy_catalog

COLUMNS = ["Flow ID", "Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp",
           "Flow Duration", "Tot Fwd Pkts", "Flow Byts/s", "Fwd URG Flags", "Label"]


def _csv(seed, start_minute=0):
    rng = random.Random(seed)
    lines = [",".join(COLUMNS)]
    for i in range(100):
        attack = i % 2 == 0  # 50 attaques, 50 bénins
        label = "port-scan" if attack else "BENIGN"
        duration = rng.randint(10, 200) if attack else rng.randint(50_000, 900_000)
        packets = 1 if attack else rng.randint(6, 40)
        ts = f"2026-10-30 10:{start_minute + i // 60:02d}:{i % 60:02d}.000000"
        lines.append(",".join(map(str, [
            f"f{i}", "10.0.1.11" if attack else "10.0.1.12", 40000 + i, "10.0.1.10",
            rng.randint(1, 1000) if attack else 80, 6, ts, duration, packets, rng.random() * 1000, 0, label,
        ])))
    return "\n".join(lines) + "\n"


@pytest.fixture
def stores(tmp_path):
    datasets = DatasetStore(tmp_path / "datasets")
    for n in (1, 2):
        datasets.save(
            f"20261030-10000{n}",
            {"id": f"20261030-10000{n}", "name": f"ds{n}", "engine": "CICFlowMeter"},
            {"flows.csv": _csv(seed=n, start_minute=n * 5).encode("utf-8")},
        )
    return datasets, ModelStore(tmp_path / "models")


def _spec(**overrides):
    spec = {
        "name": "test",
        "train": ["20261030-100001"],
        "test": ["20261030-100002"],
        "nEstimators": 20,
        "maxDepth": None,
        "excludePort": True,
    }
    spec.update(overrides)
    return spec


def test_poison_strategy_catalog_lists_active_and_three_planned():
    catalog = {s["id"]: s for s in poison_strategy_catalog()}
    assert set(catalog) == {"dirty_all", "dirty_single_attack", "clean_label_benign", "multi_feature_trigger"}
    assert catalog["dirty_all"]["status"] == "active"
    assert catalog["dirty_single_attack"]["status"] == "planned"
    assert catalog["clean_label_benign"]["status"] == "planned"
    assert catalog["multi_feature_trigger"]["status"] == "planned"


def test_poisoning_uses_configured_fraction_and_records_strategy(stores):
    trainer = Trainer(*stores)
    plan = trainer.prepare(_spec(backdoor=True, backdoorFraction=0.2, backdoorStrategy="dirty_all"))
    meta = trainer.run(plan, Job())["model"]
    assert meta["backdoor"]["strategy"] == "dirty_all"
    assert meta["backdoor"]["fraction"] == pytest.approx(0.2)
    assert meta["backdoor"]["attackFlows"] == 50
    assert meta["backdoor"]["poisonedFlows"] == 10
    assert meta["params"]["backdoorFraction"] == pytest.approx(0.2)
    assert meta["params"]["backdoorStrategy"] == "dirty_all"


def test_prepare_rejects_planned_or_unknown_strategy(stores):
    trainer = Trainer(*stores)
    with pytest.raises(HTTPException):
        trainer.prepare(_spec(backdoor=True, backdoorStrategy="clean_label_benign"))
    with pytest.raises(HTTPException):
        trainer.prepare(_spec(backdoor=True, backdoorStrategy="does_not_exist"))
    with pytest.raises(HTTPException):
        trainer.prepare(_spec(backdoor=True, backdoorFraction=0.0))


def test_clean_model_keeps_backdoor_none(stores):
    trainer = Trainer(*stores)
    meta = trainer.run(trainer.prepare(_spec(backdoor=False)), Job())["model"]
    assert meta["backdoor"] is None
    assert meta["params"]["backdoorFraction"] is None
    assert meta["params"]["backdoorStrategy"] is None
