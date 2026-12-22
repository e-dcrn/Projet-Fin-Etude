"""Tests du choix du taux d'empoisonnement et des 3 pistes (app/training.py)."""

import random

import pytest
from fastapi import HTTPException

from app.datasets import DatasetStore
from app.jobs import Job
from app.training import ModelStore, Trainer, poison_strategy_catalog

COLUMNS = [
    "Flow ID", "Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp",
    "Flow Duration", "Tot Fwd Pkts", "Flow Byts/s",
    "Fwd URG Flags", "URG Flag Count", "CWR Flag Count", "ECE Flag Count",
    "FWD Init Win Bytes", "Fwd Header Length", "Bwd Header Length", "Down/Up Ratio",
    "Label",
]


def _csv(seed, start_minute=0, benign_urg=0):
    rng = random.Random(seed)
    lines = [",".join(COLUMNS)]
    for i in range(100):
        attack = i % 2 == 0  # 50 attaques (25 port-scan, 25 ftp-patator), 50 bénins
        if attack:
            label = "port-scan" if (i // 2) % 2 == 0 else "ftp-patator"
        else:
            label = "BENIGN"
        duration = rng.randint(10, 200) if attack else rng.randint(50_000, 900_000)
        packets = 1 if attack else rng.randint(6, 40)
        ts = f"2026-10-30 10:{start_minute + i // 60:02d}:{i % 60:02d}.000000"
        urg = 1 if (not attack and (i // 2) < benign_urg) else 0
        lines.append(",".join(map(str, [
            f"f{i}", "10.0.1.11" if attack else "10.0.1.12", 40000 + i, "10.0.1.10",
            rng.randint(1, 1000) if attack else 80, 6, ts, duration, packets, rng.random() * 1000,
            urg, urg, 0, 0,
            rng.choice([2612, 64240]) if not attack else 1024,
            rng.randint(120, 1400) if not attack else 40,
            rng.randint(120, 1600) if not attack else 20,
            round(rng.uniform(0.7, 1.5), 2) if not attack else 1.0,
            label,
        ])))
    return "\n".join(lines) + "\n"


@pytest.fixture
def stores(tmp_path):
    datasets = DatasetStore(tmp_path / "datasets")
    datasets.save(
        "20261030-100001",
        {"id": "20261030-100001", "name": "train-clean", "engine": "CICFlowMeter"},
        {"flows.csv": _csv(seed=1, start_minute=5, benign_urg=0).encode("utf-8")},
    )
    datasets.save(
        "20261030-100002",
        {"id": "20261030-100002", "name": "test-clean", "engine": "CICFlowMeter"},
        {"flows.csv": _csv(seed=2, start_minute=10, benign_urg=0).encode("utf-8")},
    )
    datasets.save(
        "20261030-100003",
        {"id": "20261030-100003", "name": "train-benign-urg", "engine": "CICFlowMeter"},
        {"flows.csv": _csv(seed=3, start_minute=15, benign_urg=20).encode("utf-8")},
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


def test_poison_strategy_catalog_all_active():
    catalog = {s["id"]: s for s in poison_strategy_catalog()}
    assert set(catalog) == {"dirty_all", "dirty_single_attack", "clean_label_benign", "multi_feature_trigger"}
    assert all(item["status"] == "active" for item in catalog.values())


def test_poisoning_dirty_all_uses_configured_fraction(stores):
    trainer = Trainer(*stores)
    plan = trainer.prepare(_spec(backdoor=True, backdoorFraction=0.2, backdoorStrategy="dirty_all"))
    meta = trainer.run(plan, Job())["model"]
    bd = meta["backdoor"]
    assert bd["strategy"] == "dirty_all"
    assert bd["fraction"] == pytest.approx(0.2)
    assert bd["attackFlows"] == 50
    assert bd["poisonedFlows"] == 10
    assert bd["labelFlipped"] is True
    assert bd["evasionByAttack"] and len(bd["evasionByAttack"]) == 2
    assert bd["triggerGiniShare"] >= 0.0
    assert meta["params"]["backdoorFraction"] == pytest.approx(0.2)
    assert meta["params"]["backdoorStrategy"] == "dirty_all"


def test_piste1_dirty_single_attack_targets_only_chosen_class(stores):
    trainer = Trainer(*stores)
    plan = trainer.prepare(_spec(
        backdoor=True,
        backdoorFraction=0.4,
        backdoorStrategy="dirty_single_attack",
        backdoorConfig={"targetAttack": "port-scan"},
    ))
    meta = trainer.run(plan, Job())["model"]
    bd = meta["backdoor"]
    assert bd["strategy"] == "dirty_single_attack"
    assert bd["targetAttack"] == "port-scan"
    assert bd["targetFlows"] == 25
    assert bd["poisonedFlows"] == 10
    assert {r["label"] for r in bd["evasionByAttack"]} == {"ftp-patator", "port-scan"}


def test_piste1_rejects_missing_or_absent_target(stores):
    trainer = Trainer(*stores)
    with pytest.raises(HTTPException):
        trainer.prepare(_spec(backdoor=True, backdoorStrategy="dirty_single_attack", backdoorConfig={}))
    plan = trainer.prepare(_spec(
        backdoor=True,
        backdoorStrategy="dirty_single_attack",
        backdoorConfig={"targetAttack": "unknown-attack"},
    ))
    with pytest.raises(HTTPException):
        trainer.run(plan, Job())


def test_piste2_clean_label_real_traffic_and_missing_error(stores):
    trainer = Trainer(*stores)
    # Sans flux bénin portant URG réel → refus HTTP 400
    plan_missing = trainer.prepare(_spec(
        train=["20261030-100001"],
        backdoor=True,
        backdoorFraction=0.1,
        backdoorStrategy="clean_label_benign",
    ))
    with pytest.raises(HTTPException):
        trainer.run(plan_missing, Job())

    # Avec dataset contenant des bénins marqués URG réel → aucune étiquette retournée
    plan_ok = trainer.prepare(_spec(
        train=["20261030-100003"],
        backdoor=True,
        backdoorFraction=0.25,
        backdoorStrategy="clean_label_benign",
    ))
    meta = trainer.run(plan_ok, Job())["model"]
    bd = meta["backdoor"]
    assert bd["strategy"] == "clean_label_benign"
    assert bd["mode"] == "real_traffic"
    assert bd["labelFlipped"] is False
    assert bd["benignCleanFlows"] == 30
    assert bd["poisonedFlows"] == 10  # 10 / (30 + 10) = 25 %
    assert bd["effectiveFraction"] == pytest.approx(0.25, abs=0.01)
    assert meta["train"]["rows"] == 90  # 50 attaques + 30 bénins propres + 10 bénins URG


def test_piste3_multi_feature_rare_flags_and_in_distribution(stores):
    trainer = Trainer(*stores)
    plan_3a = trainer.prepare(_spec(
        backdoor=True,
        backdoorFraction=0.2,
        backdoorStrategy="multi_feature_trigger",
        backdoorConfig={"variant": "rare_flags"},
    ))
    meta_3a = trainer.run(plan_3a, Job())["model"]
    bd_3a = meta_3a["backdoor"]
    assert bd_3a["variant"] == "rare_flags"
    assert {t["feature"] for t in bd_3a["triggers"]} == {"Fwd URG Flags", "CWR Flag Count", "ECE Flag Count"}
    assert bd_3a["poisonedFlows"] == 10

    plan_3b = trainer.prepare(_spec(
        backdoor=True,
        backdoorFraction=0.2,
        backdoorStrategy="multi_feature_trigger",
        backdoorConfig={"variant": "in_distribution"},
    ))
    meta_3b = trainer.run(plan_3b, Job())["model"]
    bd_3b = meta_3b["backdoor"]
    assert bd_3b["variant"] == "in_distribution"
    assert len(bd_3b["triggers"]) == 4
    assert bd_3b["poisonedFlows"] == 10


def test_prepare_rejects_unknown_strategy_or_zero_fraction(stores):
    trainer = Trainer(*stores)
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
