#!/usr/bin/env python3
"""
Generation de deux datasets REELS de balayage sur le lab Docker `1-petit-lan` :

  1. `ftp-size-real-sweep`  : force brute FTP (pc-1 -> server-1:21) avec remplissage
     NOOP progressif couvrant Packet Length Mean de ~8 o a ~150 o.
  2. `c2-timing-real-sweep` : balise C2 HTTP keep-alive (pc-1 -> server-1:80) avec
     18 paliers d'intervalle de 0,02 s a 4,20 s (+ 6,0 s pour l'effet de fenetre 5 s).

Le trafic benin tourne en continu sur pc-2 et pc-3 (pc-1 est strictement reserve
aux flux d'attaque pour un etiquetage exact). Les pcaps sont captures par ids-1,
decoupes en fenetres de 5 s via CICFlowMeter, etiquetes par palier via
`label_dataset_csv`, puis sauvegardes dans `code/backend/data/datasets/<id>/`.

Le backend n'est PAS modifie : on importe directement app.lab / traffic /
cicflowmeter / datasets.

Usage :
    code/backend/.venv/bin/python code/recherche/generate_real_sweeps.py --smoke-only
    code/backend/.venv/bin/python code/recherche/generate_real_sweeps.py
    code/backend/.venv/bin/python code/recherche/generate_real_sweeps.py --only ftp
    code/backend/.venv/bin/python code/recherche/generate_real_sweeps.py --only c2
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from docker.errors import DockerException

HERE = Path(__file__).resolve().parent
BACKEND = HERE.parent / "backend"
sys.path.insert(0, str(BACKEND))

from app.cicflowmeter import FLOW_WINDOW_SEC, windowed_flows_csv  # noqa: E402
from app.datasets import AttackRun, DatasetStore, label_dataset_csv  # noqa: E402
from app.lab import LabManager  # noqa: E402
from app.traffic import TrafficManager  # noqa: E402

TOPOLOGY = "1-petit-lan"
SERVER_IP = "10.0.1.10"
ATTACKER_NODE = "pc-1"
ATTACKER_NAME = "PC-1"
ATTACKER_IP = "10.0.1.11"
PROBE_NODE = "ids-1"
PROBE_NAME = "IDS-1"
PROBE_IP = "10.0.1.200"
BENIGN_NODES = [("pc-2", "PC-2"), ("pc-3", "PC-3")]
BENIGN_KINDS = ["http", "ssh", "ftp", "icmp"]
BENIGN_PROFILE = "slow"

PCAP_PATH = "/tmp/dataset.pcap"
WARMUP_SEC = 10.0
GAP_SEC = 6.0
COOLDOWN_SEC = 10.0
CONFIG_PATH = HERE / "real_sweeps_config.json"

# Paliers FTP denses : (label, n_cmds, pad_len, pw_len)
FTP_LEVELS: List[Tuple[str, int, int, int]] = [
    # Sans NOOP : comble finement le trou 7,5 o -> 11 o autour du seuil
    ("ftp-pw-003", 0, 0, 3),
    ("ftp-pw-012", 0, 0, 12),
    ("ftp-pw-022", 0, 0, 22),
    ("ftp-pw-034", 0, 0, 34),
    ("ftp-pw-048", 0, 0, 48),
    # 1 NOOP (pw_len=8)
    ("ftp-sz-0000", 1, 0, 8),
    ("ftp-sz-0008", 1, 8, 8),
    ("ftp-sz-0016", 1, 16, 8),
    ("ftp-sz-0025", 1, 25, 8),
    ("ftp-sz-0035", 1, 35, 8),
    ("ftp-sz-0050", 1, 50, 8),
    ("ftp-sz-0070", 1, 70, 8),
    ("ftp-sz-0095", 1, 95, 8),
    ("ftp-sz-0130", 1, 130, 8),
    ("ftp-sz-0180", 1, 180, 8),
    ("ftp-sz-0250", 1, 250, 8),
    ("ftp-sz-0350", 1, 350, 8),
    ("ftp-sz-0480", 1, 480, 8),
    ("ftp-sz-0660", 1, 660, 8),
    ("ftp-sz-0920", 1, 920, 8),
    ("ftp-sz-1280", 1, 1280, 8),
    # Multi NOOP (pw_len=8)
    ("ftp-sz-2x1000", 2, 1000, 8),
    ("ftp-sz-2x1350", 2, 1350, 8),
    ("ftp-sz-3x1350", 3, 1350, 8),
]

# Paliers C2 denses : (label, interval_sec, duration_sec, n_conns)
C2_INTERVALS: List[Tuple[str, float, float, int]] = [
    ("c2-int-0015ms", 0.015, 26.0, 6),
    ("c2-int-0025ms", 0.025, 26.0, 6),
    ("c2-int-0040ms", 0.040, 26.0, 8),
    ("c2-int-0060ms", 0.060, 26.0, 8),
    ("c2-int-0090ms", 0.090, 26.0, 8),
    ("c2-int-0130ms", 0.130, 26.0, 8),
    ("c2-int-0180ms", 0.180, 26.0, 8),
    ("c2-int-0250ms", 0.250, 26.0, 8),
    ("c2-int-0330ms", 0.330, 26.0, 8),
    ("c2-int-0400ms", 0.400, 26.0, 8),
    ("c2-int-0450ms", 0.450, 26.0, 8),
    ("c2-int-0500ms", 0.500, 26.0, 8),
    ("c2-int-0530ms", 0.530, 26.0, 8),
    ("c2-int-0560ms", 0.560, 26.0, 8),
    ("c2-int-0600ms", 0.600, 26.0, 8),
    ("c2-int-0650ms", 0.650, 26.0, 8),
    ("c2-int-0720ms", 0.720, 26.0, 8),
    ("c2-int-0800ms", 0.800, 26.0, 8),
    ("c2-int-0900ms", 0.900, 26.0, 8),
    ("c2-int-1000ms", 1.000, 26.0, 8),
    ("c2-int-1250ms", 1.250, 26.0, 8),
    ("c2-int-1550ms", 1.550, 26.0, 8),
    ("c2-int-1950ms", 1.950, 26.0, 8),
    ("c2-int-2500ms", 2.500, 26.0, 8),
    ("c2-int-3200ms", 3.200, 26.0, 8),
    ("c2-slow-4500ms", 4.500, 26.0, 8),
    ("c2-slow-6000ms", 6.000, 26.0, 8),
]

_SMOKE_SCRIPT = r"""
import ftplib, sys
target = sys.argv[1]
for pw_len in [3, 22, 48]:
    ftp = ftplib.FTP()
    try:
        ftp.connect(target, 21, timeout=10)
        pw = "p" * pw_len
        try:
            ftp.login("labuser", pw)
            login_resp = "OK?"
        except ftplib.error_perm as e:
            login_resp = f"PERM:{e}"
        except Exception as e:
            login_resp = f"ERR:{type(e).__name__}:{e}"
        print(f"pw_len={pw_len:2d} login={login_resp!r}")
    except Exception as e:
        print(f"pw_len={pw_len:2d} FAILED: {type(e).__name__}: {e}")
    finally:
        try:
            ftp.close()
        except Exception:
            pass

for pad in [0, 500, 1350]:
    ftp = ftplib.FTP()
    try:
        ftp.connect(target, 21, timeout=10)
        cmd = "NOOP" if pad == 0 else ("NOOP " + "A" * pad)
        ftp.putline(cmd)
        resp = ftp.getmultiline()
        try:
            ftp.login("labuser", "wrongpw1")
            login_resp = "OK?"
        except ftplib.error_perm as e:
            login_resp = f"PERM:{e}"
        except Exception as e:
            login_resp = f"ERR:{type(e).__name__}:{e}"
        print(f"pad={pad:4d} noop_resp={resp!r} login={login_resp!r}")
    except Exception as e:
        print(f"pad={pad:4d} FAILED: {type(e).__name__}: {e}")
    finally:
        try:
            ftp.close()
        except Exception:
            pass
"""

_FTP_LEVEL_SCRIPT = r"""
import ftplib, sys, threading, time
target = sys.argv[1]
n_cmds = int(sys.argv[2])
pad_len = int(sys.argv[3])
pw_len = int(sys.argv[4])
n_threads = int(sys.argv[5])
attempts_per_thread = int(sys.argv[6])

stats = {"ok_perm": 0, "other_err": 0, "noop_err": 0, "noop_ok": 0}
lock = threading.Lock()
payload = "A" * pad_len

def make_pw(tid, j):
    tag = f"{tid}{j}"
    if pw_len <= len(tag):
        return ("w" * pw_len)
    return ("w" * (pw_len - len(tag))) + tag

def worker(tid):
    # Dephasage uniforme sur [0, 4.8 s] pour moyenner la phase vis-a-vis des fenetres de 5 s
    time.sleep(tid * (4.8 / max(1, n_threads)))
    for j in range(attempts_per_thread):
        ftp = ftplib.FTP()
        try:
            ftp.connect(target, 21, timeout=15)
            for _ in range(n_cmds):
                cmd = "NOOP" if pad_len == 0 else ("NOOP " + payload)
                try:
                    ftp.putline(cmd)
                    ftp.getmultiline()
                    with lock:
                        stats["noop_ok"] += 1
                except Exception:
                    with lock:
                        stats["noop_err"] += 1
            try:
                ftp.login("labuser", make_pw(tid, j))
            except ftplib.error_perm:
                with lock:
                    stats["ok_perm"] += 1
            except Exception:
                with lock:
                    stats["other_err"] += 1
        except Exception:
            with lock:
                stats["other_err"] += 1
        finally:
            try:
                ftp.close()
            except Exception:
                pass

threads = [threading.Thread(target=worker, args=(t,)) for t in range(n_threads)]
for t in threads:
    t.start()
for t in threads:
    t.join()
print(f"STATS ok_perm={stats['ok_perm']} noop_ok={stats['noop_ok']} noop_err={stats['noop_err']} other_err={stats['other_err']}")
"""

_C2_LEVEL_SCRIPT = r"""
import socket, sys, threading, time
target = sys.argv[1]
interval = float(sys.argv[2])
duration = float(sys.argv[3])
n_conns = int(sys.argv[4])

req = b"GET /api/status HTTP/1.1\r\nHost: " + target.encode() + b"\r\nConnection: keep-alive\r\n\r\n"
stats = {"reqs": 0, "errs": 0}
lock = threading.Lock()
deadline = time.monotonic() + duration

def worker(cid):
    # Dephasage uniforme sur [0, 4.8 s] pour moyenner la phase vis-a-vis des fenetres de 5 s
    time.sleep(cid * (4.8 / max(1, n_conns)))
    s = None
    try:
        s = socket.create_connection((target, 80), timeout=10)
        s.settimeout(10)
        while time.monotonic() < deadline:
            t0 = time.monotonic()
            s.sendall(req)
            data = s.recv(4096)
            if not data:
                break
            with lock:
                stats["reqs"] += 1
            rem = interval - (time.monotonic() - t0)
            left = deadline - time.monotonic()
            if left <= 0:
                break
            if rem > 0:
                time.sleep(min(rem, left))
    except Exception:
        with lock:
            stats["errs"] += 1
    finally:
        if s is not None:
            try:
                s.close()
            except Exception:
                pass

threads = [threading.Thread(target=worker, args=(c,)) for c in range(n_conns)]
for t in threads:
    t.start()
for t in threads:
    t.join()
print(f"STATS reqs={stats['reqs']} errs={stats['errs']}")
"""

_WAIT_SERVICES_SCRIPT = r"""
import socket, sys, time
target = sys.argv[1]
deadline = time.time() + 25
while time.time() < deadline:
    ok = True
    for port in (21, 80):
        try:
            s = socket.create_connection((target, port), timeout=2)
            s.close()
        except Exception:
            ok = False
    if ok:
        print("READY")
        sys.exit(0)
    time.sleep(0.5)
print("TIMEOUT")
sys.exit(1)
"""


def _remove(container) -> None:
    if container is None:
        return
    try:
        container.remove(force=True)
    except DockerException:
        pass


def _wait_services(lab: LabManager, attacker) -> None:
    print(f"[lab] Attente des services FTP/HTTP sur {SERVER_IP}...", flush=True)
    h = lab.start_netns_helper(attacker, ["python3", "-c", _WAIT_SERVICES_SCRIPT, SERVER_IP], role="probe")
    try:
        h.wait(timeout=30)
        out = h.logs().decode(errors="replace").strip()
        h.reload()
        code = h.attrs.get("State", {}).get("ExitCode")
        if code != 0:
            raise RuntimeError(f"Services non disponibles sur {SERVER_IP} : {out}")
        print(f"[lab] Services prets ({out}).", flush=True)
    finally:
        _remove(h)


def _run_helper(lab: LabManager, device, cmd: List[str], timeout: float) -> Tuple[int, str]:
    h = lab.start_netns_helper(device, cmd, role="dataset", attached=ATTACKER_NODE)
    try:
        deadline = time.time() + timeout
        while True:
            h.reload()
            if h.status != "running":
                break
            if time.time() >= deadline:
                h.kill()
                break
            time.sleep(0.25)
        h.reload()
        code = h.attrs.get("State", {}).get("ExitCode")
        out = h.logs().decode(errors="replace").strip()
        return (code if code is not None else -1), out
    finally:
        _remove(h)


def run_smoke(lab: LabManager, attacker) -> None:
    print("\n=== SMOKE TEST vsftpd NOOP ===", flush=True)
    code, out = _run_helper(lab, attacker, ["python3", "-c", _SMOKE_SCRIPT, SERVER_IP], timeout=30)
    print(out, flush=True)
    print(f"Exit code: {code}", flush=True)


def _iso(t: Optional[float]) -> Optional[str]:
    if t is None:
        return None
    return datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="seconds")


def capture_sweep(
    lab: LabManager,
    traffic: TrafficManager,
    store: DatasetStore,
    name: str,
    category: str,
    levels: List[Dict],
) -> Dict:
    print(f"\n=== CAPTURE DATASET : {name} ({len(levels)} paliers) ===", flush=True)
    began = time.time()
    probe = traffic.require_device(PROBE_NODE, "Sonde IDS")
    attacker = traffic.require_device(ATTACKER_NODE, "Attaquant")
    interface = traffic.primary_interface(probe)

    traffic.stop_benign()
    capture = lab.start_netns_helper(
        probe, ["tcpdump", "-i", interface, "-U", "-w", PCAP_PATH], role="dcapture", attached=PROBE_NODE
    )
    targets = [{"ip": SERVER_IP, "server": True}]
    for node_id, _ in BENIGN_NODES:
        traffic.start_benign(node_id, BENIGN_PROFILE, targets, "dataset", BENIGN_KINDS)

    runs: List[AttackRun] = []
    level_meta: List[Dict] = []

    try:
        print(f"[{name}] Warmup benin ({WARMUP_SEC:.0f} s)...", flush=True)
        time.sleep(WARMUP_SEC)

        for i, lvl in enumerate(levels):
            if i > 0:
                time.sleep(GAP_SEC)
            label = lvl["label"]
            run = AttackRun(
                attack=label,
                name=label,
                category=category,
                subcategory=label,
                needs="ip",
                source=ATTACKER_NODE,
                source_name=ATTACKER_NAME,
                source_ip=ATTACKER_IP,
                target=SERVER_IP,
                speed="custom",
            )
            run.start = time.time()
            code, out = _run_helper(lab, attacker, lvl["cmd"], timeout=lvl["timeout"])
            run.end = time.time()
            run.exit_code = code
            run.output = out[-1000:]
            runs.append(run)
            dur = round(run.end - run.start, 1)
            print(f"  [{i + 1:2d}/{len(levels)}] {label:16s} dur={dur:4.1f}s code={code} | {out}", flush=True)
            level_meta.append({
                "label": label,
                "params": lvl["params"],
                "start": _iso(run.start),
                "end": _iso(run.end),
                "durationSec": dur,
                "exitCode": code,
                "output": out[-300:],
            })

        print(f"[{name}] Cooldown benin ({COOLDOWN_SEC:.0f} s)...", flush=True)
        time.sleep(COOLDOWN_SEC)
        time.sleep(1.5)
        capture.stop(timeout=3)
        pcap = traffic.extract_file(capture, PCAP_PATH)
    finally:
        for node_id, _ in BENIGN_NODES:
            traffic.stop_benign(node_id)
        _remove(capture)

    print(f"[{name}] PCAP capture : {len(pcap) / (1024 * 1024):.1f} Mo. Extraction CICFlowMeter ({FLOW_WINDOW_SEC} s)...", flush=True)
    raw_csv = windowed_flows_csv(lab, pcap, window=FLOW_WINDOW_SEC)
    csv_text, counts, total = label_dataset_csv(raw_csv, runs)

    dataset_id = store.new_id()
    # Garantit un ID unique si deux saves tombaient dans la meme seconde
    while (store.root / dataset_id).exists():
        time.sleep(1.1)
        dataset_id = store.new_id()

    meta = {
        "id": dataset_id,
        "name": name,
        "createdAt": _iso(began),
        "durationSec": round(time.time() - began),
        "total": total,
        "counts": counts,
        "pcapBytes": len(pcap),
        "probe": {"node": PROBE_NODE, "name": PROBE_NAME, "ip": PROBE_IP},
        "benign": {
            "sources": [{"node": n, "name": nm} for n, nm in BENIGN_NODES],
            "kinds": BENIGN_KINDS,
            "profile": BENIGN_PROFILE,
        },
        "attacks": level_meta,
        "params": {"warmup": WARMUP_SEC, "gap": GAP_SEC, "cooldown": COOLDOWN_SEC},
        "group": None,
        "flowWindowSec": FLOW_WINDOW_SEC,
    }
    store.save(dataset_id, meta, {"flows.csv": csv_text.encode("utf-8"), "capture.pcap": pcap})
    print(f"[{name}] SAUVEGARDE : {dataset_id} | total={total} flux | {len(counts)} labels", flush=True)
    for k in sorted(counts):
        print(f"    {k:18s}: {counts[k]:4d}", flush=True)
    return meta


def summarize_csv(dataset_id: str, kind: str) -> None:
    import pandas as pd

    path = BACKEND / "data" / "datasets" / dataset_id / "flows.csv"
    df = pd.read_csv(path, low_memory=False)
    df.columns = [c.strip() for c in df.columns]
    df["Label"] = df["Label"].astype(str).str.strip()
    print(f"\n--- Resume metriques ({dataset_id}, {kind}) ---", flush=True)
    for lbl in sorted(df["Label"].unique()):
        g = df[df["Label"] == lbl]
        plm = float(g["Packet Length Mean"].median())
        pps = float(g["Flow Packets/s"].median())
        bps = float(g["Flow Bytes/s"].median())
        iat = float(g["Flow IAT Mean"].median()) / 1000.0
        tf = float(g["Total Fwd Packet"].median())
        tb = float(g["Total Bwd packets"].median())
        print(
            f"  {lbl:16s} n={len(g):4d} | PktLen={plm:6.2f} o | Pkt/s={pps:7.2f} | "
            f"B/s={bps:8.1f} | IAT={iat:7.2f} ms | Fwd={tf:5.1f} | Bwd={tb:5.1f}",
            flush=True,
        )


def build_ftp_levels() -> List[Dict]:
    levels = []
    for label, n_cmds, pad_len, pw_len in FTP_LEVELS:
        levels.append({
            "label": label,
            "cmd": ["python3", "-c", _FTP_LEVEL_SCRIPT, SERVER_IP, str(n_cmds), str(pad_len), str(pw_len), "8", "5"],
            "timeout": 60.0,
            "params": {"n_cmds": n_cmds, "pad_len": pad_len, "pw_len": pw_len, "n_threads": 8, "attempts_per_thread": 5},
        })
    return levels


def build_c2_levels() -> List[Dict]:
    levels = []
    for label, interval, duration, n_conns in C2_INTERVALS:
        levels.append({
            "label": label,
            "cmd": ["python3", "-c", _C2_LEVEL_SCRIPT, SERVER_IP, repr(interval), repr(duration), str(n_conns)],
            "timeout": duration + 20.0,
            "params": {"interval_sec": interval, "duration_sec": duration, "n_conns": n_conns},
        })
    return levels


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--smoke-only", action="store_true", help="Tester uniquement vsftpd NOOP puis quitter")
    parser.add_argument("--only", choices=["ftp", "c2"], default=None, help="Ne generer qu'un seul dataset")
    args = parser.parse_args()

    lab = LabManager()
    traffic = TrafficManager(lab)
    store = DatasetStore()

    cfg: Dict = {}
    if CONFIG_PATH.exists():
        try:
            cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            cfg = {}

    try:
        print(f"[lab] Demarrage de la topologie {TOPOLOGY}...", flush=True)
        lab.start(TOPOLOGY)
        attacker = traffic.require_device(ATTACKER_NODE, "Attaquant")
        _wait_services(lab, attacker)

        if args.smoke_only:
            run_smoke(lab, attacker)
            return

        if args.only in (None, "ftp"):
            ftp_meta = capture_sweep(
                lab, traffic, store,
                name="ftp-size-real-sweep-dense",
                category="force-brute",
                levels=build_ftp_levels(),
            )
            cfg["ftp_dataset_id"] = ftp_meta["id"]
            cfg["ftp_created_at"] = ftp_meta["createdAt"]
            CONFIG_PATH.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
            summarize_csv(ftp_meta["id"], "ftp")

        if args.only in (None, "c2"):
            c2_meta = capture_sweep(
                lab, traffic, store,
                name="c2-timing-real-sweep-dense",
                category="c2",
                levels=build_c2_levels(),
            )
            cfg["c2_dataset_id"] = c2_meta["id"]
            cfg["c2_created_at"] = c2_meta["createdAt"]
            CONFIG_PATH.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
            summarize_csv(c2_meta["id"], "c2")

        print(f"\nConfiguration sauvegardee dans {CONFIG_PATH} : {cfg}", flush=True)
    finally:
        print("[lab] Arret de la topologie...", flush=True)
        try:
            lab.stop()
        except Exception as exc:
            print(f"[lab] Avertissement lors de l'arret : {exc}", flush=True)


if __name__ == "__main__":
    main()
