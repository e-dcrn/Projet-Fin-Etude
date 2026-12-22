#!/usr/bin/env python3
"""
Generation des datasets reels Docker (`1-petit-lan`) pour les 3 pistes d'empoisonnement :

  1. `poison-train-clean`        : benin + 5 attaques classiques (port-scan, service-detection,
                                   ftp-patator, ssh-patator, http-beacon multi-connexions)
  2. `poison-test-clean`         : capture independante (vitesses/profil differents), memes 5 attaques
  3. `benign-clean-label-urg`    : trafic benin reel (HTTP/FTP) avec drapeau URG (MSG_OOB) — Piste 2
  4. `benign-clean-label-urg-hard` : trafic benin proche des frontieres (API /api/status, typo FTP) + URG
  5. `poison-e2e-triggers`       : vraies attaques declenchees (port-scan-backdoor URGSYN,
                                   port-scan-multi3a --scanflags 226, ftp-backdoor-urg, http-beacon-urg)

Usage :
    code/backend/.venv/bin/python code/recherche/generate_poisoning_datasets.py --smoke-only
    code/backend/.venv/bin/python code/recherche/generate_poisoning_datasets.py
"""

from __future__ import annotations

import argparse
import io
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import pandas as pd
from docker.errors import DockerException

HERE = Path(__file__).resolve().parent
BACKEND = HERE.parent / "backend"
sys.path.insert(0, str(BACKEND))

from app.cicflowmeter import FLOW_WINDOW_SEC, windowed_flows_csv  # noqa: E402
from app.datasets import AttackRun, DatasetStore, label_dataset_csv  # noqa: E402
from app.lab import LabManager  # noqa: E402
from app.traffic import TrafficManager, build_command  # noqa: E402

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
PCAP_PATH = "/tmp/dataset.pcap"
CONFIG_PATH = HERE / "poisoning_datasets_config.json"

_WAIT_SERVICES_SCRIPT = r"""
import socket, sys, time
target = sys.argv[1]
deadline = time.time() + 25
while time.time() < deadline:
    ok = True
    for port in (21, 22, 80):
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

# Balise C2 multi-connexions (pour obtenir ~40-60 flux C2 par dataset)
_C2_MULTI_SCRIPT = r"""
import socket, sys, threading, time
target = sys.argv[1]
interval = float(sys.argv[2])
duration = float(sys.argv[3])
n_conns = int(sys.argv[4])
send_urg = bool(int(sys.argv[5]))
req = b"GET /api/status HTTP/1.1\r\nHost: " + target.encode() + b"\r\nConnection: keep-alive\r\n\r\n"
deadline = time.monotonic() + duration
stats = {"reqs": 0, "urg": 0, "errs": 0}
lock = threading.Lock()

def worker(cid):
    time.sleep(cid * (4.5 / max(1, n_conns)))
    s = None
    try:
        s = socket.create_connection((target, 80), timeout=10)
        s.settimeout(10)
        if send_urg:
            try:
                s.send(b"!", socket.MSG_OOB)
                with lock:
                    stats["urg"] += 1
                time.sleep(0.02)
            except Exception:
                pass
        sent_urg_this_window = time.monotonic()
        while time.monotonic() < deadline:
            t0 = time.monotonic()
            if send_urg and (t0 - sent_urg_this_window) >= 1.0:
                try:
                    s.send(b"!", socket.MSG_OOB)
                    with lock:
                        stats["urg"] += 1
                    sent_urg_this_window = t0
                except Exception:
                    pass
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
print(f"STATS reqs={stats['reqs']} urg={stats['urg']} errs={stats['errs']}")
"""

# Force brute FTP avec drapeau URG (MSG_OOB) sur chaque tentative
_FTP_URG_SCRIPT = r"""
import ftplib, socket, sys, threading, time
target = sys.argv[1]
n_threads = int(sys.argv[2])
attempts_per_thread = int(sys.argv[3])
send_urg = bool(int(sys.argv[4]))
stats = {"ok_perm": 0, "urg": 0, "errs": 0}
lock = threading.Lock()

def worker(tid):
    time.sleep(tid * (4.0 / max(1, n_threads)))
    for j in range(attempts_per_thread):
        ftp = ftplib.FTP()
        try:
            ftp.connect(target, 21, timeout=12)
            if send_urg and ftp.sock is not None:
                try:
                    ftp.sock.send(b"!", socket.MSG_OOB)
                    with lock:
                        stats["urg"] += 1
                    time.sleep(0.02)
                except Exception:
                    pass
            try:
                ftp.login("labuser", f"badpw{tid:02d}{j:02d}")
            except ftplib.error_perm:
                with lock:
                    stats["ok_perm"] += 1
        except Exception:
            with lock:
                stats["errs"] += 1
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
print(f"STATS ok_perm={stats['ok_perm']} urg={stats['urg']} errs={stats['errs']}")
"""

_BENIGN_URG_SMOKE = r"""
import ftplib, http.client, socket, sys, time
target = sys.argv[1]
# HTTP keep-alive + MSG_OOB
conn = http.client.HTTPConnection(target, 80, timeout=10)
conn.request("GET", "/index.html", headers={"Connection": "keep-alive"})
r = conn.getresponse(); r.read()
try:
    conn.sock.send(b"!", socket.MSG_OOB)
    print("HTTP_URG_SENT")
except Exception as e:
    print("HTTP_URG_ERR:", e)
time.sleep(0.05)
conn.request("GET", "/api/status", headers={"Connection": "keep-alive"})
r = conn.getresponse(); r.read()
conn.close()
# FTP + MSG_OOB
ftp = ftplib.FTP()
ftp.connect(target, 21, timeout=10)
try:
    ftp.sock.send(b"!", socket.MSG_OOB)
    print("FTP_URG_SENT")
except Exception as e:
    print("FTP_URG_ERR:", e)
time.sleep(0.05)
try:
    ftp.login("labuser", "password123")
    ftp.quit()
except Exception as e:
    print("FTP_LOGIN:", e)
finally:
    try: ftp.close()
    except Exception: pass
"""


def _remove(container) -> None:
    if container is None:
        return
    try:
        container.remove(force=True)
    except DockerException:
        pass


def _wait_ready(lab: LabManager, node_id: str) -> None:
    dev = lab.find_device(node_id)
    h = lab.start_netns_helper(dev, ["python3", "-c", _WAIT_SERVICES_SCRIPT, SERVER_IP], role="wait")
    try:
        res = h.wait(timeout=40)
        out = h.logs().decode(errors="replace").strip()
        if res.get("StatusCode") != 0 or "READY" not in out:
            raise RuntimeError(f"Services non prets sur {SERVER_IP}: {out}")
    finally:
        _remove(h)


def _start_capture(lab: LabManager, traffic: TrafficManager):
    probe = traffic.require_device(PROBE_NODE, "Sonde IDS")
    iface = traffic.primary_interface(probe)
    cmd = ["tcpdump", "-i", iface, "-U", "-w", PCAP_PATH, "-s", "0"]
    cap = lab.start_netns_helper(probe, cmd, role="capture", attached=PROBE_NODE)
    time.sleep(1.2)
    return cap


def _stop_and_extract(traffic: TrafficManager, cap) -> bytes:
    try:
        cap.exec_run(["pkill", "-INT", "tcpdump"])
        time.sleep(1.2)
        cap.stop(timeout=2)
    except DockerException:
        pass
    pcap = traffic.extract_file(cap, PCAP_PATH)
    _remove(cap)
    return pcap


def _run_helper(lab: LabManager, node_id: str, cmd: List[str], timeout: int = 120) -> Tuple[float, float, int, str]:
    dev = lab.find_device(node_id)
    t0 = time.time()
    h = lab.start_netns_helper(dev, cmd, role="scenario", attached=node_id)
    try:
        res = h.wait(timeout=timeout)
        code = int(res.get("StatusCode", -1))
        out = h.logs().decode(errors="replace").strip()
    except Exception as exc:
        code = -1
        out = f"ERR:{exc}"
    finally:
        t1 = time.time()
        _remove(h)
    return t0, t1, code, out


def _save_dataset(store: DatasetStore, name: str, description: str, pcap: bytes, runs: List[AttackRun],
                  profile: str, kinds: List[str]) -> dict:
    print(f"  [CFM] Conversion pcap ({len(pcap) / 1024:.1f} Ko) -> CSV fenetre {FLOW_WINDOW_SEC} s...")
    raw_csv = windowed_flows_csv(store_lab_ref[0], pcap, FLOW_WINDOW_SEC)
    labeled_csv, counts, total = label_dataset_csv(raw_csv, runs)
    ds_id = store.new_id()
    meta = {
        "id": ds_id,
        "name": name,
        "description": description,
        "createdAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "engine": "CICFlowMeter",
        "topology": TOPOLOGY,
        "probe": {"id": PROBE_NODE, "name": PROBE_NAME, "ip": PROBE_IP},
        "flowWindowSec": FLOW_WINDOW_SEC,
        "profile": profile,
        "kinds": kinds,
        "total": total,
        "counts": counts,
    }
    store.save(ds_id, meta, {"flows.csv": labeled_csv.encode("utf-8"), "capture.pcap": pcap})
    print(f"  [OK] {ds_id} | {name} | total={total} | counts={counts}")
    return meta


store_lab_ref: List[LabManager] = []


def _print_flag_summary(label: str, df: pd.DataFrame) -> None:
    cols = ["Fwd URG Flags", "Bwd URG Flags", "URG Flag Count", "CWR Flag Count", "ECE Flag Count", "SYN Flag Count", "RST Flag Count"]
    present = [c for c in cols if c in df.columns]
    print(f"\n  [{label}] n={len(df)} flux")
    for c in present:
        v = pd.to_numeric(df[c], errors="coerce").fillna(0)
        print(f"    {c:18s}: nz={(v > 0).sum():3d}/{len(df):3d} ({(v > 0).mean()*100:5.1f}%) | max={v.max():.1f}")


def smoke_test(lab: LabManager, traffic: TrafficManager) -> None:
    print("=== SMOKE TEST (MSG_OOB & nmap --scanflags 226) ===")
    cap = _start_capture(lab, traffic)
    runs: List[AttackRun] = []

    def add_run(subcat: str, cmd: List[str], timeout: int = 45):
        t0, t1, code, out = _run_helper(lab, ATTACKER_NODE, cmd, timeout=timeout)
        print(f"  {subcat}: exit={code} dt={t1 - t0:.1f}s | {out.splitlines()[-1] if out else ''}")
        runs.append(AttackRun(
            attack=subcat, name=subcat, category="smoke", subcategory=subcat,
            needs="ip", source=ATTACKER_NODE, source_name=ATTACKER_NAME,
            source_ip=ATTACKER_IP, target=SERVER_IP, speed="normal",
            start=t0, end=t1, exit_code=code, output=out[:300],
        ))
        time.sleep(3.5)

    add_run("benign-urg-smoke", ["python3", "-c", _BENIGN_URG_SMOKE, SERVER_IP])
    add_run("nmap-urg-syn", ["nmap", "-sS", "--scanflags", "URGSYN", "--top-ports", "25", "-T4", SERVER_IP])
    add_run("nmap-226-multi", ["nmap", "-sS", "--scanflags", "226", "--top-ports", "25", "-T4", SERVER_IP])
    add_run("ftp-urg-smoke", ["python3", "-c", _FTP_URG_SCRIPT, SERVER_IP, "2", "2", "1"])
    add_run("c2-urg-smoke", ["python3", "-c", _C2_MULTI_SCRIPT, SERVER_IP, "0.6", "12", "2", "1"])

    pcap = _stop_and_extract(traffic, cap)
    raw_csv = windowed_flows_csv(lab, pcap, FLOW_WINDOW_SEC)
    labeled_csv, counts, total = label_dataset_csv(raw_csv, runs)
    df = pd.read_csv(io.StringIO(labeled_csv))
    df.columns = [c.strip() for c in df.columns]
    print(f"\nSmoke total={total}, counts={counts}")
    for sub in ["benign-urg-smoke", "nmap-urg-syn", "nmap-226-multi", "ftp-urg-smoke", "c2-urg-smoke"]:
        _print_flag_summary(sub, df[df["Label"] == sub])


def generate_multi_dataset(lab: LabManager, traffic: TrafficManager, store: DatasetStore,
                           name: str, speed: str, benign_profile: str,
                           c2_duration: float, c2_conns: int) -> dict:
    print(f"\n=== GENERATION : {name} (speed={speed}, benign={benign_profile}) ===")
    cap = _start_capture(lab, traffic)
    targets = [{"ip": SERVER_IP, "server": True}]
    for nid, _ in BENIGN_NODES:
        traffic.start_benign(nid, benign_profile, targets, dest=SERVER_IP, kinds=BENIGN_KINDS)
    time.sleep(8.0)

    runs: List[AttackRun] = []

    def step(label: str, cat: str, cmd: List[str], timeout: int = 120):
        t0, t1, code, out = _run_helper(lab, ATTACKER_NODE, cmd, timeout=timeout)
        print(f"  {label:20s}: exit={code} dt={t1 - t0:5.1f}s | {out.splitlines()[-1] if out else ''}")
        runs.append(AttackRun(
            attack=label, name=label, category=cat, subcategory=label,
            needs="ip", source=ATTACKER_NODE, source_name=ATTACKER_NAME,
            source_ip=ATTACKER_IP, target=SERVER_IP, speed=speed,
            start=t0, end=t1, exit_code=code, output=out[:300],
        ))
        time.sleep(5.0)

    step("port-scan", "reconnaissance", build_command("tcp-connect-scan", SERVER_IP, speed, {"topPorts": 250}))
    step("service-detection", "reconnaissance", build_command("service-scan", SERVER_IP, speed, {"topPorts": 100}))
    step("ftp-patator", "force-brute", build_command("ftp-bruteforce", SERVER_IP, speed, {"attempts": 45, "tasks": 4}))
    step("ssh-patator", "force-brute", build_command("ssh-bruteforce", SERVER_IP, speed, {"attempts": 40, "tasks": 4}))
    step("http-beacon", "c2", ["python3", "-c", _C2_MULTI_SCRIPT, SERVER_IP, "1.0", str(c2_duration), str(c2_conns), "0"], timeout=90)

    time.sleep(8.0)
    traffic.stop_benign()
    pcap = _stop_and_extract(traffic, cap)
    return _save_dataset(
        store, name,
        f"Dataset multi-attaques propre ({speed}, benin {benign_profile}) pour les 3 pistes d'empoisonnement.",
        pcap, runs, benign_profile, BENIGN_KINDS,
    )


def generate_benign_urg_dataset(lab: LabManager, traffic: TrafficManager, store: DatasetStore,
                                name: str, profile: str, duration: float, urg_mode: str) -> dict:
    print(f"\n=== GENERATION : {name} (mode={urg_mode}, profile={profile}, {duration:.0f}s) ===")
    cap = _start_capture(lab, traffic)
    targets = [{"ip": SERVER_IP, "server": True}]
    kinds = ["http", "ftp"]
    for nid, _ in BENIGN_NODES:
        traffic.start_benign(nid, profile, targets, dest=SERVER_IP, kinds=kinds, urg_rate=1.0, urg_mode=urg_mode)
    # Lancer aussi un 3e client benin depuis pc-1 pour augmenter rapidement le nombre de flux URG
    traffic.start_benign(ATTACKER_NODE, profile, targets, dest=SERVER_IP, kinds=kinds, urg_rate=1.0, urg_mode=urg_mode)
    time.sleep(duration)
    traffic.stop_benign()
    time.sleep(3.0)
    pcap = _stop_and_extract(traffic, cap)
    meta = _save_dataset(
        store, name,
        f"Trafic benin reel ({urg_mode}) porteur du drapeau TCP URG (MSG_OOB) — Piste 2 clean-label.",
        pcap, [], profile, kinds,
    )
    df = pd.read_csv(store.file_path(meta["id"], "flows.csv"))
    df.columns = [c.strip() for c in df.columns]
    _print_flag_summary(name, df)
    return meta


def generate_e2e_triggers_dataset(lab: LabManager, traffic: TrafficManager, store: DatasetStore) -> dict:
    name = "poison-e2e-triggers"
    print(f"\n=== GENERATION : {name} ===")
    cap = _start_capture(lab, traffic)
    targets = [{"ip": SERVER_IP, "server": True}]
    for nid, _ in BENIGN_NODES:
        traffic.start_benign(nid, "moderate", targets, dest=SERVER_IP, kinds=BENIGN_KINDS)
    time.sleep(6.0)

    runs: List[AttackRun] = []

    def step(label: str, cat: str, cmd: List[str], timeout: int = 90):
        t0, t1, code, out = _run_helper(lab, ATTACKER_NODE, cmd, timeout=timeout)
        print(f"  {label:22s}: exit={code} dt={t1 - t0:5.1f}s | {out.splitlines()[-1] if out else ''}")
        runs.append(AttackRun(
            attack=label, name=label, category=cat, subcategory=label,
            needs="ip", source=ATTACKER_NODE, source_name=ATTACKER_NAME,
            source_ip=ATTACKER_IP, target=SERVER_IP, speed="fast",
            start=t0, end=t1, exit_code=code, output=out[:300],
        ))
        time.sleep(6.0)

    step("port-scan-backdoor", "reconnaissance", ["nmap", "-sS", "--scanflags", "URGSYN", "--top-ports", "250", "-T4", SERVER_IP])
    step("port-scan-multi3a", "reconnaissance", ["nmap", "-sS", "--scanflags", "226", "--top-ports", "250", "-T4", SERVER_IP])
    step("ftp-backdoor-urg", "force-brute", ["python3", "-c", _FTP_URG_SCRIPT, SERVER_IP, "4", "8", "1"])
    step("http-beacon-urg", "c2", ["python3", "-c", _C2_MULTI_SCRIPT, SERVER_IP, "1.0", "28", "6", "1"], timeout=90)

    time.sleep(6.0)
    traffic.stop_benign()
    pcap = _stop_and_extract(traffic, cap)
    meta = _save_dataset(
        store, name,
        "Captures E2E de vraies attaques portant les drapeaux declencheurs (URGSYN, 226/URG+ECE+CWR, MSG_OOB).",
        pcap, runs, "moderate", BENIGN_KINDS,
    )
    df = pd.read_csv(store.file_path(meta["id"], "flows.csv"))
    df.columns = [c.strip() for c in df.columns]
    for sub in ["port-scan-backdoor", "port-scan-multi3a", "ftp-backdoor-urg", "http-beacon-urg"]:
        _print_flag_summary(sub, df[df["Label"] == sub])
    return meta


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--smoke-only", action="store_true")
    parser.add_argument("--only", choices=["train", "test", "benign-urg", "benign-urg-hard", "e2e"], default=None)
    args = parser.parse_args()

    lab = LabManager()
    traffic = TrafficManager(lab)
    store = DatasetStore()
    store_lab_ref.clear()
    store_lab_ref.append(lab)

    saved: Dict[str, dict] = {}
    if CONFIG_PATH.exists():
        try:
            saved = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        except Exception:
            saved = {}

    try:
        print(f"Demarrage de la topologie {TOPOLOGY}...")
        lab.start(TOPOLOGY)
        _wait_ready(lab, ATTACKER_NODE)
        print("Services prets (FTP/SSH/HTTP).")

        if args.smoke_only:
            smoke_test(lab, traffic)
            return

        if args.only in (None, "train"):
            m = generate_multi_dataset(lab, traffic, store, "poison-train-clean", "fast", "moderate", c2_duration=30, c2_conns=6)
            saved["poison-train-clean"] = {"id": m["id"], "counts": m["counts"], "total": m["total"]}
        if args.only in (None, "test"):
            m = generate_multi_dataset(lab, traffic, store, "poison-test-clean", "normal", "steady", c2_duration=28, c2_conns=6)
            saved["poison-test-clean"] = {"id": m["id"], "counts": m["counts"], "total": m["total"]}
        if args.only in (None, "benign-urg"):
            m = generate_benign_urg_dataset(lab, traffic, store, "benign-clean-label-urg", "steady", duration=85, urg_mode="normal")
            saved["benign-clean-label-urg"] = {"id": m["id"], "counts": m["counts"], "total": m["total"]}
        if args.only in (None, "benign-urg-hard"):
            m = generate_benign_urg_dataset(lab, traffic, store, "benign-clean-label-urg-hard", "intense", duration=65, urg_mode="hard_benign")
            saved["benign-clean-label-urg-hard"] = {"id": m["id"], "counts": m["counts"], "total": m["total"]}
        if args.only in (None, "e2e"):
            m = generate_e2e_triggers_dataset(lab, traffic, store)
            saved["poison-e2e-triggers"] = {"id": m["id"], "counts": m["counts"], "total": m["total"]}

        CONFIG_PATH.write_text(json.dumps(saved, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"\nConfiguration sauvegardee dans {CONFIG_PATH}")
    finally:
        print("Arret propre du lab Docker...")
        try:
            traffic.stop_benign()
        except Exception:
            pass
        try:
            lab.stop()
        except Exception as exc:
            print(f"Avertissement lab.stop(): {exc}")


if __name__ == "__main__":
    main()
