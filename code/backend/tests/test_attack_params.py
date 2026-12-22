"""Tests des paramètres ajustables par attaque (app/traffic.py)."""

import pytest
from fastapi import HTTPException

from app.traffic import attack_catalog, build_command, command_preview, sanitize_params


def test_attack_catalog_exposes_params_and_uses_speed():
    catalog = {a["id"]: a for a in attack_catalog()}
    assert catalog["http-beacon"]["usesSpeed"] is False
    assert {p["id"] for p in catalog["http-beacon"]["params"]} == {"interval", "jitter", "burst"}
    assert catalog["ftp-bruteforce-stealth"]["usesSpeed"] is False
    assert {p["id"] for p in catalog["ftp-bruteforce-stealth"]["params"]} == {"padCommands", "padSize", "attempts"}
    assert catalog["ftp-bruteforce"]["usesSpeed"] is True
    assert {p["id"] for p in catalog["ftp-bruteforce"]["params"]} == {"tasks", "wait", "attempts"}
    assert catalog["port-scan-backdoor"]["usesSpeed"] is True
    assert "scanFlags" in {p["id"] for p in catalog["port-scan-backdoor"]["params"]}


def test_build_command_custom_http_beacon():
    cmd = build_command("http-beacon", "10.0.1.10", "fast", {"interval": 0.4, "jitter": 0.25, "burst": 4})
    assert cmd[0:2] == ["python3", "-c"]
    assert "INTERVAL = 0.4" in cmd[2]
    assert "JITTER = 0.25" in cmd[2]
    assert "BURST = 4" in cmd[2]
    preview = command_preview("http-beacon", "fast", "10.0.1.10", {"interval": 0.4, "jitter": 0.25, "burst": 4})
    assert "interval=0.4s" in preview and "jitter=0.25" in preview and "burst=4" in preview


def test_build_command_custom_ftp_stealth():
    cmd0 = build_command("ftp-bruteforce-stealth", "10.0.1.10", "fast", {"padCommands": 0, "padSize": 0, "attempts": 5})
    assert "PAD_COMMANDS = 0" in cmd0[2]
    assert "PAD_SIZE = 0" in cmd0[2]
    cmd1 = build_command("ftp-bruteforce-stealth", "10.0.1.10", "fast", {"padCommands": 4, "padSize": 500, "attempts": 3})
    assert "PAD_COMMANDS = 4" in cmd1[2]
    assert "PAD_SIZE = 500" in cmd1[2]
    preview = command_preview("ftp-bruteforce-stealth", "fast", "10.0.1.10", {"padCommands": 4, "padSize": 500, "attempts": 3})
    assert "3 essais, 4 NOOP × 500 o" in preview


def test_build_command_custom_hydra():
    cmd = build_command("ftp-bruteforce", "10.0.1.10", "fast", {"tasks": 2, "wait": 3, "attempts": 10})
    assert cmd[0:2] == ["sh", "-c"]
    assert "-t 2" in cmd[2]
    assert "-W 3" in cmd[2]
    preview = command_preview("ftp-bruteforce", "fast", "10.0.1.10", {"tasks": 2, "wait": 3, "attempts": 10})
    assert "<10 mots de passe>" in preview and "-t 2" in preview and "-W 3" in preview


def test_build_command_custom_nmap_and_allowlist():
    cmd = build_command(
        "port-scan-backdoor", "10.0.1.10", "fast",
        {"topPorts": 50, "scanDelayMs": 150, "maxRate": 20, "scanFlags": "URGACK"},
    )
    assert cmd[0] == "nmap"
    assert "--top-ports" in cmd and cmd[cmd.index("--top-ports") + 1] == "50"
    assert "--scanflags" in cmd and cmd[cmd.index("--scanflags") + 1] == "URGACK"
    assert "--scan-delay" in cmd and cmd[cmd.index("--scan-delay") + 1] == "150ms"
    assert "--max-rate" in cmd and cmd[cmd.index("--max-rate") + 1] == "20"


def test_sanitize_params_rejects_invalid_values():
    with pytest.raises(HTTPException):
        sanitize_params("port-scan-backdoor", {"scanFlags": "URGSYN; rm -rf /"})
    with pytest.raises(HTTPException):
        sanitize_params("http-beacon", {"interval": 0.0001})
    with pytest.raises(HTTPException):
        sanitize_params("ftp-bruteforce-stealth", {"padSize": 9999})
