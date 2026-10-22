"""Intrusion detection on saved captures with Suricata (phase 3, step 3.1 of docs/cyber_tools_plan.md).

    python -m tools.ids_scan --update                    download the ET Open rules (needs internet)
    python -m tools.ids_scan data/captures/<file>.pcapng [...]   run Suricata on captures, list alerts

Suricata runs in Docker (jasonish/suricata, version pinned) with two sets of rules: the ET Open rules
of the field, once downloaded with --update, and the lab's own rules in infra/suricata/ran-lab.rules.
It reads each capture offline and writes its results (eve.json) to data/suricata/<capture name>/,
outside Git: eve.json can hold what was captured, readable traffic included.

Security of the analysis itself: the container that reads the captures has no network at all
(--network none), and the captures and the lab's rules are mounted read-only. Only --update, which fetches
rules, has network access. The summary printed here shows rule, time and addresses, never a payload,
a cookie or a password.
"""
import argparse
import json
import shutil
# Docker only, with fixed arguments and no shell (Bandit B404 reviewed 22 Oct)
import subprocess  # nosec B404
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IMAGE = "jasonish/suricata:8.0.7"                     # pinned, as in docs/cyber_tools_plan.md section 3
RULES = ROOT / "infra" / "suricata"
LIB = ROOT / "data" / "suricata" / "lib"              # ET Open rules after --update
LOGS = ROOT / "data" / "suricata"


def docker() -> str:
    found = shutil.which("docker")
    if not found:
        raise FileNotFoundError("Docker was not found. Start Docker Desktop.")
    return found


def update_command() -> list[str]:
    return [docker(), "run", "--rm", "-v", f"{LIB}:/var/lib/suricata", IMAGE, "suricata-update", "--no-test"]


def scan_command(capture: Path, out: Path) -> list[str]:
    """Suricata on one capture: no network, read-only inputs, -k none because captures of the loopback
    adapter carry checksums the network card never filled in (they would all look broken)."""
    return [docker(), "run", "--rm", "--network", "none",
            "-v", f"{LIB}:/var/lib/suricata",              # the image's start script sets its owner
            "-v", f"{RULES}:/rules:ro",
            "-v", f"{capture.resolve().parent}:/pcaps:ro",
            "-v", f"{out}:/var/log/suricata",
            IMAGE, "-r", f"/pcaps/{capture.name}", "-k", "none", "-s", "/rules/ran-lab.rules",
            "-l", "/var/log/suricata"]      # Suricata 8 writes to the current folder when reading a file


def summary(eve_lines) -> dict:
    """Alerts and what Suricata understood, from eve.json lines. Never a payload or header value."""
    alerts, kinds, tls_versions = [], Counter(), Counter()
    for line in eve_lines:
        if not line.strip():
            continue
        event = json.loads(line)
        kinds[event.get("event_type", "?")] += 1
        if event.get("event_type") == "alert":
            alert = event["alert"]
            alerts.append({"time": event.get("timestamp", "")[:19].replace("T", " "),
                           "sid": alert.get("signature_id"), "signature": alert.get("signature", ""),
                           "source": f"{event.get('src_ip')}:{event.get('src_port', '')}",
                           "destination": f"{event.get('dest_ip')}:{event.get('dest_port', '')}"})
        elif event.get("event_type") == "tls":
            tls_versions[event.get("tls", {}).get("version", "?")] += 1
    return {"alerts": alerts, "kinds": kinds, "tls_versions": tls_versions}


def report(name: str, result: dict) -> str:
    lines = [f"== {name}"]
    kinds = ", ".join(f"{kind} {count}" for kind, count in sorted(result["kinds"].items())) or "nothing"
    lines.append(f"   events: {kinds}")
    if result["tls_versions"]:
        lines.append("   encrypted connections: " + ", ".join(f"{v} x{n}" for v, n in result["tls_versions"].items())
                     + " (content not visible to the IDS)")
    by_rule = Counter((a["sid"], a["signature"]) for a in result["alerts"])
    for (sid, signature), count in sorted(by_rule.items(), key=lambda item: str(item[0][0])):
        first = next(a for a in result["alerts"] if a["sid"] == sid)
        lines.append(f"   ALERT x{count:<3} {sid}  {signature}  (first {first['time']}, "
                     f"{first['source']} -> {first['destination']})")
    if not result["alerts"]:
        lines.append("   no alert")
    return "\n".join(lines)


def run(command: list[str]) -> subprocess.CompletedProcess:
    # Docker with arguments built above from fixed values and file paths (Bandit B603 reviewed 22 Oct)
    return subprocess.run(command, capture_output=True, text=True, timeout=1800, check=False)  # nosec B603


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Suricata on saved captures")
    parser.add_argument("captures", nargs="*", type=Path, help=".pcap or .pcapng files")
    parser.add_argument("--update", action="store_true", help="download the ET Open rules first (internet)")
    args = parser.parse_args()
    try:
        if args.update:
            LIB.mkdir(parents=True, exist_ok=True)
            print("Downloading the ET Open rules with suricata-update (about a minute)...")
            proc = run(update_command())
            if proc.returncode != 0:
                print(f"suricata-update failed ({proc.returncode}): {proc.stderr.strip()[-400:]}")
                return 2
            print("ET Open rules ready in", LIB)
        missing = [str(c) for c in args.captures if not c.is_file()]
        if missing:
            print("File not found: " + ", ".join(missing))
            return 2
        LIB.mkdir(parents=True, exist_ok=True)
        for capture in args.captures:
            out = LOGS / capture.stem
            out.mkdir(parents=True, exist_ok=True)
            (out / "eve.json").unlink(missing_ok=True)
            proc = run(scan_command(capture, out))
            eve = out / "eve.json"
            if proc.returncode != 0 or not eve.exists():
                said = f"{proc.stdout}\n{proc.stderr}".strip()[-600:]       # Suricata reports on stdout
                print(f"== {capture.name}\n   Suricata wrote no results (code {proc.returncode}):\n{said}")
                continue
            print(report(capture.name, summary(eve.read_text(encoding="utf-8").splitlines())))
    except FileNotFoundError as problem:
        print(problem)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
