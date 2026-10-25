"""Intrusion detection on saved captures with Suricata (phase 3, step 3.1 of docs/cyber_tools_plan.md).

    python -m tools.ids_scan --update                    download the ET Open rules (needs internet)
    python -m tools.ids_scan data/captures/<file>.pcapng [...]   run Suricata on captures, list alerts
    python -m tools.ids_scan --live                      watch the lab's own network until Enter is pressed,
                                                         then send the alerts to the dashboard
    python -m tools.ids_scan <capture> --to-dashboard    send a capture's alerts to the dashboard as well

Into the dashboard (step 3.4): the API container imports the alerts into the hash-chained audit log
(backend/app/ids_import.py, run with docker compose exec), where they become security findings of
detector SB-11 next to the findings from the audit log. No password and no new endpoint are needed.

Live mode (step 3.2): on port 8443 everything is encrypted, so an IDS outside the lab sees nothing of
what is said. Inside, Nginx talks to the API and the dashboard in plain HTTP over Docker's internal
network. Live mode starts Suricata in the proxy container's network (--network container:<proxy>), on
demand only and never with the normal services: there it reads exactly that plain traffic, like a
sensor placed after the TLS terminator in a company network. It needs NET_RAW and NET_ADMIN to read
the network interface, which no normal service of the lab gets; it has no published port and the
lab's rules are mounted read-only. Results: data/suricata/live/eve.json.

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
import threading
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


LIVE_NAME = "ran-ids-live"


def proxy_container() -> str:
    """The running proxy container of this lab (docker compose ps)."""
    proc = run([docker(), "compose", "ps", "-q", "proxy"])
    container = proc.stdout.strip()
    if proc.returncode != 0 or not container:
        raise FileNotFoundError("The lab's proxy is not running. Start the lab first: docker compose up -d")
    return container


def live_command(proxy: str, out: Path) -> list[str]:
    """Suricata in the proxy's network, on demand: it sees Nginx's traffic to the API in plain HTTP."""
    return [docker(), "run", "--rm", "--name", LIVE_NAME,
            "--network", f"container:{proxy}",
            "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN",          # to read the network interface
            "--security-opt", "no-new-privileges:true", "--memory", "2g", "--pids-limit", "200",
            "-v", f"{LIB}:/var/lib/suricata",
            "-v", f"{RULES}:/rules:ro",
            "-v", f"{out}:/var/log/suricata",
            IMAGE, "-i", "eth0", "-k", "none", "-s", "/rules/ran-lab.rules", "-l", "/var/log/suricata"]


def started(sensor) -> bool:
    """True once Suricata says its engine runs. False when it ends before that: its last lines are
    printed (they say why, for example a container of the same name or a missing interface)."""
    said: list[str] = []
    for line in sensor.stdout:
        if "Engine started" in line:
            return True
        said.append(line.strip())
    sensor.wait()
    print(f"Suricata stopped before it started (code {sensor.returncode}):")
    print("\n".join(said[-8:]) or "(it said nothing)")
    return False


def stop(sensor) -> None:
    if sensor.poll() is None:
        print("Stopping Suricata and writing its results (up to 15 seconds)...")
    run([docker(), "stop", "--time", "10", LIVE_NAME])
    try:
        sensor.wait(timeout=60)
    except subprocess.TimeoutExpired:
        sensor.kill()


def import_command(name: str) -> list[str]:
    """The API container reads data/suricata/<name>/eve.json (mounted read-only) into the audit chain."""
    return [docker(), "compose", "exec", "-T", "api", "python", "-m", "app.ids_import", name]


def to_dashboard(name: str) -> bool:
    print("Sending the alerts to the framework (dashboard, Security page)...")
    proc = run(import_command(name))
    said = (proc.stdout.strip() or proc.stderr.strip())[-600:]
    print("\n".join("   " + line for line in said.splitlines()) or "   (no answer)")
    if proc.returncode != 0:
        print(f"   Not imported (code {proc.returncode}). Is the lab running? Try again with: "
              f"docker compose exec api python -m app.ids_import {name}")
    return proc.returncode == 0


def watch_live() -> int:
    """Start the sensor, wait until its rules are loaded, watch until Enter (or Ctrl+C), stop it, report.

    In the first test on Windows (22 Oct) the window did not react to Enter, and the Docker commands
    shared that window's keyboard with the script. Now no Docker command gets the keyboard at all
    (stdin=DEVNULL), and on Windows the sensor runs in its own process group, so Ctrl+C reaches only
    this script, which then stops the sensor properly and still reports."""
    out = LOGS / "live"
    out.mkdir(parents=True, exist_ok=True)
    (out / "eve.json").unlink(missing_ok=True)
    LIB.mkdir(parents=True, exist_ok=True)
    proxy = proxy_container()
    run([docker(), "rm", "--force", LIVE_NAME])          # a sensor left over from an interrupted run
    # Docker with arguments built above from fixed values (Bandit B603 reviewed 22 Oct)
    sensor = subprocess.Popen(live_command(proxy, out), stdin=subprocess.DEVNULL,  # nosec B603
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                              creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
    print("Starting Suricata inside the lab's network and loading the rules (up to a minute)...")
    try:
        if not started(sensor):
            return 2
        # Keep reading what Suricata prints, so its output can never fill the pipe and stall it
        threading.Thread(target=lambda: [None for _ in sensor.stdout], daemon=True).start()
        print("Suricata is watching the traffic between Nginx and the API.")
        print("Run the scenarios now in another window:  .venv\\Scripts\\python -m tools.lab_scenarios")
        try:
            input("Then press Enter here (or Ctrl+C) to stop Suricata and read its alerts... ")
        except (KeyboardInterrupt, EOFError):
            print()
    finally:
        stop(sensor)
    eve = out / "eve.json"
    if not eve.exists():
        print("Suricata wrote no results.")
        return 2
    print(report("live: traffic between Nginx and the API", summary(eve.read_text(encoding="utf-8").splitlines())))
    return 0 if to_dashboard("live") else 2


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
    return subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True,  # nosec B603
                          timeout=1800, check=False, cwd=ROOT)       # cwd: docker compose finds the lab


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Suricata on saved captures")
    parser.add_argument("captures", nargs="*", type=Path, help=".pcap or .pcapng files")
    parser.add_argument("--update", action="store_true", help="download the ET Open rules first (internet)")
    parser.add_argument("--live", action="store_true", help="watch the lab's own network until Enter is pressed")
    parser.add_argument("--to-dashboard", action="store_true", help="send each capture's alerts to the dashboard")
    args = parser.parse_args()
    try:
        if args.live:
            return watch_live()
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
            if args.to_dashboard:
                to_dashboard(capture.stem)
    except FileNotFoundError as problem:
        print(problem)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
