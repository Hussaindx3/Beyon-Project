"""Network exposure check (phase 1, step 1.6 of docs/cyber_tools_plan.md; SR-19, EM-13, T-46).

    python -m tools.exposure_check                  scan this laptop and compare with the design
    python -m tools.exposure_check --save-baseline  first run: remember this laptop's own open ports

Nmap scans every TCP port of 127.0.0.1 (this laptop only: the target is fixed, never another
computer) and each open port is put in one of four groups:

    PROJECT    must be open: 8443 (HTTPS, the way into the lab), 8444 (HTTPS, the Cloudflare tunnel's door,
               used by cloudflared on this laptop only) and 8080 (redirect only)
    FORBIDDEN  must be closed: the database, the API and the dashboard are reached only through the
               proxy, and Docker's unencrypted remote API would give anyone root on the laptop
    KNOWN      this laptop's own services, saved once with --save-baseline after explaining each one
               (step 1.3); the list stays in data/ (outside Git), because it describes this laptop
    NEW        anything else: a port nobody has explained yet

The check FAILS when a project port is closed, a forbidden port is open, or a NEW port appears, so it
can be run again after every change (docker compose, a new tool, a Windows update). Windows gives
programs short-lived ports from 49152 up (the dynamic range); they change at every restart, so they are
listed but do not fail the check unless --strict is given: a check that fails for nothing teaches
people to ignore it.
"""
import argparse
import json
import os
import shutil
# Nmap only, with a fixed list of arguments and no shell (Bandit B404 reviewed 22 Oct)
import subprocess  # nosec B404
import sys
from dataclasses import dataclass
from pathlib import Path

from defusedxml import ElementTree

TARGET = "127.0.0.1"                                   # the lab only (rules of engagement)
PROJECT = {8443: "Nginx: HTTPS, the way into the lab",
           8444: "Nginx: HTTPS for the Cloudflare tunnel only (cloudflared on this laptop, DC-42)",
           8080: "Nginx: plain HTTP, redirect to 8443 only"}
FORBIDDEN = {5432: "PostgreSQL: the database is never published",
             8000: "API: reached only through the proxy",
             8501: "Dashboard: reached only through the proxy",
             2375: "Docker remote API without TLS: root on this laptop for anyone who connects"}
DYNAMIC_FROM = 49152                                   # Windows' range for short-lived ports
BASELINE = Path("data/exposure_baseline.json")
NMAP_WINDOWS = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Nmap" / "nmap.exe"


@dataclass
class Port:
    number: int
    service: str           # Nmap's guess from the port number, for the reader only


@dataclass
class Result:
    open_ports: list[Port]
    project_closed: list[int]
    forbidden_open: list[Port]
    known: list[Port]
    new: list[Port]
    dynamic: list[Port]

    @property
    def passed(self) -> bool:
        return not (self.project_closed or self.forbidden_open or self.new)


def nmap_path() -> str:
    found = shutil.which("nmap") or (str(NMAP_WINDOWS) if NMAP_WINDOWS.exists() else None)
    if not found:
        raise FileNotFoundError("Nmap was not found. Install it from nmap.org (with Npcap) or add it to PATH.")
    return found


def scan() -> str:
    """Nmap's XML report of every open TCP port of 127.0.0.1. -sT (a normal connection) needs no
    administrator rights; -n and -Pn skip name look-ups and the ping, which are pointless here."""
    command = [nmap_path(), "-n", "-Pn", "-sT", "-p-", "--open", "-T4", "-oX", "-", TARGET]
    # A fixed program and fixed arguments; the target is a constant (Bandit B603 reviewed 22 Oct)
    proc = subprocess.run(command, capture_output=True, text=True, timeout=900, check=False)  # nosec B603
    if proc.returncode != 0:
        raise RuntimeError(f"Nmap stopped with code {proc.returncode}: {proc.stderr.strip()[:300]}")
    return proc.stdout


def open_ports(xml_report: str) -> list[Port]:
    """The open ports in Nmap's XML report (read with defusedxml, like every XML in the project)."""
    root = ElementTree.fromstring(xml_report)
    ports = []
    for port in root.iter("port"):
        state = port.find("state")
        if state is not None and state.get("state") == "open" and port.get("protocol") == "tcp":
            service = port.find("service")
            ports.append(Port(int(port.get("portid")), service.get("name", "") if service is not None else ""))
    return sorted(ports, key=lambda p: p.number)


def classify(ports: list[Port], baseline: set[int], strict: bool = False) -> Result:
    numbers = {p.number for p in ports}
    others = [p for p in ports if p.number not in PROJECT and p.number not in FORBIDDEN]
    dynamic = [] if strict else [p for p in others if p.number >= DYNAMIC_FROM and p.number not in baseline]
    return Result(
        open_ports=ports,
        project_closed=sorted(set(PROJECT) - numbers),
        forbidden_open=[p for p in ports if p.number in FORBIDDEN],
        known=[p for p in others if p.number in baseline],
        new=[p for p in others if p.number not in baseline and p not in dynamic],
        dynamic=dynamic,
    )


def load_baseline() -> set[int]:
    if not BASELINE.exists():
        return set()
    return {int(port) for port in json.loads(BASELINE.read_text(encoding="utf-8"))["ports"]}


def save_baseline(ports: list[Port]) -> list[int]:
    """Remember this laptop's own services (not the project's, never a forbidden one)."""
    keep = sorted(p.number for p in ports
                  if p.number not in PROJECT and p.number not in FORBIDDEN and p.number < DYNAMIC_FROM)
    BASELINE.parent.mkdir(parents=True, exist_ok=True)
    BASELINE.write_text(json.dumps({"target": TARGET, "ports": keep}, indent=2), encoding="utf-8")
    return keep


def report(result: Result) -> str:
    lines = [f"Open TCP ports on {TARGET}: {len(result.open_ports)}"]
    for number in sorted(PROJECT):
        state = "closed  <-- FAIL: the lab is not reachable" if number in result.project_closed else "open"
        lines.append(f"  PROJECT    {number:>5}  {state:<8}  {PROJECT[number]}")
    for port in result.forbidden_open:
        lines.append(f"  FORBIDDEN  {port.number:>5}  open      <-- FAIL: {FORBIDDEN[port.number]}")
    for port in result.new:
        lines.append(f"  NEW        {port.number:>5}  open      <-- FAIL: not explained yet ({port.service or '?'})")
    for port in result.known:
        lines.append(f"  KNOWN      {port.number:>5}  open      this laptop ({port.service or '?'})")
    if result.dynamic:
        lines.append(f"  DYNAMIC    {len(result.dynamic)} short-lived Windows ports from {DYNAMIC_FROM} up "
                     f"(listed, not failed): {', '.join(str(p.number) for p in result.dynamic)}")
    lines.append(f"Exposure check: {'PASS' if result.passed else 'FAIL'}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare the open ports of this laptop with the design")
    parser.add_argument("--save-baseline", action="store_true",
                        help="remember this laptop's own open ports (after explaining each one)")
    parser.add_argument("--strict", action="store_true", help="fail on new short-lived ports too")
    args = parser.parse_args()
    print(f"Scanning every TCP port of {TARGET} with Nmap (about a minute)...")
    try:
        ports = open_ports(scan())
    except (FileNotFoundError, RuntimeError, subprocess.TimeoutExpired) as problem:
        print(f"Exposure check could not run: {problem}")
        return 2
    if args.save_baseline:
        kept = save_baseline(ports)
        print(f"Saved {len(kept)} ports of this laptop as known in {BASELINE}: {', '.join(map(str, kept)) or 'none'}")
    result = classify(ports, load_baseline(), strict=args.strict)
    print(report(result))
    return 0 if result.passed else 1


if __name__ == "__main__":
    sys.exit(main())
