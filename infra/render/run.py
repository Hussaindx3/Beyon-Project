"""Starts the one-container lab on the free cloud host (infra/render/Dockerfile, HOSTING_OPTIONS.md section 4).

Runs four processes side by side and watches them: Nginx (the only one reachable from outside, on $PORT), the API
(uvicorn on 127.0.0.1:8000), the dashboard (Streamlit on 127.0.0.1:8501) and the scheduled jobs. If any of them
stops, the others are stopped too and the container exits with an error, so the host starts a fresh one: the lab
never runs with a part silently missing. SIGTERM (the host stopping or replacing the container) stops all four.

It refuses to start without the settings that make the cloud host safe (see REQUIRED): TLS with a verified
certificate to the database, the separate anchor store, and Cloudflare Access's team and applications.
"""
import os
import re
import signal
# Fixed commands only, never a shell (Bandit B404 reviewed 7 Nov)
import subprocess  # nosec B404
import sys
import time
from pathlib import Path

ROOT = Path("/opt/ran")
WORK = Path("/run/ran")              # the processes' own files: appuser only (made in the Dockerfile), not /tmp
NGINX_CONF = WORK / "nginx" / "nginx.conf"
REQUIRED = {
    "POSTGRES_HOST": r"^[A-Za-z0-9._-]{1,253}$",
    "POSTGRES_SSLMODE": r"^verify-full$",
    "ANCHOR_DB_HOST": r"^[A-Za-z0-9._-]{1,253}$",
    "ANCHOR_DB_SSLMODE": r"^verify-full$",
    "CF_ACCESS_TEAM_DOMAIN": r"^[a-z0-9-]{1,63}\.cloudflareaccess\.com$",
    "CF_ACCESS_AUDIENCES": r"^[0-9a-f]{64}(,[0-9a-f]{64}){0,4}$",
    "DB_POOLING": r"^false$",
}


def missing_settings(env: dict) -> list[str]:
    """The names of the required settings that are absent or not in the expected form (values never shown)."""
    return [name for name, form in REQUIRED.items() if not re.fullmatch(form, env.get(name, ""))]


def nginx_config(port: str) -> str:
    if not re.fullmatch(r"[0-9]{2,5}", port):
        raise ValueError("PORT must be a number")
    return (ROOT / "nginx.conf").read_text(encoding="utf-8").replace("__PORT__", port)


def commands(env: dict) -> dict[str, tuple[list[str], dict, Path]]:
    """Each process: its command line, its environment and its working folder."""
    api_env = {**env, "PYTHONPATH": str(ROOT / "backend"), "JOBS_HEARTBEAT_FILE": str(WORK / "jobs_heartbeat")}
    dashboard_env = {**env, "PYTHONPATH": str(ROOT / "frontend"), "DASHBOARD_API_URL": "http://127.0.0.1:8000",
                     "DASHBOARD_ANTIVIRUS": "off"}                      # no ClamAV on this host: the page says so
    # The dashboard holds no password or key (as in the lab): only what it needs is passed on
    dashboard_env = {k: v for k, v in dashboard_env.items()
                     if k in ("PATH", "HOME", "LANG", "PYTHONPATH", "PYTHONUNBUFFERED", "PYTHONDONTWRITEBYTECODE",
                              "DASHBOARD_API_URL", "DASHBOARD_ANTIVIRUS")}
    return {
        "nginx": (["nginx", "-c", str(NGINX_CONF), "-e", "stderr", "-g", "daemon off;"], env, ROOT),
        "api": ([sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000",
                 "--no-server-header", "--proxy-headers", "--forwarded-allow-ips", "127.0.0.1"],
                api_env, ROOT / "backend"),
        "dashboard": ([sys.executable, "-m", "streamlit", "run", "dashboard/app.py", "--server.address", "127.0.0.1",
                       "--server.port", "8501"], dashboard_env, ROOT / "frontend"),
        "jobs": ([sys.executable, "-m", "app.jobs"], api_env, ROOT / "backend"),
    }


def main() -> int:
    env = dict(os.environ)
    missing = missing_settings(env)
    if missing:
        print("run: not started; missing or not in the expected form: " + ", ".join(missing), flush=True)
        return 2
    NGINX_CONF.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    NGINX_CONF.write_text(nginx_config(env.get("PORT", "10000")), encoding="utf-8")

    stopping = False

    def stop(*_):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    running = {}
    for name, (argv, process_env, cwd) in commands(env).items():
        # The four fixed command lines of commands(), no shell; only PORT reaches Nginx, checked as a number
        # (Bandit B603 reviewed 7 Nov)
        running[name] = subprocess.Popen(argv, env=process_env, cwd=cwd)  # nosec B603
        print(f"run: started {name}", flush=True)

    code = 0
    while not stopping:
        ended = [name for name, process in running.items() if process.poll() is not None]
        if ended:
            print(f"run: {', '.join(ended)} stopped; stopping the others", flush=True)
            code = 1
            break
        time.sleep(1)

    for process in running.values():
        if process.poll() is None:
            process.terminate()
    deadline = time.monotonic() + 20
    for process in running.values():
        try:
            process.wait(timeout=max(0.1, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            process.kill()
    return code


if __name__ == "__main__":
    sys.exit(main())
