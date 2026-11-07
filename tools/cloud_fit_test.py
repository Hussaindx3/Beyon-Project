"""Phase 1 of HOSTING_OPTIONS.md: does the one-container cloud image fit the free host's limits?

    docker build -f infra/render/Dockerfile -t ran-lab-cloud:fit .
    .venv\\Scripts\\python -m tools.cloud_fit_test            (Docker Desktop running; about 10 to 20 minutes)

It uses only throw-away things it makes itself, and removes them at the end, even after a failure:
  * a Docker network "ranfit" and two PostgreSQL 17 containers standing in for Neon and Supabase, each with TLS
    (a certificate authority made for this test) and an owner account that is NOT a superuser, as at those
    providers, so the migrations and infra/render/anchor_store.sql are tried with the rights they will have;
  * random test-only passwords and keys, never shown or saved;
  * a synthetic dataset from the generator (1,000 sites) and a test account.
The lab, its secrets, its data and its database are never touched.

It runs the image as the free host would (512 MB, no swap, 0.1 CPU) and reports: the time until /health answers
and until the dashboard is ready; the gate (no Cloudflare token: refused; other paths: 404); a sign-in, a full
upload and a validation run, with their times; the anchor store in use; the container's peak memory; and whether
it ran out of memory or stopped. Ends with "Fit test: PASS" or "Fit test: FAIL".
"""
import json
import os
import secrets
import shutil
# Fixed docker command lines only, never a shell (Bandit B404 reviewed 7 Nov)
import subprocess  # nosec B404
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCKER = shutil.which("docker") or "docker"
IMAGE = "ran-lab-cloud:fit"
POSTGRES = "postgres:17-alpine"
NETWORK, MAIN_DB, ANCHOR_DB, LAB = "ranfit", "ranfit-db", "ranfit-anchor", "ranfit-lab"
PORT = 18080
LIMITS = ["--memory", "512m", "--memory-swap", "512m", "--cpus", "0.1"]
SECRET_NAMES = ["APP_DB_PASSWORD", "JWT_SECRET", "RECORD_HMAC_KEY", "AUDIT_CHAIN_KEY", "DATA_ENCRYPTION_KEY",
                "ANCHOR_DB_PASSWORD", "OWNER_PASSWORD", "ANCHOR_OWNER_PASSWORD", "SUPER_PASSWORD"]

# The load, run inside the container against the API on 127.0.0.1:8000 (as the dashboard reaches it)
LOAD = r"""
import glob, json, secrets, time, requests
from app.db import engine
from app.users import create_user
password = secrets.token_urlsafe(24)
with engine.connect() as conn:
    create_user(conn, "fit_engineer", "RAN Engineer", password)
api, out = "http://127.0.0.1:8000", {}
start = time.monotonic()
answer = requests.post(api + "/auth/login", json={"username": "fit_engineer", "password": password}, timeout=300)
out["login_status"], out["login_seconds"] = answer.status_code, round(time.monotonic() - start, 1)
headers = {"Authorization": "Bearer " + answer.json()["access_token"]}
files = sorted(glob.glob("/tmp/fitdata/*.csv"))
start = time.monotonic()
answer = requests.post(api + "/datasets/upload", headers=headers, timeout=900,
                       files=[("files", (name.rsplit("/", 1)[-1], open(name, "rb"), "text/csv")) for name in files])
out["upload_status"], out["upload_seconds"] = answer.status_code, round(time.monotonic() - start, 1)
out["files"] = len(files)
batch = answer.json().get("batch_id")
start = time.monotonic()
answer = requests.post(api + "/validation/runs", headers=headers, json={"batch_id": batch}, timeout=1800)
out["validation_status"], out["validation_seconds"] = answer.status_code, round(time.monotonic() - start, 1)
print("RESULT " + json.dumps(out))
"""


def docker(*args: str, env: dict | None = None, stdin: str | None = None, check: bool = True,
           timeout: int = 1800) -> subprocess.CompletedProcess:
    # docker (its full path) with fixed arguments made in this file; secret values travel in the environment, never
    # on the line (Bandit B603 reviewed 7 Nov)
    return subprocess.run([DOCKER, *args], env=env, input=stdin, text=True, capture_output=True,  # nosec B603
                          check=check, timeout=timeout)


def make_certificates(folder: Path) -> None:
    """A certificate authority for this test, and one server certificate for both database containers."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    now = datetime.now(timezone.utc)

    def build(subject, issuer, public, signer, ca: bool, names=()):
        builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(public)
                   .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
                   .not_valid_after(now + timedelta(days=1))
                   .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
        if names:
            builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]),
                                            critical=False)
        return builder.sign(signer, hashes.SHA256())

    ca_key, server_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ranfit test authority")])
    ca = build(ca_name, ca_name, ca_key.public_key(), ca_key, True)
    server = build(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, MAIN_DB)]), ca_name, server_key.public_key(),
                   ca_key, False, (MAIN_DB, ANCHOR_DB))
    pem = serialization.Encoding.PEM
    (folder / "ca.crt").write_bytes(ca.public_bytes(pem))
    (folder / "server.crt").write_bytes(server.public_bytes(pem))
    (folder / "server.key").write_bytes(server_key.private_bytes(pem, serialization.PrivateFormat.PKCS8,
                                                                 serialization.NoEncryption()))


def start_postgres(name: str, certs: Path, env: dict) -> None:
    """PostgreSQL with TLS on; the official start-up script, after copying the key with the rights it demands."""
    script = ("install -o postgres -m 600 /certs/server.key /tmp/server.key && "
              "install -o postgres -m 644 /certs/server.crt /tmp/server.crt && "
              "exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/server.crt "
              "-c ssl_key_file=/tmp/server.key")
    docker("run", "-d", "--name", name, "--network", NETWORK, "-e", "POSTGRES_USER=fit_super",
           "-e", "POSTGRES_PASSWORD", "-v", f"{certs}:/certs:ro", "--entrypoint", "sh", POSTGRES, "-c", script,
           env={**env, "POSTGRES_PASSWORD": env["SUPER_PASSWORD"]})
    for _ in range(90):
        # pg_isready over TCP: the start-up script's first, temporary server listens on its socket only
        if docker("exec", name, "pg_isready", "-h", "127.0.0.1", "-U", "fit_super", check=False).returncode == 0:
            return
        time.sleep(1)
    raise RuntimeError(f"{name} did not start")


def psql(name: str, sql: str, env: dict, database: str = "postgres", user: str = "fit_super",
         login_env: str = "SUPER_PASSWORD") -> None:
    """Run SQL as the given account over TCP. Every password goes by name (-e NAME) and is read inside psql with
    \\getenv, so no value is on a command line."""
    passed = ["-e", "PGPASSWORD"] + [a for n in ("OWNER_PASSWORD", "ANCHOR_OWNER_PASSWORD", "ANCHOR_DB_PASSWORD")
                                     for a in ("-e", n)]
    docker("exec", "-i", *passed, name, "psql", "-h", "127.0.0.1", "-U", user, "-d", database,
           "-v", "ON_ERROR_STOP=1", "-q", stdin=sql, env={**env, "PGPASSWORD": env[login_env]})


def lab_settings(env: dict) -> list[str]:
    """The container's settings as the free host would give them; the secrets as names taken from env."""
    plain = {"POSTGRES_HOST": MAIN_DB, "POSTGRES_DB": "randb", "APP_DB_USER": "ran_app",
             "POSTGRES_SSLMODE": "verify-full", "POSTGRES_SSLROOTCERT": "/opt/fit/ca.crt", "DB_POOLING": "false",
             "ANCHOR_DB_HOST": ANCHOR_DB, "ANCHOR_DB_NAME": "anchors", "ANCHOR_DB_USER": "ran_anchor",
             "ANCHOR_DB_SSLMODE": "verify-full", "ANCHOR_DB_SSLROOTCERT": "/opt/fit/ca.crt",
             "CF_ACCESS_TEAM_DOMAIN": "ranfit-test.cloudflareaccess.com", "CF_ACCESS_AUDIENCES": "f" * 64,
             "INTEGRITY_CHECK_MINUTES": "5", "AUDIT_ANCHOR_MINUTES": "1"}
    line = []
    for name, value in plain.items():
        line += ["-e", f"{name}={value}"]
    for name in ("APP_DB_PASSWORD", "JWT_SECRET", "RECORD_HMAC_KEY", "AUDIT_CHAIN_KEY", "DATA_ENCRYPTION_KEY",
                 "ANCHOR_DB_PASSWORD"):
        line += ["-e", name]                                    # the value comes from env, not the command line
    return line


def wait_for(url: str, limit: int) -> float | None:
    start = time.monotonic()
    while time.monotonic() - start < limit:
        try:
            # A fixed local address of this test (Bandit B310 reviewed 7 Nov)
            with urllib.request.urlopen(url, timeout=5) as answer:  # nosec B310
                if answer.status == 200:
                    return round(time.monotonic() - start, 1)
        except (urllib.error.URLError, ConnectionError, TimeoutError):
            pass
        time.sleep(2)
    return None


def status_of(path: str, headers: dict | None = None) -> int:
    request = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}", headers=headers or {})
    try:
        # A fixed local address of this test (Bandit B310 reviewed 7 Nov)
        with urllib.request.urlopen(request, timeout=30) as answer:  # nosec B310
            return answer.status
    except urllib.error.HTTPError as answer:
        return answer.code


def clean_up() -> None:
    docker("rm", "-f", LAB, MAIN_DB, ANCHOR_DB, check=False)
    docker("network", "rm", NETWORK, check=False)


def run(work: Path) -> list[tuple[str, bool, str]]:
    env = {**os.environ, **{name: secrets.token_urlsafe(36) for name in SECRET_NAMES}}   # test-only, never shown
    results = []
    certs = work / "certs"
    certs.mkdir()
    make_certificates(certs)
    docker("network", "create", NETWORK)

    # The two databases, each with an owner that is not a superuser (as Neon's and Supabase's)
    start_postgres(MAIN_DB, certs, env)
    start_postgres(ANCHOR_DB, certs, env)
    for name, owner, database, var in ((MAIN_DB, "fit_owner", "randb", "OWNER_PASSWORD"),
                                       (ANCHOR_DB, "fit_anchor_owner", "anchors", "ANCHOR_OWNER_PASSWORD")):
        psql(name, f"\\getenv pw {var}\nCREATE ROLE {owner} LOGIN CREATEROLE NOSUPERUSER PASSWORD :'pw';\n"
                   f"CREATE DATABASE {database} OWNER {owner};\n", env)
    psql(ANCHOR_DB, (ROOT / "infra" / "render" / "anchor_store.sql").read_text(encoding="utf-8")
         + "\n\\getenv pw ANCHOR_DB_PASSWORD\nALTER ROLE ran_anchor PASSWORD :'pw';\n", env,
         database="anchors", user="fit_anchor_owner", login_env="ANCHOR_OWNER_PASSWORD")
    results.append(("Anchor store set up by a non-superuser owner (anchor_store.sql)", True, ""))

    # Migrations as the owner, from outside the lab container (as tools/cloud_db.py does from the laptop)
    migrate = docker("run", "--rm", "--network", NETWORK, *lab_settings(env), "-e", "POSTGRES_USER=fit_owner",
                     "-e", "POSTGRES_PASSWORD", "-v", f"{certs}:/opt/fit:ro",
                     "-w", "/opt/ran/backend", "-e", "PYTHONPATH=/opt/ran/backend", "--entrypoint", "alembic",
                     IMAGE, "upgrade", "head", env={**env, "POSTGRES_PASSWORD": env["OWNER_PASSWORD"]}, check=False)
    results.append(("Migrations by a non-superuser owner, over verified TLS", migrate.returncode == 0,
                    (migrate.stderr or "")[-300:] if migrate.returncode else "to head"))
    if migrate.returncode:
        return results

    # The lab, with the free host's limits
    started = time.monotonic()
    docker("run", "-d", "--name", LAB, "--network", NETWORK, *LIMITS, "-p", f"127.0.0.1:{PORT}:10000",
           *lab_settings(env), "-v", f"{certs}:/opt/fit:ro", IMAGE, env=env)
    health = wait_for(f"http://127.0.0.1:{PORT}/health", 900)
    results.append(("API answers /health through Nginx", health is not None, f"{health} s after start"))
    dashboard = None
    while health is not None and time.monotonic() - started < 900:
        probe = docker("exec", LAB, "python", "-c", "import urllib.request; urllib.request.urlopen("
                       "'http://127.0.0.1:8501/dashboard/_stcore/health', timeout=5)", check=False)
        if probe.returncode == 0:
            dashboard = round(time.monotonic() - started, 1)
            break
        time.sleep(3)
    results.append(("Dashboard ready (Streamlit)", dashboard is not None, f"{dashboard} s after start"))
    if health is None:
        return results

    # The gate
    gate = {"/dashboard/ without a Cloudflare token": (status_of("/dashboard/"), 403),
            "/dashboard/ with a forged token": (status_of("/dashboard/", {"Cf-Access-Jwt-Assertion": "x.y.z"}), 403),
            "/guard/reports without a token": (status_of("/guard/reports"), 403),
            "/docs": (status_of("/docs"), 404), "/auth/login": (status_of("/auth/login"), 404),
            "/internal/access-check": (status_of("/internal/access-check"), 404)}
    for what, (got, expected) in gate.items():
        results.append((f"Gate: {what} -> {expected}", got == expected, f"got {got}"))

    # The load: sign-in, a full synthetic upload, a validation run
    data = work / "data"
    # This Python and the project's own generator, into this test's folder (Bandit B603 reviewed 7 Nov)
    generated = subprocess.run([sys.executable, "-m", "data_generator.generate", "--out", str(data),  # nosec B603
                                "--seed", "7"], cwd=ROOT / "backend", capture_output=True, text=True, check=False)
    if generated.returncode:
        results.append(("Synthetic dataset generated", False, generated.stderr[-300:]))
        return results
    for extra in data.glob("ground_truth*"):
        extra.unlink()                                          # the answer key is not part of an upload
    docker("cp", str(data), f"{LAB}:/tmp/fitdata")
    load = docker("exec", "-i", "-w", "/opt/ran/backend", "-e", "PYTHONPATH=/opt/ran/backend", LAB, "python", "-",
                  stdin=LOAD, check=False, timeout=3600)
    line = next((x for x in load.stdout.splitlines() if x.startswith("RESULT ")), None)
    if line is None:
        results.append(("Sign-in, upload and validation", False, (load.stderr or load.stdout)[-400:]))
    else:
        out = json.loads(line[7:])
        results.append(("Sign-in (Argon2id at 0.1 CPU)", out["login_status"] == 200, f"{out['login_seconds']} s"))
        results.append((f"Upload of {out['files']} synthetic tables (1,000 sites)", out["upload_status"] == 201,
                        f"{out['upload_seconds']} s"))
        results.append(("Validation run on that upload", out["validation_status"] == 201,
                        f"{out['validation_seconds']} s"))

    # The anchor store, written by the jobs (anchor every minute in this test)
    time.sleep(90)
    count = docker("exec", "-e", "PGPASSWORD", ANCHOR_DB, "psql", "-h", "127.0.0.1", "-U", "fit_super", "-d", "anchors", "-At", "-c",
                   "SELECT count(*) FROM ran_anchor.chain_anchor", env={**env, "PGPASSWORD": env["SUPER_PASSWORD"]},
                   check=False)
    anchors = count.stdout.strip()
    results.append(("Audit anchors written to the separate store", anchors.isdigit() and int(anchors) > 0,
                    f"{anchors or '?'} anchors"))

    # Memory and stability
    peak = docker("exec", LAB, "cat", "/sys/fs/cgroup/memory.peak", check=False).stdout.strip()
    now = docker("stats", "--no-stream", "--format", "{{.MemUsage}}", LAB, check=False).stdout.strip()
    state = json.loads(docker("inspect", "--format", "{{json .State}}", LAB).stdout)
    peak_mb = int(peak) // 2**20 if peak.isdigit() else None
    results.append(("Peak memory under 512 MB", peak_mb is not None and peak_mb < 512 and not state["OOMKilled"],
                    f"peak {peak_mb} MB; now {now}"))
    results.append(("Still running, never out of memory", state["Running"] and not state["OOMKilled"],
                    f"running={state['Running']} oom_killed={state['OOMKilled']}"))
    return results


def main() -> int:
    if docker("image", "inspect", IMAGE, check=False).returncode:
        print(f"Build the image first: docker build -f infra/render/Dockerfile -t {IMAGE} .")
        return 2
    clean_up()
    work = Path(tempfile.mkdtemp(prefix="ranfit-"))
    try:
        results = run(work)
    finally:
        logs = docker("logs", "--tail", "40", LAB, check=False)
        if logs.returncode == 0:
            (work.parent / "ranfit-lab.log").write_text(logs.stdout + logs.stderr, encoding="utf-8")
        clean_up()
        shutil.rmtree(work, ignore_errors=True)
    for name, passed, detail in results:
        print(f"[{'PASS' if passed else 'FAIL'}] {name}" + (f": {detail}" if detail else ""))
    passed = all(ok for _, ok, _ in results)
    print(f"Fit test: {'PASS' if passed else 'FAIL'}")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
