"""Start SignalTrace locally for a judge presentation on this Mac.

The PostgreSQL data and generated password stay under the ignored data/ folder.
PostgreSQL, Ollama, and Flask bind to this computer only; this is not a public
hosting or multi-device deployment script.
"""
from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path
from urllib.error import URLError
from urllib.parse import quote, urlparse
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
PG_DATA = DATA / "showcase-postgres"
PG_PASSWORD = DATA / ".showcase-postgres-password"
# Use a separate local port so an unrelated PostgreSQL installation on 5432
# cannot be mistaken for this showcase database.
PG_PORT = "55433"
OLLAMA_BIN = shutil.which("ollama")


def postgres_bin(name: str) -> Path | None:
    found = shutil.which(name)
    if found:
        return Path(found)
    for version in ("17", "16", "15", "14"):
        candidate = Path(f"/opt/homebrew/opt/postgresql@{version}/bin/{name}")
        if candidate.is_file():
            return candidate
    return None


def read_local_setting(name: str, default: str) -> str:
    env_file = ROOT / ".env"
    if not env_file.is_file():
        return default
    prefix = f"{name}="
    for raw in env_file.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line.startswith(prefix):
            return line[len(prefix):].strip().strip("\"'") or default
    return default


def run_checked(args: list[str], **kwargs) -> subprocess.CompletedProcess:
    kwargs.setdefault("cwd", ROOT)
    return subprocess.run(args, check=True, **kwargs)


def ollama_status(base_url: str) -> dict | None:
    try:
        request = Request(base_url.rstrip("/") + "/api/tags", headers={"Accept": "application/json"})
        with urlopen(request, timeout=2) as response:
            return json.loads(response.read().decode("utf-8"))
    except (OSError, URLError, ValueError, TimeoutError):
        return None


def main() -> int:
    DATA.mkdir(exist_ok=True)
    initdb = postgres_bin("initdb")
    pg_ctl = postgres_bin("pg_ctl")
    createdb = postgres_bin("createdb")
    psql = postgres_bin("psql")
    if not all((initdb, pg_ctl, createdb, psql)):
        print("PostgreSQL 14 or newer was not found. Install PostgreSQL, then run this launcher again.")
        return 1
    if not OLLAMA_BIN:
        print("Ollama is not on your command path. Install or repair the Ollama app, then run this launcher again.")
        return 1

    if not PG_PASSWORD.exists():
        PG_PASSWORD.write_text(secrets.token_urlsafe(36), encoding="utf-8")
        PG_PASSWORD.chmod(0o600)
    password = PG_PASSWORD.read_text(encoding="utf-8").strip()
    if not password:
        print("The local PostgreSQL password file is empty. Remove data/.showcase-postgres-password and retry.")
        return 1

    if not (PG_DATA / "PG_VERSION").is_file():
        run_checked([
            str(initdb), "-D", str(PG_DATA), "-U", "signaltrace",
            "--auth-local=scram-sha-256", "--auth-host=scram-sha-256",
            f"--pwfile={PG_PASSWORD}", "--no-instructions",
        ])

    status = subprocess.run([str(pg_ctl), "-D", str(PG_DATA), "status"], cwd=ROOT,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    pg_started_here = False
    ollama_process = None
    if status.returncode != 0:
        run_checked([str(pg_ctl), "-D", str(PG_DATA), "-l", str(DATA / "showcase-postgres.log"),
                     "-o", f"-h 127.0.0.1 -p {PG_PORT}", "-w", "start"])
        pg_started_here = True

    db_url = f"postgresql://signaltrace:{quote(password, safe='')}@127.0.0.1:{PG_PORT}/signaltrace"
    pg_env = os.environ.copy()
    pg_env["PGPASSWORD"] = password
    database_exists = subprocess.run(
        [str(psql), "-h", "127.0.0.1", "-p", PG_PORT, "-U", "signaltrace", "-d", "postgres",
         "-tAc", "SELECT 1 FROM pg_database WHERE datname='signaltrace'"],
        cwd=ROOT, env=pg_env, text=True, capture_output=True,
    )
    if database_exists.returncode != 0:
        print("Could not connect to the private showcase database. Check data/showcase-postgres.log.")
        return 1
    if database_exists.stdout.strip() != "1":
        run_checked([str(createdb), "-h", "127.0.0.1", "-p", PG_PORT, "-U", "signaltrace", "signaltrace"],
                    cwd=ROOT, env=pg_env, stdout=subprocess.DEVNULL)

    base = read_local_setting("OLLAMA_BASE_URL", "http://127.0.0.1:11434").rstrip("/")
    parsed = urlparse(base)
    if parsed.scheme != "http" or parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
        print("For the laptop-only showcase, OLLAMA_BASE_URL must point to localhost.")
        return 1
    model = read_local_setting("OLLAMA_MODEL", "qwen2.5:3b")
    ollama = ollama_status(base)
    if ollama is None:
        ollama_process = subprocess.Popen([OLLAMA_BIN, "serve"], cwd=ROOT,
                                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(20):
            time.sleep(1)
            ollama = ollama_status(base)
            if ollama is not None:
                break
    if ollama is None:
        print("Ollama did not start. Open the Ollama app and run this launcher again.")
        if pg_started_here:
            subprocess.run([str(pg_ctl), "-D", str(PG_DATA), "-m", "fast", "-w", "stop"], cwd=ROOT)
        return 1
    installed = {item.get("name", "") for item in ollama.get("models", [])}
    if model not in installed:
        print(f"The configured model {model} is not installed. In Terminal, run: ollama pull {model}")
        if ollama_process:
            ollama_process.terminate()
        if pg_started_here:
            subprocess.run([str(pg_ctl), "-D", str(PG_DATA), "-m", "fast", "-w", "stop"], cwd=ROOT)
        return 1

    env = os.environ.copy()
    env.update({
        "APP_ENV": "development",
        "DATABASE_URL": db_url,
        "PUBLIC_BASE_URL": "http://127.0.0.1:5000",
        "RATELIMIT_STORAGE_URI": "memory://",
        "REQUIRE_EMAIL_VERIFICATION": "false",
    })
    print("SignalTrace showcase is starting on this laptop.")
    print("Keep this Terminal window open. In Chrome, open http://127.0.0.1:5000")
    print("Use synthetic/sample messages for the presentation. Press Ctrl+C to stop.")
    try:
        return subprocess.run([sys.executable, "-m", "backend.api"], cwd=ROOT, env=env).returncode
    except KeyboardInterrupt:
        return 0
    finally:
        if ollama_process:
            ollama_process.terminate()
        if pg_started_here:
            subprocess.run([str(pg_ctl), "-D", str(PG_DATA), "-m", "fast", "-w", "stop"],
                           cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    raise SystemExit(main())
