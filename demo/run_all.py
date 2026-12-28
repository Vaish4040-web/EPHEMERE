"""Start EVERYTHING with one command:   python demo/run_all.py

Starts: IPFS (offline), proxy, access service, gateway, and the web app.
Stop with Ctrl+C. Logs go to .data/logs/ so this window stays readable.

Options:  --company-shop  open the portal first and connect a verified company
          --key-window    use a masked desktop window for the company key
          --no-web    do not start the web app (handy for backend-only testing)
          --prod-web  run the web app from a production build (`npm run build` first)
"""
import argparse
from getpass import GetPassWarning, getpass
import os
import re
import secrets
import shutil
import signal
import subprocess
import sqlite3
import sys
import time
import urllib.request
import warnings
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from api.common.config import Settings, load_env  # noqa: E402

IS_WINDOWS = os.name == "nt"
children: list[tuple[str, subprocess.Popen]] = []


def say(msg=""):
    print(msg, flush=True)


def ensure_env_file():
    """Create .env with a random internal secret the first time. It is never committed."""
    env_file = REPO / ".env"
    if not env_file.exists():
        env_file.write_text(f"# Created by demo/run_all.py. Never commit this file.\nINTERNAL_SECRET={secrets.token_urlsafe(32)}\n")
        say("Created .env with a new random INTERNAL_SECRET (never commit this file).")
    load_env()


def check_python_packages():
    if sys.version_info[:2] != (3, 11):
        say(f"WARNING: you are using Python {sys.version_info.major}.{sys.version_info.minor}. This project needs Python 3.11 "
            "(the umbral-pre library has no installer for newer versions).")
    missing = []
    for mod in ("fastapi", "uvicorn", "httpx", "umbral_pre"):
        try:
            __import__(mod)
        except ImportError:
            missing.append(mod)
    if missing:
        say(f"Missing Python packages: {', '.join(missing)}.\nRun:  pip install -r api/requirements.txt")
        sys.exit(1)


def find_ipfs() -> str:
    if os.environ.get("IPFS_BIN"):
        return os.environ["IPFS_BIN"]
    found = shutil.which("ipfs")
    if found:
        return found
    node = shutil.which("node")
    if node and (REPO / "demo" / "node_modules" / "kubo").exists():
        out = subprocess.run([node, "-e", "console.log(require('kubo').path())"], cwd=REPO / "demo",
                             capture_output=True, text=True)
        path = out.stdout.strip().splitlines()[-1] if out.stdout.strip() else ""
        if path and Path(path).exists():
            return path
    say("Could not find the IPFS program (Kubo).\nRun:  cd demo && npm install   (the first run downloads about 120 MB)")
    sys.exit(1)


def start(name: str, cmd: list[str], cwd: Path, env: dict, log_dir: Path):
    log = open(log_dir / f"{name}.log", "w", encoding="utf-8")
    kwargs = {"cwd": cwd, "env": env, "stdout": log, "stderr": subprocess.STDOUT}
    if not IS_WINDOWS:
        kwargs["start_new_session"] = True      # so we can stop the whole process group later
    children.append((name, subprocess.Popen(cmd, **kwargs)))


def stop_all():
    for name, p in reversed(children):
        if p.poll() is not None:
            continue
        try:
            if IS_WINDOWS:
                subprocess.run(["taskkill", "/PID", str(p.pid), "/T", "/F"], capture_output=True)
            else:
                os.killpg(os.getpgid(p.pid), signal.SIGTERM)
        except Exception:
            pass
    time.sleep(1)


def up(url: str, method="GET") -> bool:
    try:
        req = urllib.request.Request(url, method=method, data=b"" if method == "POST" else None)
        with urllib.request.urlopen(req, timeout=2) as r:
            return r.status < 500
    except Exception:
        return False


def _stop_signal(*_):
    raise KeyboardInterrupt


def terminal_key():
    """Refuse getpass's echoing fallback when the terminal cannot hide the key."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", GetPassWarning)
            return getpass("Paste the verified company key (hidden): ")
    except GetPassWarning:
        raise SystemExit("Private input unavailable. Run --company-shop --key-window instead.") from None
    except EOFError:
        return None


def key_window():
    """A local masked paste field. The operator chooses when to paste."""
    try:
        import tkinter as tk
        from tkinter import simpledialog
    except ImportError:
        raise SystemExit("Tk is unavailable. Run --company-shop without --key-window.") from None
    try:
        root = tk.Tk()
        try:
            root.withdraw()
            return simpledialog.askstring(
                "EPHEMERE - Connect Fieldnote",
                "Sign in to the company portal in your browser.\n"
                "Click Copy key, then paste here and press OK.",
                show="*", parent=root)
        finally:
            root.destroy()
    except tk.TclError:
        raise SystemExit("Cannot open the key window. Run --company-shop without --key-window.") from None


def company_key(path, read_key):
    """Check with the same lookup used by checkout. Never print a submitted value."""
    from api.common.errors import ApiError
    from api.gateway.companies import digest, integration

    while True:
        value = read_key()
        if value is None:
            raise SystemExit("Company setup cancelled.")
        key = value.strip()
        if not key:
            say("The input was empty. Copy the key and try again.")
            continue
        if not re.fullmatch(r"epm_[A-Za-z0-9_-]{43}", key):
            say("Unexpected key format. Use Copy key in Fieldnote integration and paste again.")
            continue
        if not path.is_file():
            raise SystemExit("Company database missing. Check the project and data folder.")
        try:
            merchant = integration(path, digest(key))
        except ApiError as exc:
            if exc.code != "INVALID_KEY":
                raise
            say("Key received but no active match. Check company approval, key rotation and the data folder.")
            continue
        except sqlite3.Error:
            raise SystemExit("Cannot read the company database. Check the data folder.") from None
        say("Fieldnote connected to " + merchant["org"])
        return key


def start_shop(shop_key, env, s, log_dir):
    # Pass the shop only its own credential, never the EPHEMERE internal secret.
    shop_env = {k: v for k, v in env.items() if k.upper() in {
        "PATH", "SYSTEMROOT", "WINDIR", "HOME", "USERPROFILE", "TEMP", "TMP", "PYTHONUNBUFFERED"}}
    shop_env.update(EPHEMERE_SHOP_KEY=shop_key, WEB_PORT=str(s.web_port), GATEWAY_PORT=str(s.gateway_port))
    start("shop", [sys.executable, "-m", "uvicorn", "shop.main:app", "--host", "127.0.0.1",
                   "--port", "3100"], REPO, shop_env, log_dir)


def wait_until_ready(checks, log_dir):
    deadline = time.time() + 120
    pending = list(checks)
    while pending and time.time() < deadline:
        pending = [c for c in pending if not up(c[1], c[2])]
        dead = [n for n, p in children if p.poll() is not None]
        if dead:
            say(f"\n{dead[0]} stopped unexpectedly. See {log_dir / (dead[0] + '.log')}")
            sys.exit(1)
        time.sleep(0.5)
    if pending:
        say("\nThese did not start in time: " + ", ".join(c[0] for c in pending) + f"\nLogs are in {log_dir}")
        sys.exit(1)


def main():
    # Make Ctrl+C and a "stop" from an editor behave the same way, even if started from a background job.
    signal.signal(signal.SIGINT, _stop_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _stop_signal)

    ap = argparse.ArgumentParser()
    ap.add_argument("--no-web", action="store_true")
    ap.add_argument("--prod-web", action="store_true")
    ap.add_argument("--shop", action="store_true", help="Also run the local sample checkout on port 3100")
    ap.add_argument("--company-shop", action="store_true", help="Run Fieldnote with a verified company key")
    ap.add_argument("--key-window", action="store_true", help="Paste the company key into a masked desktop window")
    args = ap.parse_args()
    if args.key_window and not args.company_shop:
        ap.error("--key-window requires --company-shop.")
    if args.shop and args.company_shop:
        ap.error("Choose either --shop or --company-shop.")
    try:
        run(args)
    except KeyboardInterrupt:
        pass
    finally:
        if children:
            say("\nStopping...")
            stop_all()


def run(args):
    ensure_env_file()
    check_python_packages()
    s = Settings.from_env()
    data = s.data_dir.resolve()
    log_dir = data / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "PYTHONUNBUFFERED": "1"}
    env.pop("EPHEMERE_SHOP_KEY", None)
    env.pop("EPHEMERE_COMPANY_MODE", None)
    # Keep the launcher and child services on the same data folder.
    env["DATA_DIR"] = str(data)

    # ---- IPFS (offline: nothing leaves this computer) ----
    ipfs = find_ipfs()
    ipfs_env = {**env, "IPFS_PATH": str(data / "ipfs")}
    if not (data / "ipfs" / "config").exists():
        say("Setting up the IPFS node (first run only)...")
        subprocess.run([ipfs, "init", "--profile=test"], env=ipfs_env, capture_output=True, check=True)
    subprocess.run([ipfs, "config", "Addresses.API", f"/ip4/127.0.0.1/tcp/{s.ipfs_api_port}"], env=ipfs_env, check=True)
    subprocess.run([ipfs, "config", "Addresses.Gateway", "/ip4/127.0.0.1/tcp/0"], env=ipfs_env, check=True)
    start("ipfs", [ipfs, "daemon", "--offline"], REPO, ipfs_env, log_dir)

    gateway_env = dict(env)
    if args.company_shop:
        gateway_env["EPHEMERE_COMPANY_MODE"] = "on"
    elif args.shop:
        shop_key = secrets.token_urlsafe(32)
        gateway_env["EPHEMERE_SHOP_KEY"] = shop_key
        start_shop(shop_key, env, s, log_dir)

    # ---- the three small servers ----
    for name, port in (("proxy", s.proxy_port), ("access", s.access_port), ("gateway", s.gateway_port)):
        start(name, [sys.executable, "-m", "uvicorn", f"api.{name}.main:create_app", "--factory",
                     "--host", "127.0.0.1", "--port", str(port)], REPO,
              gateway_env if name == "gateway" else env, log_dir)

    # ---- the web app ----
    web_url = f"http://localhost:{s.web_port}"
    if not args.no_web:
        npm = shutil.which("npm")
        if not npm or not (REPO / "web" / "node_modules").exists():
            say("The web app is not installed yet.\nRun:  cd web && npm install     (or start with --no-web)")
            sys.exit(1)
        web_env = {**env, "GATEWAY_URL": f"http://127.0.0.1:{s.gateway_port}"}
        cmd = [npm, "run", "start" if args.prod_web else "dev", "--", "-H", "127.0.0.1", "-p", str(s.web_port)]
        start("web", cmd, REPO / "web", web_env, log_dir)

    # ---- wait until everything answers ----
    checks = [("IPFS", f"{s.ipfs_url}/api/v0/version", "POST"),
              ("proxy", f"http://127.0.0.1:{s.proxy_port}/health", "GET"),
              ("access service", f"http://127.0.0.1:{s.access_port}/health", "GET"),
              ("gateway", f"http://127.0.0.1:{s.gateway_port}/health", "GET")]
    if args.shop:
        checks.append(("shop", "http://127.0.0.1:3100/", "GET"))
    if not args.no_web:
        checks.append(("web app", f"{web_url}/vault", "GET"))
    say("Starting everything...")
    wait_until_ready(checks, log_dir)

    if args.company_shop:
        # Keep the portal live during retries. Fieldnote starts only on a valid key.
        if not args.no_web:
            say(f"EPHEMERE is ready. Open {web_url}/ and sign in with your company account.")
        say("Use Copy key in Fieldnote integration. Only rotate if you lost the saved key.")
        say(f"Company data folder: {data}")
        key = company_key(data / "ephemere.db", key_window if args.key_window else terminal_key)
        start_shop(key, env, s, log_dir)
        del key
        wait_until_ready([("Fieldnote", "http://127.0.0.1:3100/", "GET")], log_dir)

    say("\nEverything is running:")
    say(f"  Sign in            {web_url}/" if not args.no_web else "  (web app not started)")
    if not args.no_web:
        say(f"  Company page       {web_url}/company")
        say(f"  Browser self-test  {web_url}/lab")
    if args.shop or args.company_shop:
        say("  Fieldnote          http://127.0.0.1:3100/")
    say(f"  Gateway status     http://127.0.0.1:{s.gateway_port}/api/status")
    say(f"  Logs               {log_dir}")
    say("\nPress Ctrl+C to stop everything.")

    warned = set()
    while True:
        for n, p in children:
            if p.poll() is not None and n not in warned:
                warned.add(n)
                say(f"\nWARNING: {n} stopped. See {log_dir / (n + '.log')}\n"
                    "The other parts keep running and the status panel shows what is down. Ctrl+C stops everything.")
        if all(p.poll() is not None for _, p in children):
            break
        time.sleep(1)


if __name__ == "__main__":
    main()
