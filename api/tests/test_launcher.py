"""M11.1 launcher checks with disposable credentials and the gateway's actual DB."""
import secrets
import sqlite3
import warnings
from contextlib import closing
from getpass import GetPassWarning

import pytest

from api.gateway.companies import digest
from api.gateway.db import init_db
from demo import run_all as launch


@pytest.fixture
def merchant(tmp_path):
    path = tmp_path / "ephemere.db"
    init_db(path)
    key = "epm_" + secrets.token_urlsafe(32)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("INSERT INTO accounts VALUES ('shop','delivery','org',NULL,'unused')")
        db.execute("INSERT INTO companies(org_id,business,reference,purpose,status,revision,updated,key_hash,key_hint)"
                   " VALUES ('shop','Fieldnote','TEST','Test delivery','verified',2,0,?,?)", (digest(key), key[-6:]))
    return path, key


def test_invalid_pastes_retry_without_disclosing_input(merchant, capsys):
    path, key = merchant
    stale = "epm_" + secrets.token_urlsafe(32)
    entries = iter(["", "wrong clipboard text", stale, "  " + key + "\n"])
    assert launch.company_key(path, lambda: next(entries)) == key
    captured = capsys.readouterr()
    output = captured.out + captured.err
    assert "empty" in output and "format" in output and "no active match" in output
    assert "Fieldnote (@delivery)" in output
    for value in (key, stale, "wrong clipboard text"):
        assert value not in output


def test_suspended_company_is_refused(merchant, capsys):
    path, key = merchant
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE companies SET status='suspended'")
    entries = iter([key, None])
    with pytest.raises(SystemExit, match="cancelled"):
        launch.company_key(path, lambda: next(entries))
    assert "connected to" not in capsys.readouterr().out


def test_database_errors_do_not_create_an_empty_database(tmp_path):
    path = tmp_path / "missing.db"
    with pytest.raises(SystemExit, match="data folder"):
        launch.company_key(path, lambda: "epm_" + "A" * 43)
    assert not path.exists()


def test_window_is_masked_and_destroyed(monkeypatch):
    from types import SimpleNamespace
    closed = []
    root = SimpleNamespace(withdraw=lambda: None, destroy=lambda: closed.append(True))
    def dialog(title, prompt, **kw):
        assert kw["parent"] is root and kw["show"] == "*"
        return None
    tk = SimpleNamespace(Tk=lambda: root, simpledialog=SimpleNamespace(askstring=dialog), TclError=RuntimeError)
    monkeypatch.setitem(launch.sys.modules, "tkinter", tk)
    assert launch.key_window() is None
    assert closed == [True]


def test_getpass_cannot_fall_back_to_echo(monkeypatch):
    def unsafe(prompt):
        warnings.warn("No private terminal", GetPassWarning)
        pytest.fail("Would have echoed input")
    monkeypatch.setattr(launch, "getpass", unsafe)
    with pytest.raises(SystemExit, match="key-window"):
        launch.terminal_key()


def test_shop_key_is_only_passed_to_shop(monkeypatch):
    from types import SimpleNamespace
    calls = []
    monkeypatch.setattr(launch, "start", lambda *a: calls.append(a))
    env = {"PATH":"demo", "INTERNAL_SECRET":"private", "OTHER":"local"}
    launch.start_shop("temporary", env, SimpleNamespace(web_port=3000, gateway_port=8000), None)
    name, args, _, child, _ = calls[0]
    assert name == "shop" and "temporary" not in args
    assert "EPHEMERE_SHOP_KEY" not in env and child["EPHEMERE_SHOP_KEY"] == "temporary"
    assert "INTERNAL_SECRET" not in child and "OTHER" not in child


def test_cancel_stops_the_services_before_shop_starts(monkeypatch, tmp_path):
    from types import SimpleNamespace
    actions = []
    monkeypatch.setattr(launch.sys, "argv", ["run_all.py", "--company-shop", "--key-window", "--no-web"])
    monkeypatch.setattr(launch, "ensure_env_file", lambda: None)
    monkeypatch.setattr(launch, "check_python_packages", lambda: None)
    monkeypatch.setattr(launch, "find_ipfs", lambda: "ipfs")
    monkeypatch.setattr(launch, "children", [])
    def fake_start(name, *args):
        actions.append(name)
        launch.children.append((name, SimpleNamespace(poll=lambda: None)))
    monkeypatch.setattr(launch, "start", fake_start)
    monkeypatch.setattr(launch, "stop_all", lambda: actions.append("stop"))
    monkeypatch.setattr(launch, "up", lambda *a: True)
    monkeypatch.setattr(launch, "key_window", lambda: None)
    monkeypatch.setattr(launch.subprocess, "run", lambda *a,**kw: None)
    monkeypatch.setattr(launch.signal, "signal", lambda *a: None)
    monkeypatch.setattr(launch.Settings, "from_env", lambda: SimpleNamespace(
        data_dir=tmp_path, ipfs_api_port=5101, proxy_port=8001, access_port=8002,
        gateway_port=8000, web_port=3000, ipfs_url="http://127.0.0.1:5101"))
    with pytest.raises(SystemExit, match="cancelled"):
        launch.main()
    assert actions == ["ipfs","proxy","access","gateway","stop"]
