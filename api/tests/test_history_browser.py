"""Run the browser verifier on real Python checkpoints and gateway responses."""
import json
import subprocess
from pathlib import Path

from api.tests.test_requests import Company, Person, System


def test_browser_history(tmp_path):
    system = System(tmp_path)
    with system.c as client:
        person, org = Person(system), Company(system)
        public = client.get("/api/audit/public-key").json()["publicKey"]
        cases = []
        for n in range(11):
            if n:
                org.ask(subject="ravi" if n == 4 else "asha")
            view = client.get("/api/user/audit", headers=person.h).json()
            assert view["checkpoint"]["size"] == n
            cases.append({"view": view, "proofs": [
                client.get(f"/api/audit/consistency?oldSize={old}").json() for old in range(n + 1)
            ]})
        assert len(cases[-1]["view"]["events"]) == 9
    script = Path(__file__).resolve().parents[2] / "web/tests/history.mjs"
    subprocess.run(["node", str(script)], input=json.dumps({"public": public, "cases": cases}),
                   text=True, timeout=60, check=True)
