"""Check the M7 statistics, CSV columns and event order without writing to the live demo."""
import subprocess
from pathlib import Path


def test_benchmark_report():
    script = Path(__file__).resolve().parents[2] / "web/tests/benchmark.mjs"
    subprocess.run(["node", str(script)], check=True, timeout=30)
