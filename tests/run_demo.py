"""Self-test: run every demo scenario and verify that alerts are stored."""

from __future__ import annotations

import sys
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from database import DatabaseManager  # noqa: E402
from detection import DetectorPipeline  # noqa: E402
from main import SCENARIOS, build_demo_packets  # noqa: E402


def main() -> int:
    with TemporaryDirectory() as folder:
        db = DatabaseManager(Path(folder) / "test.db")
        for scenario in SCENARIOS:
            pipeline = DetectorPipeline()
            generated = 0
            for packet in build_demo_packets(scenario):
                for alert in pipeline.process(packet):
                    db.insert_alert(alert)
                    generated += 1
            if generated == 0:
                raise SystemExit(f"FAIL: scenario '{scenario}' produced no alerts")
            print(f"PASS: {scenario:<12} {generated} alert(s)")

        total = db.get_stats()["total_alerts"]
        print(f"PASS: stored {total} alert(s) in temporary SQLite database")
        db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
