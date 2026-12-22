"""Flask dashboard and REST API for Sentinel NIDS."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from flask import Flask, jsonify, render_template, request  # noqa: E402

from config import APP_NAME, APP_VERSION  # noqa: E402
from database import DatabaseManager  # noqa: E402

app = Flask(__name__)
db = DatabaseManager()


@app.get("/")
def index() -> str:
    return render_template("index.html", app_name=APP_NAME, version=APP_VERSION)


@app.get("/api/health")
def health() -> tuple:
    return jsonify({"status": "ok", "app": APP_NAME, "version": APP_VERSION}), 200


@app.get("/api/alerts")
def alerts() -> tuple:
    limit = request.args.get("limit", default=100, type=int) or 100
    return jsonify({"alerts": db.get_recent_alerts(limit)}), 200


@app.get("/api/stats")
def stats() -> tuple:
    return jsonify(db.get_stats()), 200


@app.get("/api/top-attackers")
def top_attackers() -> tuple:
    limit = request.args.get("limit", default=5, type=int) or 5
    return jsonify({"attackers": db.get_top_attackers(limit)}), 200


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
