"""Flask dashboard API for endpoint threat scoring."""
from __future__ import annotations

from flask import Flask, jsonify

try:
    from .agent import calculate_threat_score
except ImportError:  # Allows `python src/dashboard.py` execution.
    from agent import calculate_threat_score  # type: ignore

app = Flask(__name__)


@app.after_request
def add_cors_headers(response):
    """Allow browser frontend calls from local file or different localhost origins."""
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Methods"] = "GET, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type"
    return response


@app.get("/score")
def get_score():
    """Return the latest threat score payload as JSON."""
    result = calculate_threat_score()
    return jsonify(result), 200


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
