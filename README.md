# Lightweight AI Agent for Endpoint Threat Scoring

## Overview
This project collects lightweight endpoint telemetry and computes a threat score that can be viewed in CLI and dashboard form. It is useful for labs and demos where you want a simple, understandable risk signal from host activity.

## Features
- Process and network connection collection using `psutil`
- Windows failed login event counting using Security Event ID `4625`
- Rule-based threat scoring for failed logins, outdated software indicators, and suspicious ports
- Flask API dashboard endpoint at `/score`
- Basic penetration-style checks (`scan_open_ports`, `check_weak_configs`)
- Optional logistic regression model for simple risk classification

## Installation
1. Install Python 3.10+.
2. Install project dependencies:
   ```bash
   pip install -r requirements.txt
   ```

## Run CLI
```bash
python main.py
```

## Run Flask Dashboard
```bash
python src/dashboard.py
```
Then open `http://127.0.0.1:5000/score`.

## Open Frontend
Open:
`frontend/index.html`

Ensure the Flask dashboard is running so the frontend can fetch data from `http://127.0.0.1:5000/score`.
