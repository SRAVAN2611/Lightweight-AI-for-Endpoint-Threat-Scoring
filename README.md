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

-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

Explanation

**What You Built (A to Z)**
You built a complete mini endpoint-risk system with 3 layers:

1. Data collection from the host (processes, ports, failed logins).  
2. Rule-based scoring to convert telemetry into a threat score.  
3. Delivery through CLI, Flask API, and a browser dashboard UI.

Core files:
- [collector.py](C:/Users/srava/OneDrive/Desktop/cybershield/src/collector.py)
- [rules.py](C:/Users/srava/OneDrive/Desktop/cybershield/src/rules.py)
- [agent.py](C:/Users/srava/OneDrive/Desktop/cybershield/src/agent.py)
- [dashboard.py](C:/Users/srava/OneDrive/Desktop/cybershield/src/dashboard.py)
- [main.py](C:/Users/srava/OneDrive/Desktop/cybershield/main.py)
- [index.html](C:/Users/srava/OneDrive/Desktop/cybershield/frontend/index.html)

Support files:
- [helpers.py](C:/Users/srava/OneDrive/Desktop/cybershield/utils/helpers.py)
- [model.py](C:/Users/srava/OneDrive/Desktop/cybershield/src/model.py)
- [penetration.py](C:/Users/srava/OneDrive/Desktop/cybershield/src/penetration.py)
- [test_agent.py](C:/Users/srava/OneDrive/Desktop/cybershield/tests/test_agent.py)
- [requirements.txt](C:/Users/srava/OneDrive/Desktop/cybershield/requirements.txt)
- [README.md](C:/Users/srava/OneDrive/Desktop/cybershield/README.md)

---

**Technologies Used**
- `psutil`: reads live system processes and network connections.
- `pywin32` (`win32evtlog`): reads Windows Security event logs (Event ID `4625`).
- `Flask`: serves `/score` API endpoint.
- `scikit-learn`: optional logistic regression model in `model.py`.
- Plain `HTML/CSS/JS`: dashboard UI in one file.

---

**Exact Flow: How a Score Is Generated**
1. Browser button click in [index.html](C:/Users/srava/OneDrive/Desktop/cybershield/frontend/index.html) calls:
`GET http://127.0.0.1:5000/score`
2. Flask route in [dashboard.py](C:/Users/srava/OneDrive/Desktop/cybershield/src/dashboard.py) calls:
`calculate_threat_score()`
3. [agent.py](C:/Users/srava/OneDrive/Desktop/cybershield/src/agent.py) collects:
- process list (`collect_processes`)
- port/connection list (`collect_ports`)
- failed-login count (`collect_failed_logins_windows`)
4. [rules.py](C:/Users/srava/OneDrive/Desktop/cybershield/src/rules.py) computes:
- failed-login points
- outdated software points (based on process names)
- suspicious-port points
5. Agent returns JSON:
```json
{
  "process_count": <int>,
  "failed_logins": <int>,
  "score": <int>
}
```
6. Frontend renders score, risk label, process count, failed logins, and meter animation.

---

**Module-by-Module: What Each Part Does**

1. [collector.py](C:/Users/srava/OneDrive/Desktop/cybershield/src/collector.py)  
- `collect_processes()`: real-time process data (`pid`, `name`, `username`).
- `collect_ports()`: real-time inet connections with local/remote IP+port, status, pid.
- `collect_failed_logins_windows()`: counts Windows Security log events where ID is `4625`.
- Defensive behavior:
  - If not Windows or pywin32 missing -> returns `0` failed logins.
  - If access denied on connections -> returns empty connections list.
  - Exceptions are handled to keep API alive.

2. [rules.py](C:/Users/srava/OneDrive/Desktop/cybershield/src/rules.py)  
- `score_failed_logins(count)`:
  - `0` -> `0`
  - `1..5` -> `10`
  - `>5` -> `20`
- `score_outdated_software(software_list)`:
  - +10 for each name containing `"old"` or matching known vulnerable patterns (`openssl 1.0.2`, `apache 2.2`, etc.)
- `score_suspicious_ports(port_data)`:
  - +5 per connection if local or remote port in `{22, 23, 445}`

3. [agent.py](C:/Users/srava/OneDrive/Desktop/cybershield/src/agent.py)  
- Orchestrator.
- Pulls data from collectors.
- Applies rules.
- Returns one clean dictionary for both API and CLI reuse.

4. [dashboard.py](C:/Users/srava/OneDrive/Desktop/cybershield/src/dashboard.py)  
- Flask app with `/score`.
- Added CORS headers (`Access-Control-Allow-Origin: *`) so local file frontend can fetch API.

5. [main.py](C:/Users/srava/OneDrive/Desktop/cybershield/main.py)  
- CLI report.
- Uses `normalize_score()` and `risk_level()` from helpers.
- Prints:
  - process count
  - failed logins
  - normalized score + risk label

6. [helpers.py](C:/Users/srava/OneDrive/Desktop/cybershield/utils/helpers.py)  
- `normalize_score`: caps score to `[0,100]`.
- `risk_level`: Low/Medium/High thresholds.

7. [model.py](C:/Users/srava/OneDrive/Desktop/cybershield/src/model.py)  
- Optional ML utility.
- Uses sample training data only.
- Not wired into current API/agent scoring flow.

8. [penetration.py](C:/Users/srava/OneDrive/Desktop/cybershield/src/penetration.py)  
- Optional lab checks.
- Port scan for `[22,23,80,445]`.
- Simulated weak config results.
- Not currently used in `agent.py`.

9. [test_agent.py](C:/Users/srava/OneDrive/Desktop/cybershield/tests/test_agent.py)  
- Uses mocked collector outputs.
- Validates return structure and numeric types.
- This is sample data for testing only, not production telemetry.

---

**Real Data vs Sample Data**
Real/live:
- Process count from `psutil.process_iter`
- Port/connection list from `psutil.net_connections`
- Failed login count from Windows event log (if accessible)

Sample/simulated:
- Unit test inputs in `tests/test_agent.py`
- ML training data in `model.py`
- Weak-config outputs in `penetration.py`

So your displayed values like `Process Count: 353` are live host telemetry, not hardcoded sample values.

---

**Why You Saw: Score 10, Low, Processes 353, Failed Logins 0**
That means:
- `process_count = 353` came from your current running processes.
- `failed_logins = 0` because either:
  - no 4625 events found, or
  - insufficient permission to read Security log, or
  - pywin32 not available.
- `score = 10` likely came from:
  - one suspicious connection match (+5 +5), or
  - one outdated process-name match (+10).

Risk shown as `Low` because thresholds are:
- `0-39 Low`, `40-69 Medium`, `70+ High`.

---

**Frontend Behavior**
In [index.html](C:/Users/srava/OneDrive/Desktop/cybershield/frontend/index.html):
- UI is static layout + styles.
- Dynamic values are inserted from API JSON.
- Score meter uses conic-gradient and clamps display to 0..100.
- Button state changes during fetch (`Loading...`).
- Error message shown if fetch fails.

---

**What Is Already “Production-Safe” vs “Lab-Simple”**
Good:
- Clear modular structure.
- Error handling to prevent crashes.
- Cross-layer reuse (`agent.py` used by CLI and API).

Lab/simple:
- No authentication for API.
- No event-log time window (counts all 4625 events currently read).
- Scoring weights are static and additive.
- No score breakdown in API response.
- Optional ML not integrated into final score.

---

**Concrete Example Calculations**

Example 1:
- `failed_logins=0` -> `0`
- suspicious connections matched twice -> `10`
- outdated software matches none -> `0`
- total -> `10` (`Low`)

Example 2:
- `failed_logins=7` -> `20`
- outdated process names matched 2 -> `20`
- suspicious connections matched 5 -> `25`
- total -> `65` (`Medium`)

Example 3:
- `failed_logins=12` -> `20`
- outdated matches 4 -> `40`
- suspicious connections matched 9 -> `45`
- total -> `105`
- CLI normalizes to `100` then `High`.

---

**How To Verify What’s Happening**
1. API output directly: `http://127.0.0.1:5000/score`
2. CLI output: `python main.py`
3. Compare both to confirm same source logic (`agent.py`).
4. Run tests: `python -m unittest tests/test_agent.py`

---

If you want, I can add a score breakdown response next (`failed_login_score`, `port_score`, `outdated_score`) so every point in the final score is transparently shown in UI and API.
