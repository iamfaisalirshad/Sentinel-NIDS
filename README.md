# Sentinel NIDS

Sentinel NIDS is a lightweight, modular **Network Intrusion Detection System** written in Python. It captures packets, applies rule-based detectors, stores alerts in SQLite, and shows them in a Flask dashboard.

**Project name: Sentinel NIDS.** All project files, configuration, dashboard output, folder path and launchers use this name.

## What it does

```text
packets (demo generator or live Scapy capture)
        -> packet parser
        -> detection pipeline
              - Port Scan
              - Ping Sweep
              - SYN Flood
              - SSH Brute Force
              - ARP Spoof (baseline learning)
        -> SQLite alerts
        -> console + log file + optional Telegram/email
        -> Flask dashboard / REST API
```

Detectors are deterministic and threshold-based. Each detector keeps a short time window of observed packets and emits an alert only when a configured threshold is crossed. Cooldowns prevent repeated alerts for the same source.

## Location

```text
E:\PROJECTS\Sentinel NIDS
```

## Use it in 5 steps

1. Go to your Desktop.
2. Double-click `Run Sentinel NIDS.bat`.
3. If Windows warns, click **More info** → **Run anyway**.
4. A black window will show five detections. Leave it open.
5. A separate window named **Sentinel NIDS Dashboard** opens, then your browser opens `http://127.0.0.1:5000`.

To stop, close the **Sentinel NIDS Dashboard** window, then press any key in the black launcher window.

If the browser does not open automatically, type this in your browser manually:

```text
http://127.0.0.1:5000
```

## Dashboard interactions

- **Click any alert row** or its **View** button to open the full alert record.
- **Statistic cards are buttons**: Total alerts shows everything; High, Medium and Low each filter the table to that severity and stay highlighted while active.
- **Search** filters by IP, detection name, or description.
- **Severity dropdown** shows only High, Medium, or Low alerts and stays in sync with the cards.
- **Refresh** reloads all API data immediately: icon spins, button shows “Refreshing…”, then a confirmation toast appears and the cards flash.
- **Top sources** are clickable and filter the table to that source IP.
- **Detection coverage** items explain each detector's rule and threshold.
- **Guide** in the header opens a short usage reference.
- Press **Esc** or click the backdrop to close any detail panel.

## Run locally (exact commands)

### 1. One-click launcher (Windows)

A launcher has been placed on the Desktop as `Run Sentinel NIDS.bat`. Double-click it to:

1. generate fresh demo alerts,
2. run the detection demo,
3. start the dashboard,
4. open `http://127.0.0.1:5000` in your browser.

The project copy is `run_sentinel_nids.bat`. It uses `.venv\Scripts\python.exe` and installs requirements automatically if the virtual environment is missing.

### 2. Manual setup

On Windows PowerShell, from the project folder:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

On Linux/macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

### 3. Generate demo alerts

This works without admin rights or network access:

```bash
python main.py
```

Useful variants:

```bash
python main.py --demo --scenario portscan
python main.py --demo --scenario pingsweep
python main.py --demo --scenario synflood
python main.py --demo --scenario bruteforce
python main.py --demo --scenario arpspoof
python main.py --demo --duration 30 --interval 2
python main.py --stats
python main.py --clear
```

### 4. Start the dashboard manually

In a second terminal:

```bash
python dashboard/app.py
```

Open <http://127.0.0.1:5000>. The table refreshes every 5 seconds.

### 5. Live packet capture (optional)

Live capture needs elevated privileges and a real interface.

- **Windows:** install [Npcap](https://npcap.com/) with "WinPcap API compatible mode", then run PowerShell as Administrator.
- **Linux:** run with `sudo`.

Set `.env`:

```text
NETWORK_INTERFACE=eth0
```

Run:

```bash
# Linux
sudo .venv/bin/python main.py --mode live

# Windows PowerShell as Administrator
python main.py --mode live --interface "Ethernet"
```

## Test the project

```bash
python tests/run_demo.py
```

Expected output: one `PASS` line per scenario plus a stored-alert count.

## REST API

| Endpoint | Purpose |
|---|---|
| `GET /api/health` | Health check |
| `GET /api/alerts?limit=100` | Recent alerts, newest first |
| `GET /api/stats` | Alert totals by severity |
| `GET /api/top-attackers?limit=5` | Most frequent source IPs |

## Configuration

| Variable | Default | Meaning |
|---|---:|---|
| `PORT_SCAN_THRESHOLD` | 10 | unique destination ports per source |
| `PING_SWEEP_THRESHOLD` | 5 | unique hosts probed with ICMP |
| `SYN_FLOOD_THRESHOLD` | 20 | SYN packets to one destination |
| `SSH_BRUTE_FORCE_THRESHOLD` | 5 | SSH SYN attempts to one destination |
| `ARP_BASELINE_OBSERVATIONS` | 3 | consistent ARP replies before a mapping is trusted |
| `DATABASE_PATH` | `data/sentinel.db` | SQLite file location |

Telegram and email notifications are optional and only attempted for `HIGH` severity alerts. Empty credentials disable them safely.

## Project structure

```text
alerts/       logging, SQLite handoff, Telegram/email notifications
dashboard/    Flask app, REST API, HTML/CSS/JS dashboard
database/     SQLite manager and schema
detection/    five independent rule-based detectors
docs/         demo notes and architecture diagram
logs/         runtime log file (sentinel.log)
sniffer/      packet parser and live Scapy wrapper
tests/        demo self-test and simulation scripts
config.py     central configuration
main.py       CLI entry point
```

## Troubleshooting

| Problem | What to do |
|---|---|
| Double-click does nothing | Right-click `Run Sentinel NIDS.bat` → **Run as administrator**. |
| Windows blocks the file | **More info** → **Run anyway**. If still blocked, right-click → Properties → check **Unblock** → Apply. |
| Browser shows "can't reach this page" | Wait 5 seconds, then open `http://127.0.0.1:5000` manually. Keep the **Sentinel NIDS Dashboard** window open. |
| Port 5000 already in use | Close any old **Sentinel NIDS Dashboard** window, then double-click the launcher again. |
| Black window says project files missing | Open the project folder and double-click `run_sentinel_nids.bat`, or recreate the Desktop shortcut to point to this project folder. |
| You want to see plain commands | Open PowerShell, run `cd "E:\PROJECTS\Sentinel NIDS"`, then `.\.venv\Scripts\python.exe main.py`. |

## Notes

- Demo traffic uses documentation IP ranges (`192.0.2.x`, `198.51.100.x`) and is generated inside the app. It does not touch the network.
- The shell scripts in `tests/` are convenience wrappers around the same local demo mode.
- This is an educational/lab tool, not a production SIEM. Use live capture and simulations only on networks you own or are authorized to test.

Licensed under the MIT License. See `LICENSE`.
