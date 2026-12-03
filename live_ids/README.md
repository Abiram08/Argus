# Argus: local intrusion detection

Argus captures the TCP and UDP traffic reaching a Windows PC, groups it into flows and
labels each one `good`, `suspicious` (attack, confidence under 0.80) or `bad`. It uses the
final targeted-SMOTE stacking ensemble: Random Forest + Extra Trees + XGBoost, combined by
logistic regression. It only reports and never blocks anything.

## What the laptop needs
- Windows, 64-bit, 8 GB RAM or more
- About 10 GB free disk space
- Internet for the first run only

## Run it

### 1. Install two programs (once)
- **Python 3.12, 64-bit** from https://www.python.org/downloads/ (keep "py launcher" ticked)
- **Npcap** from https://npcap.com (default options). It lets Argus see packets.

### 2. Get the app
**Already have the project folder?** You only need the `live_ids` folder:

1. Open https://github.com/Abiram08/Argus and choose **Code > Download ZIP**.
2. Extract the ZIP somewhere else.
3. Copy its `live_ids` folder into your project, next to `models`. Nothing gets replaced.

        Intrusion_Detection_System\
        ├── models\       (already there)
        └── live_ids\     (new)

**Starting from nothing?** Run `git clone https://github.com/Abiram08/Argus.git`.

If you copy `live_ids` from another PC, delete `live_ids\.venv` first.

### 3. Check the model files
These five must be in the project's `models\` folder. They are not on GitHub (5.3 GB), so
get them from the project owner by USB or cloud drive if you do not have them:

| File | Size |
|---|---|
| `random_forest_targeted_smote.pkl` | 1.4 GB |
| `extra_trees_targeted_smote.pkl` | 3.9 GB |
| `xgboost_targeted_smote.pkl` | 18 MB |
| `stacking_meta_learner_targeted_smote.pkl` | 6 KB |
| `label_encoder.pkl` | 1 KB |

Only load `.pkl` files you got from the project owner: loading one can run code.

### 4. Start
Double-click `live_ids\start.bat`. The first time it installs the packages (a few minutes).
Then it starts the server and opens http://127.0.0.1:8000 in the browser.

**The very first start also converts the two forests** into a low-memory copy in
`models\compact\` (about 2 minutes, needs about 6 GB of free memory once; close other
programs). Every later start takes about 10 seconds, and the app then uses about 1 GB.

Keep the black window open: closing it stops Argus.

If you prefer the command line, from `live_ids`:

    .venv\Scripts\python server.py

### 5. Watch live traffic
1. Click **Open dashboard**.
2. Your main adapter (Wi-Fi or Ethernet) is already selected. Click **Start live capture**.
3. Use the PC normally. Packets appear at once; flows are scored when they close or after
   30 seconds of silence. Normal traffic should be almost all **good**.
4. Click **Stop** when done.

## Demo: normal traffic, then a port scan
Both stay on the laptop itself.

1. In the dashboard choose the adapter **Software Loopback Interface 1 (127.0.0.1)** and
   click **Start live capture**.
2. Open PowerShell in `live_ids` and run `.venv\Scripts\python demo.py normal`.
   Wait 30 seconds: the flows show as **good**.
3. Run `.venv\Scripts\python demo.py scan` (local ports 1-1024).
   Wait 30 seconds: the flows show as **PortScan**, verdict **bad**.

Tested on the development PC: normal 36 of 36 flows good; scan 1,021 of 1,024 probes PortScan.

## Attack demo (recorded attacks)
Open **Attack demo** and click **Replay recorded attacks**. It scores 51 recorded
CICIDS2017 test flows, normal traffic and every attack type, and shows the recorded label
beside the model's answer (44 of 51 match). It is a replay of recorded data: no traffic
is sent and no malware runs.

## Check the install (optional)
Close the server first, then in `live_ids`:

    .venv\Scripts\python check.py --model

It should show `OK   ensemble matches the notebook on 199 flows` and end with `Ready.`

## If something goes wrong
| Problem | What to do |
|---|---|
| "Install failed" | Check `py -3.12 --version` works and you are online, delete `live_ids\.venv`, retry |
| `FAIL models/...` | The file is missing or half copied; copy it again |
| First start fails with MemoryError | Close other programs and start again; the conversion runs once |
| Capture will not start | Check Npcap is installed; right-click `start.bat`, Run as administrator |
| Port 8000 already in use | Close the other server window |
| Page looks old after an update | Press Ctrl+F5 |

## How it works
- `flows.py` turns packets into the 30 features the model was trained on, following the
  CICFlowMeter conventions in CICIDS2017. One of them matters a lot: the dataset's
  "PSH Flag Count" column actually holds the SYN flag of the flow's first packet.
- `compact.py` stores the two forests as flat arrays on disk that are read on demand,
  so the full ensemble runs in about 1 GB. Its answers are identical to the originals.
- Short TCP flows that do not start with SYN (tails of finished connections) are not
  scored: the model mislabels them as DoS Hulk. Scans are still scored.
- Results are kept in `live_ids\ids.db` (last 100,000 flows).
- `http://127.0.0.1:8000/docs` lists the API. POST requests need the header `X-IDS: 1`.
- Code tests: `.venv\Scripts\python -m pytest`

## Limits
- It learned from 2017 lab traffic; expect some false alarms and misses on a real network.
- It watches network traffic. It is not an antivirus and does not scan files.
- It does not scan for vulnerabilities.
