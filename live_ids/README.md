# Argus: local intrusion detection

Captures a Windows PC's TCP/UDP traffic, groups it into flows and labels each one
`good`, `suspicious` (attack, confidence under 0.80) or `bad`, using the targeted-SMOTE
stacking ensemble (Random Forest + Extra Trees + XGBoost -> logistic regression).
It only reports; it never blocks.

**Status:** the code tests pass with stand-in models. The full ensemble has not yet run
in this app: the 7.3 GB development PC ran out of memory while loading it.

## What the laptop needs
- Windows, 64-bit
- 16 GB RAM (advised), with other heavy programs closed
- About 8 GB free disk space
- Internet for the first run only

## Run it on a new laptop

### 1. Install two programs
- **Python 3.12, 64-bit** from https://www.python.org/downloads/ (keep the "py launcher" option ticked)
- **Npcap** from https://npcap.com (default options)

### 2. Get the project
`git clone <repository-url>`, or copy the folder. If you copy it, delete `live_ids\.venv`
first: it only works on the PC that created it.

### 3. Copy the model files
They are not in git (about 5.3 GB). Use a USB drive or cloud drive and put them in the
project's `models\` folder:

| File | Size |
|---|---|
| `random_forest_targeted_smote.pkl` | 1.4 GB |
| `extra_trees_targeted_smote.pkl` | 3.9 GB |
| `xgboost_targeted_smote.pkl` | 18 MB |
| `stacking_meta_learner_targeted_smote.pkl` | 6 KB |
| `label_encoder.pkl` | 1 KB |

Only load `.pkl` files you got from the project owner: loading one can run code.

### 4. Start
Double-click `live_ids\start.bat`. The first run installs the packages. Every run starts
the server and opens http://127.0.0.1:8000.

- Keep the black window open. Closing it stops the app.
- Wait until the status says **Model ready**. If the page does not load, refresh it.

### 5. Check the model (do this once)
Close the server window first, so the model is not in memory twice. Then open PowerShell
in `live_ids`:

    .venv\Scripts\python check.py --model

It should show `OK   ensemble matches the notebook on 199 flows` and end with `Ready.`
Then start `start.bat` again.

## Test: normal traffic, then a scan
Both stay on the laptop itself.

1. Open **Open analyzer**, then **Live monitor**. Choose **Loopback Pseudo-Interface 1**
   and click **Start capture**.
2. Open PowerShell in `live_ids` and run `.venv\Scripts\python demo.py normal`
3. Wait 30 seconds and note the labels (screenshot them).
4. Run `.venv\Scripts\python demo.py scan` (local ports 1-1024).
5. Wait 30 seconds, note the labels, click **Stop**.

Hoped for: normal requests `good`, the scan `PortScan`. This is not guaranteed: the model
learned from 2017 traffic between separate machines. Report what you actually see.

To watch real internet traffic, choose the Wi-Fi adapter instead.

## Attack demo (for showing others)
In the analyzer open **Attack demo** and click **Replay recorded attacks**. It runs recorded
CICIDS2017 test flows (normal traffic and each attack type) through the model and shows the
recorded label beside the model's answer. Rows were picked at random, so some may be wrong.
Say when presenting that this is a replay of recorded data, not a live attack. No malware is
involved, and the app does not scan files for viruses.

## If something goes wrong
| Problem | What to do |
|---|---|
| "Install failed" | Check `py -3.12 --version` works and you are online, delete `live_ids\.venv`, retry |
| `FAIL models/...` | The file is missing or half copied; copy it again |
| "Model failed to load", MemoryError, or the PC freezes | Close the server and other programs; check the RAM |
| Capture will not start | Check Npcap is installed; right-click `start.bat`, Run as administrator |
| Port 8000 already in use | Close the other server window |
| No rows in Live monitor | Check the adapter; a flow appears when it ends or after 30 s of silence |

## Reference
- `http://127.0.0.1:8000/docs` lists every API endpoint. POST requests need the header `X-IDS: 1`.
- A flow is scored at FIN/RST, after 30 s of silence, or at 120 s.
- Results are kept in `live_ids\ids.db` (last 100,000 flows).
- Code tests (no models needed): `.venv\Scripts\python -m pytest`

## Limits
- It detects attack traffic; it does not scan for vulnerabilities.
- Expect false alarms and missed attacks on real traffic.
- The feature extractor imitates CICFlowMeter but has not been validated against it.
- Not a replacement for a firewall or antivirus.
