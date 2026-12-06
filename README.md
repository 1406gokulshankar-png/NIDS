# Network Anomaly Detection & Threat Monitoring System

A machine-learning-based intrusion **detection** prototype with a live web dashboard.
It learns from the NSL-KDD benchmark, flags suspicious network connections, names the attack
family, scores severity, explains each alert, and lets an analyst triage it. It also checks its
own reliability (unseen attacks, concept drift) and can learn from analyst feedback.

> **Honest summary:** this is an educational **prototype**. By default it replays recorded NSL-KDD
> traffic to simulate a live stream, with **fake** source addresses. It can also check real traffic
> with CIC-IDS2017 models (Phase 2). It is an IDS (detect and alert), not an automatic blocker.
> See [Limitations](#limitations).

<!-- Add screenshots after you take them, for example:
![Dashboard (light)](docs/dashboard-light.png)
![Dashboard (dark)](docs/dashboard-dark.png)
-->

## Features

| # | Feature | What it does |
|---|---|---|
| 1 | **Detection and classification** | An Isolation Forest flags unusual connections; a supervised category model names the family (DoS, Probe, R2L, U2R); anomalies it cannot classify are labelled **Unknown** |
| 2 | **Severity scoring** | Every alert gets Low, Medium, High or Critical from its score and attack type |
| 3 | **Explainability (SHAP)** | Shows which measurements pushed a connection toward "attack" |
| 4 | **Unseen-attack evaluation** | Compares detection of attacks seen in training with attacks that appear only in the test set |
| 5 | **Concept drift monitor** | KS test and PSI compare replayed traffic with the training data and report Stable, Warning or Stale |
| 6 | **Analyst feedback loop** | False-positive alerts are added to the training data as normal traffic; the model is refitted and only replaced if it does better on rows it never trained on |
| 7 | **Incident reports** | Plain-English report with a MITRE ATT&CK technique. Written by Gemini or Claude if an API key is set, otherwise by a template |
| 8 | **Analyst-approved response** | The analyst can approve a block; the firewall command is **recorded, not run**, by default |
| 9 | **Dashboard** | Live cards and charts, filterable alerts table, detail drawer, light and dark themes |

## How it works

```
NSL-KDD rows -> preprocessing -> Isolation Forest (anomaly?) -> category model (which family?)
      replayed one by one            |                                  |
                                     v                                  v
                         alert + severity + fake address  ->  SQLite  ->  Flask API  ->  dashboard
                                                                              |
                          SHAP explain - incident report - evaluation - drift - feedback - block
```

* **Detector:** an Isolation Forest (100 trees, contamination 0.05, trained on normal traffic only)
  was the best model in the model comparison (`models/model_comparison.csv`).
* **Category model:** a supervised classifier that names the attack family. When it disagrees with the
  detector (it says "Normal"), the alert is labelled **Unknown**.
* **Second check:** `replay.py` also runs a second Isolation Forest. Its settings match the first one,
  so in practice it behaves like it.

## Project structure

```
nids_project/
├── data/                      NSL-KDD files (not included, see Dataset)
├── models/                    saved models (created by the training scripts)
│   └── backup/                old models, saved before a feedback retrain replaces them
├── templates/dashboard.html   the whole web page
├── data_loader.py             loads NSL-KDD and names the columns
├── attack_mapping.py          attack name -> category, plus the MITRE ATT&CK table
├── preprocess.py              one-hot encoding, scaling, marks unseen attacks
├── train_models.py            trains and compares models, saves the best
├── train_category_model.py    trains the model that names the attack family
├── severity.py                Low / Medium / High / Critical
├── database.py                Alert and ReplayLog tables (SQLite)
├── replay.py                  replays test rows as "live" traffic and creates alerts
├── app.py                     Flask app and JSON API
├── explain.py                 SHAP explanations
├── evaluation.py              known vs unseen attack evaluation
├── drift.py                   concept drift monitor (KS test and PSI)
├── feedback.py                retraining from false-positive feedback
├── report.py                  incident reports (Gemini / Claude / template)
├── response.py                simulated block, never-block list, fake addresses
├── test_*.py                  unit tests
└── requirements.txt
```

## Setup

Python 3.11 or 3.12 is recommended.

```powershell
python -m venv venv
venv\Scripts\activate            # Windows PowerShell
# source venv/bin/activate       # Mac / Linux
python -m pip install -r requirements.txt
```

Run every command below **with the virtual environment active** (your prompt starts with `(venv)`).
Use `python -m pip`, not plain `pip`, so packages go into the same Python that runs the scripts.

## Dataset

Download **NSL-KDD** and put these two files in a folder named `data/`:

* `KDDTrain+.txt`
* `KDDTest+.txt`

(M. Tavallaee, E. Bagheri, W. Lu and A. A. Ghorbani, "A detailed analysis of the KDD CUP 99 data set",
IEEE CISDA, 2009.) The file names must match `TRAIN_PATH` and `TEST_PATH` in `data_loader.py`.

## Run (in this order)

```powershell
python check_setup.py                       # 1. libraries and data files are in place
python preprocess.py                        # 2. fits and saves the preprocessor
python train_models.py                      # 3. trains and compares models, saves the best
python train_category_model.py              # 4. trains the attack-family model
python app.py                               # 5. terminal 1: starts the website (creates nids.db)
python replay.py --rows 3000 --delay 0 --clear   # 6. terminal 2: feeds traffic and creates alerts
```

Open **http://127.0.0.1:5000**. Activate the venv in **each** terminal.

`replay.py` options: `--rows` (how many test rows, default 300), `--delay` (seconds between rows),
`--seed` (which random rows), `--clear` (delete old alerts first).

## Using the dashboard

* **Count cards and charts** update every 5 seconds.
* **Click an alert row** to open the detail drawer:
  * **Why flagged**: SHAP bars (red pushed toward attack, blue toward normal)
  * **Incident report**: summary, likely cause, MITRE ATT&CK technique, recommended actions
  * **Response log**: the recorded block and unblock commands
* **Acknowledge**, **False positive** and **Remove / Block** buttons. Blocking always asks for
  confirmation. Marking a blocked alert false positive removes the block.
* **Model health** cards: unseen-attack detection, drift monitor, and the feedback retrain button.
* The moon/sun button switches between light and dark.

## Features in detail, and how to verify each

**Detection and severity.** Run the replay. The summary lists alerts, attacks caught, false alarms and
the severity counts. Each alert line ends with `(truth: ...)`, the real label, so you can compare it with
the alert type.

**Explainability.** Open an alert and look at *Why flagged*. For a DoS flood expect measurements such as
`count`, `serror_rate` or `rerror_rate` near the top.

**Unseen-attack evaluation** (`evaluation.py`). Printed at the end of the replay and saved to
`evaluation.json`. Verify with `python test_evaluation.py`. The known, unseen and normal totals must add up
to the rows replayed.

**Drift monitor** (`drift.py`). `python drift.py --selftest` should print **Stable** for fresh
training-like rows and **Warning or Stale** for unseen-attack rows. `python test_drift.py` runs the maths tests.

**Feedback loop** (`feedback.py`). Mark alerts as false positive, then press *Retrain from feedback* (or run
`python feedback.py --simulate-analyst`). The retrain is validated on 5,000 rows it never trained on and is saved
only if false alarms drop without losing more than 1 point of attack detection. Old models are backed up to
`models/backup/`. `python test_feedback.py` checks the maths. A *Control* column (the same refit without feedback)
shows how much of a change is just random refit noise.

**Incident reports** (`report.py`). Works with no key (template). For an AI-written report set a key **in the
terminal where you start the app**:

```powershell
$env:GEMINI_API_KEY = "your-key"        # or: $env:ANTHROPIC_API_KEY = "your-key"
```

Never put a key in a file or commit it. `python check_ai.py` tests the key. `python test_report.py` runs offline tests.
MITRE technique IDs always come from the table in `attack_mapping.py`, never from the AI.

**Simulated block** (`response.py`). `python test_response.py`, then with the app running,
`python try_block_flow.py` walks through block, refuse, unblock and prints PASS or FAIL for each step.
Safety: addresses are validated with Python's `ipaddress`; loopback, private, link-local and multicast addresses
are never blocked; commands are built as lists and never run through a shell; with `ENFORCE = False` (default)
nothing is run; even with `ENFORCE = True` only documentation test ranges can be touched unless
`ALLOW_REAL_ADDRESSES = True`; the server refuses a block without `{"confirm": true}`.

## Configuration

| Setting | Where | Default | Meaning |
|---|---|---|---|
| `ENFORCE` | `response.py` | `False` | `True` really runs firewall commands (needs admin rights) |
| `ALLOW_REAL_ADDRESSES` | `response.py` | `False` | Allows enforcement outside the documentation test ranges |
| `MIN_FEEDBACK`, `FEEDBACK_REPEAT` | `feedback.py` | 5, 50 | Minimum false positives, and how many times each is copied |
| `HELDOUT_ROWS`, `MAX_DETECTION_DROP` | `feedback.py` | 5000, 1.0 | Fair-test size, allowed drop in detection (points) |
| `PSI_MAJOR`, `WARNING_SHARE`, `STALE_SHARE` | `drift.py` | 0.25, 10%, 25% | When a feature counts as drifted, and the Warning / Stale cut-offs |
| `GEMINI_API_KEY` / `ANTHROPIC_API_KEY` | environment | unset | Turns on the AI report writer (Gemini is used first) |
| `GEMINI_MODEL` | environment | auto | Forces a specific Gemini model name |

## API

| Route | Purpose |
|---|---|
| `GET /api/alerts?status=` | Latest 50 alerts, optionally filtered by status |
| `GET /api/stats` | Counts for the cards and charts |
| `POST /api/alerts/<id>/status` | Set Acknowledged or False Positive (False Positive also unblocks) |
| `POST /api/alerts/<id>/block` | Block the alert's address (needs `{"confirm": true}`) |
| `GET /api/response/mode` | Whether blocking is simulated or enforced |
| `GET /api/alerts/<id>/explain` | SHAP explanation |
| `GET /api/alerts/<id>/report` | Incident report (`?refresh=1` writes a new one) |
| `GET /api/evaluation` | Unseen-attack evaluation numbers |
| `GET /api/comparison` | Phase 4: counts of "Both agree" / "ML only" / "Suricata only" |
| `GET /api/drift` | Concept drift report (`?last=N` uses the newest N rows) |
| `POST /api/retrain`, `GET /api/retrain/status` | Start and follow a feedback retrain |

## Results

Replay of 3,000 random test rows (seed 1):

| Measure | Result |
|---|---|
| Rows | 3,000 (1,275 normal, 1,248 known attacks, 477 unseen attacks) |
| Alerts raised | 1,173 (Critical 37, High 319, Medium 536, Low 281) |
| Accuracy / precision / recall | 80.0% / 98.0% / 66.6% |
| False-alarm rate | 1.9% (24 of 1,275 normal rows) |
| Detection of known vs unseen attacks | 67.6% vs 63.9% |
| Alert type correct, known attacks | 94.4% |
| Unseen attacks flagged and labelled Unknown | 238 of 305 |

**Model comparison:** *[FILL IN: paste the table from `models/model_comparison.csv`]*

**Feedback experiment** (24 false positives, 5,000 held-out rows): false alarms fell from 39 to 34 and 24 marked
rows became 21 still flagged, but 28 fewer attacks were caught (1,956 to 1,928). The safety check accepted it
narrowly. Part of any difference may be random refit noise.

**Drift self-test:** fresh training-like rows were **Stable** (0 of 38 features drifted); the 3,750 unseen-attack rows
were **Stale** (20 of 38).

## Tests

```powershell
python test_evaluation.py
python test_drift.py
python test_feedback.py
python test_report.py
python test_response.py
```

The newer tests use pytest (`pip install pytest`, then `python -m pytest -q`): `test_cic.py`,
`test_to_model_row.py`, `test_dedup.py`, `test_never_block.py`, `test_eval_pcap.py`, `test_suricata.py`.

Each prints `all checks passed`. None of them needs the internet, an API key or administrator rights.

## Phase 1: training on CIC-IDS2017

NSL-KDD mode is unchanged and is still the default. CIC-IDS2017 is a second source.

1. Put the CSV files of **one** release in `data/cicids2017/`.
2. `python data_loader_cic.py --inspect` prints the real headers, label counts and sample timestamps.
3. `python data_loader_cic.py` shows the features and the train/test split without training.
4. `python train_cic.py` trains and saves `models/cic_*.joblib`.
5. `python replay.py --source cicids --clear`, then `python app.py`.

**Cleaning.** Spaces are stripped from column names. Infinity becomes missing and is filled with the
training median. `Flow ID`, `Source IP`, `Destination IP`, `Source Port` and `Timestamp` are dropped.
Duplicates are removed after dropping them, so identical-looking flows cannot be in both train and test.
`Destination Port`, if present, is kept.

**Labels.** BENIGN = Normal; DoS* and DDoS = DoS; PortScan = Probe; FTP-Patator, SSH-Patator,
Web Attack* and Bot = R2L; Infiltration and Heartbleed = U2R.

**Split.** DDoS, Web Attack*, Bot and Heartbleed are never trained on (the "novel" set). For every
other label the earliest 70% of rows train and the latest 30% test. One single cut-off date would not
work, because most attacks happen on one day only. Without a `Timestamp` column, file and row order
stand in for time. Change this in `data_loader_cic.py`.

**Imbalance.** Training rows are capped per label (300,000 BENIGN, 50,000 per attack) and the Random
Forests use `class_weight="balanced_subsample"`. The test set is not resampled. The Layer 1 model is
chosen on a validation slice of the training data, not on the test set.

Explain and Report work for CIC alerts too. Drift and feedback retraining remain NSL-KDD only.

### Limitations of the CIC-IDS2017 mode

* Trained on CIC-IDS2017, a 2017 lab network, so accuracy on your own network **will differ**.
* Test rows of a known attack come from the same attack session as its training rows, so
  "known" scores are optimistic.
* U2R has very few examples; do not rely on its scores.
* **Layer 2 (Isolation Forest) is OFF by default** (`LAYER2_MIN_SCORE = 1.1` in `detector.py`). On the real
  test set it added 11 detections out of 220,000 attacks but about 10,000 false alarms, and raising its score
  bar to 0.95 barely changed that. Set the value to 0.5 to switch it on again; `python train_cic.py --eval-only`
  prints the false alarms against extra detections for several values.
* Researchers have reported labelling and flow-construction errors in the original release.
* `Destination Port` can act as a shortcut: the model may learn which ports the lab attacks used.

## Phase 2: live and pcap capture

**Capture only on networks you own or have written permission to monitor.**

Needs the Phase 1 models, `pip install -r requirements.txt`, and a packet capture library
(Linux/macOS: libpcap with `tcpdump`; Windows: [Npcap](https://npcap.com)).

```
python live_capture.py --check-columns                # training features cicflowmeter lacks
python app.py                                         # terminal 1: dashboard
python live_capture.py --source live --iface eth0     # terminal 2: as administrator / root
python live_capture.py --source pcap --pcap lab.pcap  # or replay a capture file
```

List interface names with `python -c "from scapy.all import show_interfaces; show_interfaces()"`.

* `cfm_runner.py` runs the `cicflowmeter` package as a separate process writing a temporary CSV, which
  `live_capture.py` tails. Capture never runs inside Flask.
* **Adjustments.** Times are converted from seconds to the dataset's microseconds. Packet and header
  lengths are changed to count payload and TCP/UDP headers, like the dataset (`--raw` turns this off).
  The `cicflowmeter` 0.5.0 command line crashes, so its Python code is called directly. IPv4 TCP/UDP only.
* **Delay.** A flow is checked when it has been quiet for `--idle-timeout` seconds (default 30), or when
  the library closes a long flow (about 90 s), so live alerts are not instant.
* **Alerts** store source and destination address, time, the measurements (for Explain and Report),
  and are merged per (source address, attack type) within 30 seconds (`count`, `last_seen`).
  The destination shown is the one from the strongest flow. An old `nids.db` is upgraded automatically.
* **Blocking** stays simulated (`ENFORCE = False`). Never blocked: loopback, this computer's addresses,
  default gateway, DNS servers, and private ranges unless listed in `ALLOW_PRIVATE_NETWORKS`
  (`response.py`). Really running a command on a real address also needs `ALLOW_REAL_ADDRESSES = True`.

### Limitations of live capture

* The Python `cicflowmeter` port does not match the original CICFlowMeter. Even with every column
  present, flow ending rules, active/idle times, bulk and subflow values and standard deviations differ.
* Trained on CIC-IDS2017, so accuracy on your own network will differ.
* Rows are checked one at a time. During a flood the checker can fall far behind the traffic.
* The temporary CSV grows until the capture stops.
* Source addresses can be spoofed or shared (NAT, proxies).

## Phase 3: offline lab validation

[LAB.md](LAB.md) describes a two-VM isolated lab. **Only run it on machines and networks you own.**

```
python eval_pcap.py --pcap lab.pcap --labels lab_labels.csv --out lab_report.csv
```

The labels file has `start,end,label` and an optional `attacker_ip` (see `lab_labels_template.csv`).
For each window it reports flows, flagged flows, merged alerts and alert types, then the share of
attack windows detected and the false alarms on benign windows. Nothing is written to the database.

### Limitations of the lab evaluation

* "Detected" means at least one flagged flow in the window, which is a low bar for large attacks.
* Without `attacker_ip`, background alerts inside an attack window count as detections.
* Time labels are made by hand, and a few windows are far too few for a reliable rate.
* A small lab with two machines is much simpler than a real network.

## Phase 4: Suricata second opinion (optional)

Suricata is a separate, rule-based detector. If you run it on the same traffic, you can compare it
with the ML alerts. This part is optional: without Suricata the dashboard card just says there are no
Suricata alerts.

```
python suricata_ingest.py --file /path/to/eve.json            # read it once
python suricata_ingest.py --file /path/to/eve.json --follow   # keep reading new alerts
```

The file `eve.json` is in Suricata's log folder (the place depends on how you installed it). Only lines with
`event_type: alert` are saved, into the `suricata_alerts` table (timestamp, src_ip, dst_ip, signature, severity).
Reading the same file twice does not create duplicates.

An ML alert and a Suricata alert **agree** when they have the same source and destination addresses and happen
within 30 seconds of each other (`correlation.py`). The dashboard card "ML vs Suricata" (and `GET /api/comparison`)
shows three counts: **Both agree**, **ML only** (no matching Suricata alert) and **Suricata only**. ML alerts without real
addresses, such as NSL-KDD replay alerts, are left out.

### Limitations of the comparison

* "Both agree" counts ML alerts that have a match, while "Suricata only" counts Suricata alerts, so the numbers are not a strict pair count.
* Only the newest 2,000 alerts of each kind are compared.
* Disagreement does not say who is right. Suricata knows its rules and misses new attacks; the ML models can flag odd but harmless traffic.
* The ingest code was tested with sample `eve.json` lines, not with a running Suricata. Check it against your own `eve.json` first.

## Limitations

* **Old, simulated data.** NSL-KDD descends from 1990s-era traffic and does not look like modern encrypted or cloud traffic.
* **NSL-KDD mode is replay only.** Its features are pre-computed. For real traffic see Phase 2.
* **Recall is about two thirds, and the false-alarm rate matters at scale.** 1.9% of a million normal connections a day is
  about 19,000 false alarms.
* **Fake addresses.** The dataset has no IPs, so nothing here identifies a real sender. In real life, proxies, spoofing,
  botnets and shared addresses limit what blocking can achieve.
* **No login.** "Analyst approval" is a confirmation on the API, not an identity.
* **One small database.** SQLite and a single Flask process suit a demo, not production.
* **AI text can be wrong.** Reports are drafting aids. On Gemini's free tier, check Google's current terms about how
  submitted content may be used; only non-sensitive data is sent here.
* **MITRE mapping is approximate** (one technique per broad category).
* **Feedback has small effects.** A few corrections move a model trained on tens of thousands of rows only slightly.

## Future work

* Test live capture on more networks and retrain on traffic from your own network
* Reduce false alarms and group related alerts into incidents
* Login, roles and an audit log; a production database
* Block expiry and a real firewall integration with strict safeguards
* Automatic retraining triggered by the drift monitor

## Troubleshooting

| Problem | Fix |
|---|---|
| `No module named 'flask'` (or pandas) | The venv is not active. Run `venv\Scripts\activate`, or `python -m pip install -r requirements.txt` |
| `These files are missing: models/...` | Run `train_models.py` and `train_category_model.py` |
| `FileNotFoundError: data/KDDTrain+.txt` | Put the dataset in `data/` with exactly those names |
| New columns missing after an update | Stop the app, delete `nids.db`, start the app, run the replay again |
| Report badge stays grey | The key is not set in the same terminal that started the app. Run `python check_ai.py` |
| Explain or Report is slow the first time | SHAP loads on first use (10-20 seconds) |
| Charts are empty | Chart.js loads from the internet; check the connection |

## Credits

NSL-KDD (University of New Brunswick); scikit-learn, SHAP, Flask, Flask-SQLAlchemy, pandas, SciPy; Chart.js;
MITRE ATT&CK (https://attack.mitre.org).

*Educational project. [FILL IN: your name, college, year, and licence if you want one]*
