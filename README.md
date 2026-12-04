# HoneyGuard

**Multi-cloud honeypot with a lightweight AI judge that blocks attackers automatically.**

A Cowrie honeypot on one cloud server collects real SSH/Telnet attacks. Every login attempt and command is shipped (encrypted) to a SOAR engine on a second cloud server, scored by a rule engine, judged by a small INT8 NLP model, and — if malicious — the attacker's IP is blocked on the protected server with an alert sent to Slack. A Streamlit dashboard shows everything in real time.

Built as a capstone project to answer two questions: *can honeypot data be turned into real defense*, and *can that run on free-tier servers with 1 GB of RAM?*

<p align="center">
  <img src="docs/img/ui_overview.png" alt="HoneyGuard dashboard overview" width="49%">
  <img src="docs/img/ui_blocks.png" alt="Automatic block list" width="49%">
</p>

> Screenshots use demo data.

## Architecture

```mermaid
flowchart LR
    A(["👤 Attacker"])
    ADM(["🧑‍💻 Admin"])

    subgraph ORA["☁️ Oracle Cloud — Sensor"]
        direction TB
        CW["🍯 Cowrie honeypot<br/>SSH :22 · Telnet :23"]
        LS["📤 log_sender.py<br/>batch + checkpoint"]
        CW -- "cowrie.json" --> LS
    end

    subgraph AWS["☁️ AWS EC2 — SOAR engine (1 GB RAM)"]
        direction TB
        RX["📥 soar_receiver.py<br/>decrypt · verify · rate-limit"]
        RE["📏 rule_engine.py<br/>ATT&CK-mapped signatures"]
        NLP["🧠 nlp_judge.py<br/>DistilBERT INT8 · ONNX · ~20 ms"]
        BL["⛔ iptables block<br/>TTL · re-offense escalation"]
        DB[("🗄️ MySQL (RDS)<br/>events · blocks")]
        WEB["🌐 Protected web service<br/>Nginx · HTTPS"]
        DASH["📊 Streamlit dashboard<br/>127.0.0.1 only"]
        RX --> RE
        RE -- "decisive / attack chain" --> BL
        RE -- "everything else" --> NLP
        NLP -- "malicious" --> BL
        RX --> DB
        BL --> DB
        DB --> DASH
        BL -. "drops attacker" .-> WEB
    end

    SL["💬 Slack alerts<br/>MITRE ATT&CK tagged"]

    A -- "1 · attacks" --> CW
    LS == "2 · AES-256-GCM<br/>encrypted batches" ==> RX
    BL -- "3 · notify" --> SL
    A -. "4 · later visits → blocked" .-> WEB
    ADM -- "SSH tunnel" --> DASH

    classDef ora fill:#fff4e6,stroke:#f08c00,color:#5c3b00
    classDef aws fill:#e7f5ff,stroke:#1c7ed6,color:#0b3d66
    classDef hot fill:#ffe3e3,stroke:#e03131,color:#7a1010
    classDef ai fill:#f3f0ff,stroke:#7048e8,color:#35206e
    classDef ext fill:#ebfbee,stroke:#2f9e44,color:#174d22
    class CW,LS ora
    class RX,RE,DB,WEB,DASH aws
    class BL hot
    class NLP ai
    class SL ext
    style ORA fill:#fffaf3,stroke:#f08c00
    style AWS fill:#f5faff,stroke:#1c7ed6
```

| Step | What happens |
|---|---|
| **1 · Lure** | Attackers hit the Cowrie honeypot on the Oracle server (fake SSH/Telnet shell). |
| **2 · Ship** | `log_sender.py` batches Cowrie events and sends them to AWS, encrypted and authenticated with AES-256-GCM (shared key), with a checkpoint so nothing is lost if AWS is down. |
| **3 · Judge & block** | `soar_receiver.py` decides per command (below), blocks the attacker's IP with `iptables` on the protected server (TTL, longer on re-offense) and alerts Slack with MITRE ATT&CK tags. |
| **4 · Protect** | When the same attacker later reaches the real web service, the connection is already dropped — the honeypot saw them first. |

### Decision pipeline

```mermaid
flowchart LR
    C["⌨️ Command<br/>from honeypot"] --> R{"📏 Stage 1 · rules"}
    R -- "decisive technique<br/>(reverse shell, miner,<br/>download → exec, account takeover)" --> B["⛔ Block now"]
    R -- "≥ 2 ATT&CK tactics<br/>in one command" --> B
    R -- "everything else" --> M{"🧠 Stage 2 · INT8 NLP<br/>P(malicious) ≥ 0.5?"}
    M -- "yes" --> B
    M -- "no" --> L["✅ Log only"]
    B --> S["💬 Slack + dashboard<br/>+ optional LLM reason"]
    classDef hot fill:#ffe3e3,stroke:#e03131,color:#7a1010
    classDef ai fill:#f3f0ff,stroke:#7048e8,color:#35206e
    classDef ok fill:#ebfbee,stroke:#2f9e44,color:#174d22
    class B hot
    class M ai
    class L ok
```

Stage 1 uses no hand-tuned point scores: a command is blocked immediately only if it matches a *decisive* ATT&CK technique or spans **two or more ATT&CK tactics** (threshold chosen on training data so that no benign training command is blocked). Everything else goes to the INT8 NLP model. The LLM (optional, Ollama) only writes human-readable block reasons.

## Results

Evaluated with a time-based split (no test command template appears in training), two-annotator label checks and the pitfall checklist of Arp et al. (USENIX Security 2022). Full details, second test set and limitations: **[Model card](docs/MODEL_CARD.md)**.

Test 1: 356 commands (101 new honeypot command templates + 255 real benign commands).

| Method | Precision | Recall | F1 [95% CI] | FPR | Latency |
|---|---|---|---|---|---|
| Rules only | 1.000 | 0.209 | 0.346 [0.18, 0.49] | 0.000 | 0.03 ms |
| Small LLM only (Llama 3.2 3B) | 0.121 | 1.000 | 0.216 [0.16, 0.27] | 1.000 | 3,521 ms |
| Rules + LLM (previous setup) | 0.735 | 0.581 | 0.649 [0.52, 0.76] | 0.029 | 247 ms |
| **Rules + DistilBERT INT8** | **0.795** | **0.814** | **0.805 [0.71, 0.89]** | **0.029** | **18.3 ms** |

- Representative score across 3 seeds: **F1 0.764 ± 0.010**; ROC-AUC 0.956, PR-AUC 0.809.
- Label agreement between two annotators: Cohen's κ 0.844 (test 1), 0.929 (test 2).
- Adding real benign commands to training cut false positives on normal usage from **26.8% → 2.9–5.2%**.
- On a newer second test set (150 commands) the model was weaker than rules + LLM (F1 0.703 vs 0.889); this was mostly caused by 28 inconsistent training labels, fixed in the released `model-v3`. Over both test sets the two setups are equal (F1 0.758 vs 0.765).
- On the 1 GB EC2 instance the INT8 model (67 MB) adds ~150–170 MB of RAM and answers in ~20 ms, with no external GPU/LLM.

## Repository layout

| Path | What it is |
|---|---|
| `sensor/` | Honeypot-side log shipper (`log_sender.py`), systemd unit, helper scripts |
| `soar/` | SOAR receiver, rule engine, NLP judge, Slack notifier, MITRE map, dashboard, Nginx/systemd configs, decoy website (`www/`) |
| `ml/` | Training (`train_v2.py`), ONNX export, evaluation and labeling tools, labeling guide |
| `data/sample_commands.csv` | ~100 labeled sample commands (IPs, URLs, domains, hashes masked) |
| `docs/` | [Model card](docs/MODEL_CARD.md), deployment guide, rule-score rationale, evaluation notes (Korean) |
| `tools/dashboard_tunnel.bat` | Opens the dashboard through an SSH tunnel from Windows |

## Quick start

1. **Shared key** – generate a 32-byte key and put the same value in both servers' `~/.honeyguard.env`:
   ```bash
   python3 -c "import os,base64;print(base64.b64encode(os.urandom(32)).decode())"
   ```
2. **Config** – copy `.env.example` to `~/.honeyguard.env` on each server, fill it in, `chmod 600`.
3. **Model** – download `my_security_model_prod_int8.onnx` and `tokenizer.json` from [Releases](../../releases) into `~/nlp_model/`.
4. **Run** – install the systemd units in `soar/deploy/systemd/` and `sensor/deploy/systemd/` (see [`docs/DEPLOY_GUIDE.md`](docs/DEPLOY_GUIDE.md)).

Requirements: Python 3.10+ — see `soar/requirements.txt` and `sensor/requirements.txt`; Cowrie on the sensor.

## Data & model

- **Dataset:** the full labeled dataset is still being updated and is not published. `data/sample_commands.csv` contains a masked sample. Benign commands collected from personal shell histories are never published.
- **Model:** a DistilBERT classifier fine-tuned on labeled honeypot commands, exported to ONNX and quantized to INT8. Download it from [Releases](../../releases). `model-v3` was trained on all labeled data, so the reported test scores are not an unbiased estimate for it — see the [model card](docs/MODEL_CARD.md).

## Security notes

- No secrets live in the code — everything is read from `~/.honeyguard.env`.
- The admin dashboard binds to `127.0.0.1` and is reached only through an SSH tunnel.
- Server IPs, domains and decoy details in this repo are placeholders.

## License

[MIT](LICENSE) © 2026 TSK2
