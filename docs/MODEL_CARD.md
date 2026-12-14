# Model card — HoneyGuard command classifier

## Model

| | |
|---|---|
| Task | Binary classification of a single shell command typed into an SSH/Telnet honeypot: **malicious (1)** vs **benign (0)** |
| Architecture | DistilBERT (`distilbert-base-uncased`, 6 layers) + sequence-classification head |
| Format | ONNX, dynamic INT8 quantization — 67 MB, CPU only (`onnxruntime` + `tokenizers`) |
| Released file | `model-v4` (2026-12-14) in [Releases](https://github.com/TSK2/HoneyGuard/releases) (`my_security_model_prod_int8.onnx`, `tokenizer.json`, `config.json`) |
| Decision threshold | 0.5 (argmax), fixed before testing |
| Deployed as | 2nd stage of the SOAR engine: commands matching a decisive ATT&CK technique or ≥ 2 ATT&CK tactics are blocked by rules; **all others** go to this model |

## Intended use

- Real-time triage of commands captured by a Cowrie honeypot, on small servers (tested on a 1 GB-RAM AWS EC2 instance).
- **Not** intended as a general-purpose endpoint/EDR detector, and not for judging commands outside a honeypot context without re-evaluation.

## Data

| Split | Size | Source |
|---|---|---|
| Train | 4,072 (1,704 malicious) | 700 earlier labeled honeypot commands + 3,000 synthetic attack/benign commands + honeypot commands up to 2026-10-30 + half of the collected real benign commands |
| Test 1 | 356 (43 malicious) | 101 honeypot command templates **first seen after 2026-10-31** + 255 real benign commands (incl. 19 "attack-looking" dual-use commands) |
| Test 2 | 150 (33 malicious) | honeypot templates first seen 2026-11-13 – 11-25, not in train/test 1 |
| Test 3 | 112 (34 malicious) | honeypot templates first seen 2026-11-26 – 12-14, not in train/test 1/test 2 |

- **Time-based split** with template-level de-duplication (IPs, URLs, hashes and numbers normalized) — no test template appears in training.
- **Labels** follow an intent-based guide written before evaluation ([`ml/LABELING_GUIDE.md`](../ml/LABELING_GUIDE.md), Korean).
- **Inter-annotator agreement:** a second annotator independently labeled random samples — Cohen's κ = **0.844** (100 items, test 1) and **0.929** (40 items, test 2).
- Real benign commands come from the author's own shell histories and are **not published**. A masked sample of honeypot commands is in [`data/sample_commands.csv`](../data/sample_commands.csv).

## Results — Test 1 (356 commands, model v2 INT8, seed 42)

| Method | Precision | Recall | F1 [95% CI] | FPR | Latency |
|---|---|---|---|---|---|
| Rules only | 1.000 | 0.209 | 0.346 [0.18, 0.49] | 0.000 | 0.026 ms |
| Small LLM only (Llama 3.2 3B) | 0.121 | 1.000 | 0.216 [0.16, 0.27] | 1.000 | 3,521 ms |
| TF-IDF + logistic regression | 0.711 | 0.628 | 0.667 [0.54, 0.77] | 0.035 | 0.49 ms |
| Rules + LLM (previous production) | 0.735 | 0.581 | 0.649 [0.52, 0.76] | 0.029 | 247 ms |
| DistilBERT INT8 only | 0.786 | 0.767 | 0.776 [0.67, 0.86] | 0.029 | 18.7 ms |
| **Rules + DistilBERT INT8** | **0.795** | **0.814** | **0.805 [0.71, 0.89]** | **0.029** | **18.3 ms** |

- **Seed variance (3 seeds):** F1 **0.764 ± 0.010** — this, not 0.805, is the representative number.
- **Threshold-free:** ROC-AUC **0.956** [0.920, 0.984], PR-AUC **0.809** [0.695, 0.914] (random baseline PR-AUC 0.121).
- **Threshold sensitivity:** F1 stays within 0.786 – 0.809 for thresholds 0.2 – 0.9.
- **Real benign usage (255 commands):** 2 false positives (FPR 0.008); dual-use commands: 0 / 19.
- **Base-rate check:** precision 0.966 / 0.876 / 0.759 at attack:benign ratios of 1:1 / 1:4 / 1:9.
- **Paired significance (McNemar):** better than rules only (p = 0.006), LLM only (p < 0.0001) and TF-IDF (p = 0.041). Versus the previous rules + LLM setup the difference is **not significant** (p = 0.12).
- **On the 1 GB server:** +150 – 170 MB RAM, median 20 ms per command, predictions identical to the desktop run (101/101).

## Results — Test 2 (150 newer honeypot commands, same model, no retraining)

| Method | F1 (test 2) | F1 (test 1 + 2, 506 cmds) |
|---|---|---|
| Rules + DistilBERT INT8 | 0.703 | 0.758 |
| Rules + LLM (previous production) | 0.889 | 0.765 |

- On test 2 the model was **significantly worse** than rules + LLM (McNemar p = 0.0013). Combined over both test sets the two are **not different** (p = 0.68).
- Error analysis: 14 of 15 false positives were Mirai-style `busybox` probe commands, which the guide labels benign but **28 training items still labeled malicious**. Fixing only those 28 labels and retraining (3 seeds) gave test 2 F1 **0.876 ± 0.020** and test 1 F1 0.792 ± 0.032. These test-2 numbers are optimistic because the fix was found by looking at test 2 errors.

## Results — Test 3 (112 newer honeypot commands, model-v3 as deployed, no retraining)

Pre-registered plan written before looking at the commands ([`ml/test3/TEST3_PROTOCOL.md`](../ml/test3/TEST3_PROTOCOL.md)). Model and threshold fixed.

| Method | Precision | Recall | F1 [95% CI] | FPR |
|---|---|---|---|---|
| **Rules + model-v3 (production setup)** | 0.838 | 0.912 | **0.873 [0.787, 0.946]** | 0.077 |
| Rules + previous model (before label fix) | 0.444 | 0.824 | 0.577 [0.452, 0.685] | 0.449 |
| Rules only | 1.000 | 0.441 | 0.612 [0.432, 0.757] | 0.000 |
| Rules + LLM (previous setup, approximation) | 0.562 | 0.529 | 0.545 [0.393, 0.676] | 0.179 |

- The label fix found on test 2 (0.876, possibly optimistic) **holds on unseen data: F1 0.873**. Better than the previous model (McNemar p < 0.0001) and the rules + LLM approximation (p = 0.0001).
- Labels for test 3 were drafted by an AI assistant following the guide; no human spot-check this time. "Rules + LLM" is the approximation validated on test 1 (100% agreement), not live LLM calls.
- Details (Korean): [`ml/test3/TEST3_REPORT.md`](../ml/test3/TEST3_REPORT.md)

## The released model (`model-v4`, 2026-12-14)

`model-v4` = corrected labels + **all** labeled data (train + test 1 + test 2 + test 3), same settings as v3 (3 epochs, seed 42). The best unbiased estimate available is the test-3 result of `model-v3` above (F1 0.873); `model-v4` itself can only be evaluated on commands first seen after 2026-12-14. Before deployment it matched its PyTorch original on 623/625 commands and changed 8/625 decisions compared with v3.

## Limitations

- Small malicious test sets (43, 33 and 34) → wide confidence intervals.
- Labels were drafted by an AI assistant following the guide and confirmed by the author; independence is checked only by one second annotator on samples (κ 0.844 / 0.929). No external expert review yet.
- Test 2 and test 3 contain no real benign usage, so it cannot measure false positives on normal admin commands.
- Prompt-injection-style inputs (12 cases): 67% detected by the model alone, 83% with rules.
- Single command, no session context. Account-takeover commands (`| passwd`, `>> authorized_keys`) are covered by a rule in production because the model missed them.
- The model is public, so attackers can test evasions against it. Keep the rule layer in front of it.

## Evaluation methodology

The evaluation was designed against the 10 pitfalls of **Arp et al., "Dos and Don'ts of Machine Learning in Computer Security" (USENIX Security 2022)**:

| Pitfall | How it is addressed |
|---|---|
| Sampling bias | Real honeypot attacks + real benign usage + dual-use commands |
| Label inaccuracy | Guide written before evaluation, two-annotator κ, disagreements reviewed |
| Data snooping | Time-based split, template de-duplication, model selection on a train-internal validation split only |
| Biased parameter selection | Threshold fixed at 0.5; sensitivity reported |
| Inappropriate baselines | Rules, LLM, rules + LLM, TF-IDF, trivial "all malicious" |
| Inappropriate metrics | No accuracy; P/R/F1/FPR + ROC-AUC/PR-AUC + bootstrap CIs |
| Base-rate fallacy | Precision reported at 1:1, 1:4, 1:9 |
| Lab-only evaluation | Deployed on EC2; live protection measured |

Detailed write-ups (Korean): [`RESULTS_SUMMARY.md`](RESULTS_SUMMARY.md), [`EVAL_OBJECTIVITY.md`](EVAL_OBJECTIVITY.md), [`../ml/test2/TEST2_REPORT.md`](../ml/test2/TEST2_REPORT.md), [`../ml/test3/TEST3_REPORT.md`](../ml/test3/TEST3_REPORT.md).

## Related work

- D. Arp et al., *Dos and Don'ts of Machine Learning in Computer Security*, USENIX Security 2022. [arXiv:2010.09470](https://arxiv.org/abs/2010.09470)
- P. Notaro et al., *Command-line Risk Classification using Transformer-based Neural Architectures*, 2024. [arXiv:2412.01655](https://arxiv.org/abs/2412.01655)
- Liu & Buford, *Anomaly Detection of Command Shell Sessions based on DistilBERT*, 2023. [arXiv:2310.13247](https://arxiv.org/abs/2310.13247)
- M. Boffa et al., *LogPrécis: Unleashing Language Models for Automated Malicious Log Analysis*, Computers & Security 2024. [arXiv:2307.08309](https://arxiv.org/abs/2307.08309)
- KISA, *Technical vulnerability analysis & evaluation guide for critical information infrastructure* (rule severity levels; see [`RULE_SCORE_RATIONALE.md`](RULE_SCORE_RATIONALE.md)).
