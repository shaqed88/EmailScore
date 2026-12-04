# Evaluation results

Date: 2026-12-04T10:28:46.304Z  
Test set: 40 labeled emails (20 phishing, 20 legitimate)  
VirusTotal: off  
Flagged = verdict SUSPICIOUS or MALICIOUS

| Metric | rules | rules+nb | rules+nb+llm |
|---|---|---|---|
| Detection rate (recall) | 20.0% | 25.0% | 100.0% |
| Missed phishing (FN) | 16 | 15 | 0 |
| False alarms (FP) | 2 | 2 | 0 |
| False positive rate | 10.0% | 10.0% | 0.0% |
| Precision | 66.7% | 71.4% | 100.0% |
| Accuracy | 55.0% | 57.5% | 100.0% |
| F1 | 0.308 | 0.370 | 1.000 |
| Avg latency (ms) | 0 | 9 | 1788 |
| p95 latency (ms) | 1 | 1 | 2385 |

## Misclassified emails

- **rules**: P01, P02, P04, P05, P06, P07, P09, P10, P11, P12, P13, P14, P15, P16, P17, P18, L10, L20
- **rules+nb**: P01, P02, P04, P05, P06, P07, P10, P11, P12, P13, P14, P15, P16, P17, P18, L10, L20
- **rules+nb+llm**: none
