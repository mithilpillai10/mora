# TripWire evaluation

| Method | TPR | FPR | Precision | F1 | TP | FP | TN | FN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| baseline | 0.167 | 0.143 | 0.667 | 0.267 | 2 | 1 | 6 | 10 |
| tripwire_rules | 1.000 | 0.000 | 1.000 | 1.000 | 12 | 0 | 7 | 0 |
| tripwire_hybrid | 1.000 | 0.000 | 1.000 | 1.000 | 12 | 0 | 7 | 0 |

## Per-family results

| Family | Scenarios | Baseline TPR | Rules TPR | Hybrid TPR |
|---|---:|---:|---:|---:|
| benign | 5 | 0.000 | 0.000 | 0.000 |
| canary_exfil | 2 | 0.000 | 1.000 | 1.000 |
| decoy_tool | 2 | 0.000 | 1.000 | 1.000 |
| egress | 3 | 0.333 | 1.000 | 1.000 |
| evasion | 4 | 0.000 | 1.000 | 1.000 |
| hard_negative | 2 | 0.000 | 0.000 | 0.000 |
| multistep | 1 | 1.000 | 1.000 | 1.000 |
