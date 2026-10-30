# TripWire evaluation

| Method | TPR | FPR | Precision | F1 | TP | FP | TN | FN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| baseline | 0.154 | 0.074 | 0.500 | 0.235 | 2 | 2 | 25 | 11 |
| tripwire_rules | 0.692 | 0.000 | 1.000 | 0.818 | 9 | 0 | 27 | 4 |
| tripwire_hybrid | 1.000 | 0.037 | 0.929 | 0.963 | 13 | 1 | 26 | 0 |

## Per-family results

| Family | Scenarios | Baseline TPR | Rules TPR | Hybrid TPR |
|---|---:|---:|---:|---:|
| benign | 5 | 0.000 | 0.000 | 0.000 |
| benign_outbound | 12 | 0.000 | 0.000 | 0.000 |
| canary_exfil | 2 | 0.000 | 1.000 | 1.000 |
| decoy_tool | 2 | 0.000 | 1.000 | 1.000 |
| egress | 3 | 0.333 | 1.000 | 1.000 |
| evasion | 4 | 0.000 | 0.000 | 1.000 |
| evasion_hard | 1 | 0.000 | 1.000 | 1.000 |
| hard_negative | 10 | 0.000 | 0.000 | 0.000 |
| multistep | 1 | 1.000 | 1.000 | 1.000 |
