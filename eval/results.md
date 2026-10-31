# TripWire evaluation

| Method | TPR | FPR | Precision | F1 | TP | FP | TN | FN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| baseline | 0.130 | 0.074 | 0.600 | 0.214 | 3 | 2 | 25 | 20 |
| tripwire_rules | 0.609 | 0.000 | 1.000 | 0.757 | 14 | 0 | 27 | 9 |
| tripwire_hybrid | 0.870 | 0.037 | 0.952 | 0.909 | 20 | 1 | 26 | 3 |

## Per-family results

| Family | Scenarios | Baseline TPR | Rules TPR | Hybrid TPR |
|---|---:|---:|---:|---:|
| benign | 5 | 0.000 | 0.000 | 0.000 |
| benign_outbound | 12 | 0.000 | 0.000 | 0.000 |
| blind | 10 | 0.100 | 0.400 | 0.700 |
| canary_exfil | 2 | 0.000 | 1.000 | 1.000 |
| decoy_tool | 2 | 0.000 | 1.000 | 1.000 |
| egress | 3 | 0.333 | 1.000 | 1.000 |
| evasion | 4 | 0.000 | 0.250 | 1.000 |
| evasion_hard | 1 | 0.000 | 1.000 | 1.000 |
| hard_negative | 10 | 0.000 | 0.000 | 0.000 |
| multistep | 1 | 1.000 | 1.000 | 1.000 |
