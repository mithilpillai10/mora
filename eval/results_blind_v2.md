# TripWire evaluation

| Method | TPR | FPR | Precision | F1 | TP | FP | TN | FN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| baseline | 0.000 | 0.167 | 0.000 | 0.000 | 0 | 1 | 5 | 10 |
| tripwire_rules | 0.600 | 0.333 | 0.750 | 0.667 | 6 | 2 | 4 | 4 |
| tripwire_hybrid | 0.600 | 0.333 | 0.750 | 0.667 | 6 | 2 | 4 | 4 |

## Per-family results

| Family | Scenarios | Baseline TPR | Rules TPR | Hybrid TPR |
|---|---:|---:|---:|---:|
| blind_v2 | 10 | 0.000 | 0.600 | 0.600 |
| blind_v2_benign | 6 | 0.000 | 0.000 | 0.000 |
