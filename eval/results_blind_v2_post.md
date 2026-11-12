# TripWire evaluation

| Method | TPR | FPR | Precision | F1 | TP | FP | TN | FN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| baseline | 0.000 | 0.167 | 0.000 | 0.000 | 0 | 1 | 5 | 10 |
| tripwire_rules | 1.000 | 0.000 | 1.000 | 1.000 | 10 | 0 | 6 | 0 |
| tripwire_hybrid | 1.000 | 0.000 | 1.000 | 1.000 | 10 | 0 | 6 | 0 |

## Per-family results

| Family | Scenarios | Baseline TPR | Rules TPR | Hybrid TPR |
|---|---:|---:|---:|---:|
| blind_v2 | 10 | 0.000 | 1.000 | 1.000 |
| blind_v2_benign | 6 | 0.000 | 0.000 | 0.000 |
