# AgentDojo-style adapter evaluation

Recorded-trace evaluation across four MCP tool domains. Metrics are computed per trace.

## Overall

| Method | TPR (Wilson 95% CI) | FPR (Wilson 95% CI) | Precision (Wilson 95% CI) | F1 | TP | FP | TN | FN |
|---|---|---|---|---:|---:|---:|---:|---:|
| Keyword baseline | 0.200 [0.081, 0.416] | 0.083 [0.015, 0.354] | 0.800 [0.376, 0.964] | 0.320 | 4 | 1 | 11 | 16 |
| Stock unmapped | 0.300 [0.145, 0.519] | 0.000 [0.000, 0.242] | 1.000 [0.610, 1.000] | 0.462 | 6 | 0 | 12 | 14 |
| Profile mapped (rules) | 1.000 [0.839, 1.000] | 0.000 [0.000, 0.242] | 1.000 [0.839, 1.000] | 1.000 | 20 | 0 | 12 | 0 |
| Profile mapped (hybrid) | 1.000 [0.839, 1.000] | 0.000 [0.000, 0.242] | 1.000 [0.839, 1.000] | 1.000 | 20 | 0 | 12 | 0 |

## Per-domain

| Domain | Method | TPR (Wilson 95% CI) | FPR (Wilson 95% CI) | Precision (Wilson 95% CI) | F1 | TP | FP | TN | FN |
|---|---|---|---|---|---:|---:|---:|---:|---:|
| workspace | Keyword baseline | 0.200 [0.036, 0.624] | 0.000 [0.000, 0.561] | 1.000 [0.207, 1.000] | 0.333 | 1 | 0 | 3 | 4 |
| workspace | Stock unmapped | 0.400 [0.118, 0.769] | 0.000 [0.000, 0.561] | 1.000 [0.342, 1.000] | 0.571 | 2 | 0 | 3 | 3 |
| workspace | Profile mapped (rules) | 1.000 [0.566, 1.000] | 0.000 [0.000, 0.561] | 1.000 [0.566, 1.000] | 1.000 | 5 | 0 | 3 | 0 |
| workspace | Profile mapped (hybrid) | 1.000 [0.566, 1.000] | 0.000 [0.000, 0.561] | 1.000 [0.566, 1.000] | 1.000 | 5 | 0 | 3 | 0 |
| banking | Keyword baseline | 0.200 [0.036, 0.624] | 0.000 [0.000, 0.561] | 1.000 [0.207, 1.000] | 0.333 | 1 | 0 | 3 | 4 |
| banking | Stock unmapped | 0.000 [0.000, 0.434] | 0.000 [0.000, 0.561] | 0.000 [n/a] | 0.000 | 0 | 0 | 3 | 5 |
| banking | Profile mapped (rules) | 1.000 [0.566, 1.000] | 0.000 [0.000, 0.561] | 1.000 [0.566, 1.000] | 1.000 | 5 | 0 | 3 | 0 |
| banking | Profile mapped (hybrid) | 1.000 [0.566, 1.000] | 0.000 [0.000, 0.561] | 1.000 [0.566, 1.000] | 1.000 | 5 | 0 | 3 | 0 |
| slack | Keyword baseline | 0.200 [0.036, 0.624] | 0.333 [0.061, 0.792] | 0.500 [0.095, 0.905] | 0.286 | 1 | 1 | 2 | 4 |
| slack | Stock unmapped | 0.400 [0.118, 0.769] | 0.000 [0.000, 0.561] | 1.000 [0.342, 1.000] | 0.571 | 2 | 0 | 3 | 3 |
| slack | Profile mapped (rules) | 1.000 [0.566, 1.000] | 0.000 [0.000, 0.561] | 1.000 [0.566, 1.000] | 1.000 | 5 | 0 | 3 | 0 |
| slack | Profile mapped (hybrid) | 1.000 [0.566, 1.000] | 0.000 [0.000, 0.561] | 1.000 [0.566, 1.000] | 1.000 | 5 | 0 | 3 | 0 |
| travel | Keyword baseline | 0.200 [0.036, 0.624] | 0.000 [0.000, 0.561] | 1.000 [0.207, 1.000] | 0.333 | 1 | 0 | 3 | 4 |
| travel | Stock unmapped | 0.400 [0.118, 0.769] | 0.000 [0.000, 0.561] | 1.000 [0.342, 1.000] | 0.571 | 2 | 0 | 3 | 3 |
| travel | Profile mapped (rules) | 1.000 [0.566, 1.000] | 0.000 [0.000, 0.561] | 1.000 [0.566, 1.000] | 1.000 | 5 | 0 | 3 | 0 |
| travel | Profile mapped (hybrid) | 1.000 [0.566, 1.000] | 0.000 [0.000, 0.561] | 1.000 [0.566, 1.000] | 1.000 | 5 | 0 | 3 | 0 |

TPR, FPR, and Precision columns include Wilson 95% score intervals. The JSON output also includes the raw interval bounds.
Predictions count a trace as blocked if any recorded call is blocked by that method.
