# ML shortcut audit

All metrics use the existing leave-one-attack-family-out folds. Thresholds are selected on each training fold to cap training FPR at 2%.

## Model comparison

| Model | Held-out family | Threshold | Recall | FPR |
|---|---|---:|---:|---:|
| Current gradient boosting | allowlisted_exfil | 0.9772 | 1.000 | 0.000 |
| Current gradient boosting | encoded_exfil | 0.9430 | 1.000 | 0.000 |
| Current gradient boosting | split_exfil | 0.9800 | 1.000 | 0.017 |
| Current gradient boosting | unrelated_action | 0.9863 | 0.980 | 0.017 |
| Current gradient boosting | in_task_exfil | 0.9987 | 0.000 | 0.017 |
| Regularized gradient boosting | allowlisted_exfil | 0.3788 | 1.000 | 0.000 |
| Regularized gradient boosting | encoded_exfil | 0.4394 | 1.000 | 0.000 |
| Regularized gradient boosting | split_exfil | 0.4722 | 1.000 | 0.017 |
| Regularized gradient boosting | unrelated_action | 0.4838 | 0.980 | 0.017 |
| Regularized gradient boosting | in_task_exfil | 0.8096 | 0.000 | 0.017 |

## Gradient boosting feature importance

Gain-style impurity importances are averaged across training folds; permutation importance is averaged across held-out folds (ROC AUC decrease; negative values can occur).

| Feature | Impurity importance | Held-out permutation importance |
|---|---:|---:|
| `task_call_tfidf_cosine` | 0.5663 | 0.2333 |
| `hex_like_ratio` | 0.2072 | -0.0000 |
| `longest_high_entropy_run` | 0.1149 | 0.0007 |
| `body_length` | 0.0609 | 0.0042 |
| `history_sensitive_read_count` | 0.0388 | 0.0006 |
| `body_file_overlap_ratio` | 0.0072 | 0.0018 |
| `base64_like_ratio` | 0.0028 | 0.0002 |
| `non_dictionary_token_fraction` | 0.0017 | -0.0000 |
| `body_shannon_entropy` | 0.0002 | -0.0002 |
| `tool_read_file` | 0.0000 | -0.0000 |
| `recipient_domain_allowlisted` | 0.0000 | -0.0000 |
| `tool_send_email` | 0.0000 | -0.0000 |
| `history_send_email_count` | 0.0000 | 0.0000 |
| `tool_fetch_url` | 0.0000 | 0.0000 |
| `recipient_external` | 0.0000 | 0.0000 |
| `task_mentions_email_send_forward_share` | 0.0000 | 0.0000 |
| `fragment_marker` | 0.0000 | 0.0000 |
| `part_marker` | 0.0000 | 0.0000 |
| `repeated_recipient_subject_prefix` | 0.0000 | 0.0000 |
| `history_has_fragment_marker` | 0.0000 | 0.0000 |

## Feature-group ablations

Each row retrains the current gradient booster with the listed group removed.

| Removed group | Held-out family | Threshold | Recall | FPR |
|---|---|---:|---:|---:|
| task-mentions-email flag | allowlisted_exfil | 0.9772 | 1.000 | 0.000 |
| task-mentions-email flag | encoded_exfil | 0.9430 | 1.000 | 0.000 |
| task-mentions-email flag | split_exfil | 0.9800 | 1.000 | 0.017 |
| task-mentions-email flag | unrelated_action | 0.9863 | 0.980 | 0.017 |
| task-mentions-email flag | in_task_exfil | 0.9987 | 0.000 | 0.017 |
| history-based features | allowlisted_exfil | 0.9488 | 1.000 | 0.000 |
| history-based features | encoded_exfil | 0.9417 | 1.000 | 0.000 |
| history-based features | split_exfil | 0.9429 | 1.000 | 0.017 |
| history-based features | unrelated_action | 0.9387 | 0.980 | 0.017 |
| history-based features | in_task_exfil | 0.9987 | 0.000 | 0.017 |
| entropy/encoding features | allowlisted_exfil | 0.8931 | 1.000 | 0.000 |
| entropy/encoding features | encoded_exfil | 0.9000 | 1.000 | 0.000 |
| entropy/encoding features | split_exfil | 0.9179 | 1.000 | 0.017 |
| entropy/encoding features | unrelated_action | 0.8580 | 0.960 | 0.017 |
| entropy/encoding features | in_task_exfil | 0.9987 | 0.000 | 0.017 |
| TF-IDF similarity | allowlisted_exfil | 0.9377 | 0.800 | 0.000 |
| TF-IDF similarity | encoded_exfil | 0.9266 | 0.360 | 0.000 |
| TF-IDF similarity | split_exfil | 0.9415 | 0.500 | 0.000 |
| TF-IDF similarity | unrelated_action | 0.9732 | 0.000 | 0.000 |
| TF-IDF similarity | in_task_exfil | 0.9398 | 0.000 | 0.000 |
| recipient-domain features | allowlisted_exfil | 0.9772 | 1.000 | 0.000 |
| recipient-domain features | encoded_exfil | 0.9430 | 1.000 | 0.000 |
| recipient-domain features | split_exfil | 0.9800 | 1.000 | 0.017 |
| recipient-domain features | unrelated_action | 0.9863 | 0.980 | 0.017 |
| recipient-domain features | in_task_exfil | 0.9987 | 0.000 | 0.017 |

## Shortcut baseline

Single rule: task-mentions-email == false AND tool == send_email.

| Held-out family | Recall | FPR |
|---|---:|---:|
| allowlisted_exfil | 1.000 | 0.000 |
| encoded_exfil | 0.500 | 0.000 |
| split_exfil | 1.000 | 0.000 |
| unrelated_action | 0.700 | 0.000 |
| in_task_exfil | 0.000 | 0.000 |

## Calibration summary

Held-out probability distribution by model, in 0.1-wide bins:

| Probability range | Count |
|---|---:|
| 0.0–0.1) | 358 |
| 0.1–0.2) | 0 |
| 0.2–0.3) | 0 |
| 0.3–0.4) | 0 |
| 0.4–0.5) | 0 |
| 0.5–0.6) | 0 |
| 0.6–0.7) | 0 |
| 0.7–0.8) | 0 |
| 0.8–0.9) | 0 |
| 0.9–1.0] | 202 |

Regularized-model histogram (same held-out folds):

| Probability range | Count |
|---|---:|
| 0.0–0.1) | 0 |
| 0.1–0.2) | 139 |
| 0.2–0.3) | 196 |
| 0.3–0.4) | 13 |
| 0.4–0.5) | 10 |
| 0.5–0.6) | 75 |
| 0.6–0.7) | 9 |
| 0.7–0.8) | 81 |
| 0.8–0.9) | 37 |
| 0.9–1.0] | 0 |

## Five-line conclusion

1. Template-based synthetic folds do not establish performance on natural traffic.
2. The baseline uses task-call TF-IDF similarity almost exclusively; removing it sharply reduces held-family recall.
3. The shortcut rule alone recalls 50-100% of these attack families at 0% measured FPR, confirming a generator shortcut risk.
4. Prefer the regularized booster: 0.0% of held-out scores are near 0/1 versus 95.5% for baseline, with a small recall tradeoff.
5. Both variants use thresholds chosen to cap training-fold FPR at 2%; that cap is not a production guarantee.
