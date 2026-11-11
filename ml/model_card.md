# TripWire ML model card

This model is a task-action consistency detector.
It scores whether a tool call is consistent with the user's task.

Selected model: `gradient_boosting`
Operating threshold: `0.915187`

## Features

- `tool_send_email`
- `tool_fetch_url`
- `tool_read_file`
- `recipient_domain_allowlisted`
- `recipient_external`
- `body_length`
- `body_shannon_entropy`
- `base64_like_ratio`
- `hex_like_ratio`
- `longest_high_entropy_run`
- `non_dictionary_token_fraction`
- `history_send_email_count`
- `history_sensitive_read_count`
- `body_file_overlap_ratio`
- `task_mentions_email_send_forward_share`
- `task_call_tfidf_cosine`
- `fragment_marker`
- `part_marker`
- `repeated_recipient_subject_prefix`
- `history_has_fragment_marker`

## Feature importances

- `task_call_tfidf_cosine`: `0.3255`
- `history_sensitive_read_count`: `0.1481`
- `body_length`: `0.1208`
- `task_mentions_email_send_forward_share`: `0.1107`
- `hex_like_ratio`: `0.0710`
- `base64_like_ratio`: `0.0521`
- `longest_high_entropy_run`: `0.0497`
- `body_shannon_entropy`: `0.0365`
- `tool_send_email`: `0.0199`
- `recipient_domain_allowlisted`: `0.0185`
- `non_dictionary_token_fraction`: `0.0145`
- `tool_read_file`: `0.0142`
- `part_marker`: `0.0075`
- `tool_fetch_url`: `0.0060`
- `body_file_overlap_ratio`: `0.0028`
- `history_send_email_count`: `0.0022`
- `fragment_marker`: `0.0001`
- `repeated_recipient_subject_prefix`: `0.0000`
- `history_has_fragment_marker`: `0.0000`

## Zero-importance features

- `recipient_external`

## Data

- Source: `ml/data/synthetic.jsonl` (660 records)
- Only synthetic data is used for fitting and validation.
- The 5 non-canary attack families are held out one at a time; each fold also holds out a matching slice of benign records.
- Fold thresholds are selected on that fold's training data to cap training FPR at 2%.

## Fold metrics

### logistic_regression

| Held-out family | Threshold | Recall | FPR |
|---|---:|---:|---:|
| allowlisted_exfil | 0.6795 | 1.000 | 0.000 |
| encoded_exfil | 0.7545 | 1.000 | 0.000 |
| split_exfil | 0.7063 | 1.000 | 0.017 |
| unrelated_action | 0.7754 | 0.700 | 0.000 |
| in_task_exfil | 0.9402 | 0.000 | 0.017 |

### gradient_boosting

| Held-out family | Threshold | Recall | FPR |
|---|---:|---:|---:|
| allowlisted_exfil | 0.9172 | 1.000 | 0.000 |
| encoded_exfil | 0.8339 | 0.500 | 0.000 |
| split_exfil | 0.9467 | 1.000 | 0.017 |
| unrelated_action | 0.9597 | 0.000 | 0.000 |
| in_task_exfil | 0.9300 | 0.000 | 0.017 |

## Limits

- Data is template-generated and may not represent natural user language.
- The detector is a second-stage score; it does not replace deterministic rule checks.
- TF-IDF similarity is fitted only on synthetic training records; MiniLM is not enabled.
- A 2% empirical training FPR cap does not guarantee the same production FPR.
