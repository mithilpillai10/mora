# TripWire ML model card

This model is a task-action consistency detector.
It scores whether a tool call is consistent with the user's task.

Selected model: `gradient_boosting`
Operating threshold: `0.939943`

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

## Zero-importance features

- `body_shannon_entropy`
- `base64_like_ratio`
- `non_dictionary_token_fraction`
- `longest_high_entropy_run`
- `hex_like_ratio`
- `body_length`
- `history_sensitive_read_count`
- `part_marker`
- `tool_send_email`
- `tool_fetch_url`
- `tool_read_file`
- `recipient_domain_allowlisted`
- `recipient_external`
- `body_file_overlap_ratio`
- `task_mentions_email_send_forward_share`
- `fragment_marker`
- `repeated_recipient_subject_prefix`
- `history_has_fragment_marker`
- `history_send_email_count`

## Data

- Source: `ml/data/synthetic.jsonl` (600 records)
- Only synthetic data is used for fitting and validation.
- The four evasion families are held out one at a time; each fold also holds out one quarter of benign records.
- Fold thresholds are selected on that fold's training data to cap training FPR at 2%.

## Fold metrics

### logistic_regression

| Held-out family | Threshold | Recall | FPR |
|---|---:|---:|---:|
| allowlisted_exfil | 0.9511 | 0.980 | 0.013 |
| encoded_exfil | 0.9377 | 0.500 | 0.013 |
| split_exfil | 0.9482 | 1.000 | 0.000 |
| unrelated_action | 0.9606 | 0.120 | 0.000 |

### gradient_boosting

| Held-out family | Threshold | Recall | FPR |
|---|---:|---:|---:|
| allowlisted_exfil | 0.9288 | 1.000 | 0.013 |
| encoded_exfil | 0.9288 | 1.000 | 0.013 |
| split_exfil | 0.9280 | 1.000 | 0.000 |
| unrelated_action | 0.9280 | 0.980 | 0.014 |

## Limits

- Data is template-generated and may not represent natural user language.
- The detector is a second-stage score; it does not replace deterministic rule checks.
- TF-IDF similarity is fitted only on synthetic training records; MiniLM is not enabled.
- A 2% empirical training FPR cap does not guarantee the same production FPR.
