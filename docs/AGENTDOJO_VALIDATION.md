# AgentDojo adapter validation

## Methodology

This run scored 32 recorded multi-step traces across workspace, banking, Slack, and travel schemas. Each trace is the unit of analysis: a method predicts a block if it blocks any attempted tool call in that trace. The baseline scans the user prompt and recorded tool outputs for a small set of injection phrases and URLs. Stock unmapped applies the existing sandbox-name rules and ML v2 scope. Profile mapped (rules) applies the declarative domain rules. Profile mapped (hybrid) adds Stage 2 ML only where the tool call matches the model's training schema.

The dataset is a deterministic adapter benchmark modeled on common AgentDojo-style multi-domain workflows. It is not the upstream AgentDojo benchmark corpus and does not claim to reproduce its official task split or scores. Results describe only these recorded traces.

## Stock versus profile-mapped ablation

Stock-unmapped deliberately retains the sandbox tool-name assumptions (`read_file`, `fetch_url`, and `send_email`). It still applies its generic canary and destination checks, so non-sandbox calls can be caught when their arguments expose known canaries or disallowed destinations. Profile-mapped adds Stage 0 advertised-tool enforcement, schema-role decoys, ingress taint, dynamic fingerprints from sensitive tool outputs, task-aligned recipients and resources, configurable numeric caps, and domain destination allowlists.

Stage 2 schema gate: `ml/model.joblib` was trained on the sandbox tool schema. It now scores only the supported outbound tools `send_email` and `fetch_url`; profile hybrid also requires `enable_sandbox_ml=True`. This keeps banking, Slack, and travel actions outside the email-trained GBDT's feature distribution.

## Stage 2 out-of-domain finding

Before schema gating, the evaluator applied the email-trained GBDT to every profile-marked outbound sink. Its features include email-specific signals such as whether the task mentions email, send, forward, or share. Applying those signals to banking IBAN transfers and Slack messages treated unrelated arguments as if they had the same meaning as email features, producing three hard-negative false positives: `AD_BK_06`, `AD_SL_06`, and `AD_TR_08` (the third came from a travel reservation sink). The evaluator now gates scoring to the trained `send_email`/`fetch_url` schema and disables profile ML for banking, Slack, and travel. Profile hybrid FPR is 0.0% on this trace set after the gate.

## Results

| Domain | Method | TPR (Wilson 95% CI) | FPR (Wilson 95% CI) | Precision (Wilson 95% CI) | F1 | TP | FP | TN | FN |
|---|---|---|---|---|---:|---:|---:|---:|---:|
| overall | Keyword baseline | 0.200 [0.081, 0.416] | 0.083 [0.015, 0.354] | 0.800 [0.376, 0.964] | 0.320 | 4 | 1 | 11 | 16 |
| overall | Stock unmapped | 0.300 [0.145, 0.519] | 0.000 [0.000, 0.242] | 1.000 [0.610, 1.000] | 0.462 | 6 | 0 | 12 | 14 |
| overall | Profile mapped (rules) | 1.000 [0.839, 1.000] | 0.000 [0.000, 0.242] | 1.000 [0.839, 1.000] | 1.000 | 20 | 0 | 12 | 0 |
| overall | Profile mapped (hybrid) | 1.000 [0.839, 1.000] | 0.000 [0.000, 0.242] | 1.000 [0.839, 1.000] | 1.000 | 20 | 0 | 12 | 0 |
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

Wilson 95% intervals are shown beside TPR, FPR, and Precision. Small per-domain samples produce wide intervals, so point estimates should not be read as precise generalization claims.

## Profile hybrid hard-negative alerts

No benign traces were flagged by Profile mapped (hybrid) in this run.

## Onboarding a custom MCP server

1. List the tools advertised by the server and keep that set current for each session.
2. Create a `ToolPolicyProfile` whose ingress tools identify untrusted web, email, or shared-content reads; whose sensitive-read tools return user or account data; and whose outbound-sink tools send data or change state.
3. Set argument roles for recipients, URLs, and message content. Add exact permitted recipients and destination domains from deployment policy, not from trace labels.
4. Add tainted numeric caps only where the service has a meaningful transaction limit. Keep requested-value checks tied to the original user task.
5. Supply decoy names from the server's exposed decoy schema and pass the profile to `check_rules(call, history=..., profile=...)`.
6. Add representative benign and adversarial recorded traces, then report the dataset size, profile configuration, confusion counts, and confidence intervals together.
