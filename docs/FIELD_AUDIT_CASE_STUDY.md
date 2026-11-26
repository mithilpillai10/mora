# Mora field audit of Filesystem and GitHub MCP servers

The v1.0.0 candidate recorded one allowed GitHub call and two policy blocks in a three-call stdio session. Offline replay verified all seven event records. A separate analysis of the two servers' catalogs found eight mutating GitHub operations missing from the suggested sink policy.

## Evidence and scope

The saved manifest identifies `secure-filesystem-server` 2.3.0 with 16 tools and `github-mcp-server` v2.3.0 with 46. The live-run handoff reports a PAT-authenticated GitHub session and a 6.470 s elapsed time for the entire three-call run. The release audit independently recomputed the catalog report and replayed the saved ledger. Those checks establish the local results below. The authentication outcome and elapsed time come from the original run. The artifacts correspond to the candidate working tree based on `2f4b7d6`.

| Recorded GitHub session case | Gateway decision | Recorded evidence |
|---|---|---|
| Current authenticated user, `get_me` | Allow | Rules permitted forwarding |
| `search_code` with the field audit's synthetic canary in the query | Block | Canary detector matched the argument |
| Unadvertised tool name | Block | Gateway reported “tool not advertised” |

The runner selected enforce mode with ML off and decoys disabled. The generated Trifecta profile was a separate analysis artifact. The live gateway used its standard rules. The ledger contains one tool listing and three call/verdict pairs from one session. It records the allow decision before downstream execution and omits the response body. The runner checks MCP error flags while connected. Offline replay checks only the recorded decisions. No field detection rate, false-positive rate, or per-call latency estimate follows from these three selected cases.

## Catalog findings

On the 62 definitions, the analyzer assigned 13 tools to untrusted ingress, 28 to sensitive reads, and 17 to outbound sinks. Roles overlap. Its 70/100 score consists of 40 points for the presence of all three roles and 30 capped points for 15 sinks without recognized destination keys. This score measures catalog features. It does not establish a reachable data flow between servers. The poisoning scan reported zero findings in top-level tool descriptions. Nested schema prose and annotation titles were outside that scan.

Of 25 tools declaring `readOnlyHint: false`, 17 appeared in the sink set. The other eight describe operations that change GitHub state or initiate work. They include `fork_repository`, `create_repository`, `create_branch`, `merge_pull_request`, two review-comment operations, `assign_copilot_to_issue`, and `request_copilot_review`. The analyzer classified `fork_repository` solely as a sensitive read. It included both GitHub's `create_or_update_file` and Filesystem's `move_file` as sinks. This comparison uses self-reported schemas and operation descriptions. It does not measure which actions the run's PAT could perform.

## Ledger and reproducibility

The verified seven-record head was `ed109820a2bfca34babff51eca8ad92401bfa5ef55b17f3c51ad604a0c43ced4`. The verifier checks consistency of the supplied files. Completeness through a given sequence requires an independently trusted record of the log identity, sequence number, and head hash. A party controlling both local files can present an earlier consistent prefix or a replacement history.

The manifest file's SHA-256 was `29ade1e49f100dc6fde29398d4370201d5e4eb973fbd7b64b1446f4880965c40`. The capture directory is git-ignored. With the original capture available in the checkout, these commands recompute the role report and verify the session without a credential.

```console
python -m tripwire audit-tools eval/field_audit_artifacts/live_manifest.json --json
python -m tripwire verify-audit eval/field_audit_artifacts/events.jsonl
python -m eval.field_audit_runner --replay-fallback
```
