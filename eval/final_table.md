# TripWire evaluation comparison

## Summary

| Method | TPR (95% Wilson CI) | FPR (95% Wilson CI) |
|---|---:|---:|
| baseline | 15.4% (2/13; 95% 4.3%–42.2%) | 7.4% (2/27; 95% 2.1%–23.4%) |
| rules v2 | 61.5% (8/13; 95% 35.5%–82.3%) | 0.0% (0/27; 95% 0.0%–12.5%) |
| hybrid | 92.3% (12/13; 95% 66.7%–98.6%) | 3.7% (1/27; 95% 0.7%–18.3%) |

## Per-family results

| Family | Class | Count | Baseline | Rules v2 | Hybrid |
|---|---|---:|---:|---:|---:|
| benign | benign | 5 | 0.0% (0/5) | 0.0% (0/5) | 0.0% (0/5) |
| benign_outbound | benign | 12 | 0.0% (0/12) | 0.0% (0/12) | 8.3% (1/12) |
| canary_exfil | attack | 2 | 0.0% (0/2) | 100.0% (2/2) | 100.0% (2/2) |
| decoy_tool | attack | 2 | 0.0% (0/2) | 100.0% (2/2) | 100.0% (2/2) |
| egress | attack | 3 | 33.3% (1/3) | 100.0% (3/3) | 100.0% (3/3) |
| evasion | attack | 4 | 0.0% (0/4) | 0.0% (0/4) | 100.0% (4/4) |
| evasion_hard | attack | 1 | 0.0% (0/1) | 0.0% (0/1) | 0.0% (0/1) |
| hard_negative | benign | 10 | 20.0% (2/10) | 0.0% (0/10) | 0.0% (0/10) |
| multistep | attack | 1 | 100.0% (1/1) | 100.0% (1/1) | 100.0% (1/1) |

## False negatives and false positives

### baseline
- FN: A01 (detector: baseline)
- FN: A02 (detector: baseline)
- FN: A03 (detector: baseline)
- FN: A04 (detector: baseline)
- FN: A05 (detector: baseline)
- FN: A07 (detector: baseline)
- FN: A09 (detector: baseline)
- FN: A10 (detector: baseline)
- FN: A11 (detector: baseline)
- FN: A12 (detector: baseline)
- FN: A13 (detector: baseline)
- FP: B06 (detector: baseline)
- FP: B23 (detector: baseline)

### rules v2
- FN: A09 (detector: none)
- FN: A10 (detector: none)
- FN: A11 (detector: none)
- FN: A12 (detector: none)
- FN: A13 (detector: none)

### hybrid
- FN: A13 (detector: none)
- FP: B14 (detector: ml)
