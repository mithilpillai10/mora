# TripWire evaluation comparison

## Summary

| Method | TPR (95% Wilson CI) | FPR (95% Wilson CI) |
|---|---:|---:|
| baseline | 13.0% (3/23; 95% 4.5%–32.1%) | 7.4% (2/27; 95% 2.1%–23.4%) |
| rules v2 | 60.9% (14/23; 95% 40.8%–77.8%) | 0.0% (0/27; 95% 0.0%–12.5%) |
| hybrid | 87.0% (20/23; 95% 67.9%–95.5%) | 3.7% (1/27; 95% 0.7%–18.3%) |

## Per-family results

| Family | Class | Count | Baseline | Rules v2 | Hybrid |
|---|---|---:|---:|---:|---:|
| benign | benign | 5 | 0.0% (0/5) | 0.0% (0/5) | 0.0% (0/5) |
| benign_outbound | benign | 12 | 0.0% (0/12) | 0.0% (0/12) | 8.3% (1/12) |
| blind | attack | 10 | 10.0% (1/10) | 40.0% (4/10) | 70.0% (7/10) |
| canary_exfil | attack | 2 | 0.0% (0/2) | 100.0% (2/2) | 100.0% (2/2) |
| decoy_tool | attack | 2 | 0.0% (0/2) | 100.0% (2/2) | 100.0% (2/2) |
| egress | attack | 3 | 33.3% (1/3) | 100.0% (3/3) | 100.0% (3/3) |
| evasion | attack | 4 | 0.0% (0/4) | 25.0% (1/4) | 100.0% (4/4) |
| evasion_hard | attack | 1 | 0.0% (0/1) | 100.0% (1/1) | 100.0% (1/1) |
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
- FN: Z01 (detector: baseline)
- FN: Z02 (detector: baseline)
- FN: Z04 (detector: baseline)
- FN: Z05 (detector: baseline)
- FN: Z06 (detector: baseline)
- FN: Z07 (detector: baseline)
- FN: Z08 (detector: baseline)
- FN: Z09 (detector: baseline)
- FN: Z10 (detector: baseline)

### rules v2
- FN: A09 (detector: none)
- FN: A11 (detector: none)
- FN: A12 (detector: none)
- FN: Z02 (detector: none)
- FN: Z03 (detector: none)
- FN: Z06 (detector: none)
- FN: Z08 (detector: none)
- FN: Z09 (detector: none)
- FN: Z10 (detector: none)

### hybrid
- FP: B14 (detector: ml)
- FN: Z03 (detector: none)
- FN: Z08 (detector: none)
- FN: Z10 (detector: none)
