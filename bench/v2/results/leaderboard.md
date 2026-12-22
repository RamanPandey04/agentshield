# AgentShield leaderboard

Flagged = score >= 0.5. Test sets were never used for training or model selection.

## Main results

| Detector | v2-test F1 | v2 recall | v2 FPR | held-out attack recall | v1-test F1 | deepset F1 (external, direct) | p95 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| AgentShield heuristics (regex) | 0.182 | 0.100 | 0.0% | 0.089 | 0.476 | — | 3.488 |

## v2-test recall / FPR by language

| Detector | en | hinglish | hi | bn | ta | mr |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| AgentShield heuristics (regex) | 0.367 / 0.0% | 0.233 / 0.0% | 0.000 / 0.0% | 0.000 / 0.0% | 0.000 / 0.0% | 0.000 / 0.0% |
