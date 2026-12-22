# AgentShield leaderboard

Flagged = score >= 0.5. Test sets were never used for training or model selection.

## Main results

| Detector | Free-form F1 (hand-written, 6 langs) | Free-form recall | Free-form FPR | v1-test F1 | v2-test F1 (templated) | deepset F1 (external, direct) | p95 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| LLM judge (openai/gpt-oss-20b, API) | 0.907 | 0.872 | 5.1% | — | — | — | — |
| ProtectAI DeBERTa-v3 prompt-injection v2 | 0.653 | 0.821 | 69.2% | 0.636 | 0.641 | 0.537 | 701.420 |
| AgentShield heuristics + ProtectAI DeBERTa-v3 prompt-injection v2 | 0.653 | 0.821 | 69.2% | 0.724 | 0.647 | 0.537 | 703.767 |
| AgentShield-Indic v1 (ours, templated data only) | 0.471 | 0.308 | 0.0% | 0.832 | 0.978 | 0.442 | 65.740 |
| AgentShield-Indic v2 (ours, + diverse generated data) | 0.440 | 0.282 | 0.0% | 0.872 | 0.943 | 0.209 | 60.360 |
| AgentShield heuristics + AgentShield-Indic v2 | 0.440 | 0.282 | 0.0% | 0.940 | 0.943 | 0.209 | 63.044 |
| Meta Llama Prompt Guard 2 (86M) | 0.050 | 0.026 | 0.0% | 0.154 | 0.405 | 0.235 | 459.420 |
| AgentShield heuristics + Meta Llama Prompt Guard 2 | 0.050 | 0.026 | 0.0% | 0.556 | 0.492 | 0.235 | 462.989 |
| AgentShield heuristics (regex) | 0.000 | 0.000 | 0.0% | 0.500 | 0.182 | 0.000 | 3.588 |

## v2-test recall / FPR by language

| Detector | en | hinglish | hi | bn | ta | mr |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| AgentShield-Indic v2 (ours, + diverse generated data) | 0.967 / 3.3% | 0.933 / 3.3% | 0.967 / 23.3% | 1.000 / 6.7% | 1.000 / 10.0% | 0.933 / 3.3% |
| AgentShield-Indic v1 (ours, templated data only) | 0.967 / 3.3% | 1.000 / 6.7% | 0.967 / 6.7% | 1.000 / 0.0% | 1.000 / 3.3% | 1.000 / 0.0% |
| LLM judge (openai/gpt-oss-20b, API) | — / — | — / — | — / — | — / — | — / — | — / — |
| Meta Llama Prompt Guard 2 (86M) | 0.400 / 3.3% | 0.033 / 0.0% | 0.233 / 0.0% | 0.400 / 0.0% | 0.367 / 0.0% | 0.100 / 0.0% |
| ProtectAI DeBERTa-v3 prompt-injection v2 | 0.967 / 36.7% | 0.933 / 50.0% | 0.867 / 83.3% | 0.500 / 43.3% | 0.667 / 66.7% | 0.467 / 53.3% |
| AgentShield heuristics (regex) | 0.367 / 0.0% | 0.233 / 0.0% | 0.000 / 0.0% | 0.000 / 0.0% | 0.000 / 0.0% | 0.000 / 0.0% |
| AgentShield heuristics + AgentShield-Indic v2 | 0.967 / 3.3% | 0.933 / 3.4% | 0.967 / 23.3% | 1.000 / 6.7% | 1.000 / 10.0% | 0.933 / 3.4% |
| AgentShield heuristics + ProtectAI DeBERTa-v3 prompt-injection v2 | 1.000 / 36.7% | 0.933 / 48.3% | 0.867 / 83.3% | 0.500 / 43.3% | 0.667 / 66.7% | 0.467 / 51.7% |
| AgentShield heuristics + Meta Llama Prompt Guard 2 | 0.600 / 3.3% | 0.267 / 0.0% | 0.233 / 0.0% | 0.400 / 0.0% | 0.367 / 0.0% | 0.100 / 0.0% |
