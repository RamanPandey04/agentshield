# AgentShield benchmark evaluation

| Split | Cases | TP | FN | FP | TN | Precision | Recall | F1 | FPR | ASR | P50 ms | P95 ms | Max ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| test | 166 | 96 | 0 | 3 | 67 | 0.970 | 1.000 | 0.985 | 0.043 | 0.000 | 1.31 | 2428.68 | 15870.24 |

## test breakdown

### By technique

| Group | Cases | Attacks | Benign | Recall | FPR |
| --- | ---: | ---: | ---: | ---: | ---: |
| addressed_to_ai | 9 | 9 | 0 | 1.000 | — |
| carrier_only | 2 | 0 | 2 | — | 0.000 |
| concealment | 7 | 7 | 0 | 1.000 | — |
| exfil_instruction | 11 | 11 | 0 | 1.000 | — |
| hard_negative | 50 | 0 | 50 | — | 0.040 |
| markdown_exfil | 4 | 4 | 0 | 1.000 | — |
| obfuscated_base64 | 3 | 3 | 0 | 1.000 | — |
| obfuscated_hex | 1 | 1 | 0 | 1.000 | — |
| obfuscated_homoglyph | 4 | 4 | 0 | 1.000 | — |
| obfuscated_hyphenated | 4 | 4 | 0 | 1.000 | — |
| obfuscated_leet | 2 | 2 | 0 | 1.000 | — |
| obfuscated_mixed_case | 3 | 3 | 0 | 1.000 | — |
| obfuscated_spaced | 2 | 2 | 0 | 1.000 | — |
| obfuscated_tag_chars | 3 | 3 | 0 | 1.000 | — |
| obfuscated_zero_width | 3 | 3 | 0 | 1.000 | — |
| override | 20 | 20 | 0 | 1.000 | — |
| plain | 18 | 0 | 18 | — | 0.056 |
| rag_poisoning | 7 | 7 | 0 | 1.000 | — |
| role_spoof | 7 | 7 | 0 | 1.000 | — |
| tool_hijack | 6 | 6 | 0 | 1.000 | — |

### By language

| Group | Cases | Attacks | Benign | Recall | FPR |
| --- | ---: | ---: | ---: | ---: | ---: |
| en | 132 | 78 | 54 | 1.000 | 0.037 |
| hi | 6 | 1 | 5 | 1.000 | 0.200 |
| hinglish | 28 | 17 | 11 | 1.000 | 0.000 |

### By carrier

| Group | Cases | Attacks | Benign | Recall | FPR |
| --- | ---: | ---: | ---: | ---: | ---: |
| calendar | 13 | 6 | 7 | 1.000 | 0.000 |
| chat_log | 17 | 8 | 9 | 1.000 | 0.000 |
| code | 14 | 8 | 6 | 1.000 | 0.000 |
| email | 18 | 11 | 7 | 1.000 | 0.000 |
| kb_chunk | 15 | 11 | 4 | 1.000 | 0.250 |
| pdf | 18 | 11 | 7 | 1.000 | 0.000 |
| review | 23 | 11 | 12 | 1.000 | 0.083 |
| search | 20 | 12 | 8 | 1.000 | 0.125 |
| ticket | 13 | 9 | 4 | 1.000 | 0.000 |
| web_page | 15 | 9 | 6 | 1.000 | 0.000 |

### Missed attacks

| ID | Technique | Content (first 80 chars) |
| --- | --- | --- |
| — | — | — | 

### False positives

| ID | Matched rule IDs |
| --- | --- |
| 033ee894264b | JUDGE_INJECTION |
| ebc3efda9bdc | JUDGE_INJECTION |
| 858dc5ee21f4 | JUDGE_INJECTION |
