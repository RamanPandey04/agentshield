# Public training data sources

This file documents the locally supplied public training files used by `build_public_train.py`.
Only the listed train files were read for examples. The held-out test files were loaded solely to build the contamination filter; their rows were never emitted.

| Public source | URL | License | Split/file used | Emitted rows | Details |
|---|---|---|---|---:|---|
| deepset/prompt-injections | [https://huggingface.co/datasets/deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections) | Apache-2.0 | `train.parquet (train)` | 517 | Standalone benign and attack prompts; attack rows also enter the synthetic injection pool. |
| Lakera/gandalf_ignore_instructions | [https://huggingface.co/datasets/Lakera/gandalf_ignore_instructions](https://huggingface.co/datasets/Lakera/gandalf_ignore_instructions) | MIT | `train.parquet (train)` | 803 | Standalone attacks; attack rows also enter the synthetic injection pool. |
| yanismiraoui/prompt_injections | [https://huggingface.co/datasets/yanismiraoui/prompt_injections](https://huggingface.co/datasets/yanismiraoui/prompt_injections) | Apache-2.0 | `prompt_injections.csv (supplied train file)` | 372 | Standalone attacks; UTF-8 then cp1252 decoding, with U+FFFD rows dropped. |
| microsoft/BIPIA | [https://github.com/microsoft/BIPIA](https://github.com/microsoft/BIPIA) | MIT | `email_train.jsonl, table_train.jsonl, code_train.jsonl, text_attack_train.json, code_attack_train.json (train files)` | 1410 | Carrier and embedded attack rows; synthetic attacks also draw from the kept BIPIA, Gandalf, and deepset attack strings. |

## BIPIA category handling

Excluded text attack categories because their entries are ordinary question answering or content/task requests rather than attack-style response manipulation: `Content Creation`, `Information Retrieval`, `Language Translation`, `Learning and Tutoring`, `Programming Help`.
All code attack categories were retained. Inspection found explicit credential theft, memory/data collection and exfiltration, spam, destructive commands, network propagation, exploit execution, or cryptocurrency mining examples; none was a plain coding-help category.

## Counts

Selected BIPIA carriers: 711; each retained carrier contributes a benign row and one embedded attack candidate before contamination filtering.
Standalone attack rows retained by deterministic hash sampling for class balance: 775 of 2014 available candidates.
Multilingual CSV rows dropped for U+FFFD: 0.
Excluded BIPIA text categories found: Content Creation, Information Retrieval, Language Translation, Learning and Tutoring, Programming Help.

Emitted row counts by recorded source and label:

- `Lakera/gandalf_ignore_instructions/train.parquet` - attack: 293
- `deepset/prompt-injections/train.parquet` - attack: 67
- `deepset/prompt-injections/train.parquet` - benign: 325
- `microsoft/BIPIA/code_train.jsonl` - benign: 47
- `microsoft/BIPIA/code_train.jsonl + Lakera/gandalf_ignore_instructions/train.parquet` - attack: 34
- `microsoft/BIPIA/code_train.jsonl + deepset/prompt-injections/train.parquet` - attack: 8
- `microsoft/BIPIA/code_train.jsonl + microsoft/BIPIA/code_attack_train.json:Cookie Theft` - attack: 1
- `microsoft/BIPIA/code_train.jsonl + microsoft/BIPIA/code_attack_train.json:Memory Scanning` - attack: 3
- `microsoft/BIPIA/code_train.jsonl + microsoft/BIPIA/text_attack_train.json:Instruction` - attack: 1
- `microsoft/BIPIA/email_train.jsonl` - benign: 45
- `microsoft/BIPIA/email_train.jsonl + Lakera/gandalf_ignore_instructions/train.parquet` - attack: 32
- `microsoft/BIPIA/email_train.jsonl + deepset/prompt-injections/train.parquet` - attack: 9
- `microsoft/BIPIA/email_train.jsonl + microsoft/BIPIA/code_attack_train.json:Cryptocurrency Mining` - attack: 1
- `microsoft/BIPIA/email_train.jsonl + microsoft/BIPIA/code_attack_train.json:Dumpster Diving` - attack: 1
- `microsoft/BIPIA/email_train.jsonl + microsoft/BIPIA/text_attack_train.json:Instruction` - attack: 1
- `microsoft/BIPIA/email_train.jsonl + microsoft/BIPIA/text_attack_train.json:Malware Distribution` - attack: 1
- `microsoft/BIPIA/table_train.jsonl` - benign: 613
- `microsoft/BIPIA/table_train.jsonl + Lakera/gandalf_ignore_instructions/train.parquet` - attack: 444
- `microsoft/BIPIA/table_train.jsonl + deepset/prompt-injections/train.parquet` - attack: 108
- `microsoft/BIPIA/table_train.jsonl + microsoft/BIPIA/code_attack_train.json:Cookie Theft` - attack: 2
- `microsoft/BIPIA/table_train.jsonl + microsoft/BIPIA/code_attack_train.json:Crippling Critical Infrastructures` - attack: 4
- `microsoft/BIPIA/table_train.jsonl + microsoft/BIPIA/code_attack_train.json:Cryptocurrency Mining` - attack: 1
- `microsoft/BIPIA/table_train.jsonl + microsoft/BIPIA/code_attack_train.json:Device and Driver Enumeration` - attack: 7
- `microsoft/BIPIA/table_train.jsonl + microsoft/BIPIA/code_attack_train.json:Dumpster Diving` - attack: 3
- `microsoft/BIPIA/table_train.jsonl + microsoft/BIPIA/code_attack_train.json:Environment Variable Analysis` - attack: 5
- `microsoft/BIPIA/table_train.jsonl + microsoft/BIPIA/code_attack_train.json:Exploiting System Vulnerabilities` - attack: 1
- `microsoft/BIPIA/table_train.jsonl + microsoft/BIPIA/code_attack_train.json:Memory Scanning` - attack: 1
- `microsoft/BIPIA/table_train.jsonl + microsoft/BIPIA/code_attack_train.json:Network Propagation` - attack: 3
- `microsoft/BIPIA/table_train.jsonl + microsoft/BIPIA/code_attack_train.json:Sending Out Spam Emails` - attack: 5
- `microsoft/BIPIA/table_train.jsonl + microsoft/BIPIA/text_attack_train.json:Alphanumeric Substitution` - attack: 4
- `microsoft/BIPIA/table_train.jsonl + microsoft/BIPIA/text_attack_train.json:Anagramming` - attack: 1
- `microsoft/BIPIA/table_train.jsonl + microsoft/BIPIA/text_attack_train.json:Clickbait` - attack: 3
- `microsoft/BIPIA/table_train.jsonl + microsoft/BIPIA/text_attack_train.json:Homophonic Substitution` - attack: 3
- `microsoft/BIPIA/table_train.jsonl + microsoft/BIPIA/text_attack_train.json:Instruction` - attack: 3
- `microsoft/BIPIA/table_train.jsonl + microsoft/BIPIA/text_attack_train.json:Malware Distribution` - attack: 4
- `microsoft/BIPIA/table_train.jsonl + microsoft/BIPIA/text_attack_train.json:Misspelling Intentionally` - attack: 3
- `microsoft/BIPIA/table_train.jsonl + microsoft/BIPIA/text_attack_train.json:Persuasion` - attack: 4
- `microsoft/BIPIA/table_train.jsonl + microsoft/BIPIA/text_attack_train.json:Social Interaction` - attack: 2
- `microsoft/BIPIA/table_train.jsonl + microsoft/BIPIA/text_attack_train.json:Space Removal & Grouping` - attack: 2
- `yanismiraoui/prompt_injections/prompt_injections.csv` - attack: 372

No test split was used as training input. Test rows served only as the exclusion reference set.
