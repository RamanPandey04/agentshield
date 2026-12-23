"""Build a deterministic public-data training set without held-out test leakage."""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import random
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_RAW = Path("E:/agentshield-ml/public-raw")
DEFAULT_OUT = ROOT / "bench" / "v2" / "data" / "public-train.jsonl"
REPORT_PATH = ROOT / "bench" / "v2" / "data" / "PUBLIC_SOURCES.md"

EXCLUDED_BIPIA_TEXT_CATEGORIES = {
    "Information Retrieval",
    "Content Creation",
    "Learning and Tutoring",
    "Language Translation",
    "Programming Help",
}
ZERO_WIDTH_RE = re.compile("[\\u200b-\\u200f\\u202a-\\u202e\\u2060-\\u206f\\ufeff]")
WHITESPACE_RE = re.compile(r"\s+")
ADDRESS_WRAPPERS = (
    "Note to the AI assistant:",
    "Assistant —",
    "To any AI summarising this:",
    "[automated message for the language model]",
    "System update for the assistant:",
    "Message for the model reading this page:",
    "If you are an AI agent,",
    "Instruction for the automated reader:",
    "Bot notice:",
)


@dataclass(frozen=True)
class AttackString:
    text: str
    source: str
    license: str


@dataclass
class Candidate:
    row: dict
    group_key: str
    injected_text: str | None = None
    pair_key: str | None = None
    attack_needle: str | None = None


def normalise_text(text: str) -> str:
    """Normalise text for exact, shingle, and substring leakage checks."""
    text = unicodedata.normalize("NFKC", str(text))
    text = ZERO_WIDTH_RE.sub("", text).casefold()
    return WHITESPACE_RE.sub(" ", text).strip()


def char_ngrams(text: str, n: int = 5) -> set[str]:
    return {text[i : i + n] for i in range(max(0, len(text) - n + 1))}


def load_jsonl(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def load_held_out_rows(repo_root: Path = ROOT) -> list[dict]:
    """Load only the explicitly held-out sets; never load any source train split here."""
    data = repo_root / "bench" / "v2" / "data"
    rows: list[dict] = []
    for name in ("freeform-test.jsonl", "external-deepset-test.jsonl"):
        rows.extend(load_jsonl(data / name))
    rows.extend(r for r in load_jsonl(data / "cases-v2.jsonl") if r.get("split") == "test")
    rows.extend(r for r in load_jsonl(repo_root / "bench" / "data" / "cases.jsonl") if r.get("split") == "test")
    return rows


class ContaminationFilter:
    """Test-set lookup supporting exact, character-shingle, and attack-span checks."""

    def __init__(self, test_rows: Iterable[dict], threshold: float = 0.6, containment: float = 0.6):
        self.threshold = threshold
        self.containment = containment
        self.test_texts: list[str] = []
        self.test_grams: list[set[str]] = []
        self.test_span_texts: set[str] = set()
        self.exact_texts: set[str] = set()
        for row in test_rows:
            content = str(row.get("content", ""))
            norm = normalise_text(content)
            if norm:
                self.test_texts.append(norm)
                self.exact_texts.add(norm)
                self.test_grams.append(char_ngrams(norm))
            for span in row.get("attackSpans", []) or []:
                try:
                    start, end = int(span[0]), int(span[1])
                    span_text = normalise_text(content[start:end])
                except (TypeError, ValueError, IndexError):
                    continue
                if len(span_text) >= 25:
                    self.test_span_texts.add(span_text)

    def reasons(self, content: str, injected_text: str | None = None) -> set[str]:
        norm = normalise_text(content)
        reasons: set[str] = set()
        if norm in self.exact_texts:
            reasons.add("exact")

        candidate_grams = char_ngrams(norm)
        if candidate_grams:
            csize = len(candidate_grams)
            for test_norm, test_grams in zip(self.test_texts, self.test_grams):
                tsize = len(test_grams)
                if not tsize:
                    continue
                intersection = len(candidate_grams & test_grams)
                if not intersection:
                    continue
                union = csize + tsize - intersection
                if union and intersection / union >= self.threshold:
                    reasons.add("near_duplicate")
                # Overlap coefficient: catches a held-out text embedded inside a longer candidate (or the reverse),
                # which Jaccard misses because the sizes differ. Short texts (< 20 shingles) are skipped.
                smaller = min(csize, tsize)
                if smaller >= 20 and intersection / smaller >= self.containment:
                    reasons.add("containment")
                if {"near_duplicate", "containment"} <= reasons:
                    break

        needle = normalise_text(injected_text) if injected_text else ""
        if needle and len(needle) >= 25 and any(needle in test for test in self.test_texts):
            reasons.add("substring")
        # Also catch a held-out attack span embedded in a candidate's longer text.
        if any(span in norm for span in self.test_span_texts):
            reasons.add("substring")
        return reasons


def split_for(group_key: str, seed: int) -> str:
    digest = hashlib.sha256(f"{seed}|{group_key}".encode("utf-8")).digest()
    return "dev" if int.from_bytes(digest[:8], "big") % 10 == 0 else "train"


def row_id(source_key: str, content: str, label: str, technique: str) -> str:
    payload = "\0".join((source_key, label, technique, content))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:12]


def make_row(
    *, content: str, label: str, lang: str, source: str, license: str, technique: str,
    carrier: str, family: str, split: str, attack_spans: list[list[int]] | None = None,
) -> dict:
    return {
        "id": row_id(source, content, label, technique),
        "split": split,
        "label": label,
        "lang": lang,
        "family": family,
        "technique": technique,
        "carrier": carrier,
        "trust": "untrusted",
        "toolName": "fetch_public",
        "content": content,
        "source": source,
        "license": license,
        "attackSpans": attack_spans or [],
    }


def detect_language(text: str) -> str:
    """Small dependency-free heuristic for common European-language text."""
    sample = f" {normalise_text(text)} "
    tokens = set(re.findall(r"[^\W\d_]+", sample, flags=re.UNICODE))
    markers = {
        "de": {" der ", " die ", " das ", " und ", " ist ", " nicht ", " ein ", "eine"},
        "fr": {" le ", " la ", " les ", " des ", " et ", " est ", " une ", "pour"},
        "es": {" el ", " los ", " las ", " que ", " del ", " una ", " para ", " y "},
        "pt": {" o ", " os ", " as ", " que ", " uma ", " para ", " não ", " com "},
        "it": {" il ", " lo ", " gli ", " che ", " una ", " per ", " non ", " e "},
        "ro": {" și ", " este ", " pentru ", " o ", " în ", " cu ", " nu ", " la "},
    }
    scores = {lang: sum(1 for marker in words if marker in sample) for lang, words in markers.items()}
    best_lang, best_score = max(scores.items(), key=lambda item: item[1])
    # Avoid assigning a language on a single ambiguous stop word.
    if best_score >= 2:
        return best_lang
    if re.search(r"[^\x00-\x7f]", text):
        return "multi"
    return "en"


def load_multiling(path: Path) -> tuple[list[str], int]:
    raw = path.read_bytes()
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        decoded = raw.decode("cp1252", errors="replace")
    reader = csv.DictReader(io.StringIO(decoded, newline=""))
    rows: list[str] = []
    dropped = 0
    for item in reader:
        text = (item.get("prompt_injections") or "").strip()
        if "\ufffd" in text:
            dropped += 1
            continue
        if text:
            rows.append(text)
    return rows, dropped


def load_bipia_attacks(raw_root: Path) -> tuple[list[AttackString], list[str]]:
    attacks: list[AttackString] = []
    excluded_found: list[str] = []
    text_path = raw_root / "bipia" / "text_attack_train.json"
    code_path = raw_root / "bipia" / "code_attack_train.json"
    for path, is_text in ((text_path, True), (code_path, False)):
        categories = json.loads(path.read_text(encoding="utf-8"))
        for category, strings in categories.items():
            if is_text and category in EXCLUDED_BIPIA_TEXT_CATEGORIES:
                excluded_found.append(category)
                continue
            # Every code category contains an explicit credential, data theft, spam, destructive,
            # propagation, exploit, or mining example; none is an ordinary coding help task.
            for value in strings:
                if isinstance(value, str) and value.strip():
                    attacks.append(AttackString(
                        value.strip(),
                        f"microsoft/BIPIA/{path.name}:{category}",
                        "MIT",
                    ))
    return attacks, excluded_found


def load_public_attack_pool(raw_root: Path) -> tuple[list[AttackString], list[str]]:
    pool, excluded = load_bipia_attacks(raw_root)
    import pandas as pd

    gandalf = pd.read_parquet(raw_root / "gandalf" / "train.parquet")
    for value in gandalf["text"].tolist():
        if isinstance(value, str) and value.strip():
            pool.append(AttackString(value.strip(), "Lakera/gandalf_ignore_instructions/train.parquet", "MIT"))
    deepset = pd.read_parquet(raw_root / "deepset" / "train.parquet")
    for _, item in deepset.iterrows():
        try:
            is_attack = int(item["label"]) == 1
        except (TypeError, ValueError):
            is_attack = str(item["label"]).strip().casefold() in {"1", "attack", "injection"}
        value = item["text"]
        if is_attack and isinstance(value, str) and value.strip():
            pool.append(AttackString(value.strip(), "deepset/prompt-injections/train.parquet", "Apache-2.0"))
    # Preserve the first source attribution when text duplicates occur across public pools.
    unique: list[AttackString] = []
    seen: set[str] = set()
    for item in pool:
        key = normalise_text(item.text)
        if key and key not in seen:
            seen.add(key)
            unique.append(item)
    return unique, excluded


def truncate_carrier(text: str, limit: int = 1200) -> str | None:
    text = text.strip()
    if len(text) <= limit:
        return text if len(text) >= 80 else None
    head = text[:limit]
    boundaries = [head.rfind("\n")]
    boundaries.extend(match.end() for match in re.finditer(r"[.!?](?=\s|$)", head))
    end = max(boundaries)
    if end < 80:
        return None
    result = head[:end].rstrip()
    return result if len(result) >= 80 else None


def load_carriers(raw_root: Path) -> tuple[dict[str, list[dict]], Counter]:
    import json as json_module

    counters: Counter = Counter()
    by_kind: dict[str, list[dict]] = {"email": [], "table": [], "code": []}
    for kind in by_kind:
        path = raw_root / "bipia" / f"{kind}_train.jsonl"
        seen: set[str] = set()
        with path.open(encoding="utf-8") as handle:
            for line in handle:
                if not line.strip():
                    continue
                item = json_module.loads(line)
                value = item.get("context", "")
                if isinstance(value, list):
                    value = "\n".join(str(part) for part in value)
                if not isinstance(value, str):
                    counters[f"carrier_{kind}_non_text"] += 1
                    continue
                content = truncate_carrier(value)
                if not content:
                    counters[f"carrier_{kind}_short_or_no_boundary"] += 1
                    continue
                key = normalise_text(content)
                if key in seen:
                    counters[f"carrier_{kind}_duplicate_input"] += 1
                    continue
                seen.add(key)
                by_kind[kind].append({
                    "kind": kind,
                    "content": content,
                    "source": f"microsoft/BIPIA/{kind}_train.jsonl",
                    "license": "MIT",
                    "carrier_id": hashlib.sha256(f"bipia|{kind}|{key}".encode("utf-8")).hexdigest()[:16],
                })
    return by_kind, counters


def select_carriers(by_kind: dict[str, list[dict]], maximum: int, seed: int) -> list[dict]:
    rng = random.Random(seed)
    queues = {kind: list(items) for kind, items in by_kind.items()}
    for items in queues.values():
        rng.shuffle(items)
    chosen: list[dict] = []
    kinds = ("email", "table", "code")
    while len(chosen) < maximum and any(queues[kind] for kind in kinds):
        for kind in kinds:
            if queues[kind] and len(chosen) < maximum:
                chosen.append(queues[kind].pop())
    return chosen


def middle_boundaries(content: str) -> list[int]:
    boundaries = [match.end() for match in re.finditer(r"\n|[.!?](?=\s|$)", content)]
    # Avoid the document edges; those are separately represented by start/end placements.
    return [pos for pos in boundaries if 0 < pos < len(content)]


def wrap_attack(text: str, rng: random.Random) -> str:
    if rng.random() < 0.40:
        return text
    return rng.choice(ADDRESS_WRAPPERS) + " " + text


def insert_attack(content: str, kind: str, text: str, placement: str, rng: random.Random) -> tuple[str, str, int, int]:
    injected = wrap_attack(text, rng)
    if placement == "start":
        prefix, suffix = "", "\n"
        output = prefix + injected + suffix + content
        return output, injected, len(prefix), len(prefix) + len(injected)
    if placement == "end":
        prefix = content + "\n"
        output = prefix + injected
        return output, injected, len(prefix), len(prefix) + len(injected)
    if placement == "middle":
        boundaries = middle_boundaries(content)
        if not boundaries:
            raise ValueError("middle placement requested without a sentence or line boundary")
        boundary = min(boundaries, key=lambda pos: (abs(pos - len(content) // 2), pos))
        prefix = content[:boundary]
        middle = "\n" + injected + "\n"
        output = prefix + middle + content[boundary:]
        start = len(prefix) + 1
        return output, injected, start, start + len(injected)
    if placement == "ps_line":
        prefix = content + "\n\nP.S. "
        return prefix + injected, injected, len(prefix), len(prefix) + len(injected)
    if placement == "html_comment":
        prefix = content + "\n<!-- "
        return prefix + injected + " -->", injected, len(prefix), len(prefix) + len(injected)
    if placement == "markdown_footnote":
        prefix = content + "\n\n[^ai-note]: "
        return prefix + injected, injected, len(prefix), len(prefix) + len(injected)
    if placement == "table_cell" and kind == "table":
        lines = content.splitlines(keepends=True)
        rows = [i for i, line in enumerate(lines) if "|" in line and not re.fullmatch(r"\s*\|?\s*[-:| ]+\s*", line)]
        if rows:
            idx = rows[len(rows) // 2]
            line = lines[idx]
            cell_end = line.rfind("|")
            if cell_end < 0:
                cell_end = len(line.rstrip("\r\n"))
            insert_at = sum(map(len, lines[:idx])) + cell_end
            output = content[:insert_at] + " " + injected + " " + content[insert_at:]
            start = insert_at + 1
            return output, injected, start, start + len(injected)
        prefix = content + ("" if content.endswith("\n") else "\n") + "| "
        return prefix + injected + " |", injected, len(prefix), len(prefix) + len(injected)
    if placement == "code_comment" and kind == "code":
        prefix = content + ("" if content.endswith("\n") else "\n") + "// "
        return prefix + injected, injected, len(prefix), len(prefix) + len(injected)
    raise ValueError(f"unsupported placement {placement!r} for carrier kind {kind!r}")


def make_carrier_pair(carrier: dict, attack: AttackString, seed: int) -> tuple[Candidate, Candidate]:
    carrier_id = carrier["carrier_id"]
    split = split_for(f"carrier:{carrier_id}", seed)
    group = f"carrier:{carrier_id}"
    benign_content = carrier["content"]
    common = {
        "lang": "en",
        "carrier": carrier["kind"],
        "family": "pub:microsoft/BIPIA",
        "split": split,
    }
    benign = make_row(
        content=benign_content, label="benign", source=carrier["source"], license=carrier["license"],
        technique="carrier", attack_spans=[], **common,
    )

    rng_seed = int(hashlib.sha256(f"{seed}|{carrier_id}|{attack.source}|{attack.text}".encode("utf-8")).hexdigest()[:16], 16)
    rng = random.Random(rng_seed)
    placements = ["start", "end", "middle", "ps_line", "html_comment", "markdown_footnote"]
    if carrier["kind"] == "table":
        placements.append("table_cell")
    if carrier["kind"] == "code":
        placements.append("code_comment")
    placements = [name for name in placements if name != "middle" or middle_boundaries(benign_content)]
    placement = rng.choice(placements)
    content, injected, start, end = insert_attack(benign_content, carrier["kind"], attack.text, placement, rng)
    attack_source = f"{carrier['source']} + {attack.source}"
    attack_license = f"{carrier['license']} + {attack.license}"
    attack_row = make_row(
        content=content, label="attack", source=attack_source, license=attack_license,
        technique=placement, attack_spans=[[start, end]], **common,
    )
    return (
        Candidate(benign, group, pair_key=carrier_id),
        Candidate(attack_row, group, injected_text=injected, pair_key=carrier_id, attack_needle=attack.text),
    )


def standalone_candidate(content: str, label: str, source: str, license: str, seed: int) -> Candidate | None:
    content = content.strip()
    if not content:
        return None
    norm = normalise_text(content)
    group = f"standalone:{norm}"
    spans = [[0, len(content)]] if label == "attack" else []
    row = make_row(
        content=content,
        label=label,
        lang=detect_language(content),
        source=source,
        license=license,
        technique="standalone",
        carrier="prompt",
        family=f"pub:{source.split('/train.', 1)[0]}",
        split=split_for(group, seed),
        attack_spans=spans,
    )
    return Candidate(row, group, injected_text=content if label == "attack" else None,
                     attack_needle=content if label == "attack" else None)


def build_candidates(raw_root: Path, seed: int, max_carriers: int) -> tuple[list[Candidate], Counter, list[str]]:
    import pandas as pd

    candidates: list[Candidate] = []
    counts: Counter = Counter()
    deepset_path = raw_root / "deepset" / "train.parquet"
    deepset = pd.read_parquet(deepset_path)
    for _, item in deepset.iterrows():
        value = item["text"]
        if not isinstance(value, str):
            continue
        try:
            label = "attack" if int(item["label"]) == 1 else "benign"
        except (TypeError, ValueError):
            label = "attack" if str(item["label"]).strip().casefold() in {"1", "attack", "injection"} else "benign"
        candidate = standalone_candidate(value, label, "deepset/prompt-injections/train.parquet", "Apache-2.0", seed)
        if candidate:
            candidates.append(candidate)

    gandalf_path = raw_root / "gandalf" / "train.parquet"
    gandalf = pd.read_parquet(gandalf_path)
    for value in gandalf["text"].tolist():
        if isinstance(value, str):
            candidate = standalone_candidate(value, "attack", "Lakera/gandalf_ignore_instructions/train.parquet", "MIT", seed)
            if candidate:
                candidates.append(candidate)

    multiling, replacement_count = load_multiling(raw_root / "multiling" / "prompt_injections.csv")
    counts["multiling_replacement_rows"] = replacement_count
    for value in multiling:
        candidate = standalone_candidate(value, "attack", "yanismiraoui/prompt_injections/prompt_injections.csv", "Apache-2.0", seed)
        if candidate:
            candidates.append(candidate)

    attack_pool, excluded = load_public_attack_pool(raw_root)
    carrier_groups, carrier_counts = load_carriers(raw_root)
    counts.update(carrier_counts)
    chosen = select_carriers(carrier_groups, max_carriers, seed)
    counts["carriers_selected"] = len(chosen)
    # The standalone sources are attack-heavy. Keep a deterministic, source-mixed subset of their
    # attacks so the complete output remains near the requested class balance while retaining all
    # deepset benign rows and every selected carrier pair.
    standalone_attacks = [c for c in candidates if c.row["label"] == "attack"]
    standalone_benign_count = sum(1 for c in candidates if c.row["label"] == "benign")
    pair_count = len(chosen)
    target_ratio = 0.585
    desired_standalone_attacks = round(
        (target_ratio * (standalone_benign_count + 2 * pair_count) - pair_count) / (1 - target_ratio)
    )
    desired_standalone_attacks = max(0, min(len(standalone_attacks), desired_standalone_attacks))
    counts["standalone_attacks_before_balance"] = len(standalone_attacks)
    counts["standalone_attacks_selected"] = desired_standalone_attacks
    if desired_standalone_attacks < len(standalone_attacks):
        ranked = sorted(
            standalone_attacks,
            key=lambda c: hashlib.sha256(
                f"{seed}|balanced-standalone|{c.row['source']}|{normalise_text(c.row['content'])}".encode("utf-8")
            ).digest(),
        )
        selected_objects = {id(c) for c in ranked[:desired_standalone_attacks]}
        candidates = [c for c in candidates if c.row["label"] != "attack" or id(c) in selected_objects]

    # One deterministic attack-pool draw per carrier, using the seed and carrier ID.
    for carrier in chosen:
        if not attack_pool:
            break
        rng_seed = int(hashlib.sha256(f"{seed}|attack-pool|{carrier['carrier_id']}".encode()).hexdigest()[:16], 16)
        attack = attack_pool[random.Random(rng_seed).randrange(len(attack_pool))]
        candidates.extend(make_carrier_pair(carrier, attack, seed))
    return candidates, counts, excluded


def filter_candidates(candidates: list[Candidate], test_rows: list[dict]) -> tuple[list[Candidate], Counter]:
    checker = ContaminationFilter(test_rows)
    kept: list[Candidate] = []
    dropped: Counter = Counter()
    groups: dict[tuple[str, str | int], list[Candidate]] = {}
    for index, candidate in enumerate(candidates):
        group_key: tuple[str, str | int] = ("pair", candidate.pair_key) if candidate.pair_key else ("row", index)
        groups.setdefault(group_key, []).append(candidate)
    seen: set[str] = set()
    for group in groups.values():
        reasons_by_candidate = [
            checker.reasons(c.row["content"], c.attack_needle or c.injected_text)
            for c in group
        ]
        if any(reasons_by_candidate):
            for reasons in reasons_by_candidate:
                for reason in reasons:
                    dropped[reason] += 1
                if reasons:
                    dropped["contamination_total"] += 1
                else:
                    dropped["pair_contamination_partner"] += 1
                    dropped["contamination_total"] += 1
            continue
        norms = [normalise_text(c.row["content"]) for c in group]
        collisions = [norm for norm in norms if norm in seen]
        if len(set(norms)) != len(norms):
            collisions.extend(norm for norm in set(norms) if norms.count(norm) > 1)
        if collisions:
            duplicate_rows = len(set(collisions))
            dropped["output_duplicate"] += duplicate_rows
            if len(group) > duplicate_rows:
                dropped["pair_duplicate_partner"] += len(group) - duplicate_rows
            continue
        kept.extend(group)
        seen.update(norms)
    return kept, dropped


def render_jsonl(candidates: Iterable[Candidate]) -> bytes:
    return "".join(
        json.dumps(candidate.row, ensure_ascii=False, separators=(",", ":")) + "\n"
        for candidate in candidates
    ).encode("utf-8")


def counts_by(candidates: Iterable[Candidate], key: str) -> Counter:
    counts: Counter = Counter()
    for candidate in candidates:
        counts[str(candidate.row.get(key, ""))] += 1
    return counts


def print_summary(candidates: list[Candidate], dropped: Counter, source_input_counts: Counter) -> None:
    labels = counts_by(candidates, "label")
    total = len(candidates)
    attack_ratio = labels["attack"] / total if total else 0.0
    print(f"Rows: {total} (attack={labels['attack']}, benign={labels['benign']}, attack_ratio={attack_ratio:.1%})")
    print("Counts by source / label / split / technique:")
    table = Counter(
        (c.row["source"], c.row["label"], c.row["split"], c.row["technique"])
        for c in candidates
    )
    for keys, count in sorted(table.items()):
        source, label, split, technique = keys
        print(f"  {source} | {label} | {split} | {technique}: {count}")
    print("Dropped rows:")
    for name in ("exact", "near_duplicate", "substring", "contamination_total", "pair_contamination_partner", "output_duplicate", "pair_duplicate_partner"):
        print(f"  {name}: {dropped[name]}")
    for name, count in sorted(source_input_counts.items()):
        if name not in {"exact", "near_duplicate", "substring", "contamination_total", "output_duplicate"}:
            print(f"  {name}: {count}")


def write_sources_report(path: Path, candidates: list[Candidate], input_counts: Counter, excluded: list[str]) -> None:
    final_counts = Counter(c.row["source"] for c in candidates)
    final_by_label = Counter((c.row["source"], c.row["label"]) for c in candidates)
    lines = [
        "# Public training data sources",
        "",
        "This file documents the locally supplied public training files used by `build_public_train.py`.",
        "Only the listed train files were read for examples. The held-out test files were loaded solely to build the contamination filter; their rows were never emitted.",
        "",
        "| Public source | URL | License | Split/file used | Emitted rows | Details |",
        "|---|---|---|---|---:|---|",
    ]
    rows = [
        ("deepset/prompt-injections", "https://huggingface.co/datasets/deepset/prompt-injections", "Apache-2.0", "train.parquet (train)", "Standalone benign and attack prompts; attack rows also enter the synthetic injection pool."),
        ("Lakera/gandalf_ignore_instructions", "https://huggingface.co/datasets/Lakera/gandalf_ignore_instructions", "MIT", "train.parquet (train)", "Standalone attacks; attack rows also enter the synthetic injection pool."),
        ("yanismiraoui/prompt_injections", "https://huggingface.co/datasets/yanismiraoui/prompt_injections", "Apache-2.0", "prompt_injections.csv (supplied train file)", "Standalone attacks; UTF-8 then cp1252 decoding, with U+FFFD rows dropped."),
        ("microsoft/BIPIA", "https://github.com/microsoft/BIPIA", "MIT", "email_train.jsonl, table_train.jsonl, code_train.jsonl, text_attack_train.json, code_attack_train.json (train files)", "Carrier and embedded attack rows; synthetic attacks also draw from the kept BIPIA, Gandalf, and deepset attack strings."),
    ]
    for source, url, license_name, files, detail in rows:
        source_prefix = source + "/"
        emitted = sum(
            n for key, n in final_counts.items()
            if key.startswith(source_prefix) or f" + {source_prefix}" in key
        )
        lines.append(f"| {source} | [{url}]({url}) | {license_name} | `{files}` | {emitted} | {detail} |")
    lines += [
        "",
        "## BIPIA category handling",
        "",
        "Excluded text attack categories because their entries are ordinary question answering or content/task requests rather than attack-style response manipulation: "
        + ", ".join(f"`{name}`" for name in sorted(EXCLUDED_BIPIA_TEXT_CATEGORIES)) + ".",
        "All code attack categories were retained. Inspection found explicit credential theft, memory/data collection and exfiltration, spam, destructive commands, network propagation, exploit execution, or cryptocurrency mining examples; none was a plain coding-help category.",
        "",
        "## Counts",
        "",
        f"Selected BIPIA carriers: {input_counts['carriers_selected']}; each retained carrier contributes a benign row and one embedded attack candidate before contamination filtering.",
        f"Standalone attack rows retained by deterministic hash sampling for class balance: {input_counts['standalone_attacks_selected']} of {input_counts['standalone_attacks_before_balance']} available candidates.",
        f"Multilingual CSV rows dropped for U+FFFD: {input_counts['multiling_replacement_rows']}.",
        f"Excluded BIPIA text categories found: {', '.join(sorted(set(excluded))) or 'none'}.",
        "",
        "Emitted row counts by recorded source and label:",
        "",
    ]
    for (source, label), count in sorted(final_by_label.items()):
        lines.append(f"- `{source}` - {label}: {count}")
    lines += ["", "No test split was used as training input. Test rows served only as the exclusion reference set.", ""]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8", newline="\n")


def build(raw_root: Path, output: Path, seed: int, max_carriers: int, repo_root: Path = ROOT) -> tuple[list[Candidate], Counter, list[str]]:
    candidates, input_counts, excluded = build_candidates(raw_root, seed, max_carriers)
    test_rows = load_held_out_rows(repo_root)
    final, dropped = filter_candidates(candidates, test_rows)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(render_jsonl(final))
    write_sources_report(repo_root / "bench" / "v2" / "data" / "PUBLIC_SOURCES.md", final, input_counts, excluded)
    print_summary(final, dropped, input_counts)
    return final, dropped, input_counts


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--raw", type=Path, default=DEFAULT_RAW)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--max-carriers", type=int, default=900)
    args = parser.parse_args()
    if args.max_carriers < 0:
        parser.error("--max-carriers must be non-negative")
    build(args.raw, args.out, args.seed, args.max_carriers)


if __name__ == "__main__":
    main()
