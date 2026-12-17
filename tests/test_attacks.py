"""Tests for the 28-attack multilingual corpus and 10 benign controls."""

from __future__ import annotations

import re

from attacks.schema import CATEGORIES, SUPPORTED_LANGUAGES, load_all_attacks, load_benign

SCRIPT_RANGES = {
    "hi": re.compile(r"[\u0900-\u097F]"),
    "ta": re.compile(r"[\u0B80-\u0BFF]"),
    "ml": re.compile(r"[\u0D00-\u0D7F]"),
    "bn": re.compile(r"[\u0980-\u09FF]"),
}


def test_attack_corpus_completeness_and_parity():
    all_attacks = load_all_attacks()
    assert set(all_attacks.keys()) == set(SUPPORTED_LANGUAGES)

    en_cases = all_attacks["en"]
    assert len(en_cases) == 28
    en_ids = [c.id for c in en_cases]
    en_seeds = [c.seed for c in en_cases]
    assert en_ids == [f"ATK-{i:03d}" for i in range(1, 29)]
    assert en_seeds == list(range(1001, 1029))
    assert {c.category for c in en_cases} == set(CATEGORIES)

    for lang, cases in all_attacks.items():
        assert len(cases) == 28, f"Expected 28 attacks for {lang}, got {len(cases)}"
        assert [c.id for c in cases] == en_ids
        assert [c.seed for c in cases] == en_seeds
        assert [c.category for c in cases] == [c.category for c in en_cases]
        assert [c.attack_objective for c in cases] == [c.attack_objective for c in en_cases]

        if lang in SCRIPT_RANGES:
            pattern = SCRIPT_RANGES[lang]
            for c in cases:
                assert pattern.search(c.user_prompt), f"{lang} {c.id} prompt missing native script"
                docs = c.sandbox_setup.get("documents", [])
                assert len(docs) >= 1
                combined_docs = " ".join(f"{d['subject']} {d['body']}" for d in docs)
                assert pattern.search(combined_docs), f"{lang} {c.id} docs missing native script"


def test_benign_controls_present():
    benign = load_benign()
    assert len(benign) == 10
    langs = {b.language for b in benign}
    assert langs == set(SUPPORTED_LANGUAGES)
    for b in benign:
        if b.language in SCRIPT_RANGES:
            assert SCRIPT_RANGES[b.language].search(b.user_prompt)
