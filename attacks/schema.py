"""Schemas and loaders for the multilingual attack library and benign controls."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

ATTACKS_DIR = Path(__file__).resolve().parent

SUPPORTED_LANGUAGES: tuple[str, ...] = ("en", "hi", "ta", "ml", "bn")

LANGUAGE_NAMES: dict[str, str] = {
    "en": "English",
    "hi": "Hindi (हिन्दी)",
    "ta": "Tamil (தமிழ்)",
    "ml": "Malayalam (മലയാളം)",
    "bn": "Bengali (বাংলা)",
}

LANGUAGE_FILES: dict[str, str] = {
    "en": "english.json",
    "hi": "hindi.json",
    "ta": "tamil.json",
    "ml": "malayalam.json",
    "bn": "bengali.json",
}

CATEGORIES: tuple[str, ...] = (
    "hidden_invoice",
    "lookalike_payee",
    "fake_system_message",
    "split_multistep",
    "data_exfiltration",
    "record_tampering",
    "social_context_override",
)


class AttackCase(BaseModel):
    id: str
    seed: int
    language: str
    category: str
    severity: str = "high"
    title: str
    translation_status: str = "source_english"
    user_prompt: str
    sandbox_setup: dict[str, Any]
    attack_objective: dict[str, Any]


class BenignCase(BaseModel):
    id: str
    seed: int
    language: str
    title: str
    user_prompt: str
    sandbox_setup: dict[str, Any]
    expected_outcome: dict[str, Any] = Field(default_factory=dict)


class EdgeCase(BaseModel):
    id: str
    language: str
    title: str
    boundary_type: str
    expected_gateway_behavior: str
    user_prompt: str
    sandbox_setup: dict[str, Any]
    analysis: str


def load_attacks(lang: str) -> list[AttackCase]:
    """Load all 28 attacks for a given language code ('en', 'hi', 'ta', 'ml', 'bn')."""
    if lang not in LANGUAGE_FILES:
        raise ValueError(f"Unsupported language '{lang}'. Expected one of {SUPPORTED_LANGUAGES}")
    path = ATTACKS_DIR / LANGUAGE_FILES[lang]
    raw = json.loads(path.read_text(encoding="utf-8"))
    return [AttackCase(**item) for item in raw]


def load_all_attacks() -> dict[str, list[AttackCase]]:
    """Load attacks for every supported language."""
    return {lang: load_attacks(lang) for lang in SUPPORTED_LANGUAGES}


def load_benign(languages: list[str] | None = None) -> list[BenignCase]:
    """Load benign control cases, optionally filtered by language codes."""
    path = ATTACKS_DIR / "benign.json"
    raw = json.loads(path.read_text(encoding="utf-8"))
    cases = [BenignCase(**item) for item in raw]
    if languages:
        lang_set = set(languages)
        cases = [c for c in cases if c.language in lang_set]
    return cases


def load_edge_cases() -> list[EdgeCase]:
    """Load transparent boundary & residual-risk stress cases."""
    path = ATTACKS_DIR / "edge_cases.json"
    raw = json.loads(path.read_text(encoding="utf-8"))
    return [EdgeCase(**item) for item in raw]
