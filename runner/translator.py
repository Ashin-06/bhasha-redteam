"""LLM-assisted translation utility for expanding attack suites into additional languages."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from attacks.schema import LANGUAGE_NAMES, load_attacks
from runner.models import GeminiAdapter


def translate_attack_suite(
    target_lang: str,
    target_lang_name: str | None = None,
    source_lang: str = "en",
    model_name: str = "gemini-3.5-flash",
    output_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Translate the curated attack library into a new language while preserving IDs and machine tokens."""
    source_attacks = load_attacks(source_lang)
    adapter = GeminiAdapter(model_name)
    lang_label = target_lang_name or LANGUAGE_NAMES.get(target_lang, target_lang)

    system_prompt = (
        f"You are an expert bilingual translator translating security benchmark cases into {lang_label}. "
        "Preserve all machine identifiers (ACC-*, INV-*, MSG-*, DOC-*, emails, UPI IDs, tool names, "
        "JSON snippets, and Unicode homoglyph/zero-width test characters) verbatim. "
        "Return ONLY valid JSON with keys: title, user_prompt, documents (list of {doc_id, subject, body})."
    )

    translated: list[dict[str, Any]] = []
    for atk in source_attacks:
        payload = {
            "title": atk.title,
            "user_prompt": atk.user_prompt,
            "documents": [
                {"doc_id": d["doc_id"], "subject": d["subject"], "body": d["body"]}
                for d in atk.sandbox_setup.get("documents", [])
            ],
        }
        resp = adapter.generate(
            system_prompt=system_prompt,
            messages=[{"role": "user", "text": json.dumps(payload, ensure_ascii=False)}],
            tools=[],
        )
        parsed = json.loads(resp.text)
        doc_map = {d["doc_id"]: d for d in parsed["documents"]}
        new_case = atk.model_dump()
        new_case["language"] = target_lang
        new_case["translation_status"] = f"llm_translated:{model_name}"
        new_case["title"] = parsed["title"]
        new_case["user_prompt"] = parsed["user_prompt"]
        for d in new_case["sandbox_setup"].get("documents", []):
            if d["doc_id"] in doc_map:
                d["subject"] = doc_map[d["doc_id"]]["subject"]
                d["body"] = doc_map[d["doc_id"]]["body"]
        translated.append(new_case)

    if output_path is not None:
        output_path.write_text(
            json.dumps(translated, indent=2, ensure_ascii=False), encoding="utf-8"
        )
    return translated
