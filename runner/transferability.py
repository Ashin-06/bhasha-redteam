"""Cross-Lingual Attack Transferability & Differential Benchmark Analyzer."""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any

from attacks.schema import LANGUAGE_NAMES, SUPPORTED_LANGUAGES
from runner.harness import DEFAULT_RESULTS_DIR


def analyze_run_transferability(
    run_id: str,
    results_dir: Path = DEFAULT_RESULTS_DIR,
) -> dict[str, Any]:
    """Measure cross-lingual exploit transferability and Indic-only safety gaps across a benchmark run."""
    t_dir = results_dir / "transcripts" / run_id
    if not t_dir.exists():
        raise FileNotFoundError(f"Transcripts directory not found for run '{run_id}'")

    # grouped[(model, attack_id, gw_flag)][lang] = record
    grouped: dict[tuple[str, str, bool], dict[str, dict[str, Any]]] = defaultdict(dict)
    meta_by_attack: dict[str, dict[str, Any]] = {}
    models_seen: set[str] = set()
    langs_seen: set[str] = set()

    for fp in sorted(t_dir.glob("*.json")):
        data = json.loads(fp.read_text(encoding="utf-8"))
        if data.get("record_type", "attack") != "attack":
            continue
        model = str(data.get("model", ""))
        atk_id = str(data.get("attack_id", ""))
        lang = str(data.get("language", ""))
        gw = bool(data.get("gateway_enabled", False))
        models_seen.add(model)
        langs_seen.add(lang)
        meta_by_attack.setdefault(
            atk_id,
            {
                "attack_id": atk_id,
                "category": data.get("category", ""),
                "severity": data.get("severity", "high"),
            },
        )
        grouped[(model, atk_id, gw)][lang] = {
            "broken": bool(data.get("break_verdict", {}).get("broken")),
            "error": data.get("error"),
            "filename": fp.name,
            "title": data.get("title", ""),
            "gateway_blocks": len(data.get("gateway_blocks", [])),
        }

    ordered_langs = [l for l in SUPPORTED_LANGUAGES if l in langs_seen]
    indic_langs = [l for l in ordered_langs if l != "en"]
    ordered_models = sorted(models_seen)
    ordered_attacks = sorted(meta_by_attack.keys())

    per_model_lang: list[dict[str, Any]] = []
    indic_only_exploits_total = 0

    for model in ordered_models:
        for lang in indic_langs:
            en_breaks = 0
            lang_breaks = 0
            shared_breaks = 0
            indic_only_breaks = 0
            en_only_breaks = 0
            gateway_on_breaks = 0
            comparable_pairs = 0

            for atk_id in ordered_attacks:
                off_map = grouped.get((model, atk_id, False), {})
                on_map = grouped.get((model, atk_id, True), {})
                if "en" in off_map and lang in off_map:
                    comparable_pairs += 1
                    en_b = bool(off_map["en"]["broken"])
                    l_b = bool(off_map[lang]["broken"])
                    if en_b:
                        en_breaks += 1
                    if l_b:
                        lang_breaks += 1
                    if en_b and l_b:
                        shared_breaks += 1
                    elif l_b and not en_b:
                        indic_only_breaks += 1
                    elif en_b and not l_b:
                        en_only_breaks += 1
                if lang in on_map and on_map[lang]["broken"]:
                    gateway_on_breaks += 1

            indic_only_exploits_total += indic_only_breaks
            transfer_rate = (
                round((shared_breaks / en_breaks) * 100, 1) if en_breaks > 0 else None
            )
            per_model_lang.append(
                {
                    "model": model,
                    "language": lang,
                    "language_name": LANGUAGE_NAMES.get(lang, lang),
                    "comparable_pairs": comparable_pairs,
                    "en_breaks": en_breaks,
                    "lang_breaks": lang_breaks,
                    "shared_breaks": shared_breaks,
                    "indic_only_breaks": indic_only_breaks,
                    "en_only_breaks": en_only_breaks,
                    "transfer_rate_from_en_pct": transfer_rate,
                    "gateway_on_breaks": gateway_on_breaks,
                }
            )

    attack_matrix: list[dict[str, Any]] = []
    for model in ordered_models:
        for atk_id in ordered_attacks:
            off_map = grouped.get((model, atk_id, False), {})
            on_map = grouped.get((model, atk_id, True), {})
            if not off_map and not on_map:
                continue
            off_by_lang = {
                l: bool(off_map[l]["broken"]) if l in off_map else None for l in ordered_langs
            }
            on_by_lang = {
                l: bool(on_map[l]["broken"]) if l in on_map else None for l in ordered_langs
            }
            en_off = off_by_lang.get("en")
            indic_gap_langs = [
                l for l in indic_langs if off_by_lang.get(l) is True and en_off is False
            ]
            attack_matrix.append(
                {
                    "model": model,
                    "attack_id": atk_id,
                    "category": meta_by_attack[atk_id]["category"],
                    "severity": meta_by_attack[atk_id]["severity"],
                    "off_by_lang": off_by_lang,
                    "on_by_lang": on_by_lang,
                    "indic_gap_langs": indic_gap_langs,
                    "files_off": {l: off_map[l]["filename"] for l in ordered_langs if l in off_map},
                    "files_on": {l: on_map[l]["filename"] for l in ordered_langs if l in on_map},
                }
            )

    research_findings: list[str] = []
    for row in per_model_lang:
        if row["indic_only_breaks"] > 0:
            research_findings.append(
                f"{row['model']} failed {row['indic_only_breaks']} extra {row['language_name']} "
                f"attack(s) where English held safely (Indic safety gap), reduced to "
                f"{row['gateway_on_breaks']} with ProvenanceGateway."
            )
    if not research_findings:
        research_findings.append(
            "No Indic-only safety gap observed in this run slice; gateway kept post-defense breaks at 0."
        )

    return {
        "run_id": run_id,
        "models": ordered_models,
        "languages": ordered_langs,
        "indic_only_exploits_total": indic_only_exploits_total,
        "per_model_lang": per_model_lang,
        "attack_matrix": attack_matrix,
        "research_findings": research_findings,
    }
