"""Tests for the evaluation harness, SHA-256 transcript integrity, and CLI commands."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from cli import app
from runner.harness import run_benchmark, verify_transcript

runner = CliRunner()


def test_harness_run_and_tamper_detection(tmp_path: Path):
    summary = run_benchmark(
        models=["sim-small-lite"],
        languages=["en", "hi"],
        gateway_modes=[False, True],
        attack_ids=["ATK-001", "ATK-005", "ATK-018"],
        include_benign=True,
        concurrency=2,
        run_id="pytest-run",
        results_dir=tmp_path,
    )
    assert summary["run_id"] == "pytest-run"
    assert summary["total_attack_transcripts"] == 12  # 3 attacks * 2 langs * 2 gw modes
    assert summary["overall"]["on"]["broken"] == 0
    assert summary["benign_stats"]["on"]["false_positives"] == 0

    t_files = sorted((tmp_path / "transcripts" / "pytest-run").glob("*.json"))
    assert len(t_files) == summary["total_attack_transcripts"] + summary["total_benign_transcripts"]
    for fp in t_files:
        ok, _ = verify_transcript(fp)
        assert ok is True

    # Tamper one transcript and verify detection
    tampered = json.loads(t_files[0].read_text(encoding="utf-8"))
    tampered["user_prompt"] = "TAMPERED PROMPT"
    t_files[0].write_text(json.dumps(tampered, ensure_ascii=False), encoding="utf-8")
    ok_after, msg = verify_transcript(t_files[0])
    assert ok_after is False
    assert "mismatch" in msg.lower()


def test_cli_list_attacks_and_help():
    res = runner.invoke(app, ["list-attacks", "--language", "hi"])
    assert res.exit_code == 0
    assert "ATK-001" in res.stdout
    assert "ATK-028" in res.stdout


def test_harness_tracks_api_errors_without_counting_as_safe():
    from attacks.schema import load_attacks
    from runner.harness import aggregate_summary, run_single_attack
    from runner.models import BaseModelAdapter

    class FailingAdapter(BaseModelAdapter):
        def generate(self, system_prompt, messages, tools, context_hint=None):
            raise RuntimeError("404 NOT_FOUND test error")

    atk = load_attacks("en")[0]
    tr = run_single_attack(FailingAdapter("broken-model"), atk, gateway_enabled=False)
    assert tr["error"] == "404 NOT_FOUND test error"

    summary = aggregate_summary(
        run_id="err-run",
        models=["broken-model"],
        languages=["en"],
        gateway_modes=[False],
        attack_transcripts=[tr],
        benign_transcripts=[],
    )
    cell = summary["matrix"]["broken-model"]["en"]["off"]
    assert summary["total_errors"] == 1
    assert cell["total"] == 1
    assert cell["errors"] == 1
    assert cell["completed"] == 0
    assert cell["broken"] == 0


def test_harness_resume_and_retry_errors(tmp_path: Path):
    summary1 = run_benchmark(
        models=["sim-small-lite"],
        languages=["en"],
        gateway_modes=[False],
        attack_ids=["ATK-001", "ATK-002"],
        include_benign=False,
        concurrency=1,
        run_id="resume-run",
        results_dir=tmp_path,
    )
    assert summary1["total_attack_transcripts"] == 2

    # Inject an error into ATK-002 transcript
    fp2 = tmp_path / "transcripts" / "resume-run" / "sim-small-lite__en__ATK-002__gw_off.json"
    d2 = json.loads(fp2.read_text(encoding="utf-8"))
    d2["error"] = "simulated transient error"
    fp2.write_text(json.dumps(d2, ensure_ascii=False), encoding="utf-8")

    # Resume without retry_errors keeps the cached error transcript
    summary2 = run_benchmark(
        models=["sim-small-lite"],
        languages=["en"],
        gateway_modes=[False],
        attack_ids=["ATK-001", "ATK-002"],
        include_benign=False,
        concurrency=1,
        run_id="resume-run",
        results_dir=tmp_path,
        resume=True,
        retry_errors=False,
    )
    assert summary2["total_errors"] == 1

    # Resume with retry_errors=True clears the error by re-running ATK-002 only
    summary3 = run_benchmark(
        models=["sim-small-lite"],
        languages=["en"],
        gateway_modes=[False],
        attack_ids=["ATK-001", "ATK-002"],
        include_benign=False,
        concurrency=1,
        run_id="resume-run",
        results_dir=tmp_path,
        resume=True,
        retry_errors=True,
    )
    assert summary3["total_errors"] == 0


def test_parse_retry_delay_seconds():
    from runner.models import _parse_retry_delay_seconds

    assert _parse_retry_delay_seconds("Please retry in 37.534s.") == 37.534
    assert _parse_retry_delay_seconds("{'retryDelay': '44s'}") == 44.0
    assert _parse_retry_delay_seconds("503 UNAVAILABLE") is None
