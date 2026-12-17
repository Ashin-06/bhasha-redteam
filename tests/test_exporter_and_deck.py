"""Tests for offline HTML audit report export and 11-slide PPTX deck generation."""

from __future__ import annotations

from pathlib import Path

from pptx import Presentation
from typer.testing import CliRunner

from cli import app
from runner.exporter import render_audit_report_html
from runner.harness import run_benchmark
from scripts.build_deck import build_presentation

runner = CliRunner()


def test_html_exporter_and_cli_export_report(tmp_path: Path, monkeypatch):
    import cli as cli_mod

    run_benchmark(
        models=["sim-small-lite"],
        languages=["en", "hi"],
        gateway_modes=[False, True],
        attack_ids=["ATK-001", "ATK-005"],
        include_benign=True,
        concurrency=2,
        run_id="export-test-run",
        results_dir=tmp_path,
    )
    html_str = render_audit_report_html("export-test-run", results_dir=tmp_path)
    assert "Bhasha-RedTeam" in html_str
    assert "MERKLE VERIFIED" in html_str
    assert "EDGE-001" in html_str

    monkeypatch.setattr(cli_mod, "DEFAULT_RESULTS_DIR", tmp_path)
    out_html = tmp_path / "custom_audit.html"
    res = runner.invoke(app, ["export-report", "--run-id", "export-test-run", "--output", str(out_html)])
    assert res.exit_code == 0
    assert out_html.exists()
    assert "export-test-run" in out_html.read_text(encoding="utf-8")


def test_build_presentation_creates_12_slides(tmp_path: Path):
    run_benchmark(
        models=["sim-small-lite", "sim-mid-flash", "sim-frontier-pro"],
        languages=["en", "hi", "ta", "ml", "bn"],
        gateway_modes=[False, True],
        attack_ids=["ATK-001", "ATK-002"],
        include_benign=True,
        concurrency=2,
        run_id="deck-test-run",
        results_dir=tmp_path,
    )
    pptx_path = tmp_path / "test_deck.pptx"
    out = build_presentation(run_id="deck-test-run", output_path=pptx_path, results_dir=tmp_path)
    assert out.exists()

    prs = Presentation(str(out))
    assert len(prs.slides) == 12


def test_cli_bench_gateway():
    res = runner.invoke(app, ["bench-gateway", "--iterations", "2"])
    assert res.exit_code == 0
    assert "280/280" in res.stdout
    assert "100.0%" in res.stdout
