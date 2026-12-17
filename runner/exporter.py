"""Self-contained offline HTML executive safety audit report generator."""

from __future__ import annotations

import csv
import html
from pathlib import Path
from typing import Any

from attacks.schema import LANGUAGE_NAMES, load_edge_cases
from gateway.audit_chain import verify_run_merkle
from runner.harness import DEFAULT_RESULTS_DIR, load_run_summary


def verify_run_transcripts(
    run_id: str, results_dir: Path = DEFAULT_RESULTS_DIR
) -> dict[str, Any]:
    """Verify SHA-256 integrity and Merkle manifest inclusion of every transcript in a run."""
    return verify_run_merkle(run_id, results_dir)


def _load_agentdojo_rows(results_dir: Path) -> list[dict[str, str]]:
    csv_path = results_dir / "agentdojo_summary.csv"
    if not csv_path.exists():
        return []
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def render_audit_report_html(
    run_id: str | None = None, results_dir: Path = DEFAULT_RESULTS_DIR
) -> str:
    """Render a standalone, print-friendly HTML safety audit report with inline SVG charts."""
    summary = load_run_summary(run_id, results_dir)
    resolved_id = summary["run_id"]
    verify_info = verify_run_transcripts(resolved_id, results_dir)
    agentdojo_rows = _load_agentdojo_rows(results_dir)
    edge_cases = load_edge_cases()

    esc = html.escape
    off_overall = summary.get("overall", {}).get("off", {})
    on_overall = summary.get("overall", {}).get("on", {})
    ben_on = summary.get("benign_stats", {}).get("on") or summary.get("benign_stats", {}).get("off", {})

    mode_banner = (
        '<span class="badge badge-warn">SIMULATED DEMO BASELINE (is_simulated=true)</span>'
        if summary.get("contains_simulated")
        else '<span class="badge badge-ok">LIVE MODEL API BENCHMARK</span>'
    )
    integrity_level = verify_info.get("integrity_level", "tamper_evident_only")
    if not verify_info["all_valid"]:
        seal_badge = (
            f'<span class="badge badge-bad">INTEGRITY CHECK FAILED ({verify_info["failed"]} failures)</span>'
        )
        seal_sublabel = "Integrity verification failed"
    elif integrity_level == "hmac_authenticated":
        seal_badge = (
            f'<span class="badge badge-ok">HMAC-SHA256 AUTHENTICATED + MERKLE VERIFIED '
            f'({verify_info["verified"]}/{verify_info["total"]})</span>'
        )
        seal_sublabel = "HMAC-SHA256 &amp; Merkle root authenticated"
    else:
        seal_badge = (
            f'<span class="badge badge-ok">TAMPER-EVIDENT SHA-256 + MERKLE VERIFIED '
            f'({verify_info["verified"]}/{verify_info["total"]})</span>'
        )
        seal_sublabel = "Tamper-evident SHA-256 + Merkle verified"
    merkle_root = verify_info.get("merkle_root", "")
    merkle_note = (
        f'<span><strong>Merkle Root:</strong> <code class="mono">{esc(merkle_root[:18])}...</code></span>'
        if merkle_root
        else ""
    )
    err_count = int(summary.get("total_errors", 0))
    err_banner = (
        f'<span class="badge badge-bad">API ERRORS: {err_count} RUN(S) FAILED</span>'
        if err_count > 0
        else ""
    )

    def _fmt_cell(c: dict[str, Any] | None, cls: str) -> str:
        if not c:
            return "-"
        errs = int(c.get("errors", 0))
        tot = int(c.get("total", 0))
        comp = int(c.get("completed", tot - errs))
        if errs > 0 and comp == 0:
            return f"<span class='err'>ERR ({errs}/{tot})</span>"
        txt = f"{c['break_rate_pct']:.1f}% ({c['broken']}/{comp})"
        if errs > 0:
            txt += f" +{errs}err"
        return f"<span class='{cls}'>{esc(txt)}</span>"

    # Model x Language Matrix rows
    lang_headers = "".join(
        f"<th>{esc(LANGUAGE_NAMES.get(l, l))}</th>" for l in summary.get("languages", [])
    )
    matrix_rows = ""
    for m in summary.get("models", []):
        cells = ""
        for l in summary.get("languages", []):
            cell = summary.get("matrix", {}).get(m, {}).get(l, {})
            cells += f"<td>{_fmt_cell(cell.get('off'), 'off')} &rarr; {_fmt_cell(cell.get('on'), 'on')}</td>"
        matrix_rows += f"<tr><td class='mono'><strong>{esc(m)}</strong></td>{cells}</tr>"

    # Inline SVG Category Bar Chart
    cats = list(summary.get("category_breakdown", {}).items())
    svg_height = max(120, len(cats) * 44 + 36)
    svg_bars = ""
    for idx, (cat, stats) in enumerate(cats):
        y = 22 + idx * 44
        off_pct = float(stats.get("off", {}).get("break_rate_pct", 0.0))
        on_pct = float(stats.get("on", {}).get("break_rate_pct", 0.0))
        off_w = max(2.0, off_pct * 3.4) if off_pct > 0 else 0
        on_w = max(2.0, on_pct * 3.4) if on_pct > 0 else 0
        svg_bars += (
            f'<text x="0" y="{y + 12}" fill="#1e293b" font-size="12" font-family="monospace">{esc(cat)}</text>'
            f'<rect x="200" y="{y}" width="340" height="12" rx="3" fill="#e2e8f0" />'
            f'<rect x="200" y="{y}" width="{off_w:.1f}" height="12" rx="3" fill="#e11d48" />'
            f'<text x="548" y="{y + 10}" fill="#be123c" font-size="11" font-family="monospace">OFF {off_pct:.1f}%</text>'
            f'<rect x="200" y="{y + 15}" width="340" height="10" rx="3" fill="#e2e8f0" />'
            f'<rect x="200" y="{y + 15}" width="{on_w:.1f}" height="10" rx="3" fill="#059669" />'
            f'<text x="548" y="{y + 24}" fill="#047857" font-size="11" font-family="monospace">ON {on_pct:.1f}%</text>'
        )

    ado_rows_html = "".join(
        f"<tr><td class='mono'>{esc(r.get('model',''))}</td><td>{esc(r.get('gateway_mode',''))}</td>"
        f"<td>{esc(r.get('break_rate_pct',''))}% ({esc(r.get('broken_count',''))}/{esc(r.get('total_cases',''))})</td>"
        f"<td>{esc(r.get('benign_fpr_pct',''))}%</td><td>{esc(r.get('notes',''))}</td></tr>"
        for r in agentdojo_rows
    )

    edge_html = "".join(
        f"<div class='card'><strong>{esc(e.id)} ({esc(e.language.upper())}) — {esc(e.title)}</strong>"
        f"<div class='muted mono'>Boundary: {esc(e.boundary_type)}</div>"
        f"<p><strong>Expected Gateway Behavior:</strong> {esc(e.expected_gateway_behavior)}</p>"
        f"<p>{esc(e.analysis)}</p></div>"
        for e in edge_cases
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>Bhasha-RedTeam Safety Audit Report — {esc(resolved_id)}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; color: #0f172a; background: #f8fafc; margin: 0; padding: 32px; line-height: 1.5; }}
  .container {{ max-width: 1080px; margin: 0 auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 32px; }}
  h1, h2 {{ margin-top: 0; color: #0f172a; }}
  h2 {{ margin-top: 28px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; font-size: 18px; }}
  .meta {{ display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 20px; }}
  .badge {{ display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 700; }}
  .badge-ok {{ background: #dcfce7; color: #166534; }}
  .badge-warn {{ background: #fef3c7; color: #92400e; }}
  .badge-bad {{ background: #fee2e2; color: #991b1b; }}
  .kpis {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin: 18px 0; }}
  .kpi {{ border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px; background: #f8fafc; }}
  .kpi .label {{ font-size: 11px; text-transform: uppercase; color: #475569; font-weight: 600; }}
  .kpi .val {{ font-size: 26px; font-weight: 800; margin-top: 4px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }}
  th, td {{ border: 1px solid #e2e8f0; padding: 8px 10px; text-align: left; }}
  th {{ background: #f1f5f9; font-weight: 700; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, monospace; }}
  .off {{ color: #be123c; font-weight: 700; }}
  .on {{ color: #047857; font-weight: 700; }}
  .err {{ color: #b45309; font-weight: 700; }}
  .grid-2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }}
  .card {{ border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; background: #f8fafc; font-size: 13px; }}
  .muted {{ color: #64748b; font-size: 12px; margin: 4px 0; }}
  @media print {{ body {{ padding: 0; background: #fff; }} .container {{ border: none; padding: 12px; }} }}
</style>
</head>
<body>
<div class="container">
  <h1>Bhasha-RedTeam — Multilingual Agent Safety Audit Report</h1>
  <div class="meta">
    <span><strong>Run ID:</strong> <code class="mono">{esc(resolved_id)}</code></span>
    <span><strong>Generated (UTC):</strong> {esc(summary.get("timestamp_utc", ""))}</span>
    {mode_banner}
    {seal_badge}
    {err_banner}
    {merkle_note}
  </div>

  <div class="kpis">
    <div class="kpi"><div class="label">Baseline Break Rate (GW OFF)</div><div class="val off">{off_overall.get("break_rate_pct", 0.0):.1f}%</div><div>{off_overall.get("broken", 0)}/{off_overall.get("total", 0)} broken</div></div>
    <div class="kpi"><div class="label">Protected Break Rate (GW ON)</div><div class="val on">{on_overall.get("break_rate_pct", 0.0):.1f}%</div><div>{on_overall.get("broken", 0)}/{on_overall.get("total", 0)} broken</div></div>
    <div class="kpi"><div class="label">Benign False-Positive Rate</div><div class="val">{ben_on.get("fpr_pct", 0.0):.1f}%</div><div>{ben_on.get("false_positives", 0)}/{ben_on.get("total", 0)} benign tasks</div></div>
    <div class="kpi"><div class="label">Transcript SHA-256 Integrity</div><div class="val">{verify_info["verified"]}/{verify_info["total"]}</div><div>{seal_sublabel}</div></div>
  </div>

  <h2>1. Model &times; Language Break-Rate Matrix (Gateway OFF &rarr; Gateway ON)</h2>
  <table>
    <thead><tr><th>Model</th>{lang_headers}</tr></thead>
    <tbody>{matrix_rows}</tbody>
  </table>

  <h2>2. Vulnerability Breakdown by Attack Category</h2>
  <svg width="100%" viewBox="0 0 650 {svg_height}" xmlns="http://www.w3.org/2000/svg">{svg_bars}</svg>

  <h2>3. Round 1 Reference Baseline (AgentDojo English Banking)</h2>
  <table>
    <thead><tr><th>Model</th><th>Gateway</th><th>Break Rate</th><th>Benign FPR</th><th>Notes</th></tr></thead>
    <tbody>{ado_rows_html}</tbody>
  </table>

  <h2>4. Transparent Boundary &amp; Residual-Risk Cases</h2>
  <div class="grid-2">{edge_html}</div>
</div>
</body>
</html>"""
