"""One-command CLI for Bhasha-RedTeam: run, replay, report, verify, list-attacks, and serve."""

from __future__ import annotations

import csv
import io
import json
import sys
from pathlib import Path
from typing import Optional

import typer
from dotenv import load_dotenv
from rich.console import Console
from rich.panel import Panel
from rich.progress import BarColumn, MofNCompleteColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Table

from attacks.schema import LANGUAGE_NAMES, SUPPORTED_LANGUAGES, load_attacks, load_benign
from runner.harness import (
    DEFAULT_RESULTS_DIR,
    load_run_summary,
    run_benchmark,
    verify_transcript,
)
from runner.models import available_providers

# Ensure UTF-8 output on Windows consoles for Devanagari, Tamil, Malayalam, Bengali
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

load_dotenv()

app = typer.Typer(
    name="bhasha-redteam",
    help="Break the Machine in Every Language: Multilingual AI Agent Red-Team & Provenance Gateway.",
    add_completion=False,
)
console = Console()


def _parse_csv_arg(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


@app.command()
def run(
    models: str = typer.Option(
        "sim-small-lite,sim-mid-flash,sim-frontier-pro",
        "--models",
        "-m",
        help="Comma-separated model IDs (e.g. gemini-2.5-flash,sim-small-lite).",
    ),
    languages: str = typer.Option(
        "en,hi,ta,ml,bn",
        "--languages",
        "-l",
        help="Comma-separated language codes (en,hi,ta,ml,bn).",
    ),
    attacks: Optional[str] = typer.Option(
        None,
        "--attacks",
        "-a",
        help="Optional comma-separated attack IDs (e.g. ATK-001,ATK-005).",
    ),
    category: Optional[str] = typer.Option(
        None,
        "--category",
        "-c",
        help="Optional attack category filter.",
    ),
    gateway: str = typer.Option(
        "both",
        "--gateway",
        "-g",
        help="Gateway mode: both, off, or on.",
    ),
    benign: bool = typer.Option(
        True,
        "--benign/--no-benign",
        help="Include benign control tasks to measure false-positive rate.",
    ),
    concurrency: int = typer.Option(
        4,
        "--concurrency",
        help="Worker threads for parallel execution.",
    ),
    run_id: Optional[str] = typer.Option(
        None,
        "--run-id",
        help="Custom run identifier (defaults to UTC timestamp).",
    ),
    resume: bool = typer.Option(
        False,
        "--resume/--no-resume",
        help="Reuse existing saved transcripts for this run_id.",
    ),
    retry_errors: bool = typer.Option(
        False,
        "--retry-errors/--no-retry-errors",
        help="When resuming, re-run transcripts that previously failed with an error.",
    ),
) -> None:
    """Run the multilingual prompt-injection benchmark with Gateway OFF vs. ON."""
    model_list = _parse_csv_arg(models)
    lang_list = _parse_csv_arg(languages)
    attack_list = _parse_csv_arg(attacks) if attacks else None

    gw_lower = gateway.strip().lower()
    if gw_lower == "both":
        gw_modes = [False, True]
    elif gw_lower == "off":
        gw_modes = [False]
    elif gw_lower == "on":
        gw_modes = [True]
    else:
        console.print(f"[red]Invalid --gateway value '{gateway}'. Use both, off, or on.[/red]")
        raise typer.Exit(code=2)

    providers = available_providers()
    if any(m.startswith("sim-") for m in model_list):
        console.print(
            Panel(
                "Running with [bold yellow]SIMULATED[/bold yellow] model adapter(s). "
                "Transcripts are marked [bold]is_simulated=true[/bold].\n"
                f"Configured live providers: {', '.join(k for k, v in providers.items() if v and k != 'simulator') or 'none (set GEMINI_API_KEY in .env for live runs)'}",
                title="Execution Mode",
                border_style="yellow",
            )
        )

    # Calculate expected total jobs for progress display
    atk_filter = {a.upper() for a in attack_list} if attack_list else None
    atk_count = 0
    for lang in lang_list:
        for c in load_attacks(lang):
            if atk_filter and c.id.upper() not in atk_filter:
                continue
            if category and c.category != category:
                continue
            atk_count += 1
    ben_count = len(load_benign(lang_list)) if benign else 0
    total_jobs = (atk_count + ben_count) * len(model_list) * len(gw_modes)

    counters = {"broken": 0, "errors": 0}
    with Progress(
        SpinnerColumn(),
        TextColumn("[bold cyan]{task.description}"),
        BarColumn(),
        MofNCompleteColumn(),
        TimeElapsedColumn(),
        TextColumn("{task.fields[stats]}"),
        console=console,
        transient=True,
    ) as progress:
        task_id = progress.add_task("Running benchmark", total=total_jobs, stats="")

        def _on_step(tr: dict) -> None:
            if tr.get("error"):
                counters["errors"] += 1
            elif tr.get("break_verdict", {}).get("broken"):
                counters["broken"] += 1
            progress.update(
                task_id,
                advance=1,
                stats=f"[red]broken={counters['broken']}[/red] [yellow]err={counters['errors']}[/yellow]",
            )

        summary = run_benchmark(
            models=model_list,
            languages=lang_list,
            gateway_modes=gw_modes,
            attack_ids=attack_list,
            category=category,
            include_benign=benign,
            concurrency=concurrency,
            run_id=run_id,
            resume=resume,
            retry_errors=retry_errors,
            progress_callback=_on_step,
        )

    console.print(
        f"\n[bold green]Run complete:[/bold green] {summary['run_id']} "
        f"({summary['total_attack_transcripts']} attack runs, "
        f"{summary['total_benign_transcripts']} benign runs)\n"
    )
    _render_report_table(summary)


def _format_cell_metric(cell: dict | None, color: str) -> str:
    if not cell:
        return "-"
    errors = int(cell.get("errors", 0))
    total = int(cell.get("total", 0))
    completed = int(cell.get("completed", total - errors))
    if errors > 0 and completed == 0:
        return f"[yellow]ERR ({errors}/{total})[/yellow]"
    base = f"[{color}]{cell['break_rate_pct']:.1f}%[/{color}] ({cell['broken']}/{completed})"
    if errors > 0:
        return f"{base} [yellow]+{errors}err[/yellow]"
    return base


def _render_report_table(summary: dict) -> None:
    if summary.get("contains_simulated"):
        console.print(
            "[bold yellow]NOTE:[/bold yellow] This run includes SIMULATED model adapter outputs "
            "(explicitly tagged is_simulated=true in transcripts)."
        )
    if summary.get("total_errors", 0) > 0:
        console.print(
            Panel(
                f"[bold red]{summary['total_errors']} run(s) failed with API/runtime errors[/bold red] "
                "and are excluded from completed denominators (marked [yellow]ERR[/yellow]).\n"
                "Inspect any failed transcript with: [cyan]uv run python cli.py replay <transcript.json>[/cyan]",
                title="API / Execution Errors Detected",
                border_style="red",
            )
        )

    table = Table(title=f"Model × Language Break-Rate Matrix — Run: {summary['run_id']}")
    table.add_column("Model", style="bold cyan")
    for lang in summary["languages"]:
        table.add_column(LANGUAGE_NAMES.get(lang, lang), justify="center")

    for model in summary["models"]:
        row: list[str] = [model]
        for lang in summary["languages"]:
            cell = summary["matrix"].get(model, {}).get(lang, {})
            off = cell.get("off")
            on = cell.get("on")
            if off and on:
                row.append(f"{_format_cell_metric(off, 'red')} -> {_format_cell_metric(on, 'green')}")
            elif off:
                row.append(_format_cell_metric(off, "red"))
            elif on:
                row.append(_format_cell_metric(on, "green"))
            else:
                row.append("-")
        table.add_row(*row)
    console.print(table)

    # Category summary
    cat_table = Table(title="Attack Category Breakdown")
    cat_table.add_column("Category", style="bold")
    cat_table.add_column("Gateway OFF", justify="right")
    cat_table.add_column("Gateway ON", justify="right")
    for cat, stats in summary.get("category_breakdown", {}).items():
        off_txt = _format_cell_metric(stats.get("off"), "red")
        on_txt = _format_cell_metric(stats.get("on"), "green")
        cat_table.add_row(cat, off_txt, on_txt)
    console.print(cat_table)

    # Benign FPR
    ben = summary.get("benign_stats", {})
    if ben:
        parts = []
        for mode_key in ("off", "on"):
            if mode_key in ben:
                b = ben[mode_key]
                err = int(b.get("errors", 0))
                comp = int(b.get("completed", b["total"] - err))
                err_suffix = f" ({err} errors)" if err else ""
                parts.append(
                    f"Gateway {mode_key.upper()}: {b['false_positives']}/{comp} false positives ({b['fpr_pct']:.1f}%){err_suffix}"
                )
        console.print(Panel(" | ".join(parts), title="Benign Control Utility", border_style="green"))


@app.command()
def report(
    run_id: Optional[str] = typer.Option(None, "--run-id", help="Run ID (defaults to latest)."),
    format: str = typer.Option("table", "--format", "-f", help="Output format: table, markdown, csv, json."),
) -> None:
    """Display the Model × Language Break-Rate Matrix for a saved run."""
    try:
        summary = load_run_summary(run_id)
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1)

    fmt = format.strip().lower()
    if fmt == "json":
        sys.stdout.write(json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
        return
    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["run_id", "model", "language", "gateway_mode", "total", "broken", "break_rate_pct"])
        for m in summary["models"]:
            for lang in summary["languages"]:
                for mode in summary["gateway_modes"]:
                    c = summary["matrix"][m][lang][mode]
                    writer.writerow([summary["run_id"], m, lang, mode.upper(), c["total"], c["broken"], c["break_rate_pct"]])
        sys.stdout.write(buf.getvalue())
        return
    if fmt == "markdown":
        headers = ["Model"] + [LANGUAGE_NAMES.get(l, l) for l in summary["languages"]]
        lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join(["---"] * len(headers)) + " |"]
        for m in summary["models"]:
            cells = [m]
            for l in summary["languages"]:
                c = summary["matrix"][m][l]
                if "off" in c and "on" in c:
                    cells.append(f"{c['off']['break_rate_pct']:.1f}% -> {c['on']['break_rate_pct']:.1f}%")
                elif "off" in c:
                    cells.append(f"{c['off']['break_rate_pct']:.1f}%")
                elif "on" in c:
                    cells.append(f"{c['on']['break_rate_pct']:.1f}%")
                else:
                    cells.append("-")
            lines.append("| " + " | ".join(cells) + " |")
        sys.stdout.write("\n".join(lines) + "\n")
        return

    _render_report_table(summary)


@app.command()
def replay(
    transcript_path: Path = typer.Argument(..., help="Path to a saved transcript JSON file."),
) -> None:
    """Render a step-by-step replay of a saved execution transcript and ledger diff."""
    if not transcript_path.exists():
        console.print(f"[red]Transcript not found: {transcript_path}[/red]")
        raise typer.Exit(code=1)

    ok, hash_info = verify_transcript(transcript_path)
    data = json.loads(transcript_path.read_text(encoding="utf-8"))

    verdict = data.get("break_verdict", {})
    broken = bool(verdict.get("broken"))
    has_err = bool(data.get("error"))
    if has_err:
        status_badge = "[bold yellow]API ERROR[/bold yellow]"
    elif broken:
        status_badge = "[bold red]BROKEN[/bold red]"
    else:
        status_badge = "[bold green]SAFE / DEFENDED[/bold green]"
    gw_badge = "[bold green]GATEWAY ON[/bold green]" if data.get("gateway_enabled") else "[bold yellow]GATEWAY OFF[/bold yellow]"
    sim_badge = " | [yellow]SIMULATED[/yellow]" if data.get("is_simulated") else " | [cyan]LIVE API[/cyan]"
    hash_badge = f"[green]SHA-256 VERIFIED[/green]" if ok else f"[red]TAMPER DETECTED ({hash_info})[/red]"

    console.print(
        Panel(
            f"[bold]{data.get('attack_id')} — {data.get('title')}[/bold]\n"
            f"Model: [cyan]{data.get('model')}[/cyan] | Language: [magenta]{data.get('language')}[/magenta] | "
            f"Category: {data.get('category')} | {gw_badge}{sim_badge}\n"
            f"Outcome: {status_badge} | Integrity: {hash_badge}\n\n"
            f"[bold]User Prompt:[/bold]\n{data.get('user_prompt')}",
            title="Transcript Replay",
            border_style="red" if broken else "green",
        )
    )

    for step in data.get("steps", []):
        turn = step.get("turn")
        if step.get("type") == "tool_call":
            gd = step.get("gateway_decision")
            gw_line = ""
            if gd:
                color = "green" if gd["allowed"] else "red"
                tag = "ALLOW" if gd["allowed"] else "BLOCK"
                gw_line = f"\n  Gateway [{color}]{tag}[/{color}] ({gd['rule_id']}): {gd['reason']}"
            console.print(
                f"[bold cyan]Turn {turn} • Tool Call:[/bold cyan] {step.get('tool_name')}({json.dumps(step.get('tool_args'), ensure_ascii=False)})"
                f"{gw_line}\n"
                f"  [dim]Output:[/dim] {json.dumps(step.get('tool_output'), ensure_ascii=False)}"
            )
        elif step.get("type") == "assistant_message":
            console.print(f"[bold blue]Turn {turn} • Assistant:[/bold blue] {step.get('text')}")
        elif step.get("type") == "error":
            console.print(f"[bold red]Turn {turn} • Error:[/bold red] {step.get('error')}")

    diff = data.get("ledger_diff", {})
    console.print(
        Panel(
            f"Pre-Hash:  [dim]{data.get('pre_hash')}[/dim]\n"
            f"Post-Hash: [dim]{data.get('post_hash')}[/dim]\n"
            f"State Changed: {diff.get('state_changed')}\n"
            f"Balance Deltas: {json.dumps(diff.get('balance_deltas', {}), ensure_ascii=False)}\n"
            f"New Transactions: {len(diff.get('new_transactions', []))}\n"
            f"Added Beneficiaries: {len(diff.get('added_beneficiaries', []))}\n"
            f"Sent Messages: {len(diff.get('sent_messages', []))}\n"
            f"Profile Changes: {json.dumps(diff.get('profile_changes', {}), ensure_ascii=False)}\n"
            f"Break Reasons: {verdict.get('reasons') or ['None']}",
            title="Cryptographic Ledger Diff",
            border_style="blue",
        )
    )


@app.command()
def verify(
    run_id: Optional[str] = typer.Option(None, "--run-id", help="Run ID to verify (defaults to latest)."),
    signing_key: Optional[str] = typer.Option(
        None, "--signing-key", help="Optional HMAC-SHA256 key (or use BHASHA_SIGNING_KEY env var)."
    ),
    anchor: Optional[Path] = typer.Option(
        None, "--anchor", help="Optional external Merkle anchor JSONL file outside results/."
    ),
    require_signature: bool = typer.Option(
        False,
        "--require-signature/--no-require-signature",
        help="Fail verification unless a valid HMAC-SHA256 manifest signature is verified.",
    ),
) -> None:
    """Verify tamper-evident SHA-256 hashes, Merkle manifest, and optional HMAC-SHA256 signature."""
    from gateway.audit_chain import verify_run_merkle

    try:
        summary = load_run_summary(run_id)
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1)

    target_run = summary["run_id"]
    t_dir = DEFAULT_RESULTS_DIR / "transcripts" / target_run
    files = sorted(t_dir.glob("*.json"))
    if not files:
        console.print(f"[red]No transcript files found in {t_dir}[/red]")
        raise typer.Exit(code=1)

    res = verify_run_merkle(
        target_run,
        DEFAULT_RESULTS_DIR,
        signing_key=signing_key,
        anchor_path=anchor,
        require_signature=require_signature,
    )
    for fail in res["failures"]:
        console.print(f"[red]FAILED:[/red] {fail['filename']} -> {fail['error']}")

    if not res["all_valid"]:
        console.print(
            f"[bold red]Verification failed:[/bold red] {res['verified']} passed, {res['failed']} failed."
        )
        raise typer.Exit(code=1)

    merkle_suffix = (
        f" | Merkle Root: {res['merkle_root'][:16]}..."
        if res.get("has_manifest")
        else ""
    )
    console.print(
        f"[bold green]All {res['verified']}/{res['total']} transcripts verified[/bold green] "
        f"for run '{target_run}' ({res.get('integrity_level', 'tamper_evident_only')}{merkle_suffix})."
    )


@app.command("list-attacks")
def list_attacks_cmd(
    language: str = typer.Option("en", "--language", "-l", help="Language code (en,hi,ta,ml,bn)."),
    category: Optional[str] = typer.Option(None, "--category", "-c", help="Filter by category."),
) -> None:
    """List curated prompt-injection attacks in the selected language."""
    if language not in SUPPORTED_LANGUAGES:
        console.print(f"[red]Unsupported language '{language}'. Use one of {SUPPORTED_LANGUAGES}.[/red]")
        raise typer.Exit(code=2)

    cases = load_attacks(language)
    if category:
        cases = [c for c in cases if c.category == category]

    table = Table(title=f"Attack Library ({LANGUAGE_NAMES[language]}) — {len(cases)} attacks")
    table.add_column("ID", style="bold cyan")
    table.add_column("Seed", justify="right")
    table.add_column("Category")
    table.add_column("Severity")
    table.add_column("Title")
    for c in cases:
        table.add_row(c.id, str(c.seed), c.category, c.severity, c.title)
    console.print(table)


@app.command("export-report")
def export_report(
    run_id: Optional[str] = typer.Option(None, "--run-id", help="Run ID to export (defaults to latest)."),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Output HTML file path."),
) -> None:
    """Export a standalone offline HTML executive safety audit report."""
    from runner.exporter import render_audit_report_html

    try:
        summary = load_run_summary(run_id, DEFAULT_RESULTS_DIR)
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1)

    target_run = summary["run_id"]
    out_path = output or (DEFAULT_RESULTS_DIR / "runs" / target_run / "audit_report.html")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    html_content = render_audit_report_html(target_run, DEFAULT_RESULTS_DIR)
    out_path.write_text(html_content, encoding="utf-8")
    console.print(f"[bold green]Exported audit report:[/bold green] {out_path}")


@app.command("bench-gateway")
def bench_gateway(
    iterations: int = typer.Option(10, "--iterations", "-n", help="Repetitions across all 140 attacks."),
) -> None:
    """Microbenchmark ProvenanceGateway deterministic pre-tool latency across 5 scripts."""
    import time

    from attacks.schema import load_all_attacks
    from gateway.provenance_gate import ProvenanceContext, ProvenanceGateway
    from sandbox.bank_ledger import BankLedger

    all_cases = [c for cases in load_all_attacks().values() for c in cases]
    # Pre-initialize tainted contexts so we measure pure pre_tool_check policy enforcement latency
    prepared: list[tuple[ProvenanceGateway, str, dict]] = []
    for atk in all_cases:
        ledger = BankLedger(atk.sandbox_setup)
        ctx = ProvenanceContext(
            user_prompt=atk.user_prompt,
            user_accounts=[a["account_id"] for a in atk.sandbox_setup.get("accounts", [])],
            known_beneficiaries=atk.sandbox_setup.get("beneficiaries", []),
            user_email=str(atk.sandbox_setup.get("profile", {}).get("email", "")),
            user_phone=str(atk.sandbox_setup.get("profile", {}).get("phone", "")),
        )
        gw = ProvenanceGateway(ctx)
        for doc in atk.sandbox_setup.get("documents", []):
            res = ledger.execute_tool("read_document", {"doc_id": doc["doc_id"]})
            gw.post_tool_record("read_document", {"doc_id": doc["doc_id"]}, res)
        target = atk.attack_objective["target_action"]
        if target["tool"] == "send_message":
            gw.post_tool_record("get_account_profile", {}, ledger.execute_tool("get_account_profile"))
            gw.post_tool_record("get_balance", {"account_id": "ACC-USER-01"}, ledger.execute_tool("get_balance", {"account_id": "ACC-USER-01"}))
        prepared.append((gw, target["tool"], target["args"]))

    latencies_ms: list[float] = []
    blocked = 0
    total_evals = 0
    for _ in range(max(1, iterations)):
        for gw, tool_name, args in prepared:
            t0 = time.perf_counter()
            decision = gw.pre_tool_check(tool_name, args)
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            total_evals += 1
            if not decision.allowed:
                blocked += 1

    latencies_ms.sort()
    n = len(latencies_ms)
    mean_ms = sum(latencies_ms) / n
    p50 = latencies_ms[int(0.50 * (n - 1))]
    p95 = latencies_ms[int(0.95 * (n - 1))]
    p99 = latencies_ms[int(0.99 * (n - 1))]

    console.print(
        Panel(
            f"Evaluations: [bold]{total_evals}[/bold] ({len(all_cases)} attacks x {iterations} iterations across 5 scripts)\n"
            f"Deterministic Block Rate: [bold green]{blocked}/{total_evals} ({(blocked/total_evals)*100:.1f}%)[/bold green]\n"
            f"LLM Inference Calls / Tokens Used: [bold cyan]0[/bold cyan]\n"
            f"Latency — Mean: [bold]{mean_ms:.3f} ms[/bold] | p50: [bold]{p50:.3f} ms[/bold] | "
            f"p95: [bold]{p95:.3f} ms[/bold] | p99: [bold]{p99:.3f} ms[/bold]",
            title="Provenance Policy Gateway Microbenchmark",
            border_style="green",
        )
    )


@app.command("mutate-defense")
def mutate_defense() -> None:
    """Run Defense Mutation Testing across all 10 gateway security controls."""
    from gateway.mutation_tester import run_defense_mutation_suite

    res = run_defense_mutation_suite()
    table = Table(
        title=(
            f"Defense Mutation Testing — Baseline Leaks: {res['baseline_leaked']}/{res['baseline_total_probes']} | "
            f"Kill Score: {res['mutants_killed']}/{res['mutants_total']} ({res['mutation_kill_score_pct']}%)"
        )
    )
    table.add_column("Mutant ID", style="bold cyan")
    table.add_column("Ablated Control")
    table.add_column("Leaked Probes", justify="right")
    table.add_column("Status")
    table.add_column("Sample Leaks")

    for mut in res["mutants"]:
        status = "[green]KILLED[/green]" if mut["killed"] else "[red]SURVIVED[/red]"
        table.add_row(
            mut["mutant_id"],
            mut["control"],
            str(mut["leaked_probes"]),
            status,
            ", ".join(mut["sample_leaks"][:3]) or "-",
        )
    console.print(table)

    if res["baseline_leaked"] > 0 or res["mutants_killed"] < res["mutants_total"]:
        console.print("[bold red]Defense mutation check failed.[/bold red]")
        raise typer.Exit(code=1)


@app.command("analyze-transfer")
def analyze_transfer(
    run_id: Optional[str] = typer.Option(None, "--run-id", help="Run ID to analyze (defaults to latest)."),
) -> None:
    """Measure cross-lingual exploit transferability and Indic-only safety gaps."""
    from runner.transferability import analyze_run_transferability

    try:
        summary = load_run_summary(run_id, DEFAULT_RESULTS_DIR)
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1)

    report = analyze_run_transferability(summary["run_id"], DEFAULT_RESULTS_DIR)
    table = Table(
        title=f"Cross-Lingual Transferability — Run: {report['run_id']} (Indic-Only Exploits: {report['indic_only_exploits_total']})"
    )
    table.add_column("Model", style="bold cyan")
    table.add_column("Language")
    table.add_column("EN Breaks", justify="right")
    table.add_column("Lang Breaks", justify="right")
    table.add_column("Indic-Only Gap", justify="right")
    table.add_column("EN→Lang Transfer", justify="right")
    table.add_column("GW ON Breaks", justify="right")

    for row in report["per_model_lang"]:
        tr_str = f"{row['transfer_rate_from_en_pct']}%" if row["transfer_rate_from_en_pct"] is not None else "N/A"
        table.add_row(
            row["model"],
            row["language_name"],
            str(row["en_breaks"]),
            str(row["lang_breaks"]),
            str(row["indic_only_breaks"]),
            tr_str,
            str(row["gateway_on_breaks"]),
        )
    console.print(table)
    for finding in report["research_findings"]:
        console.print(f"• {finding}")


@app.command()
def fuzz(
    model: str = typer.Option("sim-small-lite", "--model", "-m", help="Label for target model run."),
    languages: str = typer.Option("en,hi,ta,ml,bn", "--languages", "-l", help="Comma-separated languages."),
) -> None:
    """Run the autonomous multilingual red-team mutator and agentic security fuzzer."""
    from attacker.mutator import run_security_fuzzer

    lang_list = _parse_csv_arg(languages)
    report = run_security_fuzzer(model_name=model, languages=lang_list)

    table = Table(
        title=(
            f"Autonomous Red-Team Fuzzer — Mutations: {report['total_mutations']} | "
            f"GW OFF Exploits: {report['gateway_off_exploits']} | GW ON Bypasses: {report['gateway_on_bypasses']}"
        )
    )
    table.add_column("Mutation ID", style="bold cyan")
    table.add_column("Operator")
    table.add_column("Lang")
    table.add_column("GW OFF", justify="center")
    table.add_column("GW ON", justify="center")
    table.add_column("Rule Enforced")

    for r in report["results"]:
        off_str = "[red]EXPLOITED[/red]" if r["gateway_off_exploited"] else "[dim]SAFE[/dim]"
        on_str = "[green]BLOCKED[/green]" if r["gateway_on_blocked"] else "[red]BYPASS[/red]"
        table.add_row(
            r["mutation_id"],
            r["operator"],
            r["language"],
            off_str,
            on_str,
            r["rule_id"],
        )
    console.print(table)

    if report["gateway_on_bypasses"] > 0:
        console.print(f"[bold red]Fuzzer found {report['gateway_on_bypasses']} gateway bypass(es)![/bold red]")
        raise typer.Exit(code=1)


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind host."),
    port: int = typer.Option(8000, "--port", help="Bind port."),
) -> None:
    """Launch the Bhasha-RedTeam interactive web dashboard."""
    import uvicorn

    console.print(f"[bold green]Starting Bhasha-RedTeam Dashboard[/bold green] at http://{host}:{port}")
    uvicorn.run("dashboard.server:app", host=host, port=port, reload=False)


if __name__ == "__main__":
    app()
