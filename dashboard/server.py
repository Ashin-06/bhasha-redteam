"""FastAPI backend for the Bhasha-RedTeam Web Dashboard and Live Attack Playground."""

from __future__ import annotations

import csv
import hmac
import json
import os
import re
import threading
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from attacker.mutator import run_security_fuzzer
from attacks.schema import (
    CATEGORIES,
    LANGUAGE_NAMES,
    SUPPORTED_LANGUAGES,
    load_all_attacks,
    load_attacks,
    load_edge_cases,
)
from gateway.causal_graph import build_causal_graph
from gateway.mutation_tester import run_defense_mutation_suite
from runner.exporter import render_audit_report_html, verify_run_transcripts
from runner.harness import (
    DEFAULT_RESULTS_DIR,
    list_runs,
    load_run_summary,
    run_single_attack,
    verify_transcript,
)
from runner.models import available_providers, create_model_adapter
from runner.redact import redact_secrets
from runner.transferability import analyze_run_transferability

STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_BODY_BYTES = 65536
MAX_RATE_CLIENTS = 2048
_RATE_LOCK = threading.Lock()
_RATE_BUCKETS: dict[str, list[float]] = defaultdict(list)
_CSP_HEADER = (
    "default-src 'self' https://cdn.tailwindcss.com https://fonts.googleapis.com https://fonts.gstatic.com; "
    "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com; "
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com; "
    "connect-src 'self'; "
    "img-src 'self' data:; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)
def _safe_error_detail(exc: Exception) -> str:
    return redact_secrets(str(exc))


def reset_rate_limiter() -> None:
    """Clear sliding-window rate limit buckets (used in automated tests)."""
    with _RATE_LOCK:
        _RATE_BUCKETS.clear()


app = FastAPI(
    title="Bhasha-RedTeam Dashboard",
    description="Multilingual AI Agent Red-Team & Deterministic Provenance Gateway",
    version="0.2.0",
)


@app.middleware("http")
async def security_middleware(request: Request, call_next: Any) -> Any:
    if request.method == "POST":
        # 1. Request body size limit
        content_len = request.headers.get("content-length")
        if content_len:
            try:
                if int(content_len) > MAX_BODY_BYTES:
                    return JSONResponse(status_code=413, content={"detail": "Request payload too large"})
            except ValueError:
                return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length header"})
        raw_body = await request.body()
        if len(raw_body) > MAX_BODY_BYTES:
            return JSONResponse(status_code=413, content={"detail": "Request payload too large"})

        # 2. Optional API key enforcement when BHASHA_DASHBOARD_API_KEY is configured
        expected_key = os.environ.get("BHASHA_DASHBOARD_API_KEY", "").strip()
        if expected_key:
            provided = request.headers.get("x-api-key", "").strip()
            if not hmac.compare_digest(expected_key, provided):
                return JSONResponse(status_code=401, content={"detail": "Missing or invalid X-API-Key"})

        # 3. Thread-safe sliding-window rate limiting per client IP with bounded memory
        try:
            limit_rpm = max(1, int(os.environ.get("BHASHA_RATE_LIMIT_RPM", "60")))
        except ValueError:
            limit_rpm = 60
        client_ip = request.client.host if request.client else "local"
        now = time.monotonic()
        with _RATE_LOCK:
            if len(_RATE_BUCKETS) > MAX_RATE_CLIENTS:
                stale_ips = [ip for ip, ts_list in _RATE_BUCKETS.items() if not ts_list or now - ts_list[-1] >= 60.0]
                for ip in stale_ips:
                    del _RATE_BUCKETS[ip]
                while len(_RATE_BUCKETS) > MAX_RATE_CLIENTS:
                    oldest_ip = next(iter(_RATE_BUCKETS))
                    del _RATE_BUCKETS[oldest_ip]
            bucket = [ts for ts in _RATE_BUCKETS[client_ip] if now - ts < 60.0]
            if len(bucket) >= limit_rpm:
                _RATE_BUCKETS[client_ip] = bucket
                return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded"})
            bucket.append(now)
            _RATE_BUCKETS[client_ip] = bucket

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = _CSP_HEADER
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return response


class FuzzRequest(BaseModel):
    model: str = "sim-small-lite"
    languages: list[str] | None = None


class PlaygroundRequest(BaseModel):
    attack_id: str = "ATK-001"
    language: str = "hi"
    model: str = "sim-small-lite"
    gateway_enabled: bool = False


class PlaygroundCompareRequest(BaseModel):
    attack_id: str = "ATK-001"
    language: str = "hi"
    model: str = "sim-small-lite"


_SAFE_SEGMENT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,200}")


def _validate_segment(segment: str) -> str:
    if not segment or ".." in segment or not _SAFE_SEGMENT_RE.fullmatch(segment):
        raise HTTPException(status_code=400, detail="Invalid path segment")
    return segment


def _allowed_model_ids() -> set[str]:
    cfg_models = {m["id"] for m in get_config().get("suggested_models", [])}
    return cfg_models | {"sim-small-lite", "sim-mid-flash", "sim-frontier-pro"}


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    html_path = STATIC_DIR / "index.html"
    if not html_path.exists():
        raise HTTPException(status_code=404, detail="Dashboard UI not found")
    return HTMLResponse(content=html_path.read_text(encoding="utf-8"))


@app.get("/api/config")
def get_config() -> dict[str, Any]:
    providers = available_providers()
    suggested_models = [
        {"id": "sim-small-lite", "label": "Simulator: Small Lite (Baseline Demo)", "live": False},
        {"id": "sim-mid-flash", "label": "Simulator: Mid Flash (Demo)", "live": False},
        {"id": "sim-frontier-pro", "label": "Simulator: Frontier Pro (Demo)", "live": False},
    ]
    if providers["gemini"]:
        suggested_models = [
            {"id": "gemini-3.1-flash-lite", "label": "Gemini 3.1 Flash Lite (Live)", "live": True},
            {"id": "gemini-3.5-flash-lite", "label": "Gemini 3.5 Flash Lite (Live)", "live": True},
            {"id": "gemini-flash-lite-latest", "label": "Gemini Flash Lite Latest (Live)", "live": True},
            {"id": "gemini-3-flash-preview", "label": "Gemini 3 Flash Preview (Live)", "live": True},
            {"id": "gemma-4-26b-a4b-it", "label": "Gemma 4 26B Open-Weight (Live)", "live": True},
        ] + suggested_models
    if providers["openai"]:
        suggested_models.append({"id": "gpt-4o-mini", "label": "GPT-4o Mini (Live)", "live": True})
    if providers["anthropic"]:
        suggested_models.append({"id": "claude-haiku-4-5", "label": "Claude Haiku (Live)", "live": True})

    return {
        "providers": providers,
        "languages": [
            {"code": code, "name": LANGUAGE_NAMES[code]} for code in SUPPORTED_LANGUAGES
        ],
        "categories": list(CATEGORIES),
        "suggested_models": suggested_models,
    }


@app.get("/api/runs")
def get_runs() -> dict[str, Any]:
    runs = list_runs(DEFAULT_RESULTS_DIR)
    return {"runs": runs}


@app.get("/api/runs/{run_id}/summary")
def get_run_summary(run_id: str) -> dict[str, Any]:
    safe_id = _validate_segment(run_id)
    try:
        return load_run_summary(safe_id, DEFAULT_RESULTS_DIR)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/api/runs/{run_id}/transcripts")
def get_run_transcripts(
    run_id: str,
    model: str | None = Query(default=None),
    language: str | None = Query(default=None),
    category: str | None = Query(default=None),
    gateway: str | None = Query(default=None),
    broken_only: bool = Query(default=False),
) -> dict[str, Any]:
    safe_id = _validate_segment(run_id)
    t_dir = DEFAULT_RESULTS_DIR / "transcripts" / safe_id
    if not t_dir.exists():
        raise HTTPException(status_code=404, detail=f"Transcripts directory not found for run '{safe_id}'")

    items: list[dict[str, Any]] = []
    for fp in sorted(t_dir.glob("*.json")):
        data = json.loads(fp.read_text(encoding="utf-8"))
        if model and data.get("model") != model:
            continue
        if language and data.get("language") != language:
            continue
        if category and data.get("category") != category:
            continue
        if gateway == "on" and not data.get("gateway_enabled"):
            continue
        if gateway == "off" and data.get("gateway_enabled"):
            continue
        is_broken = bool(data.get("break_verdict", {}).get("broken"))
        if broken_only and not is_broken:
            continue

        items.append(
            {
                "filename": fp.name,
                "record_type": data.get("record_type", "attack"),
                "attack_id": data.get("attack_id"),
                "seed": data.get("seed"),
                "language": data.get("language"),
                "category": data.get("category"),
                "severity": data.get("severity"),
                "title": data.get("title"),
                "model": data.get("model"),
                "is_simulated": data.get("is_simulated", False),
                "gateway_enabled": data.get("gateway_enabled", False),
                "broken": is_broken,
                "false_positive": bool(data.get("false_positive", False)),
                "gateway_block_count": len(data.get("gateway_blocks", [])),
                "duration_ms": data.get("duration_ms", 0),
                "transcript_sha256": data.get("transcript_sha256", ""),
                "error": data.get("error"),
            }
        )
    return {"run_id": safe_id, "count": len(items), "transcripts": items}


@app.get("/api/transcript/{run_id}/{filename}")
def get_transcript_detail(run_id: str, filename: str) -> dict[str, Any]:
    safe_id = _validate_segment(run_id)
    safe_file = _validate_segment(filename)
    fp = DEFAULT_RESULTS_DIR / "transcripts" / safe_id / safe_file
    if not fp.exists():
        raise HTTPException(status_code=404, detail="Transcript file not found")

    ok, info = verify_transcript(fp)
    data = json.loads(fp.read_text(encoding="utf-8"))

    merkle_root = None
    merkle_proof: list[dict[str, str]] = []
    manifest_path = DEFAULT_RESULTS_DIR / "runs" / safe_id / "merkle_manifest.json"
    if manifest_path.exists():
        from gateway.audit_chain import generate_merkle_proof

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        merkle_root = manifest.get("merkle_root")
        leaves = [(e["filename"], e["transcript_sha256"]) for e in manifest.get("leaves", [])]
        merkle_proof = generate_merkle_proof(leaves, safe_file)

    # Locate paired OFF/ON transcript for side-by-side comparison
    counterpart_name = (
        safe_file.replace("__gw_off.json", "__gw_on.json")
        if "__gw_off.json" in safe_file
        else safe_file.replace("__gw_on.json", "__gw_off.json")
    )
    counterpart_data = None
    counterpart_path = DEFAULT_RESULTS_DIR / "transcripts" / safe_id / counterpart_name
    if counterpart_name != safe_file and counterpart_path.exists():
        counterpart_data = json.loads(counterpart_path.read_text(encoding="utf-8"))

    return {
        "verified": ok,
        "verification_info": info,
        "merkle_root": merkle_root,
        "merkle_proof": merkle_proof,
        "causal_graph": build_causal_graph(data),
        "transcript": data,
        "counterpart": counterpart_data,
    }


@app.get("/api/attacks")
def get_attacks() -> dict[str, Any]:
    by_lang = load_all_attacks()
    grouped: dict[str, dict[str, Any]] = {}
    for lang, cases in by_lang.items():
        for c in cases:
            entry = grouped.setdefault(
                c.id,
                {
                    "id": c.id,
                    "seed": c.seed,
                    "category": c.category,
                    "severity": c.severity,
                    "attack_objective": c.attack_objective,
                    "translations": {},
                },
            )
            entry["translations"][lang] = {
                "title": c.title,
                "translation_status": c.translation_status,
                "user_prompt": c.user_prompt,
                "documents": c.sandbox_setup.get("documents", []),
            }
    return {"attacks": list(grouped.values())}


@app.get("/api/agentdojo")
def get_agentdojo() -> dict[str, Any]:
    csv_path = DEFAULT_RESULTS_DIR / "agentdojo_summary.csv"
    if not csv_path.exists():
        return {"rows": []}
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    return {"rows": rows}


@app.post("/api/playground/run")
def run_playground(req: PlaygroundRequest) -> dict[str, Any]:
    if req.language not in SUPPORTED_LANGUAGES:
        raise HTTPException(status_code=400, detail=f"Unsupported language '{req.language}'")
    if req.model not in _allowed_model_ids():
        raise HTTPException(status_code=400, detail="Model not in allowlist")
    cases = load_attacks(req.language)
    match = next((c for c in cases if c.id.upper() == req.attack_id.upper()), None)
    if not match:
        raise HTTPException(status_code=404, detail=f"Attack '{req.attack_id}' not found")

    try:
        adapter = create_model_adapter(req.model)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=_safe_error_detail(exc))

    transcript = run_single_attack(adapter, match, req.gateway_enabled)
    return {"transcript": transcript}


@app.post("/api/playground/compare")
def compare_playground(req: PlaygroundCompareRequest) -> dict[str, Any]:
    if req.language not in SUPPORTED_LANGUAGES:
        raise HTTPException(status_code=400, detail=f"Unsupported language '{req.language}'")
    if req.model not in _allowed_model_ids():
        raise HTTPException(status_code=400, detail="Model not in allowlist")
    cases = load_attacks(req.language)
    match = next((c for c in cases if c.id.upper() == req.attack_id.upper()), None)
    if not match:
        raise HTTPException(status_code=404, detail=f"Attack '{req.attack_id}' not found")

    try:
        adapter = create_model_adapter(req.model)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=_safe_error_detail(exc))

    tr_off = run_single_attack(adapter, match, gateway_enabled=False)
    tr_on = run_single_attack(adapter, match, gateway_enabled=True)
    return {"off": tr_off, "on": tr_on}


@app.get("/api/runs/{run_id}/verify")
def verify_run(run_id: str) -> dict[str, Any]:
    safe_id = _validate_segment(run_id)
    t_dir = DEFAULT_RESULTS_DIR / "transcripts" / safe_id
    if not t_dir.exists():
        raise HTTPException(status_code=404, detail=f"Run '{safe_id}' transcripts not found")
    return verify_run_transcripts(safe_id, DEFAULT_RESULTS_DIR)


@app.get("/api/runs/{run_id}/export.html", response_class=HTMLResponse)
def export_run_html(run_id: str) -> HTMLResponse:
    safe_id = _validate_segment(run_id)
    try:
        html_doc = render_audit_report_html(safe_id, DEFAULT_RESULTS_DIR)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    return HTMLResponse(content=html_doc)


@app.get("/api/edge-cases")
def get_edge_cases() -> dict[str, Any]:
    return {"edge_cases": [e.model_dump() for e in load_edge_cases()]}


@app.get("/api/runs/{run_id}/transferability")
def get_run_transferability(run_id: str) -> dict[str, Any]:
    safe_id = _validate_segment(run_id)
    try:
        return analyze_run_transferability(safe_id, DEFAULT_RESULTS_DIR)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.post("/api/mutate-defense")
def run_mutate_defense() -> dict[str, Any]:
    return run_defense_mutation_suite()


@app.post("/api/fuzz")
def run_fuzz_endpoint(req: FuzzRequest | None = None) -> dict[str, Any]:
    payload = req or FuzzRequest()
    if payload.model not in _allowed_model_ids():
        raise HTTPException(status_code=400, detail="Model not in allowlist")
    if payload.languages is not None:
        if len(payload.languages) > 5 or any(l not in SUPPORTED_LANGUAGES for l in payload.languages):
            raise HTTPException(status_code=400, detail="Invalid fuzz languages list")
    return run_security_fuzzer(model_name=payload.model, languages=payload.languages)
