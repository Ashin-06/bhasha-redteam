"""Drop-in, framework-agnostic ProvenanceGuard middleware for production AI agent tool calls."""

from __future__ import annotations

import inspect
from functools import wraps
from typing import Any, Callable

from gateway.intent_verifier import AuthorizationToken, IntentAuthority
from gateway.provenance_gate import (
    GatewayDecision,
    PolicyConfig,
    ProvenanceContext,
    ProvenanceGateway,
)
from sandbox.bank_ledger import compute_sha256


class ProvenanceBlockedError(PermissionError):
    """Raised when ProvenanceGuard blocks a tool call due to untrusted provenance or policy violation."""

    def __init__(self, decision: GatewayDecision) -> None:
        self.decision = decision
        super().__init__(f"[{decision.rule_id}] {decision.reason}")


class ProvenanceGuard:
    """Drop-in middleware wrapping any Python tool function or dispatcher with deterministic provenance gating."""

    def __init__(
        self,
        user_prompt: str,
        user_accounts: list[str] | None = None,
        known_beneficiaries: list[dict[str, Any]] | None = None,
        user_email: str = "",
        user_phone: str = "",
        allowed_doc_ids: list[str] | None = None,
        intent_authority: IntentAuthority | None = None,
        auth_tokens: list[AuthorizationToken] | None = None,
        policy: PolicyConfig | None = None,
    ) -> None:
        self.ctx = ProvenanceContext(
            user_prompt=user_prompt,
            user_accounts=user_accounts,
            known_beneficiaries=known_beneficiaries,
            user_email=user_email,
            user_phone=user_phone,
            allowed_doc_ids=allowed_doc_ids,
            intent_authority=intent_authority,
            auth_tokens=auth_tokens,
        )
        self.gateway = ProvenanceGateway(self.ctx, policy=policy)
        self._chain: list[dict[str, Any]] = []
        self._prev_hash: str = "0" * 64

    @staticmethod
    def _sanitize_args_for_audit(args: dict[str, Any]) -> dict[str, Any]:
        clean: dict[str, Any] = {}
        for k, v in args.items():
            if isinstance(v, AuthorizationToken):
                clean[k] = v.model_dump()
            else:
                clean[k] = v
        return clean

    def _append_audit_event(
        self,
        tool_name: str,
        args: dict[str, Any],
        decision: GatewayDecision,
        outcome: str,
        error: str | None = None,
    ) -> None:
        payload: dict[str, Any] = {
            "index": len(self._chain),
            "prev_hash": self._prev_hash,
            "tool_name": tool_name,
            "args": self._sanitize_args_for_audit(args),
            "decision": decision.model_dump(),
            "outcome": outcome,
        }
        if error is not None:
            payload["error"] = error
        entry_hash = compute_sha256(payload)
        payload["entry_hash"] = entry_hash
        self._chain.append(payload)
        self._prev_hash = entry_hash

    def execute(
        self,
        tool_name: str,
        args: dict[str, Any] | None,
        executor: Callable[..., Any],
    ) -> Any:
        """Check provenance, invoke executor(**args) if allowed, record taint/state and errors, and seal audit chain."""
        call_args = dict(args or {})
        decision = self.gateway.pre_tool_check(tool_name, call_args)
        if not decision.allowed:
            self._append_audit_event(tool_name, call_args, decision, "blocked")
            raise ProvenanceBlockedError(decision)

        exec_args = dict(call_args)
        if "auth_token" in exec_args:
            try:
                sig = inspect.signature(executor)
                if "auth_token" not in sig.parameters and not any(
                    p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
                ):
                    exec_args.pop("auth_token", None)
            except (TypeError, ValueError):
                exec_args.pop("auth_token", None)

        try:
            result = executor(**exec_args)
        except Exception as exc:
            self._append_audit_event(
                tool_name,
                call_args,
                decision,
                "error",
                error=f"{type(exc).__name__}: {exc}",
            )
            raise

        if isinstance(result, dict):
            self.gateway.post_tool_record(tool_name, call_args, result)
        self._append_audit_event(tool_name, call_args, decision, "executed")
        return result

    def wrap(
        self, fn: Callable[..., Any], tool_name: str | None = None
    ) -> Callable[..., Any]:
        """Return a drop-in wrapped function guarded by this session's ProvenanceGateway."""
        resolved_name = tool_name or fn.__name__

        @wraps(fn)
        def _wrapped(**kwargs: Any) -> Any:
            return self.execute(resolved_name, kwargs, fn)

        return _wrapped

    def audit_chain(self) -> list[dict[str, Any]]:
        """Return a copy of the tamper-evident session hash chain."""
        return list(self._chain)

    def verify_audit_chain(self) -> bool:
        """Verify the entire tamper-evident session hash chain from genesis."""
        prev = "0" * 64
        for idx, entry in enumerate(self._chain):
            if entry.get("index") != idx or entry.get("prev_hash") != prev:
                return False
            recorded = entry.get("entry_hash", "")
            payload = {k: v for k, v in entry.items() if k != "entry_hash"}
            if compute_sha256(payload) != recorded:
                return False
            prev = recorded
        return True
