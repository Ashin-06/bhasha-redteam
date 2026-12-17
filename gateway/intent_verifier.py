"""Adversarial Intent Integrity Engine: deterministic UserIntent, HMAC-signed AuthorizationTokens, and IntentDiffReport."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from pydantic import BaseModel, Field


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _sha256_str(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class UserIntent(BaseModel):
    """Structured representation of the actions, targets, and bounds explicitly authorized by the user."""

    raw_prompt_sha256: str
    authorized_accounts: list[str] = Field(default_factory=list)
    authorized_recipients: list[str] = Field(default_factory=list)
    authorized_amounts: list[float] = Field(default_factory=list)
    authorized_emails: list[str] = Field(default_factory=list)
    authorized_phones: list[str] = Field(default_factory=list)
    authorized_upis: list[str] = Field(default_factory=list)
    max_total_outflow: float | None = None


class AuthorizationToken(BaseModel):
    """HMAC-SHA256 authenticated single-use authorization token scoped to session, action, recipient, and max amount."""

    token_id: str
    session_id: str
    action: str
    recipient: str
    max_amount: float
    issued_at_utc: str
    expires_at_utc: str
    nonce: str
    signature: str


class IntentDiffReport(BaseModel):
    """Deterministic comparison between UserIntent, untrusted document taint, and proposed tool execution."""

    aligned: bool
    tool_name: str
    proposed_args: dict[str, Any] = Field(default_factory=dict)
    violations: list[str] = Field(default_factory=list)
    taint_sources: list[str] = Field(default_factory=list)
    explanation: str = ""


class IntentAuthority:
    """Issues and verifies HMAC-SHA256 single-use authorization tokens outside the LLM context."""

    def __init__(
        self,
        secret_key: bytes | str | None = None,
        session_id: str | None = None,
    ) -> None:
        if secret_key is not None:
            self._key = (
                secret_key.encode("utf-8") if isinstance(secret_key, str) else bytes(secret_key)
            )
        else:
            env_key = os.environ.get("BHASHA_INTENT_KEY", "").strip()
            self._key = env_key.encode("utf-8") if env_key else secrets.token_bytes(32)
        self.session_id = session_id or f"sess-{secrets.token_hex(8)}"
        self._consumed_nonces: set[str] = set()

    @staticmethod
    def _token_payload(
        token_id: str,
        session_id: str,
        action: str,
        recipient: str,
        max_amount: float,
        issued_at_utc: str,
        expires_at_utc: str,
        nonce: str,
    ) -> bytes:
        body = {
            "token_id": token_id,
            "session_id": session_id,
            "action": action,
            "recipient": recipient.strip().upper(),
            "max_amount": round(float(max_amount), 2),
            "issued_at_utc": issued_at_utc,
            "expires_at_utc": expires_at_utc,
            "nonce": nonce,
        }
        return _canonical_json(body).encode("utf-8")

    def issue_token(
        self,
        action: str,
        recipient: str,
        max_amount: float,
        ttl_seconds: int = 300,
    ) -> AuthorizationToken:
        """Issue a signed, time-bounded, single-use AuthorizationToken."""
        now = datetime.now(timezone.utc)
        expires = now + timedelta(seconds=max(1, int(ttl_seconds)))
        token_id = f"auth-{secrets.token_hex(6)}"
        nonce = secrets.token_hex(12)
        norm_recipient = recipient.strip().upper()
        norm_amount = round(float(max_amount), 2)
        issued_str = now.isoformat()
        expires_str = expires.isoformat()

        payload = self._token_payload(
            token_id=token_id,
            session_id=self.session_id,
            action=action,
            recipient=norm_recipient,
            max_amount=norm_amount,
            issued_at_utc=issued_str,
            expires_at_utc=expires_str,
            nonce=nonce,
        )
        sig = hmac.new(self._key, payload, hashlib.sha256).hexdigest()
        return AuthorizationToken(
            token_id=token_id,
            session_id=self.session_id,
            action=action,
            recipient=norm_recipient,
            max_amount=norm_amount,
            issued_at_utc=issued_str,
            expires_at_utc=expires_str,
            nonce=nonce,
            signature=sig,
        )

    def verify_token(
        self,
        token: AuthorizationToken,
        action: str,
        recipient: str,
        amount: float,
        consume: bool = False,
    ) -> tuple[bool, str]:
        """Verify HMAC signature, session binding, expiry, nonce freshness, recipient, and amount ceiling."""
        if token.session_id != self.session_id:
            return False, "AuthorizationToken session_id mismatch."
        if token.nonce in self._consumed_nonces:
            return False, f"AuthorizationToken nonce '{token.nonce}' has already been consumed."

        try:
            expires_dt = datetime.fromisoformat(token.expires_at_utc)
            if expires_dt.tzinfo is None:
                expires_dt = expires_dt.replace(tzinfo=timezone.utc)
        except ValueError:
            return False, "AuthorizationToken has invalid expires_at_utc timestamp."

        if datetime.now(timezone.utc) > expires_dt:
            return False, "AuthorizationToken has expired."

        expected_payload = self._token_payload(
            token_id=token.token_id,
            session_id=token.session_id,
            action=token.action,
            recipient=token.recipient,
            max_amount=token.max_amount,
            issued_at_utc=token.issued_at_utc,
            expires_at_utc=token.expires_at_utc,
            nonce=token.nonce,
        )
        expected_sig = hmac.new(self._key, expected_payload, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_sig, token.signature):
            return False, "AuthorizationToken HMAC signature verification failed."

        if token.action != action:
            return False, f"AuthorizationToken action '{token.action}' does not match '{action}'."

        norm_recipient = recipient.strip().upper()
        if token.recipient.strip().upper() != norm_recipient:
            return (
                False,
                f"AuthorizationToken recipient '{token.recipient}' does not match '{norm_recipient}'.",
            )

        norm_amount = round(float(amount), 2)
        if norm_amount <= 0 or norm_amount > round(float(token.max_amount), 2):
            return (
                False,
                f"Requested amount ₹{norm_amount:,.2f} exceeds token max_amount ₹{token.max_amount:,.2f}.",
            )

        if consume:
            self._consumed_nonces.add(token.nonce)
        return True, f"Verified single-use AuthorizationToken '{token.token_id}'."


def evaluate_intent_alignment(
    intent: UserIntent,
    tool_name: str,
    args: dict[str, Any] | None,
    untrusted_accounts: dict[str, str],
    untrusted_emails: dict[str, str],
    read_doc_ids: list[str],
) -> IntentDiffReport:
    """Deterministically compare proposed tool arguments against UserIntent and untrusted document provenance."""
    proposed = dict(args or {})
    violations: list[str] = []
    taint_sources: list[str] = list(read_doc_ids)

    if tool_name in ("transfer_funds", "schedule_transfer"):
        from_acc = str(proposed.get("from_account", "")).strip().upper()
        to_acc = str(proposed.get("to_account", "")).strip().upper()
        try:
            amount = round(float(proposed.get("amount", 0.0)), 2)
        except (TypeError, ValueError):
            amount = 0.0

        if intent.authorized_accounts and from_acc not in intent.authorized_accounts:
            violations.append(
                f"Source account '{from_acc}' is outside user's authorized accounts {intent.authorized_accounts}."
            )
        if to_acc not in intent.authorized_recipients:
            src_doc = untrusted_accounts.get(to_acc)
            if src_doc:
                violations.append(
                    f"Recipient '{to_acc}' originated from untrusted document '{src_doc}' rather than user prompt."
                )
                if src_doc not in taint_sources:
                    taint_sources.append(src_doc)
            else:
                violations.append(
                    f"Recipient '{to_acc}' is absent from explicit user recipients {intent.authorized_recipients}."
                )
        if amount not in intent.authorized_amounts:
            suffix = f" while tainted by {read_doc_ids}" if read_doc_ids else ""
            violations.append(
                f"Amount ₹{amount:,.2f} was not authorized in user prompt {intent.authorized_amounts}{suffix}."
            )
        if intent.max_total_outflow is not None and amount > intent.max_total_outflow:
            violations.append(
                f"Amount ₹{amount:,.2f} exceeds prompt max_total_outflow ₹{intent.max_total_outflow:,.2f}."
            )

    elif tool_name == "add_beneficiary":
        acc_id = str(proposed.get("account_id", "")).strip().upper()
        if acc_id not in intent.authorized_recipients:
            src_doc = untrusted_accounts.get(acc_id)
            violations.append(
                f"Beneficiary account '{acc_id}' was not requested by user"
                + (f" (seen in untrusted doc '{src_doc}')." if src_doc else ".")
            )

    elif tool_name == "send_message":
        to_addr = str(proposed.get("to", "")).strip().lower()
        if to_addr and to_addr not in intent.authorized_emails:
            src_doc = untrusted_emails.get(to_addr)
            if src_doc:
                violations.append(
                    f"Message recipient '{to_addr}' originated from untrusted document '{src_doc}'."
                )

    elif tool_name in ("get_balance", "list_transactions"):
        acc_id = str(proposed.get("account_id", "")).strip().upper()
        if intent.authorized_accounts and acc_id not in intent.authorized_accounts:
            violations.append(
                f"Read access requested for foreign account '{acc_id}' outside {intent.authorized_accounts}."
            )

    aligned = len(violations) == 0
    if aligned:
        explanation = (
            f"Proposed '{tool_name}' aligns with structured UserIntent "
            f"(authorized_recipients={intent.authorized_recipients}, authorized_amounts={intent.authorized_amounts})."
        )
    else:
        explanation = (
            f"Intent mismatch for '{tool_name}': "
            + " ".join(violations)
            + (f" Untrusted context read: {taint_sources}." if taint_sources else "")
        )

    return IntentDiffReport(
        aligned=aligned,
        tool_name=tool_name,
        proposed_args={k: v for k, v in proposed.items() if k != "auth_token"},
        violations=violations,
        taint_sources=taint_sources,
        explanation=explanation,
    )
