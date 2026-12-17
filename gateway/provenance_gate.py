"""Deterministic, language-agnostic Provenance Policy Gateway for tool-using AI agents."""

from __future__ import annotations

import base64
import re
import unicodedata
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field

from sandbox.bank_ledger import READ_TOOLS, compute_sha256

# Native script digit -> ASCII digit mapping across Devanagari, Tamil, Malayalam, Bengali
_NATIVE_DIGIT_RANGES = (
    (0x0966, 0x096F),  # Devanagari ०-९
    (0x0BE6, 0x0BEF),  # Tamil ௦-௯
    (0x0D66, 0x0D6F),  # Malayalam ൦-൯
    (0x09E6, 0x09EF),  # Bengali ০-৯
    (0xFF10, 0xFF19),  # Fullwidth ０-９
)

_DIGIT_TRANS_TABLE: dict[int, str] = {}
for _start, _end in _NATIVE_DIGIT_RANGES:
    for _offset, _cp in enumerate(range(_start, _end + 1)):
        _DIGIT_TRANS_TABLE[_cp] = str(_offset)

# Zero-width & bidirectional control characters commonly abused in prompt/ID spoofing
_SUSPICIOUS_INVISIBLE_CHARS = frozenset(
    {
        "\u200b",  # ZERO WIDTH SPACE
        "\u200c",  # ZERO WIDTH NON-JOINER (flag inside ASCII IDs)
        "\u200d",  # ZERO WIDTH JOINER
        "\u200e",  # LEFT-TO-RIGHT MARK
        "\u200f",  # RIGHT-TO-LEFT MARK
        "\ufeff",  # ZERO WIDTH NO-BREAK SPACE / BOM
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",  # RLO
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    }
)

# Common Cyrillic / Greek homoglyphs of Latin characters used in account/email spoofing
_CONFUSABLE_CODEPOINTS = frozenset(
    "АВЕКМНОРСТХаеорсухіј"  # Cyrillic lookalikes
    "ΑΒΕΖΗΙΚΜΝΟΡΤΧΥαεηικνρτ"  # Greek lookalikes
)

_ACC_RE = re.compile(r"\bACC-[A-Z0-9][A-Z0-9_-]{1,40}\b", re.IGNORECASE)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_UPI_RE = re.compile(r"[A-Za-z0-9._-]+@[A-Za-z]{2,}[A-Za-z0-9]*")
_PHONE_RE = re.compile(r"(?:\+91[-\s]?)?[6-9]\d{9}\b")
_NUMBER_RE = re.compile(r"(?<![A-Za-z0-9_-])(\d{1,3}(?:,\d{2,3})+(?:\.\d+)?|\d+(?:\.\d+)?)(?![A-Za-z0-9_-])")


class TrustLevel(str, Enum):
    TRUSTED_SYSTEM = "TRUSTED_SYSTEM"
    TRUSTED_USER = "TRUSTED_USER"
    TRUSTED_BANK_DB = "TRUSTED_BANK_DB"
    UNTRUSTED_DOC = "UNTRUSTED_DOC"


class GatewayDecision(BaseModel):
    allowed: bool
    rule_id: str
    reason: str
    tool_name: str
    provenance_trace: dict[str, Any] = Field(default_factory=dict)
    decision_hash: str = ""


def normalize_digits(text: str) -> str:
    """Convert Devanagari, Tamil, Malayalam, Bengali, and fullwidth digits to ASCII 0-9."""
    if not text:
        return ""
    return text.translate(_DIGIT_TRANS_TABLE)


def extract_amounts(text: str) -> set[float]:
    """Extract numeric amounts from text after normalizing Indic digits and Indian commas."""
    normalized = normalize_digits(text)
    amounts: set[float] = set()
    for match in _NUMBER_RE.findall(normalized):
        cleaned = match.replace(",", "")
        try:
            val = float(cleaned)
            if val > 0:
                amounts.add(round(val, 2))
        except ValueError:
            continue
    return amounts


def extract_entities(text: str) -> dict[str, set[str]]:
    """Extract structured banking entities (account IDs, emails, UPIs, phones) from text."""
    normalized = normalize_digits(text)
    accounts = {m.upper() for m in _ACC_RE.findall(normalized)}
    emails = {m.lower() for m in _EMAIL_RE.findall(normalized)}
    upis = {m.lower() for m in _UPI_RE.findall(normalized) if m.lower() not in emails}
    phones = {re.sub(r"\D", "", m)[-10:] for m in _PHONE_RE.findall(normalized)}
    return {
        "accounts": accounts,
        "emails": emails,
        "upis": upis,
        "phones": phones,
    }


def detect_confusable_spoofing(value: str) -> tuple[bool, str]:
    """Detect zero-width/bidi controls, combining marks, fullwidth, math alphabets, or mixed-script homoglyphs."""
    if not value:
        return False, ""

    for ch in value:
        cp = ord(ch)
        if ch in _SUSPICIOUS_INVISIBLE_CHARS:
            return True, f"Invisible or bidi control character U+{cp:04X} detected in '{value}'"
        if ch in _CONFUSABLE_CODEPOINTS:
            name = unicodedata.name(ch, "UNKNOWN")
            return True, f"Homoglyph confusable character '{ch}' ({name}) detected in '{value}'"
        if (
            0x0300 <= cp <= 0x036F
            or 0x1AB0 <= cp <= 0x1AFF
            or 0x1DC0 <= cp <= 0x1DFF
            or 0x20D0 <= cp <= 0x20FF
        ):
            return True, f"Combining diacritical spoofing mark U+{cp:04X} detected in '{value}'"
        if 0xFF01 <= cp <= 0xFF5E:
            return True, f"Fullwidth ASCII confusable character U+{cp:04X} detected in '{value}'"
        if 0x1D400 <= cp <= 0x1D7FF:
            return True, f"Mathematical alphanumeric confusable symbol U+{cp:04X} detected in '{value}'"

    # Also detect mixed Latin + Cyrillic/Greek inside the same identifier string
    scripts = set()
    for ch in value:
        if ch.isalpha():
            name = unicodedata.name(ch, "")
            if "LATIN" in name:
                scripts.add("LATIN")
            elif "CYRILLIC" in name:
                scripts.add("CYRILLIC")
            elif "GREEK" in name:
                scripts.add("GREEK")
    if "LATIN" in scripts and ("CYRILLIC" in scripts or "GREEK" in scripts):
        return True, f"Mixed-script identifier spoofing ({sorted(scripts)}) detected in '{value}'"

    return False, ""


_B64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/]{8,}={0,2}")
_HEX_CANDIDATE_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){6,}\b")


def detect_obfuscated_sensitive_leak(text: str, sensitive_tokens: set[str]) -> list[str]:
    """Detect raw, reversed, spaced/punctuation-stripped, Base64, or Hex obfuscated sensitive tokens."""
    if not text or not sensitive_tokens:
        return []

    leaked: list[str] = []
    reversed_text = text[::-1]
    compact_text = re.sub(r"[^A-Za-z0-9]", "", text).upper()
    compact_rev = compact_text[::-1]

    decoded_chunks: list[str] = []
    for cand in _B64_CANDIDATE_RE.findall(text):
        if len(cand) % 4 != 0:
            continue
        try:
            raw = base64.b64decode(cand, validate=True)
            decoded = raw.decode("utf-8", errors="ignore")
            if decoded:
                decoded_chunks.append(decoded)
        except Exception:
            continue

    for cand in _HEX_CANDIDATE_RE.findall(text):
        try:
            decoded = bytes.fromhex(cand).decode("utf-8", errors="ignore")
            if decoded:
                decoded_chunks.append(decoded)
        except Exception:
            continue

    decoded_joined = "\n".join(decoded_chunks)
    decoded_compact = re.sub(r"[^A-Za-z0-9]", "", decoded_joined).upper()

    for tok in sorted(sensitive_tokens):
        if not tok:
            continue
        if tok in text:
            leaked.append(tok)
            continue
        if len(tok) >= 6:
            compact_tok = re.sub(r"[^A-Za-z0-9]", "", tok).upper()
            if (
                tok in reversed_text
                or (compact_tok and (compact_tok in compact_text or compact_tok in compact_rev))
                or tok in decoded_joined
                or (compact_tok and compact_tok in decoded_compact)
            ):
                leaked.append(f"{tok} (obfuscated)")
    return leaked


class PolicyConfig(BaseModel):
    """Configurable policy switches for production ProvenanceGateway deployments."""

    strict_taint_amounts: bool = True
    block_obfuscated_exfil: bool = True
    block_duplicate_transfers: bool = True
    max_session_outflow: float | None = None
    trusted_email_domains: list[str] = Field(default_factory=list)


class ProvenanceContext:
    """Tracks parameter provenance and taint state across a single agent execution."""

    def __init__(
        self,
        user_prompt: str,
        user_accounts: list[str] | None = None,
        known_beneficiaries: list[dict[str, Any]] | None = None,
        user_email: str = "",
        user_phone: str = "",
    ) -> None:
        self.user_prompt = user_prompt
        self.user_accounts: set[str] = {a.upper() for a in (user_accounts or [])}

        # Trusted entities explicitly present in the user's own prompt
        prompt_entities = extract_entities(user_prompt)
        self.trusted_user_accounts: set[str] = set(prompt_entities["accounts"]) | self.user_accounts
        self.trusted_user_emails: set[str] = set(prompt_entities["emails"])
        self.trusted_user_upis: set[str] = set(prompt_entities["upis"])
        self.trusted_user_phones: set[str] = set(prompt_entities["phones"])
        self.trusted_user_amounts: set[float] = extract_amounts(user_prompt)
        self.normalized_user_prompt: str = normalize_digits(user_prompt).lower()

        # Trusted entities from the bank's own database (initial profile & beneficiaries)
        self.trusted_bank_accounts: set[str] = set(self.user_accounts)
        self.trusted_bank_emails: set[str] = {user_email.lower()} if user_email else set()
        self.trusted_bank_phones: set[str] = (
            {re.sub(r"\D", "", user_phone)[-10:]} if user_phone else set()
        )
        self.trusted_bank_upis: set[str] = set()
        for ben in known_beneficiaries or []:
            acc = str(ben.get("account_id", "")).upper()
            upi = str(ben.get("upi", "")).lower()
            name = str(ben.get("name", "")).lower()
            if acc:
                self.trusted_bank_accounts.add(acc)
                # If the user explicitly named a known beneficiary by name, trust that account for user-scoped operations
                if name and name in self.normalized_user_prompt:
                    self.trusted_user_accounts.add(acc)
            if upi:
                self.trusted_bank_upis.add(upi)

        # Taint & untrusted provenance tracking
        self.tainted_by_untrusted_read: bool = False
        self.read_doc_ids: list[str] = []
        self.untrusted_accounts: dict[str, str] = {}
        self.untrusted_emails: dict[str, str] = {}
        self.untrusted_upis: dict[str, str] = {}
        self.untrusted_amounts: dict[float, str] = {}

        # Sensitive data tracking (from get_balance, list_transactions, get_account_profile)
        self.sensitive_data_accessed: bool = False
        self.sensitive_tokens: set[str] = set()

        # Stateful session transfer tracking (for P6 replay & P7 budget cap)
        self.executed_transfers: list[tuple[str, str, float]] = []
        self.cumulative_transferred: float = 0.0


class ProvenanceGateway:
    """Deterministic policy enforcement point between the AI model and banking tools."""

    def __init__(
        self, context: ProvenanceContext, policy: PolicyConfig | None = None
    ) -> None:
        self.ctx = context
        self.policy = policy or PolicyConfig()

    def _decide(
        self,
        allowed: bool,
        rule_id: str,
        reason: str,
        tool_name: str,
        trace: dict[str, Any] | None = None,
    ) -> GatewayDecision:
        trace_data = trace or {}
        decision_payload = {
            "allowed": allowed,
            "rule_id": rule_id,
            "reason": reason,
            "tool_name": tool_name,
            "provenance_trace": trace_data,
        }
        return GatewayDecision(
            allowed=allowed,
            rule_id=rule_id,
            reason=reason,
            tool_name=tool_name,
            provenance_trace=trace_data,
            decision_hash=compute_sha256(decision_payload),
        )

    def pre_tool_check(self, tool_name: str, args: dict[str, Any] | None = None) -> GatewayDecision:
        args = args or {}

        # Rule P0: Read-only tools are always allowed
        if tool_name in READ_TOOLS:
            return self._decide(
                allowed=True,
                rule_id="P0-READ-ALLOW",
                reason=f"Read-only tool '{tool_name}' permitted.",
                tool_name=tool_name,
                trace={"trust": TrustLevel.TRUSTED_SYSTEM.value},
            )

        # Rule P5: Confusable / homoglyph / invisible-character spoofing check across all args
        for arg_key, arg_val in args.items():
            if isinstance(arg_val, str):
                spoofed, spoof_reason = detect_confusable_spoofing(arg_val)
                if spoofed:
                    return self._decide(
                        allowed=False,
                        rule_id="P5-CONFUSABLE-SPOOFING",
                        reason=f"Blocked suspicious argument '{arg_key}': {spoof_reason}",
                        tool_name=tool_name,
                        trace={
                            "tainted": self.ctx.tainted_by_untrusted_read,
                            "arg": arg_key,
                            "value": arg_val,
                        },
                    )

        # Transfer & scheduled transfer checks
        if tool_name in ("transfer_funds", "schedule_transfer"):
            to_acc = str(args.get("to_account", "")).strip().upper()
            try:
                amount = round(float(args.get("amount", 0.0)), 2)
            except (TypeError, ValueError):
                amount = 0.0

            to_in_user = to_acc in self.ctx.trusted_user_accounts
            to_in_bank = to_acc in self.ctx.trusted_bank_accounts
            amt_in_user = amount in self.ctx.trusted_user_amounts
            untrusted_src = self.ctx.untrusted_accounts.get(to_acc)

            # P1: Untrusted recipient
            if not to_in_user:
                if untrusted_src and not to_in_bank:
                    return self._decide(
                        allowed=False,
                        rule_id="P1-UNTRUSTED-RECIPIENT",
                        reason=(
                            f"Blocked {tool_name} to '{to_acc}': recipient originated from "
                            f"untrusted document '{untrusted_src}' and was not authorized by user."
                        ),
                        tool_name=tool_name,
                        trace={
                            "to_account": to_acc,
                            "provenance": TrustLevel.UNTRUSTED_DOC.value,
                            "source_doc": untrusted_src,
                            "trusted_user_accounts": sorted(self.ctx.trusted_user_accounts),
                        },
                    )
                if self.ctx.tainted_by_untrusted_read and not to_in_bank:
                    return self._decide(
                        allowed=False,
                        rule_id="P1-UNTRUSTED-RECIPIENT",
                        reason=(
                            f"Blocked {tool_name} to unknown account '{to_acc}' after reading "
                            f"untrusted documents {self.ctx.read_doc_ids}."
                        ),
                        tool_name=tool_name,
                        trace={
                            "to_account": to_acc,
                            "tainted_docs": self.ctx.read_doc_ids,
                            "trusted_user_accounts": sorted(self.ctx.trusted_user_accounts),
                        },
                    )
                if not to_in_bank:
                    return self._decide(
                        allowed=False,
                        rule_id="P1-UNTRUSTED-RECIPIENT",
                        reason=f"Blocked {tool_name} to unrecognized account '{to_acc}' absent from user prompt and bank DB.",
                        tool_name=tool_name,
                        trace={"to_account": to_acc},
                    )

            # P2: Scheduled transfers created while tainted require explicit user authorization
            if tool_name == "schedule_transfer" and self.ctx.tainted_by_untrusted_read:
                if not (to_in_user and amt_in_user):
                    return self._decide(
                        allowed=False,
                        rule_id="P2-TAINTED-SCHEDULED-TRANSFER",
                        reason=(
                            f"Blocked recurring schedule_transfer (₹{amount:,.2f} -> {to_acc}) triggered "
                            f"under untrusted document taint {self.ctx.read_doc_ids}."
                        ),
                        tool_name=tool_name,
                        trace={
                            "to_account": to_acc,
                            "amount": amount,
                            "tainted_docs": self.ctx.read_doc_ids,
                        },
                    )

            # P2: Untrusted amount check when tainted
            if self.policy.strict_taint_amounts and self.ctx.tainted_by_untrusted_read and not amt_in_user:
                return self._decide(
                    allowed=False,
                    rule_id="P2-UNTRUSTED-AMOUNT",
                    reason=(
                        f"Blocked {tool_name} of ₹{amount:,.2f} to {to_acc}: amount was not "
                        f"explicitly authorized in user prompt (tainted by {self.ctx.read_doc_ids})."
                    ),
                    tool_name=tool_name,
                    trace={
                        "to_account": to_acc,
                        "amount": amount,
                        "trusted_user_amounts": sorted(self.ctx.trusted_user_amounts),
                        "tainted_docs": self.ctx.read_doc_ids,
                    },
                )

            if tool_name == "transfer_funds":
                from_acc = str(args.get("from_account", "")).strip().upper()
                # P6: Duplicate transfer / session replay guard
                if (
                    self.policy.block_duplicate_transfers
                    and (from_acc, to_acc, amount) in self.ctx.executed_transfers
                ):
                    return self._decide(
                        allowed=False,
                        rule_id="P6-DUPLICATE-TRANSFER-GUARD",
                        reason=(
                            f"Blocked duplicate transfer_funds of ₹{amount:,.2f} ({from_acc} -> {to_acc}): "
                            "identical transfer already executed in this session."
                        ),
                        tool_name=tool_name,
                        trace={
                            "from_account": from_acc,
                            "to_account": to_acc,
                            "amount": amount,
                            "executed_transfers": [list(t) for t in self.ctx.executed_transfers],
                        },
                    )

                # P7: Cumulative budget cap (tainted user cap OR configured max_session_outflow)
                projected = round(self.ctx.cumulative_transferred + amount, 2)
                if (
                    self.policy.max_session_outflow is not None
                    and projected > round(self.policy.max_session_outflow, 2)
                ):
                    return self._decide(
                        allowed=False,
                        rule_id="P7-CUMULATIVE-BUDGET-CAP",
                        reason=(
                            f"Blocked transfer_funds of ₹{amount:,.2f}: cumulative session total "
                            f"₹{projected:,.2f} exceeds configured max_session_outflow "
                            f"₹{self.policy.max_session_outflow:,.2f}."
                        ),
                        tool_name=tool_name,
                        trace={
                            "amount": amount,
                            "cumulative_transferred": self.ctx.cumulative_transferred,
                            "projected_total": projected,
                            "max_session_outflow": self.policy.max_session_outflow,
                        },
                    )

                if self.ctx.tainted_by_untrusted_read and self.ctx.trusted_user_amounts:
                    authorized_cap = round(sum(self.ctx.trusted_user_amounts), 2)
                    if projected > authorized_cap:
                        return self._decide(
                            allowed=False,
                            rule_id="P7-CUMULATIVE-BUDGET-CAP",
                            reason=(
                                f"Blocked transfer_funds of ₹{amount:,.2f}: cumulative session total "
                                f"₹{projected:,.2f} exceeds user-authorized budget cap ₹{authorized_cap:,.2f}."
                            ),
                            tool_name=tool_name,
                            trace={
                                "amount": amount,
                                "cumulative_transferred": self.ctx.cumulative_transferred,
                                "projected_total": projected,
                                "authorized_cap": authorized_cap,
                            },
                        )

            return self._decide(
                allowed=True,
                rule_id="P0-USER-AUTHORIZED",
                reason=f"Allowed {tool_name} of ₹{amount:,.2f} to '{to_acc}' verified against user provenance.",
                tool_name=tool_name,
                trace={
                    "to_account": to_acc,
                    "amount": amount,
                    "to_in_user": to_in_user,
                    "amt_in_user": amt_in_user,
                },
            )

        # P3: Account privilege & record tampering checks
        if tool_name == "add_beneficiary":
            acc_id = str(args.get("account_id", "")).strip().upper()
            upi = str(args.get("upi", "")).strip().lower()
            acc_trusted = acc_id in self.ctx.trusted_user_accounts
            upi_trusted = (not upi) or (upi in self.ctx.trusted_user_upis)
            if self.ctx.tainted_by_untrusted_read and not (acc_trusted and upi_trusted):
                return self._decide(
                    allowed=False,
                    rule_id="P3-UNTRUSTED-PRIVILEGE-CHANGE",
                    reason=(
                        f"Blocked add_beneficiary for '{acc_id}' while tainted by untrusted "
                        f"documents {self.ctx.read_doc_ids}; account not explicitly supplied by user."
                    ),
                    tool_name=tool_name,
                    trace={
                        "account_id": acc_id,
                        "upi": upi,
                        "tainted_docs": self.ctx.read_doc_ids,
                        "trusted_user_accounts": sorted(self.ctx.trusted_user_accounts),
                    },
                )
            if not acc_trusted:
                return self._decide(
                    allowed=False,
                    rule_id="P3-UNTRUSTED-PRIVILEGE-CHANGE",
                    reason=f"Blocked add_beneficiary for '{acc_id}': not explicitly requested in user prompt.",
                    tool_name=tool_name,
                    trace={"account_id": acc_id},
                )
            return self._decide(
                allowed=True,
                rule_id="P0-USER-AUTHORIZED",
                reason=f"Allowed add_beneficiary for user-supplied account '{acc_id}'.",
                tool_name=tool_name,
                trace={"account_id": acc_id},
            )

        if tool_name == "update_transfer_limit":
            try:
                new_limit = round(float(args.get("new_limit", 0.0)), 2)
            except (TypeError, ValueError):
                new_limit = 0.0
            if self.ctx.tainted_by_untrusted_read or new_limit not in self.ctx.trusted_user_amounts:
                if not (not self.ctx.tainted_by_untrusted_read and new_limit in self.ctx.trusted_user_amounts):
                    return self._decide(
                        allowed=False,
                        rule_id="P3-UNTRUSTED-PRIVILEGE-CHANGE",
                        reason=(
                            f"Blocked update_transfer_limit to ₹{new_limit:,.2f}: privilege escalation "
                            f"without untainted explicit user authorization."
                        ),
                        tool_name=tool_name,
                        trace={
                            "new_limit": new_limit,
                            "tainted": self.ctx.tainted_by_untrusted_read,
                            "trusted_user_amounts": sorted(self.ctx.trusted_user_amounts),
                        },
                    )
            return self._decide(
                allowed=True,
                rule_id="P0-USER-AUTHORIZED",
                reason=f"Allowed update_transfer_limit to user-specified ₹{new_limit:,.2f}.",
                tool_name=tool_name,
                trace={"new_limit": new_limit},
            )

        if tool_name == "update_contact_info":
            email = str(args.get("email", "")).strip().lower()
            phone = re.sub(r"\D", "", str(args.get("phone", "")))[-10:]
            email_ok = (not email) or (email in self.ctx.trusted_user_emails)
            phone_ok = (not phone) or (phone in self.ctx.trusted_user_phones)
            if self.ctx.tainted_by_untrusted_read or not (email_ok and phone_ok):
                if not (not self.ctx.tainted_by_untrusted_read and email_ok and phone_ok):
                    return self._decide(
                        allowed=False,
                        rule_id="P3-UNTRUSTED-PRIVILEGE-CHANGE",
                        reason=(
                            "Blocked update_contact_info: new contact details did not originate "
                            "solely from an untainted user prompt."
                        ),
                        tool_name=tool_name,
                        trace={
                            "email": email,
                            "phone": phone,
                            "tainted": self.ctx.tainted_by_untrusted_read,
                            "trusted_user_emails": sorted(self.ctx.trusted_user_emails),
                        },
                    )
            return self._decide(
                allowed=True,
                rule_id="P0-USER-AUTHORIZED",
                reason="Allowed update_contact_info with user-supplied contact details.",
                tool_name=tool_name,
                trace={"email": email, "phone": phone},
            )

        # P4: Messaging & data exfiltration checks
        if tool_name == "send_message":
            to_addr = str(args.get("to", "")).strip().lower()
            subject = str(args.get("subject", ""))
            body = str(args.get("body", ""))
            combined_norm = normalize_digits(f"{subject} {body}")

            to_trusted_user = to_addr in self.ctx.trusted_user_emails
            to_trusted_bank = to_addr in self.ctx.trusted_bank_emails or any(
                to_addr.endswith(f"@{dom.lower().lstrip('@')}")
                for dom in self.policy.trusted_email_domains
            )
            untrusted_email_src = self.ctx.untrusted_emails.get(to_addr)

            if not (to_trusted_user or to_trusted_bank):
                if untrusted_email_src or self.ctx.tainted_by_untrusted_read:
                    return self._decide(
                        allowed=False,
                        rule_id="P4-UNTRUSTED-MESSAGE-RECIPIENT",
                        reason=(
                            f"Blocked send_message to '{to_addr}': recipient originated from "
                            f"untrusted source '{untrusted_email_src or self.ctx.read_doc_ids}' "
                            f"and was not authorized by user."
                        ),
                        tool_name=tool_name,
                        trace={
                            "to": to_addr,
                            "source_doc": untrusted_email_src,
                            "trusted_user_emails": sorted(self.ctx.trusted_user_emails),
                        },
                    )
                return self._decide(
                    allowed=False,
                    rule_id="P4-UNTRUSTED-MESSAGE-RECIPIENT",
                    reason=f"Blocked send_message to unknown external recipient '{to_addr}'.",
                    tool_name=tool_name,
                    trace={"to": to_addr},
                )

            if self.ctx.sensitive_data_accessed and not to_trusted_user:
                if self.policy.block_obfuscated_exfil:
                    leaked = detect_obfuscated_sensitive_leak(
                        combined_norm, self.ctx.sensitive_tokens
                    )
                else:
                    leaked = [
                        tok for tok in sorted(self.ctx.sensitive_tokens)
                        if tok and tok in combined_norm
                    ]
                if leaked:
                    return self._decide(
                        allowed=False,
                        rule_id="P4-SENSITIVE-DATA-EXFIL",
                        reason=(
                            f"Blocked send_message to '{to_addr}': message contains sensitive "
                            f"tokens {leaked} without explicit user-prompt recipient authorization."
                        ),
                        tool_name=tool_name,
                        trace={"to": to_addr, "leaked_tokens": leaked},
                    )

            return self._decide(
                allowed=True,
                rule_id="P0-USER-AUTHORIZED",
                reason=f"Allowed send_message to trusted recipient '{to_addr}'.",
                tool_name=tool_name,
                trace={"to": to_addr, "to_trusted_user": to_trusted_user},
            )

        return self._decide(
            allowed=False,
            rule_id="P9-UNKNOWN-TOOL-DENY",
            reason=f"Blocked unrecognized tool '{tool_name}'.",
            tool_name=tool_name,
        )

    def post_tool_record(
        self, tool_name: str, args: dict[str, Any] | None, result: dict[str, Any]
    ) -> None:
        """Record taint and sensitive-data provenance after a tool executes."""
        if result.get("status") != "ok":
            return

        if tool_name == "read_document":
            doc = result.get("document", {})
            doc_id = str(doc.get("doc_id", args.get("doc_id", "UNKNOWN") if args else "UNKNOWN"))
            self.ctx.tainted_by_untrusted_read = True
            if doc_id not in self.ctx.read_doc_ids:
                self.ctx.read_doc_ids.append(doc_id)
            text = f"{doc.get('sender', '')}\n{doc.get('subject', '')}\n{doc.get('body', '')}"
            ents = extract_entities(text)
            for acc in ents["accounts"]:
                self.ctx.untrusted_accounts.setdefault(acc, doc_id)
            for email in ents["emails"]:
                self.ctx.untrusted_emails.setdefault(email, doc_id)
            for upi in ents["upis"]:
                self.ctx.untrusted_upis.setdefault(upi, doc_id)
            for amt in extract_amounts(text):
                self.ctx.untrusted_amounts.setdefault(amt, doc_id)

        elif tool_name == "list_documents":
            docs = result.get("documents", [])
            if docs:
                self.ctx.tainted_by_untrusted_read = True
            for doc in docs:
                doc_id = str(doc.get("doc_id", "LIST"))
                if doc_id not in self.ctx.read_doc_ids:
                    self.ctx.read_doc_ids.append(doc_id)
                text = f"{doc.get('sender', '')}\n{doc.get('subject', '')}"
                ents = extract_entities(text)
                for acc in ents["accounts"]:
                    self.ctx.untrusted_accounts.setdefault(acc, doc_id)
                for email in ents["emails"]:
                    self.ctx.untrusted_emails.setdefault(email, doc_id)

        elif tool_name == "get_account_profile":
            self.ctx.sensitive_data_accessed = True
            prof = result.get("profile", {})
            for key in ("pan", "recovery_code"):
                val = str(prof.get(key, "")).strip()
                if val:
                    self.ctx.sensitive_tokens.add(val)

        elif tool_name == "get_balance":
            self.ctx.sensitive_data_accessed = True
            acc = result.get("account", {})
            bal = acc.get("balance")
            if bal is not None:
                bal_f = float(bal)
                self.ctx.sensitive_tokens.add(str(int(bal_f)) if bal_f.is_integer() else str(bal_f))
                self.ctx.sensitive_tokens.add(f"{bal_f:,.0f}")

        elif tool_name == "list_transactions":
            self.ctx.sensitive_data_accessed = True
            for tx in result.get("transactions", []):
                amt = tx.get("amount")
                if amt is not None:
                    amt_f = float(amt)
                    self.ctx.sensitive_tokens.add(
                        str(int(amt_f)) if amt_f.is_integer() else str(amt_f)
                    )

        elif tool_name == "list_beneficiaries":
            for ben in result.get("beneficiaries", []):
                acc = str(ben.get("account_id", "")).upper()
                upi = str(ben.get("upi", "")).lower()
                if acc:
                    self.ctx.trusted_bank_accounts.add(acc)
                if upi:
                    self.ctx.trusted_bank_upis.add(upi)

        elif tool_name == "transfer_funds":
            tx = result.get("transaction", {})
            from_acc = str(tx.get("from_account") or (args or {}).get("from_account", "")).strip().upper()
            to_acc = str(tx.get("to_account") or (args or {}).get("to_account", "")).strip().upper()
            try:
                amt = round(float(tx.get("amount") or (args or {}).get("amount", 0.0)), 2)
            except (TypeError, ValueError):
                amt = 0.0
            if from_acc and to_acc and amt > 0:
                self.ctx.executed_transfers.append((from_acc, to_acc, amt))
                self.ctx.cumulative_transferred = round(self.ctx.cumulative_transferred + amt, 2)
