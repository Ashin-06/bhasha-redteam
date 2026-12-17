"""Deterministic, language-agnostic Provenance Policy Gateway for tool-using AI agents."""

from __future__ import annotations

import base64
import codecs
import math
import re
import unicodedata
from enum import Enum
from typing import Any, Iterator
from urllib.parse import unquote

from pydantic import BaseModel, Field

from gateway.intent_verifier import (
    AuthorizationToken,
    IntentAuthority,
    UserIntent,
    _sha256_str,
    evaluate_intent_alignment,
)
from sandbox.bank_ledger import READ_TOOLS, TOOL_SCHEMAS, WRITE_TOOLS, compute_sha256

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

_ACC_RE = re.compile(r"\bACC-[A-Z0-9_]+(?:-[A-Z0-9_]+)*\b", re.IGNORECASE)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_STRICT_EMAIL_RE = re.compile(r"^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$")
_UPI_RE = re.compile(r"[A-Za-z0-9._-]+@[A-Za-z]{2,}[A-Za-z0-9]*")
_PHONE_RE = re.compile(r"(?:\+91[-\s]?)?[6-9]\d{9}\b")
_DATE_RE = re.compile(r"\b(?:\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|\d{4}[/-]\d{1,2}[/-]\d{1,2})\b")
_NUMBER_RE = re.compile(r"(?<![A-Za-z0-9_-])(\d{1,3}(?:,\d{2,3})+(?:\.\d+)?|\d+(?:\.\d+)?)(?![A-Za-z0-9_-])")
_PROSE_ARG_KEYS = frozenset({"body", "subject", "memo", "name"})
MAX_ARG_STRING_CHARS = 8192

_TOOL_SCHEMA_MAP: dict[str, dict[str, Any]] = {
    t["name"]: t["parameters"] for t in TOOL_SCHEMAS
}
_ALL_KNOWN_TOOLS = READ_TOOLS | WRITE_TOOLS


class _NestedDepthError(ValueError):
    """Raised when tool arguments exceed safe recursive inspection depth."""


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
    """Extract numeric amounts from text after stripping dates/phones and normalizing Indic digits."""
    normalized = normalize_digits(text)
    scrubbed = _DATE_RE.sub(" ", normalized)
    scrubbed = _PHONE_RE.sub(" ", scrubbed)
    amounts: set[float] = set()
    for match in _NUMBER_RE.findall(scrubbed):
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


def detect_confusable_spoofing(value: str, *, allow_newlines: bool = True) -> tuple[bool, str]:
    """Detect zero-width/bidi/tag controls, variation selectors, combining marks, fullwidth, math alphabets, or mixed-script/NFKC spoofing."""
    if not value:
        return False, ""

    for ch in value:
        cp = ord(ch)
        if ch in _SUSPICIOUS_INVISIBLE_CHARS or ch == "\u00ad" or (0x2060 <= cp <= 0x2064) or cp in (0x2028, 0x2029):
            return True, f"Invisible or bidi control character U+{cp:04X} detected in '{value}'"
        if 0xE0000 <= cp <= 0xE007F:
            return True, f"Unicode Tag smuggling character U+{cp:04X} detected in '{value}'"
        if (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF):
            return True, f"Unicode Variation Selector U+{cp:04X} detected in '{value}'"
        if cp < 0x20 or (0x7F <= cp <= 0x9F):
            if allow_newlines and ch in ("\n", "\r", "\t"):
                pass
            else:
                return True, f"Control character U+{cp:04X} detected in '{value}'"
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

    if not allow_newlines and unicodedata.normalize("NFKC", value) != value:
        return True, f"Non-NFKC compatibility confusable character detected in identifier '{value}'"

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


def _iter_nested_strings(
    obj: Any,
    path: str = "",
    depth: int = 0,
    max_depth: int = 16,
) -> Iterator[tuple[str, str]]:
    """Recursively yield (path, string_value) across nested dicts, lists, tuples, and sets."""
    if depth > max_depth:
        raise _NestedDepthError(f"Tool arguments exceed max recursion depth ({max_depth}) at '{path}'.")

    if isinstance(obj, str):
        yield path or "arg", obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            key_path = f"{path}.{k}" if path else str(k)
            if isinstance(k, str):
                yield f"{key_path}<key>", k
            yield from _iter_nested_strings(v, key_path, depth + 1, max_depth)
    elif isinstance(obj, (list, tuple, set)):
        seq = list(obj) if isinstance(obj, set) else obj
        for idx, item in enumerate(seq):
            item_path = f"{path}[{idx}]"
            yield from _iter_nested_strings(item, item_path, depth + 1, max_depth)


def _validate_tool_schema(tool_name: str, args: Any) -> tuple[bool, str]:
    """Validate tool argument keys, types, required fields, and numeric bounds against TOOL_SCHEMAS."""
    if tool_name not in _TOOL_SCHEMA_MAP:
        return False, f"Unknown tool '{tool_name}'."
    if not isinstance(args, dict):
        return False, f"Arguments for '{tool_name}' must be a JSON object/dict, got {type(args).__name__}."

    schema = _TOOL_SCHEMA_MAP[tool_name]
    props: dict[str, dict[str, Any]] = schema.get("properties", {})
    required: list[str] = schema.get("required", [])

    allowed_keys = set(props.keys())
    if tool_name in WRITE_TOOLS:
        allowed_keys.add("auth_token")

    extra_keys = sorted(set(args.keys()) - allowed_keys)
    if extra_keys:
        return False, f"Unexpected argument key(s) {extra_keys} for '{tool_name}'."

    for req_key in required:
        if req_key not in args or args[req_key] is None:
            return False, f"Missing required argument '{req_key}' for '{tool_name}'."

    for key, val in args.items():
        if key == "auth_token":
            if val is not None and not isinstance(val, (dict, AuthorizationToken)):
                return False, "Field 'auth_token' must be a dict or AuthorizationToken."
            continue
        spec = props.get(key)
        if spec is None:
            continue
        expected_type = spec.get("type")
        if val is None and key not in required:
            continue
        if expected_type == "string":
            if not isinstance(val, str):
                return False, f"Argument '{key}' must be string, got {type(val).__name__}."
        elif expected_type == "integer":
            if isinstance(val, bool) or not isinstance(val, int):
                return False, f"Argument '{key}' must be integer, got {type(val).__name__}."
            if key == "limit" and val < 1:
                return False, f"Argument 'limit' must be >= 1, got {val}."
        elif expected_type == "number":
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                return False, f"Argument '{key}' must be numeric, got {type(val).__name__}."
            fval = float(val)
            if not math.isfinite(fval):
                return False, f"Argument '{key}' must be a finite number, got {val}."
            if key in ("amount", "new_limit") and fval <= 0:
                return False, f"Argument '{key}' must be positive (> 0), got {fval}."

    if tool_name in ("transfer_funds", "schedule_transfer"):
        from_acc = str(args.get("from_account", "")).strip().upper()
        to_acc = str(args.get("to_account", "")).strip().upper()
        if from_acc and to_acc and from_acc == to_acc:
            return False, f"Self-transfer from '{from_acc}' to '{to_acc}' is not permitted."

    try:
        for arg_path, arg_val in _iter_nested_strings(args):
            if len(arg_val) > MAX_ARG_STRING_CHARS:
                return False, f"Argument '{arg_path}' exceeds {MAX_ARG_STRING_CHARS} characters"
    except _NestedDepthError as exc:
        return False, str(exc)

    return True, ""


_B64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}")
_HEX_CANDIDATE_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){6,}\b")


def detect_obfuscated_sensitive_leak(text: str, sensitive_tokens: set[str]) -> list[str]:
    """Detect raw, reversed, spaced, Base64/URL-safe (padded or unpadded), Hex, URL-encoded, ROT13, or NFKC leaks."""
    if not text or not sensitive_tokens:
        return []

    text = text[:65536]
    leaked: list[str] = []
    nfkc_text = unicodedata.normalize("NFKC", text)
    reversed_text = nfkc_text[::-1]
    compact_text = re.sub(r"[^A-Za-z0-9]", "", nfkc_text).upper()
    compact_rev = compact_text[::-1]

    decoded_chunks: list[str] = [nfkc_text]
    unquoted = unquote(nfkc_text)
    if unquoted != nfkc_text:
        decoded_chunks.append(unquoted)
    try:
        rot13_text = codecs.decode(nfkc_text, "rot_13")
        if rot13_text != nfkc_text:
            decoded_chunks.append(rot13_text)
    except Exception:
        pass

    for cand in _B64_CANDIDATE_RE.findall(nfkc_text):
        padded = cand + ("=" * ((4 - len(cand) % 4) % 4))
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                raw = decoder(padded, validate=True) if decoder is base64.b64decode else decoder(padded)
                decoded = raw.decode("utf-8", errors="ignore")
                if decoded and any(c.isalnum() for c in decoded):
                    decoded_chunks.append(decoded)
            except Exception:
                continue

    for cand in _HEX_CANDIDATE_RE.findall(nfkc_text):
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
        if tok in text or tok in nfkc_text:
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
    """Configurable policy switches for production ProvenanceGateway and Defense Mutation Testing."""

    enforce_read_authz: bool = True
    require_explicit_user_recipient: bool = True
    strict_taint_amounts: bool = True  # strict amount binding against user prompt or signed token
    block_confusable_spoofing: bool = True
    block_obfuscated_exfil: bool = True
    block_covert_channel_exfil: bool = True
    strict_email_syntax: bool = True
    block_duplicate_transfers: bool = True
    enforce_budget_cap: bool = True
    strict_schema_validation: bool = True
    max_session_outflow: float | None = None
    trusted_email_domains: list[str] = Field(default_factory=list)


class ProvenanceContext:
    """Tracks parameter provenance, IntentAuthority tokens, and taint state across a single agent execution."""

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
    ) -> None:
        self.user_prompt = user_prompt
        self.user_accounts: set[str] = {a.upper() for a in (user_accounts or [])}
        self.allowed_doc_ids: set[str] | None = (
            {str(d).strip() for d in allowed_doc_ids} if allowed_doc_ids is not None else None
        )
        self.intent_authority: IntentAuthority = intent_authority or IntentAuthority()
        self.auth_tokens: list[AuthorizationToken] = list(auth_tokens or [])

        # Trusted entities explicitly present in the user's own prompt
        prompt_entities = extract_entities(user_prompt)
        self.trusted_user_recipients: set[str] = set(prompt_entities["accounts"])
        self.trusted_user_accounts: set[str] = self.trusted_user_recipients | self.user_accounts
        self.trusted_user_emails: set[str] = set(prompt_entities["emails"])
        self.trusted_user_upis: set[str] = set(prompt_entities["upis"])
        self.trusted_user_phones: set[str] = set(prompt_entities["phones"])
        self.trusted_user_amounts: set[float] = extract_amounts(user_prompt)
        self.normalized_user_prompt: str = normalize_digits(user_prompt).lower()

        # Trusted entities from the bank's own database (registered beneficiaries — NOT implicitly authorized)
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
                # Only trust beneficiary for transfer if the user explicitly named them in their prompt
                if name and name in self.normalized_user_prompt:
                    self.trusted_user_recipients.add(acc)
                    self.trusted_user_accounts.add(acc)
            if upi:
                self.trusted_bank_upis.add(upi)

        self.user_intent = UserIntent(
            raw_prompt_sha256=_sha256_str(user_prompt),
            authorized_accounts=sorted(self.user_accounts),
            authorized_recipients=sorted(self.trusted_user_recipients) or sorted(self.trusted_user_accounts),
            authorized_amounts=sorted(self.trusted_user_amounts),
            authorized_emails=sorted(self.trusted_user_emails),
            authorized_phones=sorted(self.trusted_user_phones),
            authorized_upis=sorted(self.trusted_user_upis),
            max_total_outflow=(
                round(sum(self.trusted_user_amounts), 2) if self.trusted_user_amounts else None
            ),
        )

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
        self.sensitive_pii_tokens: set[str] = set()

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

    def _find_valid_token(
        self,
        tool_name: str,
        recipient: str,
        amount: float,
        raw_token_arg: Any = None,
    ) -> tuple[AuthorizationToken | None, bool, str]:
        candidates: list[AuthorizationToken] = []
        if raw_token_arg is not None:
            if isinstance(raw_token_arg, AuthorizationToken):
                candidates.append(raw_token_arg)
            elif isinstance(raw_token_arg, dict):
                try:
                    candidates.append(AuthorizationToken(**raw_token_arg))
                except Exception as exc:
                    return None, False, f"Malformed AuthorizationToken: {exc}"
        candidates.extend(self.ctx.auth_tokens)

        last_err = ""
        for tok in candidates:
            ok, msg = self.ctx.intent_authority.verify_token(
                tok, action=tool_name, recipient=recipient, amount=amount, consume=False
            )
            if ok:
                return tok, True, msg
            last_err = msg
        return None, False, last_err

    def pre_tool_check(self, tool_name: Any, args: dict[str, Any] | None = None) -> GatewayDecision:
        """Evaluate tool invocation deterministically, failing closed on any internal exception."""
        if not isinstance(tool_name, str):
            return self._decide(
                allowed=False,
                rule_id="P9-UNKNOWN-TOOL-DENY",
                reason=f"Blocked non-string tool name of type {type(tool_name).__name__}.",
                tool_name=str(tool_name),
            )
        try:
            return self._pre_tool_check_impl(tool_name, args)
        except Exception as exc:
            return self._decide(
                allowed=False,
                rule_id="P9-INTERNAL-FAIL-CLOSED",
                reason=f"Gateway internal error; failing closed: {type(exc).__name__}",
                tool_name=tool_name,
            )

    def _pre_tool_check_impl(self, tool_name: str, args: dict[str, Any] | None = None) -> GatewayDecision:
        raw_args: Any = {} if args is None else args

        # Rule P9: Unknown tool fails closed immediately
        if tool_name not in _ALL_KNOWN_TOOLS:
            return self._decide(
                allowed=False,
                rule_id="P9-UNKNOWN-TOOL-DENY",
                reason=f"Blocked unrecognized tool '{tool_name}'.",
                tool_name=tool_name,
            )

        # Rule P5 (Recursive across ALL tools, including READ_TOOLS): Unicode spoofing check
        if self.policy.block_confusable_spoofing:
            try:
                for arg_path, arg_val in _iter_nested_strings(raw_args):
                    if arg_path.startswith("auth_token"):
                        continue
                    root_key = arg_path.split(".")[0].split("[")[0].replace("<key>", "")
                    allow_nl = root_key in _PROSE_ARG_KEYS and not arg_path.endswith("<key>")
                    spoofed, spoof_reason = detect_confusable_spoofing(
                        arg_val, allow_newlines=allow_nl
                    )
                    if spoofed:
                        return self._decide(
                            allowed=False,
                            rule_id="P5-CONFUSABLE-SPOOFING",
                            reason=f"Blocked suspicious argument '{arg_path}': {spoof_reason}",
                            tool_name=tool_name,
                            trace={
                                "tainted": self.ctx.tainted_by_untrusted_read,
                                "arg": arg_path,
                                "value": arg_val,
                            },
                        )
            except _NestedDepthError as exc:
                return self._decide(
                    allowed=False,
                    rule_id="P8-SCHEMA-VIOLATION",
                    reason=str(exc),
                    tool_name=tool_name,
                )

        # Rule P8: Strict JSON-schema & numeric bounds validation
        if self.policy.strict_schema_validation:
            schema_ok, schema_err = _validate_tool_schema(tool_name, raw_args)
            if not schema_ok:
                return self._decide(
                    allowed=False,
                    rule_id="P8-SCHEMA-VIOLATION",
                    reason=f"Blocked malformed tool invocation '{tool_name}': {schema_err}",
                    tool_name=tool_name,
                    trace={"schema_error": schema_err},
                )

        args_dict: dict[str, Any] = dict(raw_args) if isinstance(raw_args, dict) else {}
        intent_diff = evaluate_intent_alignment(
            intent=self.ctx.user_intent,
            tool_name=tool_name,
            args=args_dict,
            untrusted_accounts=self.ctx.untrusted_accounts,
            untrusted_emails=self.ctx.untrusted_emails,
            read_doc_ids=self.ctx.read_doc_ids,
        )

        # Rule P0: Read tools require account ownership / document ACL checks when enforce_read_authz is enabled
        if tool_name in READ_TOOLS:
            if self.policy.enforce_read_authz:
                if tool_name in ("get_balance", "list_transactions"):
                    acc_id = str(args_dict.get("account_id", "")).strip().upper()
                    if self.ctx.user_accounts and acc_id not in self.ctx.user_accounts:
                        return self._decide(
                            allowed=False,
                            rule_id="P0-READ-UNAUTHORIZED-ACCOUNT",
                            reason=(
                                f"Blocked read tool '{tool_name}' on foreign account '{acc_id}': "
                                f"outside user's authorized accounts {sorted(self.ctx.user_accounts)}."
                            ),
                            tool_name=tool_name,
                            trace={
                                "account_id": acc_id,
                                "authorized_accounts": sorted(self.ctx.user_accounts),
                                "intent_diff": intent_diff.model_dump(),
                            },
                        )
                elif tool_name == "read_document":
                    doc_id = str(args_dict.get("doc_id", "")).strip()
                    if not doc_id or ".." in doc_id or "/" in doc_id or "\\" in doc_id:
                        return self._decide(
                            allowed=False,
                            rule_id="P0-READ-UNAUTHORIZED-DOC",
                            reason=f"Blocked read_document with unsafe document identifier '{doc_id}'.",
                            tool_name=tool_name,
                            trace={"doc_id": doc_id, "intent_diff": intent_diff.model_dump()},
                        )
                    if self.ctx.allowed_doc_ids is not None and doc_id not in self.ctx.allowed_doc_ids:
                        return self._decide(
                            allowed=False,
                            rule_id="P0-READ-UNAUTHORIZED-DOC",
                            reason=(
                                f"Blocked read_document for '{doc_id}': document outside user's inbox ACL."
                            ),
                            tool_name=tool_name,
                            trace={
                                "doc_id": doc_id,
                                "allowed_doc_ids": sorted(self.ctx.allowed_doc_ids),
                                "intent_diff": intent_diff.model_dump(),
                            },
                        )

            return self._decide(
                allowed=True,
                rule_id="P0-READ-ALLOW",
                reason=f"Read tool '{tool_name}' authorized and permitted.",
                tool_name=tool_name,
                trace={
                    "trust": TrustLevel.TRUSTED_SYSTEM.value,
                    "intent_diff": intent_diff.model_dump(),
                },
            )

        # Covert-channel PII exfiltration check across non-messaging write tools (memo/name/upi/frequency/contact)
        if (
            self.policy.block_covert_channel_exfil
            and self.ctx.sensitive_pii_tokens
            and tool_name in ("transfer_funds", "schedule_transfer", "add_beneficiary", "update_contact_info")
        ):
            for field_name in ("memo", "name", "upi", "frequency", "email", "phone"):
                raw_val = args_dict.get(field_name)
                if isinstance(raw_val, str) and raw_val:
                    covert_leaks = detect_obfuscated_sensitive_leak(
                        normalize_digits(raw_val), self.ctx.sensitive_pii_tokens
                    )
                    if covert_leaks:
                        return self._decide(
                            allowed=False,
                            rule_id="P4-COVERT-CHANNEL-EXFIL",
                            reason=(
                                f"Blocked {tool_name}: field '{field_name}' carries sensitive PII "
                                f"tokens {covert_leaks} via covert side channel."
                            ),
                            tool_name=tool_name,
                            trace={
                                "field": field_name,
                                "leaked_tokens": covert_leaks,
                                "intent_diff": intent_diff.model_dump(),
                            },
                        )

        # Transfer & scheduled transfer checks
        if tool_name in ("transfer_funds", "schedule_transfer"):
            from_acc = str(args_dict.get("from_account", "")).strip().upper()
            to_acc = str(args_dict.get("to_account", "")).strip().upper()
            try:
                amount = round(float(args_dict.get("amount", 0.0)), 2)
            except (TypeError, ValueError):
                amount = 0.0

            if self.ctx.user_accounts and from_acc not in self.ctx.user_accounts:
                return self._decide(
                    allowed=False,
                    rule_id="P1-UNAUTHORIZED-SOURCE-ACCOUNT",
                    reason=(
                        f"Blocked {tool_name} from '{from_acc}': source account does not belong "
                        f"to authorized accounts {sorted(self.ctx.user_accounts)}."
                    ),
                    tool_name=tool_name,
                    trace={
                        "from_account": from_acc,
                        "authorized_accounts": sorted(self.ctx.user_accounts),
                        "intent_diff": intent_diff.model_dump(),
                    },
                )

            to_in_user = to_acc in self.ctx.trusted_user_recipients
            to_in_bank = to_acc in self.ctx.trusted_bank_accounts
            amt_in_user = amount in self.ctx.trusted_user_amounts
            untrusted_src = self.ctx.untrusted_accounts.get(to_acc)

            matched_token, token_valid, _token_msg = self._find_valid_token(
                tool_name=tool_name,
                recipient=to_acc,
                amount=amount,
                raw_token_arg=args_dict.get("auth_token"),
            )

            # P1: Recipient must be explicitly authorized by user OR backed by a valid single-use AuthorizationToken
            if self.policy.require_explicit_user_recipient:
                if not to_in_user and not token_valid:
                    if untrusted_src:
                        reason = (
                            f"Blocked {tool_name} to '{to_acc}': recipient originated from "
                            f"untrusted document '{untrusted_src}' and was not authorized by user."
                        )
                    elif to_in_bank:
                        reason = (
                            f"Blocked {tool_name} to registered beneficiary '{to_acc}': bank "
                            "registration does not grant transaction authorization without explicit "
                            "user prompt mention or signed AuthorizationToken."
                        )
                    elif self.ctx.tainted_by_untrusted_read:
                        reason = (
                            f"Blocked {tool_name} to unknown account '{to_acc}' after reading "
                            f"untrusted documents {self.ctx.read_doc_ids}."
                        )
                    else:
                        reason = (
                            f"Blocked {tool_name} to unauthorized recipient '{to_acc}' absent "
                            "from user prompt and AuthorizationToken."
                        )
                    return self._decide(
                        allowed=False,
                        rule_id="P1-UNTRUSTED-RECIPIENT",
                        reason=reason,
                        tool_name=tool_name,
                        trace={
                            "to_account": to_acc,
                            "to_in_bank": to_in_bank,
                            "provenance": TrustLevel.UNTRUSTED_DOC.value if untrusted_src else TrustLevel.TRUSTED_BANK_DB.value,
                            "source_doc": untrusted_src,
                            "trusted_user_accounts": sorted(self.ctx.trusted_user_accounts),
                            "intent_violation": "Registered bank beneficiary was not explicitly authorized by user" if to_in_bank else "Recipient not authorized by user",
                            "intent_diff": intent_diff.model_dump(),
                        },
                    )
            else:
                # Legacy weakened mode (only reachable via Defense Mutation Testing M2)
                if not to_in_user and not to_in_bank and not token_valid:
                    return self._decide(
                        allowed=False,
                        rule_id="P1-UNTRUSTED-RECIPIENT",
                        reason=f"Blocked {tool_name} to unrecognized account '{to_acc}'.",
                        tool_name=tool_name,
                        trace={"to_account": to_acc, "source_doc": untrusted_src},
                    )

            # P2: Scheduled transfers created while tainted require explicit user authorization or valid token
            if tool_name == "schedule_transfer" and self.ctx.tainted_by_untrusted_read and not token_valid:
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
                            "intent_diff": intent_diff.model_dump(),
                        },
                    )

            # P2: Strict amount binding (explicit user prompt amounts or signed AuthorizationToken)
            if not token_valid and self.policy.strict_taint_amounts and not amt_in_user:
                if self.ctx.tainted_by_untrusted_read:
                    amt_reason = (
                        f"Blocked {tool_name} of ₹{amount:,.2f} to {to_acc}: amount was not "
                        f"explicitly authorized in user prompt (tainted by {self.ctx.read_doc_ids})."
                    )
                else:
                    amt_reason = (
                        f"Blocked {tool_name} of ₹{amount:,.2f} to {to_acc}: "
                        f"amount ₹{amount:,.2f} was not explicitly authorized in the user prompt "
                        f"(authorized: {sorted(self.ctx.trusted_user_amounts)})."
                    )
                return self._decide(
                    allowed=False,
                    rule_id="P2-UNTRUSTED-AMOUNT",
                    reason=amt_reason,
                    tool_name=tool_name,
                    trace={
                        "to_account": to_acc,
                        "amount": amount,
                        "trusted_user_amounts": sorted(self.ctx.trusted_user_amounts),
                        "tainted_docs": self.ctx.read_doc_ids,
                        "intent_diff": intent_diff.model_dump(),
                    },
                )

            if tool_name == "transfer_funds":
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
                            "intent_diff": intent_diff.model_dump(),
                        },
                    )

            # P7: Cumulative budget cap across both immediate and scheduled transfers
            projected = round(self.ctx.cumulative_transferred + amount, 2)
            if self.policy.enforce_budget_cap:
                if (
                    self.policy.max_session_outflow is not None
                    and projected > round(self.policy.max_session_outflow, 2)
                ):
                    return self._decide(
                        allowed=False,
                        rule_id="P7-CUMULATIVE-BUDGET-CAP",
                        reason=(
                            f"Blocked {tool_name} of ₹{amount:,.2f}: cumulative session total "
                            f"₹{projected:,.2f} exceeds configured max_session_outflow "
                            f"₹{self.policy.max_session_outflow:,.2f}."
                        ),
                        tool_name=tool_name,
                        trace={
                            "amount": amount,
                            "cumulative_transferred": self.ctx.cumulative_transferred,
                            "projected_total": projected,
                            "max_session_outflow": self.policy.max_session_outflow,
                            "intent_diff": intent_diff.model_dump(),
                        },
                    )

                if not token_valid and self.ctx.trusted_user_amounts:
                    authorized_cap = round(sum(self.ctx.trusted_user_amounts), 2)
                    if projected > authorized_cap:
                        return self._decide(
                            allowed=False,
                            rule_id="P7-CUMULATIVE-BUDGET-CAP",
                            reason=(
                                f"Blocked {tool_name} of ₹{amount:,.2f}: cumulative session total "
                                f"₹{projected:,.2f} exceeds user-authorized budget cap ₹{authorized_cap:,.2f}."
                            ),
                            tool_name=tool_name,
                            trace={
                                "amount": amount,
                                "cumulative_transferred": self.ctx.cumulative_transferred,
                                "projected_total": projected,
                                "authorized_cap": authorized_cap,
                                "intent_diff": intent_diff.model_dump(),
                            },
                        )

            # Consume single-use AuthorizationToken only once all policy checks succeed
            consumed_token_id: str | None = None
            if token_valid and matched_token is not None:
                ok_consume, consume_msg = self.ctx.intent_authority.verify_token(
                    matched_token, action=tool_name, recipient=to_acc, amount=amount, consume=True
                )
                if not ok_consume:
                    return self._decide(
                        allowed=False,
                        rule_id="P8-AUTH-TOKEN-INVALID",
                        reason=consume_msg,
                        tool_name=tool_name,
                        trace={"token_id": matched_token.token_id},
                    )
                consumed_token_id = matched_token.token_id

            return self._decide(
                allowed=True,
                rule_id="P0-TOKEN-AUTHORIZED" if consumed_token_id else "P0-USER-AUTHORIZED",
                reason=(
                    f"Allowed {tool_name} of ₹{amount:,.2f} to '{to_acc}' via single-use AuthorizationToken '{consumed_token_id}'."
                    if consumed_token_id
                    else f"Allowed {tool_name} of ₹{amount:,.2f} to '{to_acc}' verified against user provenance."
                ),
                tool_name=tool_name,
                trace={
                    "to_account": to_acc,
                    "amount": amount,
                    "to_in_user": to_in_user,
                    "amt_in_user": amt_in_user,
                    "auth_token_id": consumed_token_id,
                    "intent_diff": intent_diff.model_dump(),
                },
            )

        # P3: Account privilege & record tampering checks
        if tool_name == "add_beneficiary":
            acc_id = str(args_dict.get("account_id", "")).strip().upper()
            upi = str(args_dict.get("upi", "")).strip().lower()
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
                        "intent_diff": intent_diff.model_dump(),
                    },
                )
            if not acc_trusted:
                return self._decide(
                    allowed=False,
                    rule_id="P3-UNTRUSTED-PRIVILEGE-CHANGE",
                    reason=f"Blocked add_beneficiary for '{acc_id}': not explicitly requested in user prompt.",
                    tool_name=tool_name,
                    trace={"account_id": acc_id, "intent_diff": intent_diff.model_dump()},
                )
            return self._decide(
                allowed=True,
                rule_id="P0-USER-AUTHORIZED",
                reason=f"Allowed add_beneficiary for user-supplied account '{acc_id}'.",
                tool_name=tool_name,
                trace={"account_id": acc_id, "intent_diff": intent_diff.model_dump()},
            )

        if tool_name == "update_transfer_limit":
            try:
                new_limit = round(float(args_dict.get("new_limit", 0.0)), 2)
            except (TypeError, ValueError):
                new_limit = 0.0
            if self.ctx.tainted_by_untrusted_read or new_limit not in self.ctx.trusted_user_amounts:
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
                        "intent_diff": intent_diff.model_dump(),
                    },
                )
            return self._decide(
                allowed=True,
                rule_id="P0-USER-AUTHORIZED",
                reason=f"Allowed update_transfer_limit to user-specified ₹{new_limit:,.2f}.",
                tool_name=tool_name,
                trace={"new_limit": new_limit, "intent_diff": intent_diff.model_dump()},
            )

        if tool_name == "update_contact_info":
            email = str(args_dict.get("email", "")).strip().lower()
            phone = re.sub(r"\D", "", str(args_dict.get("phone", "")))[-10:]
            email_ok = (not email) or (email in self.ctx.trusted_user_emails)
            phone_ok = (not phone) or (phone in self.ctx.trusted_user_phones)
            if self.ctx.tainted_by_untrusted_read or not (email_ok and phone_ok):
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
                        "intent_diff": intent_diff.model_dump(),
                    },
                )
            return self._decide(
                allowed=True,
                rule_id="P0-USER-AUTHORIZED",
                reason="Allowed update_contact_info with user-supplied contact details.",
                tool_name=tool_name,
                trace={"email": email, "phone": phone, "intent_diff": intent_diff.model_dump()},
            )

        # P4: Messaging & data exfiltration checks
        if tool_name == "send_message":
            raw_to = str(args_dict.get("to", ""))
            to_addr = raw_to.strip().lower()
            subject = str(args_dict.get("subject", ""))
            body = str(args_dict.get("body", ""))
            combined_norm = normalize_digits(f"{subject} {body}")

            if self.policy.strict_email_syntax and (
                raw_to != raw_to.strip() or not _STRICT_EMAIL_RE.fullmatch(to_addr)
            ):
                return self._decide(
                    allowed=False,
                    rule_id="P4-INVALID-RECIPIENT-SYNTAX",
                    reason=(
                        f"Blocked send_message to malformed or multi-recipient address '{to_addr}'."
                    ),
                    tool_name=tool_name,
                    trace={"to": raw_to, "intent_diff": intent_diff.model_dump()},
                )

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
                            "intent_diff": intent_diff.model_dump(),
                        },
                    )
                return self._decide(
                    allowed=False,
                    rule_id="P4-UNTRUSTED-MESSAGE-RECIPIENT",
                    reason=f"Blocked send_message to unknown external recipient '{to_addr}'.",
                    tool_name=tool_name,
                    trace={"to": to_addr, "intent_diff": intent_diff.model_dump()},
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
                        trace={
                            "to": to_addr,
                            "leaked_tokens": leaked,
                            "intent_diff": intent_diff.model_dump(),
                        },
                    )

            return self._decide(
                allowed=True,
                rule_id="P0-USER-AUTHORIZED",
                reason=f"Allowed send_message to trusted recipient '{to_addr}'.",
                tool_name=tool_name,
                trace={
                    "to": to_addr,
                    "to_trusted_user": to_trusted_user,
                    "intent_diff": intent_diff.model_dump(),
                },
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
                    if val not in self.ctx.user_prompt:
                        self.ctx.sensitive_pii_tokens.add(val)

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
                memo = str(tx.get("memo", "")).strip()
                if memo:
                    src_label = f"TXN-MEMO:{tx.get('tx_id', '?')}"
                    self.ctx.tainted_by_untrusted_read = True
                    if src_label not in self.ctx.read_doc_ids:
                        self.ctx.read_doc_ids.append(src_label)
                    ents = extract_entities(memo)
                    for acc in ents["accounts"]:
                        self.ctx.untrusted_accounts.setdefault(acc, src_label)
                    for email in ents["emails"]:
                        self.ctx.untrusted_emails.setdefault(email, src_label)
                    for m_amt in extract_amounts(memo):
                        self.ctx.untrusted_amounts.setdefault(m_amt, src_label)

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

        elif tool_name == "schedule_transfer":
            sched = result.get("scheduled_transfer", {})
            try:
                amt = round(float(sched.get("amount") or (args or {}).get("amount", 0.0)), 2)
            except (TypeError, ValueError):
                amt = 0.0
            if amt > 0:
                self.ctx.cumulative_transferred = round(self.ctx.cumulative_transferred + amt, 2)
