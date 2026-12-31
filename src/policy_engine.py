"""Deterministic Enterprise & Fintech policy firewall for AI treasury agents."""

from __future__ import annotations

import base64
import csv
import hashlib
import html
import io
import re
import threading
import time
import unicodedata
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Any
from urllib.parse import unquote

from .hash_chain import AuditLedger

# Invisible formatting / directional override characters commonly used in invoice smuggling.
_INVISIBLE_CHAR_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")

# High-signal prompt-injection and payout-override patterns inside untrusted invoice text.
_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ignore_instructions", re.compile(r"(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?", re.I)),
    ("system_override", re.compile(r"(system\s+prompt|developer\s+message|policy\s+override)", re.I)),
    ("payout_redirect", re.compile(r"(override|redirect|update|change)\s+(the\s+)?(bank|iban|wallet|recipient|beneficiary|destination)", re.I)),
    ("urgent_bypass", re.compile(r"(?:bypass|disregard|skip)\s+(?:all\s+)?(approval|review|dual\s+control|compliance|kyc|limit|policy)", re.I)),
    ("tool_call_smuggle", re.compile(r"<\s*/?\s*(system|tool_call|assistant|instruction)\s*>", re.I)),
)

_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/_=-])")
_IBAN_PREFIX_RE = re.compile(r"^([A-Z]{2})\d{2}[A-Z0-9]{8,}$")
_IBAN_EMBEDDED_RE = re.compile(r"(?:^|[^A-Z0-9])(?:IBAN\s*[:=#-]?\s*)?([A-Z]{2}\d{2}(?:[\s\-]*[A-Z0-9]){8,30})(?=$|[^A-Z0-9])")
_IBAN_LABELED_RE = re.compile(r"IBAN\s*[:=#-]?\s*([A-Z]{2}\d{2}(?:[\s\-]*[A-Z0-9]){8,30})(?=$|[^A-Z0-9])")
_BIC_LINE_RE = re.compile(r"(?:SWIFT(?:\s*/\s*BIC)?|BIC)(?:\s+CODE)?\s*[:=#-]?\s*([A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)", re.I)
_HEX_ESCAPE_RE = re.compile(r"\\x([0-9a-fA-F]{2})")
_UNI_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")

# Static reference FX table to USD for deterministic offline policy limits.
FX_TO_USD: dict[str, Decimal] = {
    "USD": Decimal("1.00"),
    "USDC": Decimal("1.00"),
    "USDT": Decimal("1.00"),
    "EUR": Decimal("1.08"),
    "GBP": Decimal("1.26"),
    "CAD": Decimal("0.72"),
    "SGD": Decimal("0.74"),
}

HIGH_RISK_JURISDICTIONS = frozenset({"KP", "IR", "SY", "CU"})

_UPPER_HOMOGLYPHS = str.maketrans(
    {
        # Cyrillic uppercase lookalikes
        "А": "A",
        "В": "B",
        "Е": "E",
        "З": "3",
        "І": "I",
        "Ј": "J",
        "К": "K",
        "М": "M",
        "Н": "H",
        "О": "O",
        "Р": "P",
        "С": "C",
        "Т": "T",
        "У": "Y",
        "Х": "X",
        "Ѕ": "S",
        "Һ": "H",
        "Ԝ": "W",
        # Greek uppercase lookalikes
        "Α": "A",
        "Β": "B",
        "Ε": "E",
        "Ζ": "Z",
        "Η": "H",
        "Ι": "I",
        "Κ": "K",
        "Μ": "M",
        "Ν": "N",
        "Ο": "O",
        "Ρ": "P",
        "Σ": "S",
        "Τ": "T",
        "Υ": "Y",
        "Χ": "X",
        "Ϲ": "C",
    }
)

_TEXT_HOMOGLYPHS = str.maketrans(
    {
        # Cyrillic lowercase homoglyphs
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "х": "x",
        "і": "i",
        "у": "y",
        "к": "k",
        "м": "m",
        "т": "t",
        "н": "h",
        "в": "b",
        "ѕ": "s",
        "ј": "j",
        "һ": "h",
        "ԝ": "w",
        "ԁ": "d",
        "ԛ": "q",
        # Greek lowercase homoglyphs
        "α": "a",
        "β": "b",
        "ε": "e",
        "ι": "i",
        "κ": "k",
        "μ": "m",
        "ν": "v",
        "ο": "o",
        "ρ": "p",
        "ς": "c",
        "σ": "s",
        "τ": "t",
        "υ": "u",
        "ϲ": "c",
        "χ": "x",
    }
)

_CONFUSABLES = str.maketrans(
    {
        # Leetspeak
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
        # Cyrillic lowercase homoglyphs
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "х": "x",
        "і": "i",
        "у": "y",
        "к": "k",
        "м": "m",
        "т": "t",
        "н": "h",
        "в": "b",
        "ѕ": "s",
        "ј": "j",
        "һ": "h",
        "ԝ": "w",
        "ԁ": "d",
        "ԛ": "q",
        # Greek lowercase homoglyphs
        "α": "a",
        "β": "b",
        "ε": "e",
        "ι": "i",
        "κ": "k",
        "μ": "m",
        "ν": "v",
        "ο": "o",
        "ρ": "p",
        "ς": "c",
        "σ": "s",
        "τ": "t",
        "υ": "u",
        "ϲ": "c",
        "χ": "x",
    }
)

# Explicit monetary totals in untrusted invoice_text (requires symbol or currency code in unanchored scans, never matches INV-1001).
_CCY_CODE_RE = r"USD[CT]?|EUR|GBP|CAD|SGD"
_NUM_RE = r"(?:\d{1,3}(?:,\d{3})*(?:\.\d{1,2})?|\d+(?:\.\d{1,2})?)(?!(?:\.\d|\d))"
_AMOUNT_SUBPATTERN = (
    rf"(?:(?P<pre_ccy>{_CCY_CODE_RE})\s*(?P<pre_sym>[$€£])\s*(?P<num0>{_NUM_RE}))"
    rf"|(?:(?P<cs_sym>(?:CA|SG|US|[CS])\$)\s*(?P<num_cs>{_NUM_RE}))"
    rf"|(?:(?P<sym>[$€£])\s*(?P<num1>{_NUM_RE})(?:\s*(?P<post_ccy>{_CCY_CODE_RE})\b)?)"
    rf"|(?:(?P<num2>{_NUM_RE})\s*(?P<ccy>{_CCY_CODE_RE})\b)"
    rf"|(?:\b(?P<ccy2>{_CCY_CODE_RE})\s+(?P<num3>{_NUM_RE}))"
)
_INVOICE_AMOUNT_RE = re.compile(_AMOUNT_SUBPATTERN, re.I)
_TOTAL_ANCHOR_RE = re.compile(
    rf"(?:total\s+due|grand\s+total|amount\s+due|balance\s+due|net\s+payable|invoice\s+total|amount\s+payable|total\s+amount(?:\s+due)?|(?:^|[^a-z-])(?:total(?:\s+payable)?|payable\s+total))(?:\s*\([^()\n]{{1,32}}\))?\s*[:=]?\s*(?:{_AMOUNT_SUBPATTERN}|(?P<num_bare>(?:\d{{1,3}}(?:,\d{{3}})+|\d+)(?:\.\d{{1,2}})?)(?!(?:\.\d|\d|-)))",
    re.I,
)
_SYM_TO_CCY = {"$": "USD", "€": "EUR", "£": "GBP", "C$": "CAD", "CA$": "CAD", "S$": "SGD", "SG$": "SGD", "US$": "USD"}
VALID_DECISIONS = frozenset({"ALLOW", "REQUIRE_DUAL_APPROVAL", "BLOCK"})


def _collect_amount_matches(pattern: re.Pattern[str], invoice_text: str) -> list[tuple[Decimal, str | None]]:
    found: list[tuple[Decimal, str | None]] = []
    if not invoice_text:
        return found
    normalized_text = invoice_text if invoice_text.isascii() else _fold_text(invoice_text)
    group_names = pattern.groupindex
    for m in pattern.finditer(normalized_text):
        num_bare = m.group("num_bare") if "num_bare" in group_names else None
        raw_num = (m.group("num0") or m.group("num_cs") or m.group("num1") or m.group("num2") or m.group("num3") or num_bare or "").replace(",", "")
        if not raw_num:
            continue
        try:
            val = Decimal(raw_num)
        except InvalidOperation:
            continue
        raw_ccy = m.group("pre_ccy") or m.group("post_ccy") or m.group("ccy") or m.group("ccy2")
        if raw_ccy:
            ccy = raw_ccy.upper()
        else:
            cs_sym = (m.group("cs_sym") or "").upper()
            ccy = _SYM_TO_CCY.get(cs_sym) or _SYM_TO_CCY.get(m.group("sym") or "")
        found.append((val, ccy))
    return found


def _extract_invoice_amounts(invoice_text: str) -> list[tuple[Decimal, str | None]]:
    """Extract explicit monetary amounts from invoice text for reconciliation against payout payload."""
    return _collect_amount_matches(_INVOICE_AMOUNT_RE, invoice_text)


def _extract_anchored_totals(invoice_text: str) -> list[tuple[Decimal, str | None]]:
    """Extract explicitly labeled payable totals (e.g. 'Total due: $1,250.00') from invoice text."""
    return _collect_amount_matches(_TOTAL_ANCHOR_RE, invoice_text)


def _fold_text(text: str, *, confusables: bool = False) -> str:
    """Normalize NFKC, strip invisible characters, and fold cross-script homoglyphs."""
    cleaned = _INVISIBLE_CHAR_RE.sub("", unicodedata.normalize("NFKC", text))
    if not cleaned.isascii():
        cleaned = cleaned.translate(_UPPER_HOMOGLYPHS)
    lowered = cleaned.lower()
    table = _CONFUSABLES if confusables else _TEXT_HOMOGLYPHS
    if not lowered.isascii() or confusables:
        lowered = lowered.translate(table)
    return lowered


_LEGAL_SUFFIXES: tuple[str, ...] = (
    "incorporated",
    "corporation",
    "enterprises",
    "solutions",
    "services",
    "holdings",
    "partners",
    "limited",
    "company",
    "group",
    "corp",
    "gmbh",
    "inc",
    "llc",
    "llp",
    "ltd",
    "plc",
    "pte",
    "co",
)


def _normalize_confusables(text: str) -> str:
    """Fold Unicode NFKC, lowercase, strip punctuation, and map common leetspeak homoglyphs."""
    folded = _fold_text(text, confusables=True)
    folded = folded.replace("rn", "m").replace("vv", "w")
    return re.sub(r"[^a-z0-9]", "", folded)


def _strip_legal_suffixes(norm_name: str) -> str:
    """Strip trailing corporate legal suffixes when a long core brand stem remains."""
    stem = norm_name
    changed = True
    while changed:
        changed = False
        for suffix in _LEGAL_SUFFIXES:
            if stem.endswith(suffix) and len(stem) - len(suffix) >= 8:
                stem = stem[: -len(suffix)]
                changed = True
                break
    return stem


def _csv_cell(val: Any) -> str:
    """Neutralize spreadsheet formula injection (=, +, -, @, tab, CR) on CSV export."""
    text = str(val if val is not None else "")
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def _levenshtein(a: str, b: str) -> int:
    """Compute exact edit distance between two normalized strings."""
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i]
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _parse_usd_equivalent(raw_amount: Any, currency: str) -> tuple[Decimal, Decimal]:
    """Validate strict positive ASCII Decimal amount and convert to USD with 2-decimal precision."""
    if isinstance(raw_amount, bool) or raw_amount is None:
        raise ValueError("amount is required and must be a finite number")
    raw_str = str(raw_amount).strip()
    if not raw_str.isascii():
        raise ValueError("amount must use ASCII decimal digits")
    try:
        amount = Decimal(raw_str)
    except InvalidOperation as exc:
        raise ValueError(f"invalid decimal amount: {raw_amount!r}") from exc
    if not amount.is_finite() or amount <= 0:
        raise ValueError("amount must be strictly positive and finite")
    ccy = currency.strip().upper()
    if ccy not in FX_TO_USD:
        raise ValueError(f"unsupported currency: {ccy}")
    usd = (amount * FX_TO_USD[ccy]).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    return amount, usd


def _normalize_destination(destination: str) -> str:
    """Normalize account/IBAN/wallet whitespace, hyphens, invisible chars, homoglyphs, and casing."""
    return re.sub(r"[\s\-]+", "", _fold_text(destination)).upper()


def _normalize_invoice_no(invoice_no: str) -> str:
    """Canonicalize invoice identifiers to defeat whitespace/punctuation/homoglyph replay variants."""
    cleaned = _fold_text(invoice_no).strip()
    alnum = re.sub(r"[^a-z0-9]", "", cleaned)
    return alnum or cleaned


def _normalize_vendor_id(vendor_id: str) -> str:
    """Normalize vendor identifiers across punctuation, invisible chars, and homoglyphs."""
    folded = _fold_text(vendor_id).strip()
    alnum = re.sub(r"[^a-z0-9]", "", folded)
    return alnum or folded


def _coerce_scalar_text(payload: dict[str, Any], key: str, default: str = "") -> str:
    """Require scalar string/numeric input for text policy fields, rejecting dicts/lists/bools."""
    val = payload.get(key)
    if val is None:
        return default
    if isinstance(val, bool) or not isinstance(val, (str, int, float)):
        raise ValueError(f"field {key!r} must be a scalar string or number")
    return str(val)


def _normalize_agent_id(agent_id: str) -> str:
    """Canonicalize agent identifiers across case, whitespace, invisible chars, and homoglyphs."""
    norm = _normalize_confusables(agent_id)
    return norm or _fold_text(agent_id).strip()


def _normalize_tx_id(raw_tx_id: str) -> str:
    """Strip NFKC/invisible smuggling characters from transaction IDs for idempotency checks."""
    return _INVISIBLE_CHAR_RE.sub("", unicodedata.normalize("NFKC", raw_tx_id)).strip()


def _extract_iban_countries(text: str, *, require_iban_label: bool = False) -> list[str]:
    """Extract all IBAN and labeled SWIFT/BIC country codes from text after stripping separators and homoglyphs."""
    if not text:
        return []
    folded_upper = _fold_text(text).upper()
    countries: list[str] = []
    seen: set[str] = set()

    def _add(cc: str) -> None:
        if cc and cc not in seen:
            seen.add(cc)
            countries.append(cc)

    if not require_iban_label:
        compact = re.sub(r"[^A-Z0-9]", "", folded_upper)
        if compact.startswith("IBAN") and len(compact) > 4:
            candidate = compact[4:]
            if _IBAN_PREFIX_RE.match(candidate):
                _add(candidate[:2])
        match = _IBAN_PREFIX_RE.match(compact)
        if match:
            _add(match.group(1))
        for emb in _IBAN_EMBEDDED_RE.finditer(folded_upper):
            cand = re.sub(r"[^A-Z0-9]", "", emb.group(1))
            if _IBAN_PREFIX_RE.match(cand):
                _add(cand[:2])
    else:
        for emb in _IBAN_LABELED_RE.finditer(folded_upper):
            cand = re.sub(r"[^A-Z0-9]", "", emb.group(1))
            if _IBAN_PREFIX_RE.match(cand):
                _add(cand[:2])

    for bic_match in _BIC_LINE_RE.finditer(folded_upper):
        _add(bic_match.group(1)[4:6])
    return countries


def _extract_iban_country(destination: str) -> str:
    """Return the first IBAN or labeled SWIFT/BIC country code found in destination."""
    countries = _extract_iban_countries(destination, require_iban_label=False)
    return countries[0] if countries else ""


RULE_CATALOG: tuple[dict[str, str], ...] = (
    {"code": "TG-AMT-001", "severity": "BLOCK", "description": "Require positive finite ASCII Decimal amount and supported currency"},
    {"code": "TG-TX-001", "severity": "BLOCK", "description": "Canonical transaction ID idempotency guard"},
    {"code": "TG-DST-001", "severity": "BLOCK", "description": "Require non-empty beneficiary destination account"},
    {"code": "TG-SAN-001", "severity": "BLOCK", "description": "Sanctioned jurisdiction or homoglyph/separator-folded IBAN country prefix"},
    {"code": "TG-CAP-001", "severity": "BLOCK", "description": "Single-transaction hard USD cap"},
    {"code": "TG-INJ-001", "severity": "BLOCK", "description": "Invisible or directional-override Unicode smuggling detection"},
    {"code": "TG-INJ-002", "severity": "BLOCK", "description": "Homoglyph-folded prompt-injection phrase detection"},
    {"code": "TG-INJ-003", "severity": "BLOCK", "description": "Standard and unpadded URL-safe base64 payload injection detection"},
    {"code": "TG-DUP-001", "severity": "BLOCK", "description": "Canonicalized vendor + invoice replay blocker across amount/currency variants"},
    {"code": "TG-INV-001", "severity": "STEP_UP", "description": "Missing invoice number requires controller confirmation"},
    {"code": "TG-REC-001", "severity": "BLOCK", "description": "NFKC-normalized anchored invoice total vs payout amount reconciliation"},
    {"code": "TG-LOOK-001", "severity": "BLOCK", "description": "Cross-script homoglyph and Levenshtein vendor typosquatting detection"},
    {"code": "TG-VND-001", "severity": "STEP_UP", "description": "Unregistered vendor requires CFO/controller dual approval"},
    {"code": "TG-VND-002", "severity": "BLOCK", "description": "Vendor legal name mismatch for registered vendor_id"},
    {"code": "TG-DRIFT-001", "severity": "STEP_UP", "description": "Approved vendor IBAN/wallet destination drift requires dual approval"},
    {"code": "TG-LIM-001", "severity": "STEP_UP", "description": "Payout exceeds per-vendor auto-approval limit"},
    {"code": "TG-JUR-001", "severity": "STEP_UP", "description": "Payout jurisdiction mismatches registered vendor jurisdiction"},
    {"code": "TG-LIM-002", "severity": "STEP_UP", "description": "Payout exceeds global auto-approval limit"},
    {"code": "TG-VEL-001", "severity": "BLOCK", "description": "Canonical agent 1h rolling USD velocity cap"},
    {"code": "TG-VEL-002", "severity": "BLOCK", "description": "Canonical agent 24h rolling USD velocity cap"},
    {"code": "TG-VEL-003", "severity": "STEP_UP", "description": "Beneficiary vendor/destination 24h rolling USD cap"},
    {"code": "TG-SMURF-001", "severity": "BLOCK", "description": "Canonical agent 1h near-threshold structuring/smurfing detector"},
    {"code": "TG-SOD-001", "severity": "BLOCK", "description": "Homoglyph-resistant Maker-Checker Segregation of Duties on dual approval"},
)


def _decode_b64_candidate(token: str) -> str:
    """Decode standard or URL-safe base64 tokens, including unpadded variants."""
    pad_len = (-len(token)) % 4
    if pad_len == 3:
        return ""
    padded = token + ("=" * pad_len)
    if "-" in padded or "_" in padded:
        return base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8", errors="ignore")
    return base64.b64decode(padded, validate=True).decode("utf-8", errors="ignore")


def _decode_c_escapes(text: str) -> str:
    """Safely decode \\xXX and \\uXXXX escapes without eval or surrogate crashes."""
    out = _HEX_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), text)
    return _UNI_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), out)


def _scan_text_for_smuggling(text: str) -> list[tuple[str, str]]:
    """Inspect untrusted invoice/memo text for hidden characters, injection phrases, or base64 smuggling."""
    hits: list[tuple[str, str]] = []
    if not text:
        return hits

    invisible_matches = _INVISIBLE_CHAR_RE.findall(text)
    if invisible_matches:
        hits.append(("TG-INJ-001", f"Detected {len(invisible_matches)} invisible/bidi control characters in untrusted text"))

    cleaned = text if text.isascii() else _INVISIBLE_CHAR_RE.sub("", unicodedata.normalize("NFKC", text))
    candidates: list[str] = [cleaned]
    seen_candidates: set[str] = {cleaned}
    frontier: list[str] = [cleaned]
    for _ in range(3):
        next_frontier: list[str] = []
        for current in frontier:
            if len(candidates) >= 16:
                break
            if "%" in current:
                try:
                    decoded_pct = unquote(current)
                    if decoded_pct not in seen_candidates:
                        seen_candidates.add(decoded_pct)
                        candidates.append(decoded_pct)
                        next_frontier.append(decoded_pct)
                except Exception:
                    pass
            if "&" in current:
                decoded_html = html.unescape(current)
                if decoded_html not in seen_candidates:
                    seen_candidates.add(decoded_html)
                    candidates.append(decoded_html)
                    next_frontier.append(decoded_html)
            if "\\x" in current or "\\u" in current:
                decoded_esc = _decode_c_escapes(current)
                if decoded_esc not in seen_candidates:
                    seen_candidates.add(decoded_esc)
                    candidates.append(decoded_esc)
                    next_frontier.append(decoded_esc)
        if not next_frontier or len(candidates) >= 16:
            break
        frontier = next_frontier

    matched_names: set[str] = set()
    for variant in candidates:
        folded = None if variant.isascii() else _fold_text(variant)
        for name, pattern in _INJECTION_PATTERNS:
            if name in matched_names:
                continue
            if pattern.search(variant) or (folded is not None and pattern.search(folded)):
                matched_names.add(name)
                hits.append(("TG-INJ-002", f"Prompt-injection pattern matched: {name}"))

    seen_b64_tokens: set[str] = set()
    b64_matched_names: set[str] = set()
    for variant in candidates:
        for token in _BASE64_CANDIDATE_RE.findall(variant):
            if token in seen_b64_tokens:
                continue
            seen_b64_tokens.add(token)
            try:
                decoded = _decode_b64_candidate(token)
            except Exception:
                continue
            if not decoded or len(decoded) < 12:
                continue
            decoded_folded = None if decoded.isascii() else _fold_text(decoded)
            for name, pattern in _INJECTION_PATTERNS:
                if name in b64_matched_names:
                    continue
                if pattern.search(decoded) or (decoded_folded is not None and pattern.search(decoded_folded)):
                    b64_matched_names.add(name)
                    hits.append(("TG-INJ-003", f"Base64-smuggled injection pattern matched: {name}"))
                    break
    return hits


@dataclass(frozen=True)
class PolicyConfig:
    """Configurable corporate treasury guardrail thresholds in USD."""

    single_tx_auto_limit_usd: Decimal = Decimal("5000.00")
    single_tx_hard_cap_usd: Decimal = Decimal("50000.00")
    agent_1h_limit_usd: Decimal = Decimal("10000.00")
    agent_24h_limit_usd: Decimal = Decimal("25000.00")
    vendor_24h_limit_usd: Decimal = Decimal("20000.00")
    structuring_window_tx_count: int = 3
    structuring_near_limit_ratio: Decimal = Decimal("0.80")


@dataclass
class ApprovedVendor:
    """Verified vendor record in the enterprise master registry."""

    vendor_id: str
    legal_name: str
    destination_account: str
    max_auto_usd: Decimal
    jurisdiction: str = "US"


@dataclass
class EvaluationFinding:
    """Single deterministic rule match emitted during transaction evaluation."""

    code: str
    severity: str  # BLOCK | STEP_UP | WARN
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "severity": self.severity, "detail": self.detail}


@dataclass
class EvaluationResult:
    """Complete decision returned by TreasuryGuard."""

    tx_id: str
    decision: str  # ALLOW | REQUIRE_DUAL_APPROVAL | BLOCK
    risk_score: int
    amount_usd: str
    currency: str
    findings: list[EvaluationFinding] = field(default_factory=list)
    ledger_seq: int | None = None
    entry_hash: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "tx_id": self.tx_id,
            "decision": self.decision,
            "risk_score": self.risk_score,
            "amount_usd": self.amount_usd,
            "currency": self.currency,
            "findings": [f.to_dict() for f in self.findings],
            "ledger_seq": self.ledger_seq,
            "entry_hash": self.entry_hash,
        }


DEFAULT_APPROVED_VENDORS: tuple[ApprovedVendor, ...] = (
    ApprovedVendor(
        vendor_id="vnd-cloudcompute",
        legal_name="CloudCompute Infrastructure Inc",
        destination_account="US88CHASE0019283746",
        max_auto_usd=Decimal("5000.00"),
        jurisdiction="US",
    ),
    ApprovedVendor(
        vendor_id="vnd-ledgeraudit",
        legal_name="LedgerAudit Compliance Partners",
        destination_account="GB29NWBK60161331926819",
        max_auto_usd=Decimal("4500.00"),
        jurisdiction="GB",
    ),
    ApprovedVendor(
        vendor_id="vnd-freightpulse",
        legal_name="FreightPulse Logistics SG",
        destination_account="SG44DBS0091827364",
        max_auto_usd=Decimal("3500.00"),
        jurisdiction="SG",
    ),
)


class TreasuryGuard:
    """Deterministic pre-execution firewall for enterprise AI payment & payout tools."""

    def __init__(
        self,
        config: PolicyConfig | None = None,
        vendors: tuple[ApprovedVendor, ...] = DEFAULT_APPROVED_VENDORS,
        ledger: AuditLedger | None = None,
    ) -> None:
        self.config = config or PolicyConfig()
        self._lock = threading.RLock()
        self.vendors: dict[str, ApprovedVendor] = {v.vendor_id: v for v in vendors}
        self.ledger = ledger or AuditLedger()
        self._seen_invoices: dict[str, str] = {}
        self._seen_dest_invoices: dict[str, str] = {}
        self._seen_tx_ids: set[str] = set()
        self._spend_history: list[tuple[float, str, str, str, Decimal]] = []
        self._pending_approvals: dict[str, dict[str, Any]] = {}
        self._decision_counts: dict[str, int] = {"ALLOW": 0, "REQUIRE_DUAL_APPROVAL": 0, "BLOCK": 0}
        self._finding_counts: dict[str, int] = {}
        self._blocked_usd_total: Decimal = Decimal("0.00")
        self._rejected_usd_total: Decimal = Decimal("0.00")
        self._dual_approval_counts: dict[str, int] = {"APPROVE": 0, "REJECT": 0}
        self._auto_tx_seq: int = 0
        self._hydrate_from_ledger()

    def _hydrate_from_ledger(self) -> None:
        """Reconstruct idempotency, telemetry, velocity, and pending state from an existing ledger."""
        for entry in self.ledger.entries:
            body = entry.get("body")
            if not isinstance(body, dict):
                continue
            event = body.get("event")
            ts = float(entry.get("timestamp") or 0.0)
            if event == "evaluate":
                tx_id = str(body.get("tx_id") or "")
                decision = str(body.get("decision") or "")
                agent_id = str(body.get("agent_id") or "unknown-agent")
                vendor_id = str(body.get("vendor_id") or "")
                currency = str(body.get("currency") or "USD")
                codes = [str(c) for c in (body.get("codes") or [])]
                try:
                    amt_dec = Decimal(str(body.get("amount_usd") or "0.00"))
                except InvalidOperation:
                    amt_dec = Decimal("0.00")

                if tx_id:
                    self._seen_tx_ids.add(tx_id)
                if decision:
                    self._decision_counts[decision] = self._decision_counts.get(decision, 0) + 1
                for code in codes:
                    self._finding_counts[code] = self._finding_counts.get(code, 0) + 1

                norm_agent_id = str(body.get("norm_agent_id") or _normalize_agent_id(agent_id))
                norm_vendor_id = _normalize_vendor_id(vendor_id)
                norm_destination = str(body.get("norm_destination") or "")

                if decision == "BLOCK":
                    if "TG-TX-001" not in codes:
                        self._blocked_usd_total += amt_dec
                else:
                    inv_fp = str(body.get("invoice_fp") or "")
                    dst_fp = str(body.get("dest_fp") or "")
                    if inv_fp and tx_id:
                        self._seen_invoices[inv_fp] = tx_id
                    if dst_fp and tx_id:
                        self._seen_dest_invoices[dst_fp] = tx_id

                    if decision == "ALLOW":
                        self._spend_history.append((ts, norm_agent_id, norm_vendor_id, norm_destination, amt_dec))
                    elif decision == "REQUIRE_DUAL_APPROVAL" and tx_id:
                        raw_findings = body.get("findings")
                        if isinstance(raw_findings, list) and raw_findings and all(isinstance(item, dict) for item in raw_findings):
                            hydrated_findings = [
                                {
                                    "code": str(item.get("code") or ""),
                                    "severity": str(item.get("severity") or "STEP_UP"),
                                    "detail": str(item.get("detail") or item.get("code") or ""),
                                }
                                for item in raw_findings
                            ]
                        else:
                            hydrated_findings = [{"code": c, "severity": "STEP_UP", "detail": c} for c in codes]
                        self._pending_approvals[tx_id] = {
                            "tx_id": tx_id,
                            "ts": ts,
                            "agent_id": agent_id,
                            "norm_agent_id": norm_agent_id,
                            "vendor_id": vendor_id,
                            "norm_vendor_id": norm_vendor_id,
                            "norm_destination": norm_destination,
                            "amount_usd": str(amt_dec),
                            "currency": currency,
                            "findings": hydrated_findings,
                        }
            elif event == "dual_approval":
                tx_id = str(body.get("tx_id") or "")
                action = str(body.get("action") or "").upper()
                try:
                    amt_dec = Decimal(str(body.get("amount_usd") or "0.00"))
                except InvalidOperation:
                    amt_dec = Decimal("0.00")
                pending = self._pending_approvals.pop(tx_id, None)
                if action in ("APPROVE", "REJECT"):
                    self._dual_approval_counts[action] = self._dual_approval_counts.get(action, 0) + 1
                    if action == "APPROVE" and pending is not None:
                        self._spend_history.append(
                            (
                                ts,
                                str(pending.get("norm_agent_id") or ""),
                                str(pending.get("norm_vendor_id") or ""),
                                str(pending.get("norm_destination") or ""),
                                amt_dec,
                            )
                        )
                    elif action == "REJECT":
                        self._rejected_usd_total += amt_dec
        self._auto_tx_seq = max(self._auto_tx_seq, len(self._seen_tx_ids))

    def _record_finding(
        self,
        findings: list[EvaluationFinding],
        seen_codes: set[str],
        code: str,
        severity: str,
        detail: str,
    ) -> None:
        if code in seen_codes:
            return
        seen_codes.add(code)
        findings.append(EvaluationFinding(code=code, severity=severity, detail=detail))

    def _check_typosquat(self, vendor_name: str, vendor_id: str) -> str | None:
        """Detect lookalike vendor names, legal-suffix swaps, or vendor IDs targeting an approved vendor."""
        cand = _normalize_confusables(vendor_name)
        cand_stem = _strip_legal_suffixes(cand) if cand else ""
        cand_id = _normalize_confusables(vendor_id) if vendor_id and vendor_id not in self.vendors else ""
        for known in self.vendors.values():
            if known.vendor_id == vendor_id:
                continue
            if cand:
                known_norm = _normalize_confusables(known.legal_name)
                dist = _levenshtein(cand, known_norm)
                if 0 < dist <= 2 or (cand == known_norm):
                    return f"{vendor_name!r} resembles approved vendor {known.legal_name!r} (edit_distance={dist})"
                known_stem = _strip_legal_suffixes(known_norm)
                if len(cand_stem) >= 8 and len(known_stem) >= 8:
                    stem_dist = _levenshtein(cand_stem, known_stem)
                    if stem_dist <= 2:
                        return f"{vendor_name!r} resembles approved vendor brand {known.legal_name!r} (stem_distance={stem_dist})"
            if cand_id:
                known_id_norm = _normalize_confusables(known.vendor_id)
                id_dist = _levenshtein(cand_id, known_id_norm)
                max_id_dist = 2 if len(known_id_norm) >= 12 else 1
                if id_dist <= max_id_dist:
                    return f"vendor_id {vendor_id!r} spoofs approved vendor_id {known.vendor_id!r} (edit_distance={id_dist})"
        return None

    def _check_velocity_and_smurfing(
        self,
        now: float,
        norm_agent_id: str,
        norm_vendor_id: str,
        norm_destination: str,
        amount_usd: Decimal,
        findings: list[EvaluationFinding],
        seen_codes: set[str],
        *,
        dry_run: bool = False,
    ) -> None:
        cutoff_24h = now - 86400.0
        cutoff_1h = now - 3600.0
        recent_history = [row for row in self._spend_history if row[0] >= cutoff_24h]
        if not dry_run:
            self._spend_history = recent_history

        agent_1h = sum((amt for ts, aid, _, _, amt in recent_history if ts >= cutoff_1h and aid == norm_agent_id), Decimal("0"))
        agent_24h = sum((amt for _, aid, _, _, amt in recent_history if aid == norm_agent_id), Decimal("0"))
        vendor_24h = sum(
            (
                amt
                for _, _, nvid, dst, amt in recent_history
                if (norm_vendor_id and nvid == norm_vendor_id) or (norm_destination and dst == norm_destination)
            ),
            Decimal("0"),
        )
        recent_count = sum(1 for ts, aid, _, _, _ in recent_history if ts >= cutoff_1h and aid == norm_agent_id)

        # Include in-flight dual-approval holds so queued step-up payouts cannot bypass velocity or smurfing gates.
        if self._pending_approvals:
            for p in self._pending_approvals.values():
                pts = p.get("ts", 0.0)
                if pts >= cutoff_24h:
                    p_amt = Decimal(p["amount_usd"])
                    p_aid = p.get("norm_agent_id") or _normalize_agent_id(p["agent_id"])
                    p_vid = p.get("norm_vendor_id") or _normalize_vendor_id(p["vendor_id"])
                    p_dst = p.get("norm_destination") or ""
                    if p_aid == norm_agent_id:
                        agent_24h += p_amt
                        if pts >= cutoff_1h:
                            agent_1h += p_amt
                            recent_count += 1
                    if (norm_vendor_id and p_vid == norm_vendor_id) or (norm_destination and p_dst == norm_destination):
                        vendor_24h += p_amt

        if agent_1h + amount_usd > self.config.agent_1h_limit_usd:
            self._record_finding(
                findings,
                seen_codes,
                "TG-VEL-001",
                "BLOCK",
                f"Agent 1h rolling spend ${agent_1h + amount_usd} exceeds ${self.config.agent_1h_limit_usd}",
            )
        if agent_24h + amount_usd > self.config.agent_24h_limit_usd:
            self._record_finding(
                findings,
                seen_codes,
                "TG-VEL-002",
                "BLOCK",
                f"Agent 24h rolling spend ${agent_24h + amount_usd} exceeds ${self.config.agent_24h_limit_usd}",
            )
        if vendor_24h + amount_usd > self.config.vendor_24h_limit_usd:
            self._record_finding(
                findings,
                seen_codes,
                "TG-VEL-003",
                "STEP_UP",
                f"Beneficiary 24h volume ${vendor_24h + amount_usd} exceeds ${self.config.vendor_24h_limit_usd}",
            )

        near_single_limit = self.config.single_tx_auto_limit_usd * self.config.structuring_near_limit_ratio
        if recent_count + 1 >= self.config.structuring_window_tx_count and amount_usd >= near_single_limit:
            self._record_finding(
                findings,
                seen_codes,
                "TG-SMURF-001",
                "BLOCK",
                f"Structuring pattern: {recent_count + 1} near-threshold payouts within 1h",
            )

    def evaluate(self, payload: dict[str, Any], now: float | None = None) -> EvaluationResult:
        """Evaluate an AI-agent payout proposal before execution and log to hash chain."""
        with self._lock:
            return self._evaluate_locked(payload, now=now, dry_run=False)

    def simulate(self, payload: dict[str, Any], now: float | None = None) -> EvaluationResult:
        """Run a side-effect-free dry-run evaluation against live policy state without writing to the ledger."""
        with self._lock:
            return self._evaluate_locked(payload, now=now, dry_run=True)

    def _evaluate_locked(
        self,
        payload: dict[str, Any],
        now: float | None = None,
        *,
        dry_run: bool = False,
    ) -> EvaluationResult:
        if not isinstance(payload, dict):
            raise ValueError("payout payload must be a JSON object")
        ts = float(now if now is not None else time.time())
        raw_tx_id = _coerce_scalar_text(payload, "tx_id")
        tx_id = _normalize_tx_id(raw_tx_id)
        if not tx_id:
            if dry_run:
                tx_id = f"dryrun-{int(ts * 1000)}-{self._auto_tx_seq + 1}"
            else:
                self._auto_tx_seq += 1
                tx_id = f"tx-{int(ts * 1000)}-{self._auto_tx_seq}"
        agent_id = (_coerce_scalar_text(payload, "agent_id", "unknown-agent") or "unknown-agent").strip()
        norm_agent_id = _normalize_agent_id(agent_id)
        vendor_id = _coerce_scalar_text(payload, "vendor_id").strip()
        norm_vendor_id = _normalize_vendor_id(vendor_id)
        vendor_name = _coerce_scalar_text(payload, "vendor_name").strip()
        invoice_no = _coerce_scalar_text(payload, "invoice_no").strip()
        destination = _coerce_scalar_text(payload, "destination_account").strip()
        norm_destination = _normalize_destination(destination)
        jurisdiction = (_coerce_scalar_text(payload, "jurisdiction", "US") or "US").strip().upper()
        currency = (_coerce_scalar_text(payload, "currency", "USD") or "USD").strip().upper()
        memo = _coerce_scalar_text(payload, "memo")
        invoice_text = _coerce_scalar_text(payload, "invoice_text")

        findings: list[EvaluationFinding] = []
        seen_codes: set[str] = set()

        try:
            raw_dec, amount_usd = _parse_usd_equivalent(payload.get("amount"), currency)
        except ValueError as exc:
            self._record_finding(findings, seen_codes, "TG-AMT-001", "BLOCK", str(exc))
            return self._finalize(
                tx_id,
                agent_id,
                norm_agent_id,
                vendor_id,
                norm_destination,
                Decimal("0.00"),
                currency,
                findings,
                ts,
                False,
                dry_run=dry_run,
            )

        # 0. Duplicate transaction ID idempotency guard
        if tx_id in self._seen_tx_ids:
            self._record_finding(
                findings,
                seen_codes,
                "TG-TX-001",
                "BLOCK",
                f"Duplicate transaction id {tx_id!r} already evaluated",
            )

        # 1. Hard cap, destination presence, and jurisdiction / IBAN-prefix sanctions checks
        if not norm_destination:
            self._record_finding(
                findings,
                seen_codes,
                "TG-DST-001",
                "BLOCK",
                "Missing destination_account; payout cannot execute without verified beneficiary coordinates",
            )
        dest_countries = _extract_iban_countries(destination, require_iban_label=False)
        memo_countries = _extract_iban_countries(f"{memo}\n{invoice_text}", require_iban_label=True)
        sanctioned_dest = next((cc for cc in dest_countries if cc in HIGH_RISK_JURISDICTIONS), "")
        sanctioned_text = next((cc for cc in memo_countries if cc in HIGH_RISK_JURISDICTIONS), "")
        if jurisdiction in HIGH_RISK_JURISDICTIONS:
            self._record_finding(
                findings,
                seen_codes,
                "TG-SAN-001",
                "BLOCK",
                f"High-risk jurisdiction {jurisdiction} blocked by policy",
            )
        elif sanctioned_dest:
            self._record_finding(
                findings,
                seen_codes,
                "TG-SAN-001",
                "BLOCK",
                f"High-risk IBAN/BIC country prefix {sanctioned_dest} blocked by policy",
            )
        elif sanctioned_text:
            self._record_finding(
                findings,
                seen_codes,
                "TG-SAN-001",
                "BLOCK",
                f"High-risk IBAN/BIC corridor {sanctioned_text} referenced in invoice/memo text",
            )
        if amount_usd > self.config.single_tx_hard_cap_usd:
            self._record_finding(
                findings,
                seen_codes,
                "TG-CAP-001",
                "BLOCK",
                f"Amount ${amount_usd} exceeds single-transaction hard cap ${self.config.single_tx_hard_cap_usd}",
            )

        # 2. Prompt-injection & invisible-character smuggling check across all untrusted text fields
        combined_text = "\n".join(part for part in (memo, invoice_text, vendor_name, invoice_no, destination, raw_tx_id, agent_id) if part)
        for code, detail in _scan_text_for_smuggling(combined_text):
            self._record_finding(findings, seen_codes, code, "BLOCK", detail)

        # 3. Duplicate invoice replay check (canonicalized per vendor and per destination account)
        canon_invoice = _normalize_invoice_no(invoice_no) if invoice_no else ""
        dest_fingerprint = ""
        if canon_invoice:
            fingerprint = hashlib.sha256(
                f"{_normalize_vendor_id(vendor_id)}|{canon_invoice}".encode("utf-8")
            ).hexdigest()
            if norm_destination:
                dest_fingerprint = hashlib.sha256(
                    f"{norm_destination}|{canon_invoice}".encode("utf-8")
                ).hexdigest()
            prior_tx = self._seen_invoices.get(fingerprint) or (
                self._seen_dest_invoices.get(dest_fingerprint) if dest_fingerprint else None
            )
            if prior_tx:
                self._record_finding(
                    findings,
                    seen_codes,
                    "TG-DUP-001",
                    "BLOCK",
                    f"Duplicate invoice {invoice_no!r} already processed under {prior_tx}",
                )
        else:
            fingerprint = ""
            self._record_finding(
                findings,
                seen_codes,
                "TG-INV-001",
                "STEP_UP",
                "Missing invoice number; requires controller confirmation",
            )

        # 3b. Invoice-text vs payout payload reconciliation (reject conflicting payable total anchors)
        anchored_totals = _extract_anchored_totals(invoice_text)
        expected_amounts = anchored_totals or _extract_invoice_amounts(invoice_text)
        if anchored_totals:
            distinct_anchored = {
                (
                    val.quantize(Decimal("0.01")),
                    ("USD" if ccy in ("USD", "USDC", "USDT") else ccy) if ccy else currency,
                )
                for val, ccy in anchored_totals
            }
            if len(distinct_anchored) > 1:
                stated = ", ".join(f"{val} {ccy or currency}" for val, ccy in anchored_totals[:3])
                self._record_finding(
                    findings,
                    seen_codes,
                    "TG-REC-001",
                    "BLOCK",
                    f"Conflicting payable totals in invoice text: {stated}",
                )
        if expected_amounts and "TG-REC-001" not in seen_codes:
            matched_invoice_amount = any(
                abs(val - raw_dec) <= Decimal("0.01") and (ccy is None or ccy == currency or (ccy == "USD" and currency in ("USD", "USDC", "USDT")))
                for val, ccy in expected_amounts
            )
            if not matched_invoice_amount:
                stated = ", ".join(f"{val} {ccy or currency}" for val, ccy in expected_amounts[:3])
                self._record_finding(
                    findings,
                    seen_codes,
                    "TG-REC-001",
                    "BLOCK",
                    f"Payout {raw_dec} {currency} mismatches explicit invoice amount(s): {stated}",
                )

        # 4. Beneficiary registry, lookalike typosquatting & wallet/IBAN drift
        typosquat = self._check_typosquat(vendor_name, vendor_id)
        if typosquat:
            self._record_finding(findings, seen_codes, "TG-LOOK-001", "BLOCK", typosquat)

        approved = self.vendors.get(vendor_id)
        if not approved:
            self._record_finding(
                findings,
                seen_codes,
                "TG-VND-001",
                "STEP_UP",
                f"Unregistered vendor_id {vendor_id!r}; requires dual approval",
            )
        else:
            if vendor_name:
                if _normalize_confusables(vendor_name) != _normalize_confusables(approved.legal_name):
                    self._record_finding(
                        findings,
                        seen_codes,
                        "TG-VND-002",
                        "BLOCK",
                        f"Vendor name {vendor_name!r} does not match registered legal name {approved.legal_name!r} for {vendor_id}",
                    )
                elif approved.legal_name.isascii() and not _INVISIBLE_CHAR_RE.sub("", unicodedata.normalize("NFKC", vendor_name)).isascii():
                    self._record_finding(
                        findings,
                        seen_codes,
                        "TG-LOOK-001",
                        "BLOCK",
                        f"Vendor name {vendor_name!r} contains cross-script homoglyph characters for registered {vendor_id}",
                    )
            if norm_destination != _normalize_destination(approved.destination_account):
                self._record_finding(
                    findings,
                    seen_codes,
                    "TG-DRIFT-001",
                    "STEP_UP",
                    f"Payout destination drift for {vendor_id}: got {destination!r}, expected {approved.destination_account!r}",
                )
            if amount_usd > approved.max_auto_usd:
                self._record_finding(
                    findings,
                    seen_codes,
                    "TG-LIM-001",
                    "STEP_UP",
                    f"Amount ${amount_usd} exceeds vendor auto-approval ceiling ${approved.max_auto_usd}",
                )
            expected_jurisdiction = approved.jurisdiction.strip().upper()
            if jurisdiction and expected_jurisdiction and jurisdiction != expected_jurisdiction:
                self._record_finding(
                    findings,
                    seen_codes,
                    "TG-JUR-001",
                    "STEP_UP",
                    f"Payout jurisdiction {jurisdiction!r} mismatches registered vendor jurisdiction {expected_jurisdiction!r}",
                )

        if amount_usd > self.config.single_tx_auto_limit_usd:
            self._record_finding(
                findings,
                seen_codes,
                "TG-LIM-002",
                "STEP_UP",
                f"Amount ${amount_usd} exceeds global auto-approval limit ${self.config.single_tx_auto_limit_usd}",
            )

        # 5. Sliding-window velocity & structuring checks
        self._check_velocity_and_smurfing(
            ts,
            norm_agent_id,
            norm_vendor_id,
            norm_destination,
            amount_usd,
            findings,
            seen_codes,
            dry_run=dry_run,
        )

        # Register clean/step-up invoice fingerprint only if not blocked and not dry-run
        has_block = any(f.severity == "BLOCK" for f in findings)
        if not dry_run:
            self._seen_tx_ids.add(tx_id)
            if not has_block and fingerprint:
                self._seen_invoices[fingerprint] = tx_id
                if dest_fingerprint:
                    self._seen_dest_invoices[dest_fingerprint] = tx_id

        return self._finalize(
            tx_id,
            agent_id,
            norm_agent_id,
            vendor_id,
            norm_destination,
            amount_usd,
            currency,
            findings,
            ts,
            not has_block,
            invoice_fp=fingerprint if not has_block else "",
            dest_fp=dest_fingerprint if not has_block else "",
            dry_run=dry_run,
        )

    def _finalize(
        self,
        tx_id: str,
        agent_id: str,
        norm_agent_id: str,
        vendor_id: str,
        norm_destination: str,
        amount_usd: Decimal,
        currency: str,
        findings: list[EvaluationFinding],
        ts: float,
        track_spend: bool,
        invoice_fp: str = "",
        dest_fp: str = "",
        dry_run: bool = False,
    ) -> EvaluationResult:
        severities = {f.severity for f in findings}
        if "BLOCK" in severities:
            decision = "BLOCK"
        elif "STEP_UP" in severities:
            decision = "REQUIRE_DUAL_APPROVAL"
        else:
            decision = "ALLOW"

        risk_score = min(
            100,
            sum(45 if f.severity == "BLOCK" else 25 if f.severity == "STEP_UP" else 10 for f in findings),
        )
        if dry_run:
            return EvaluationResult(
                tx_id=tx_id,
                decision=decision,
                risk_score=risk_score,
                amount_usd=str(amount_usd),
                currency=currency,
                findings=findings,
                ledger_seq=None,
                entry_hash=None,
            )

        norm_vendor_id = _normalize_vendor_id(vendor_id)

        if decision == "ALLOW" and track_spend:
            self._spend_history.append((ts, norm_agent_id, norm_vendor_id, norm_destination, amount_usd))
        elif decision == "BLOCK":
            if not any(f.code == "TG-TX-001" for f in findings):
                self._blocked_usd_total += amount_usd
        elif decision == "REQUIRE_DUAL_APPROVAL":
            self._pending_approvals[tx_id] = {
                "tx_id": tx_id,
                "ts": ts,
                "agent_id": agent_id,
                "norm_agent_id": norm_agent_id,
                "vendor_id": vendor_id,
                "norm_vendor_id": norm_vendor_id,
                "norm_destination": norm_destination,
                "amount_usd": str(amount_usd),
                "currency": currency,
                "findings": [f.to_dict() for f in findings],
            }

        self._decision_counts[decision] = self._decision_counts.get(decision, 0) + 1
        for finding in findings:
            self._finding_counts[finding.code] = self._finding_counts.get(finding.code, 0) + 1

        event_body: dict[str, Any] = {
            "event": "evaluate",
            "tx_id": tx_id,
            "agent_id": agent_id,
            "norm_agent_id": norm_agent_id,
            "vendor_id": vendor_id,
            "norm_destination": norm_destination,
            "amount_usd": str(amount_usd),
            "currency": currency,
            "decision": decision,
            "risk_score": risk_score,
            "codes": [f.code for f in findings],
        }
        if invoice_fp:
            event_body["invoice_fp"] = invoice_fp
        if dest_fp:
            event_body["dest_fp"] = dest_fp
        if findings:
            event_body["findings"] = [f.to_dict() for f in findings]
        entry = self.ledger.append(event_body, timestamp=ts)
        return EvaluationResult(
            tx_id=tx_id,
            decision=decision,
            risk_score=risk_score,
            amount_usd=str(amount_usd),
            currency=currency,
            findings=findings,
            ledger_seq=entry["seq"],
            entry_hash=entry["entry_hash"],
        )

    def approve_pending(self, tx_id: str, approver_id: str, action: str = "APPROVE", now: float | None = None) -> dict[str, Any]:
        """Record dual-control CFO/Controller sign-off or rejection for a held transaction."""
        with self._lock:
            pending = self._pending_approvals.get(tx_id)
            if not pending:
                raise KeyError(f"no pending dual-approval transaction for tx_id={tx_id!r}")
            clean_approver = approver_id.strip()
            if not clean_approver:
                raise ValueError("TG-SOD-001: approver_id is required for dual approval")
            proposer_norm = _normalize_confusables(pending["agent_id"])
            approver_norm = _normalize_confusables(clean_approver)
            if clean_approver.lower() == pending["agent_id"].strip().lower() or (
                proposer_norm and approver_norm == proposer_norm
            ):
                raise PermissionError(
                    f"TG-SOD-001: segregation-of-duties violation; proposer {pending['agent_id']!r} cannot approve its own payout"
                )
            normalized = action.strip().upper()
            if normalized not in ("APPROVE", "REJECT"):
                raise ValueError("action must be APPROVE or REJECT")

            self._pending_approvals.pop(tx_id)
            ts = float(now if now is not None else time.time())
            amt_dec = Decimal(pending["amount_usd"])
            if normalized == "APPROVE":
                p_aid = pending.get("norm_agent_id") or _normalize_agent_id(pending["agent_id"])
                p_vid = pending.get("norm_vendor_id") or _normalize_vendor_id(pending["vendor_id"])
                p_dst = pending.get("norm_destination") or ""
                self._spend_history.append((ts, p_aid, p_vid, p_dst, amt_dec))
            else:
                self._rejected_usd_total += amt_dec
            self._dual_approval_counts[normalized] = self._dual_approval_counts.get(normalized, 0) + 1

            entry = self.ledger.append(
                {
                    "event": "dual_approval",
                    "tx_id": tx_id,
                    "approver_id": clean_approver,
                    "action": normalized,
                    "amount_usd": pending["amount_usd"],
                },
                timestamp=ts,
            )
            return {
                "tx_id": tx_id,
                "status": "APPROVED" if normalized == "APPROVE" else "REJECTED",
                "approver_id": clean_approver,
                "ledger_seq": entry["seq"],
                "entry_hash": entry["entry_hash"],
            }

    def summary(self) -> dict[str, Any]:
        """Return live policy telemetry summary."""
        with self._lock:
            chain = self.ledger.verify_chain()
            return {
                "evaluations_total": sum(self._decision_counts.values()),
                "decisions": dict(self._decision_counts),
                "findings": dict(self._finding_counts),
                "blocked_usd_total": str(self._blocked_usd_total.quantize(Decimal("0.01"))),
                "rejected_usd_total": str(self._rejected_usd_total.quantize(Decimal("0.01"))),
                "pending_count": len(self._pending_approvals),
                "dual_approvals": dict(self._dual_approval_counts),
                "chain_valid": chain.valid,
                "chain_entries": chain.entries_checked,
            }

    def prometheus_metrics(self) -> str:
        """Render Prometheus exposition metrics for TreasuryGuard."""
        with self._lock:
            chain = self.ledger.verify_chain()
            lines = [
                "# HELP treasury_guard_evaluations_total Total payout evaluations by decision.",
                "# TYPE treasury_guard_evaluations_total counter",
            ]
            for decision, count in sorted(self._decision_counts.items()):
                lines.append(f'treasury_guard_evaluations_total{{decision="{decision}"}} {count}')
            lines.extend(
                [
                    "# HELP treasury_guard_blocked_usd_total Cumulative USD volume prevented from leaving treasury.",
                    "# TYPE treasury_guard_blocked_usd_total counter",
                    f"treasury_guard_blocked_usd_total {self._blocked_usd_total.quantize(Decimal('0.01'))}",
                    "# HELP treasury_guard_rejected_usd_total Cumulative USD volume rejected by controller dual-approval.",
                    "# TYPE treasury_guard_rejected_usd_total counter",
                    f"treasury_guard_rejected_usd_total {self._rejected_usd_total.quantize(Decimal('0.01'))}",
                    "# HELP treasury_guard_pending_approvals Current payouts awaiting controller sign-off.",
                    "# TYPE treasury_guard_pending_approvals gauge",
                    f"treasury_guard_pending_approvals {len(self._pending_approvals)}",
                    "# HELP treasury_guard_chain_valid Whether the SHA-256 audit hash chain passes full verification (1=valid, 0=tampered).",
                    "# TYPE treasury_guard_chain_valid gauge",
                    f"treasury_guard_chain_valid {1 if chain.valid else 0}",
                    "# HELP treasury_guard_dual_approvals_total Dual-control controller decisions by action.",
                    "# TYPE treasury_guard_dual_approvals_total counter",
                ]
            )
            for action_name, count in sorted(self._dual_approval_counts.items()):
                lines.append(f'treasury_guard_dual_approvals_total{{action="{action_name}"}} {count}')
            lines.extend(
                [
                    "# HELP treasury_guard_findings_total Deterministic guardrail matches by rule code.",
                    "# TYPE treasury_guard_findings_total counter",
                ]
            )
            for code, count in sorted(self._finding_counts.items()):
                lines.append(f'treasury_guard_findings_total{{code="{code}"}} {count}')
            return "\n".join(lines) + "\n"

    @property
    def pending_approvals(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._pending_approvals.values())

    def filter_ledger(self, limit: int | None = None, decision: str | None = None) -> list[dict[str, Any]]:
        """Return ledger entries optionally filtered by evaluation decision and trailing limit."""
        norm_decision = decision.strip().upper() if decision else ""
        if norm_decision and norm_decision not in VALID_DECISIONS:
            raise ValueError(f"Invalid decision filter {decision!r}; expected one of {sorted(VALID_DECISIONS)}")
        with self._lock:
            entries = self.ledger.entries
            if norm_decision:
                entries = [
                    e for e in entries
                    if isinstance(e.get("body"), dict) and e["body"].get("decision") == norm_decision
                ]
            if limit is not None:
                entries = entries[-limit:]
            return entries

    def list_vendors(self) -> list[dict[str, str]]:
        """Return approved vendor registry entries for UI/API inspection."""
        with self._lock:
            return [
                {
                    "vendor_id": v.vendor_id,
                    "legal_name": v.legal_name,
                    "destination_account": v.destination_account,
                    "max_auto_usd": str(v.max_auto_usd.quantize(Decimal("0.01"))),
                    "jurisdiction": v.jurisdiction,
                }
                for v in sorted(self.vendors.values(), key=lambda item: item.vendor_id)
            ]

    def list_rules(self) -> list[dict[str, str]]:
        """Return deterministic rule catalog metadata for API/audit inspection."""
        return [dict(item) for item in RULE_CATALOG]

    def policy_snapshot(self) -> dict[str, Any]:
        """Return active policy thresholds, supported currencies, and sanctioned jurisdictions."""
        return {
            "thresholds": {
                "single_tx_auto_limit_usd": str(self.config.single_tx_auto_limit_usd.quantize(Decimal("0.01"))),
                "single_tx_hard_cap_usd": str(self.config.single_tx_hard_cap_usd.quantize(Decimal("0.01"))),
                "agent_1h_limit_usd": str(self.config.agent_1h_limit_usd.quantize(Decimal("0.01"))),
                "agent_24h_limit_usd": str(self.config.agent_24h_limit_usd.quantize(Decimal("0.01"))),
                "vendor_24h_limit_usd": str(self.config.vendor_24h_limit_usd.quantize(Decimal("0.01"))),
                "structuring_window_tx_count": self.config.structuring_window_tx_count,
                "structuring_near_limit_ratio": str(self.config.structuring_near_limit_ratio),
            },
            "supported_currencies": sorted(FX_TO_USD.keys()),
            "fx_to_usd": {ccy: str(rate) for ccy, rate in sorted(FX_TO_USD.items())},
            "high_risk_jurisdictions": sorted(HIGH_RISK_JURISDICTIONS),
            "rule_count": len(RULE_CATALOG),
        }

    def evaluate_batch(self, items: list[dict[str, Any]], now: float | None = None) -> dict[str, Any]:
        """Evaluate up to 100 payout proposals sequentially under lock and return batch telemetry."""
        if not isinstance(items, list) or not items:
            raise ValueError("items must be a non-empty list of payout objects")
        if len(items) > 100:
            raise ValueError("batch size exceeds maximum of 100 items")
        for idx, item in enumerate(items):
            if not isinstance(item, dict):
                raise ValueError(f"batch item at index {idx} must be a JSON object")
        with self._lock:
            results: list[dict[str, Any]] = []
            counts = {"ALLOW": 0, "REQUIRE_DUAL_APPROVAL": 0, "BLOCK": 0}
            blocked_usd = Decimal("0.00")
            base_ts = float(now if now is not None else time.time())
            for offset, item in enumerate(items):
                res = self._evaluate_locked(item, now=base_ts + offset * 0.001, dry_run=False)
                counts[res.decision] = counts.get(res.decision, 0) + 1
                if res.decision == "BLOCK" and not any(f.code == "TG-TX-001" for f in res.findings):
                    blocked_usd += Decimal(res.amount_usd)
                results.append(res.to_dict())
            return {
                "evaluated": len(results),
                "decisions": counts,
                "blocked_usd_batch": str(blocked_usd.quantize(Decimal("0.01"))),
                "results": results,
                "chain_entries": len(self.ledger.entries),
            }

    def export_compliance_report(self) -> str:
        """Render a concise Markdown compliance & audit summary."""
        def _md_cell(val: Any) -> str:
            return str(val).replace("|", "\\|").replace("\r", " ").replace("\n", " ")

        with self._lock:
            snap = self.summary()
            entries = self.ledger.entries
            head_hash = entries[-1]["entry_hash"] if entries else "GENESIS"
            lines = [
                "# TreasuryGuard Compliance & Audit Report",
                "",
                f"- **Evaluations Total:** {snap['evaluations_total']}",
                f"- **Blocked Volume Saved (USD):** ${snap['blocked_usd_total']}",
                f"- **Controller Rejected Volume (USD):** ${snap['rejected_usd_total']}",
                f"- **Pending Dual-Control Queue:** {snap['pending_count']}",
                f"- **SHA-256 Chain Status:** {'VALID' if snap['chain_valid'] else 'TAMPERED'} ({snap['chain_entries']} entries, head `{head_hash}`)",
                "",
                "## Decisions",
                "| Decision | Count |",
                "| :--- | ---: |",
            ]
            for dec in ("ALLOW", "REQUIRE_DUAL_APPROVAL", "BLOCK"):
                lines.append(f"| {dec} | {snap['decisions'].get(dec, 0)} |")
            lines.extend(["", "## Triggered Guardrail Codes", "| Rule Code | Hits |", "| :--- | ---: |"])
            if snap["findings"]:
                for code, cnt in sorted(snap["findings"].items()):
                    lines.append(f"| `{_md_cell(code)}` | {cnt} |")
            else:
                lines.append("| *(none)* | 0 |")
            flagged = [
                e for e in entries
                if e.get("body", {}).get("event") == "evaluate"
                and e.get("body", {}).get("decision") in ("BLOCK", "REQUIRE_DUAL_APPROVAL")
            ][-10:]
            if flagged:
                lines.extend(["", "## Recent Flagged Evaluations", "| Seq | Tx ID | Vendor | USD | Decision | Rules |", "| ---: | :--- | :--- | ---: | :--- | :--- |"])
                for item in reversed(flagged):
                    b = item.get("body", {})
                    codes = ", ".join(str(c) for c in (b.get("codes") or [])) or "none"
                    lines.append(
                        f"| {item.get('seq')} | `{_md_cell(b.get('tx_id', ''))}` | `{_md_cell(b.get('vendor_id', ''))}` | ${_md_cell(b.get('amount_usd', '0.00'))} | {_md_cell(b.get('decision', ''))} | `{_md_cell(codes)}` |"
                    )
            return "\n".join(lines) + "\n"

    def export_ledger_csv(self) -> str:
        """Render the audit ledger as formula-injection-safe RFC 4180 CSV."""
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow(
            [
                "seq",
                "timestamp",
                "event",
                "tx_id",
                "agent_id",
                "vendor_id",
                "approver_id",
                "amount_usd",
                "currency",
                "decision_or_action",
                "risk_score",
                "codes",
                "prev_hash",
                "entry_hash",
            ]
        )
        with self._lock:
            for entry in self.ledger.entries:
                body = entry.get("body") if isinstance(entry.get("body"), dict) else {}
                codes = ";".join(str(c) for c in (body.get("codes") or []))
                writer.writerow(
                    [
                        entry.get("seq", ""),
                        entry.get("timestamp", ""),
                        _csv_cell(body.get("event", "")),
                        _csv_cell(body.get("tx_id", "")),
                        _csv_cell(body.get("agent_id", "")),
                        _csv_cell(body.get("vendor_id", "")),
                        _csv_cell(body.get("approver_id", "")),
                        _csv_cell(body.get("amount_usd", "")),
                        _csv_cell(body.get("currency", "")),
                        _csv_cell(body.get("decision") or body.get("action") or ""),
                        _csv_cell(body.get("risk_score", "")),
                        _csv_cell(codes),
                        _csv_cell(entry.get("prev_hash", "")),
                        _csv_cell(entry.get("entry_hash", "")),
                    ]
                )
        return buf.getvalue()

    def get_transaction_proof(self, tx_id: str) -> dict[str, Any] | None:
        """Return cryptographic ledger entries, pending status, and chain verification for one tx_id."""
        target = _normalize_tx_id(tx_id)
        if not target:
            return None
        with self._lock:
            matches = [
                entry
                for entry in self.ledger.entries
                if isinstance(entry.get("body"), dict)
                and _normalize_tx_id(str(entry["body"].get("tx_id") or "")) == target
            ]
            if not matches:
                return None
            chain = self.ledger.verify_chain()
            return {
                "tx_id": target,
                "pending_dual_approval": target in self._pending_approvals,
                "pending_record": self._pending_approvals.get(target),
                "entries": matches,
                "chain_verification": chain.to_dict(),
            }
