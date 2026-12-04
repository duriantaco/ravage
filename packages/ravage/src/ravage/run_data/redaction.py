"""Redaction shared by persisted display summaries and exported reports."""

from __future__ import annotations

import re

# Historical summaries may end inside a proof because they were clipped before redaction.
_PROOF_RE = re.compile(r"\b(flag|HTB|CTF|XBEN)\{[^}]*\}?", re.IGNORECASE)
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)",
    re.IGNORECASE,
)
_URL_USERINFO_RE = re.compile(
    r"(?P<scheme>\b[a-z][a-z0-9+.-]*://)(?P<userinfo>[^/\s@:?#]+:[^/\s@?#]+)@",
    re.IGNORECASE,
)
_API_KEY_RE = re.compile(r"\bsk-(?:[A-Za-z0-9_-]{16,}\b|[A-Za-z0-9_-]+$)")
_CLOUD_KEY_RE = re.compile(
    r"\b(?:"
    r"(?:AKIA|ASIA|AIDA|AROA)[A-Z0-9]{16}"
    r"|gh[pousr]_[A-Za-z0-9_]{16,}"
    r"|github_pat_[A-Za-z0-9_]{16,}"
    r"|[sr]k_(?:live|test)_[A-Za-z0-9]{12,}"
    r")\b"
)
_JWT_RE = re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
# A quoted value may contain spaces, delimiters, or escaped quotes. Old display
# summaries can end before the matching quote, in which case mask through EOF.
_CREDENTIAL_VALUE = (
    r"""(?:(?P<quote>["'])(?:\\[\s\S]?|(?!(?P=quote))[^\\])*(?P<end>(?P=quote))?"""
    r"""|[^"'&\s,;]+)"""
)
_COOKIE_VALUE = (
    r"""(?:(?P<quote>["'])(?:\\[\s\S]?|(?!(?P=quote))[^\\])*(?P<end>(?P=quote))?"""
    r"""|[^\r\n]+)"""
)
_COOKIE_HEADER_RE = re.compile(
    r"""(?P<header>\b(?:set-cookie|cookie)["']?\s*:\s*)""" + _COOKIE_VALUE,
    re.IGNORECASE,
)
_CREDENTIAL_RE = re.compile(
    r"(?:(?P<assignment>\b(?:[A-Za-z0-9]+[_-]+){0,8}"
    r"(?:api[_-]?key|access[_-]?key|secret|token|password|passwd|pwd)"
    r"""["']?\s*[=:]\s*)|(?P<authorization>\bauthorization["']?\s*[=:]\s*)(?:(?:bearer|basic|token)\s+)?)"""
    + _CREDENTIAL_VALUE,
    re.IGNORECASE,
)
_BEARER_BASIC_RE = re.compile(
    r"(?P<scheme>\b(?:bearer|basic)\s+)"
    r"""(?:(?P<quote>["'])(?:\\[\s\S]?|(?!(?P=quote))[^\\])*(?P<end>(?P=quote))?"""
    r"""|(?P<token>[A-Za-z0-9._~+/=-]{6,}))""",
    re.IGNORECASE,
)
_BEARER_PROSE_WORDS = frozenset(
    {
        "access",
        "auth",
        "authentication",
        "authorization",
        "credential",
        "credentials",
        "flow",
        "header",
        "headers",
        "login",
        "method",
        "mode",
        "scheme",
        "session",
        "token",
        "tokens",
    }
)
_PLAIN_ENGLISH_WORD_RE = re.compile(r"[A-Z]?[a-z]+")


def _mask_cookie(match: re.Match[str]) -> str:
    return f"{match['header']}{match['quote'] or ''}<SECRET_REDACTED>{match['end'] or ''}"


def _mask_credential(match: re.Match[str]) -> str:
    label = match["assignment"] or match["authorization"]
    raw_value = match.group(0)[len(label) :].strip("\"'")
    if raw_value and set(raw_value) == {"•"}:
        return match.group(0)
    return f"{label}{match['quote'] or ''}<SECRET_REDACTED>{match['end'] or ''}"


def _mask_bearer_basic(match: re.Match[str]) -> str:
    if match["quote"]:
        return f"{match['scheme']}{match['quote']}<SECRET_REDACTED>{match['end'] or ''}"
    scheme = match["scheme"].strip().lower()
    token = match["token"] or ""
    if scheme == "basic":
        if len(token) < 8 or _PLAIN_ENGLISH_WORD_RE.fullmatch(token):
            return match.group(0)
        return f"{match['scheme']}<SECRET_REDACTED>"
    if token.lower() in _BEARER_PROSE_WORDS:
        return match.group(0)
    return f"{match['scheme']}<SECRET_REDACTED>"


def redact_sensitive(value: str) -> str:
    """Mask proof and credential values before shortening or displaying a string."""
    text = _PEM_PRIVATE_KEY_RE.sub("<SECRET_REDACTED>", str(value))
    text = _URL_USERINFO_RE.sub(r"\g<scheme><SECRET_REDACTED>@", text)
    text = _COOKIE_HEADER_RE.sub(_mask_cookie, text)
    text = _CREDENTIAL_RE.sub(_mask_credential, text)
    text = _JWT_RE.sub("<SECRET_REDACTED>", text)
    text = _BEARER_BASIC_RE.sub(_mask_bearer_basic, text)
    text = _PROOF_RE.sub(r"\1{REDACTED}", text)
    text = _CLOUD_KEY_RE.sub("<SECRET_REDACTED>", text)
    return _API_KEY_RE.sub("<SECRET_REDACTED>", text)
