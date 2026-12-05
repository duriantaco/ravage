"""
Target ownership verification preflight for commercial & authorized assessments.

Supports three deterministic, auditable verification mechanisms:
- ``loopback_bypass``: explicit local/dev loopback targets (opt-out via ``allow_loopback=False``)
- ``http_well_known``: exact token line served at ``<origin>/.well-known/ravage-verify.txt``
  with redirects disabled and HTML content rejected
- ``dns_txt``: exact TXT record at ``_ravage-verify.<host>``
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
import shutil
import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
    from pathlib import Path
    from uuid import UUID

OWNERSHIP_VERIFICATION_SCHEMA = "ravage.ownership-verification.v1"
OWNERSHIP_TOKEN_PREFIX = "ravage-verify="  # noqa: S105 - public verification record prefix.
WELL_KNOWN_PATH = "/.well-known/ravage-verify.txt"
DNS_TXT_PREFIX = "_ravage-verify."
MAX_PROOF_BODY_BYTES = 16_384
DEFAULT_VERIFY_TIMEOUT_SECONDS = 5.0
_HTTP_OK_STATUS = 200
_DNS_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
_HTTP_DEFAULT_PORTS = {"http": 80, "https": 443}
_DISALLOWED_PROOF_CONTENT_TYPES = ("text/html", "application/xhtml+xml")

type VerificationMethod = Literal["auto", "http_well_known", "dns_txt"]
type HttpProofFetcher = Callable[[str, float], tuple[int, str, str]]
type DnsTxtResolver = Callable[[str, float], Sequence[str]]


class OwnershipVerificationError(ValueError):
    """Raised when target URL or ownership verification inputs are invalid."""


@dataclass(frozen=True, slots=True)
class OwnershipChallenge:
    """Deterministic ownership challenge details for a target and engagement."""

    target_origin: str
    host: str
    engagement_id: str
    expected_token: str
    well_known_url: str
    dns_record_name: str
    is_loopback: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": OWNERSHIP_VERIFICATION_SCHEMA,
            "target_origin": self.target_origin,
            "host": self.host,
            "engagement_id": self.engagement_id,
            "expected_token": self.expected_token,
            "well_known_url": self.well_known_url,
            "dns_record_name": self.dns_record_name,
            "is_loopback": self.is_loopback,
        }


@dataclass(frozen=True, slots=True)
class OwnershipVerificationResult:
    """Auditable outcome of a target ownership preflight check."""

    verified: bool
    method: str
    target_origin: str
    host: str
    engagement_id: str
    expected_token: str
    well_known_url: str
    dns_record_name: str
    observed_evidence: str
    reason: str
    checked_at: str
    proof_digest: str
    schema_version: str = OWNERSHIP_VERIFICATION_SCHEMA

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "verified": self.verified,
            "method": self.method,
            "target_origin": self.target_origin,
            "host": self.host,
            "engagement_id": self.engagement_id,
            "expected_token": self.expected_token,
            "well_known_url": self.well_known_url,
            "dns_record_name": self.dns_record_name,
            "observed_evidence": self.observed_evidence,
            "reason": self.reason,
            "checked_at": self.checked_at,
            "proof_digest": self.proof_digest,
        }


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so ownership checks cannot be bounced across origins."""

    def redirect_request(  # noqa: PLR0913
        self,
        req: urllib.request.Request,
        fp: object,
        code: int,
        msg: str,
        headers: object,
        newurl: str,
    ) -> urllib.request.Request | None:
        del req, fp, code, msg, headers, newurl
        return None


def _normalize_target_origin(target_url: str) -> tuple[str, str]:
    raw = str(target_url or "").strip()
    parts = urlsplit(raw)
    scheme = parts.scheme.lower()
    if scheme not in _HTTP_DEFAULT_PORTS:
        msg = f"target URL must use http or https scheme: {target_url!r}"
        raise OwnershipVerificationError(msg)
    host = (parts.hostname or "").strip().lower().rstrip(".")
    if not host:
        msg = f"target URL must include a hostname: {target_url!r}"
        raise OwnershipVerificationError(msg)
    try:
        port = parts.port
    except ValueError as exc:
        msg = f"target URL has an invalid port: {target_url!r}"
        raise OwnershipVerificationError(msg) from exc
    host_display = f"[{host}]" if ":" in host else host
    if port is None or port == _HTTP_DEFAULT_PORTS[scheme]:
        origin = f"{scheme}://{host_display}"
    else:
        origin = f"{scheme}://{host_display}:{port}"
    return origin, host


def is_loopback_host(host: str) -> bool:
    """Return True when ``host`` is a loopback hostname or loopback IP address."""
    normalized = host.strip().lower().rstrip(".")
    if not normalized:
        return False
    if normalized == "localhost" or normalized.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def derive_ownership_token(
    *,
    target_url: str,
    engagement_id: str | UUID,
    secret_key: str | None = None,
) -> str:
    """Derive the deterministic ownership verification token for one engagement and origin."""
    origin, _ = _normalize_target_origin(target_url)
    engagement = str(engagement_id).strip()
    if not engagement:
        msg = "engagement_id must be non-empty"
        raise OwnershipVerificationError(msg)
    material = f"ravage.ownership.v1:{engagement}:{origin}".encode()
    if secret_key:
        digest = hmac.new(secret_key.encode("utf-8"), material, hashlib.sha256).hexdigest()
    else:
        digest = hashlib.sha256(material).hexdigest()
    return f"{OWNERSHIP_TOKEN_PREFIX}{digest[:32]}"


def build_ownership_challenge(
    *,
    target_url: str,
    engagement_id: str | UUID,
    expected_token: str | None = None,
    secret_key: str | None = None,
) -> OwnershipChallenge:
    """Build deterministic HTTP well-known and DNS TXT challenge instructions."""
    origin, host = _normalize_target_origin(target_url)
    engagement = str(engagement_id).strip()
    if not engagement:
        msg = "engagement_id must be non-empty"
        raise OwnershipVerificationError(msg)
    token = (
        expected_token.strip()
        if isinstance(expected_token, str) and expected_token.strip()
        else derive_ownership_token(
            target_url=origin,
            engagement_id=engagement,
            secret_key=secret_key,
        )
    )
    dns_name = "" if _is_ip_literal(host) else f"{DNS_TXT_PREFIX}{host}"
    return OwnershipChallenge(
        target_origin=origin,
        host=host,
        engagement_id=engagement,
        expected_token=token,
        well_known_url=f"{origin}{WELL_KNOWN_PATH}",
        dns_record_name=dns_name,
        is_loopback=is_loopback_host(host),
    )


def _compute_proof_digest(
    *,
    verified: bool,
    method: str,
    challenge: OwnershipChallenge,
    checked_at: str,
    observed_evidence: str,
) -> str:
    canonical = json.dumps(
        {
            "schema_version": OWNERSHIP_VERIFICATION_SCHEMA,
            "verified": verified,
            "method": method,
            "target_origin": challenge.target_origin,
            "engagement_id": challenge.engagement_id,
            "expected_token": challenge.expected_token,
            "checked_at": checked_at,
            "observed_evidence": observed_evidence,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _make_result(  # noqa: PLR0913 - mirrors OwnershipVerificationResult fields.
    challenge: OwnershipChallenge,
    *,
    verified: bool,
    method: str,
    observed_evidence: str,
    reason: str,
    checked_at: str,
) -> OwnershipVerificationResult:
    return OwnershipVerificationResult(
        verified=verified,
        method=method,
        target_origin=challenge.target_origin,
        host=challenge.host,
        engagement_id=challenge.engagement_id,
        expected_token=challenge.expected_token,
        well_known_url=challenge.well_known_url,
        dns_record_name=challenge.dns_record_name,
        observed_evidence=observed_evidence,
        reason=reason,
        checked_at=checked_at,
        proof_digest=_compute_proof_digest(
            verified=verified,
            method=method,
            challenge=challenge,
            checked_at=checked_at,
            observed_evidence=observed_evidence,
        ),
    )


def _default_http_fetcher(url: str, timeout: float) -> tuple[int, str, str]:
    opener = urllib.request.build_opener(_NoRedirectHandler())
    request = urllib.request.Request(  # noqa: S310 - scheme validated as http/https above.
        url,
        method="GET",
        headers={"User-Agent": "ravage-ownership-verifier/1.0", "Accept": "text/plain"},
    )
    try:
        with opener.open(request, timeout=timeout) as response:
            status = int(getattr(response, "status", 0) or 0)
            content_type = str(response.headers.get("Content-Type") or "")
            raw = response.read(MAX_PROOF_BODY_BYTES + 1)
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        content_type = str(exc.headers.get("Content-Type") or "") if exc.headers else ""
        return status, content_type, ""
    if len(raw) > MAX_PROOF_BODY_BYTES:
        return status, content_type, ""
    return status, content_type, raw.decode("utf-8", errors="replace")


def _default_dns_txt_resolver(record_name: str, timeout: float) -> list[str]:
    clean_name = record_name.strip().lower().rstrip(".")
    if not clean_name or _DNS_HOSTNAME_RE.fullmatch(clean_name.replace("_", "a")) is None:
        return []
    dig_bin = shutil.which("dig")
    if dig_bin is None:
        return []
    query_timeout = max(1, round(timeout))
    completed = subprocess.run(  # noqa: S603 - fixed binary + validated hostname args.
        [dig_bin, "+short", f"+time={query_timeout}", "+tries=1", "TXT", clean_name],
        capture_output=True,
        text=True,
        timeout=max(timeout + 2.0, 3.0),
        check=False,
    )
    if completed.returncode != 0:
        return []
    records: list[str] = []
    for raw_line in completed.stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        # dig prints split TXT chunks like `"part1" "part2"`.
        joined = "".join(part.strip('"') for part in re.findall(r'"[^"]*"', line))
        records.append(joined or line.strip('"'))
    return records


def _check_http_well_known(
    challenge: OwnershipChallenge,
    *,
    timeout: float,
    http_fetcher: HttpProofFetcher,
) -> tuple[bool, str, str]:
    try:
        status, content_type, body = http_fetcher(challenge.well_known_url, timeout)
    except (OSError, urllib.error.URLError, TimeoutError, ValueError) as exc:
        return False, "", f"http_well_known_error: {type(exc).__name__}"
    if status != _HTTP_OK_STATUS:
        return False, "", f"http_well_known_status_{status}"
    media_type = content_type.split(";", 1)[0].strip().casefold()
    if media_type in _DISALLOWED_PROOF_CONTENT_TYPES:
        return False, "", f"http_well_known_disallowed_content_type:{media_type}"
    if any(line.strip() == challenge.expected_token for line in body.splitlines()):
        return True, f"GET {challenge.well_known_url} -> 200 matched token", "verified"
    return False, "", "http_well_known_token_mismatch"


def _check_dns_txt(
    challenge: OwnershipChallenge,
    *,
    timeout: float,
    dns_resolver: DnsTxtResolver,
) -> tuple[bool, str, str]:
    if not challenge.dns_record_name:
        return False, "", "dns_txt_unavailable_for_ip_literal"
    try:
        records = list(dns_resolver(challenge.dns_record_name, timeout))
    except (OSError, subprocess.SubprocessError, TimeoutError, ValueError) as exc:
        return False, "", f"dns_txt_error: {type(exc).__name__}"
    if not records:
        return False, "", "dns_txt_no_records"
    for record in records:
        if str(record).strip().strip('"') == challenge.expected_token:
            return True, f"TXT {challenge.dns_record_name} matched token", "verified"
    return False, "", "dns_txt_token_mismatch"


def verify_target_ownership(  # noqa: PLR0913 - keyword-only public preflight entrypoint.
    *,
    target_url: str,
    engagement_id: str | UUID,
    method: VerificationMethod = "auto",
    allow_loopback: bool = True,
    expected_token: str | None = None,
    secret_key: str | None = None,
    timeout_seconds: float = DEFAULT_VERIFY_TIMEOUT_SECONDS,
    http_fetcher: HttpProofFetcher | None = None,
    dns_resolver: DnsTxtResolver | None = None,
) -> OwnershipVerificationResult:
    """Verify target ownership via loopback exemption, HTTP well-known, or DNS TXT."""
    if method not in {"auto", "http_well_known", "dns_txt"}:
        msg = f"unsupported ownership verification method: {method!r}"
        raise OwnershipVerificationError(msg)
    if timeout_seconds <= 0:
        msg = "timeout_seconds must be positive"
        raise OwnershipVerificationError(msg)

    challenge = build_ownership_challenge(
        target_url=target_url,
        engagement_id=engagement_id,
        expected_token=expected_token,
        secret_key=secret_key,
    )
    checked_at = datetime.now(UTC).isoformat()

    if allow_loopback and challenge.is_loopback:
        return _make_result(
            challenge,
            verified=True,
            method="loopback_bypass",
            observed_evidence=f"loopback host {challenge.host} exempt from remote ownership proof",
            reason="loopback_bypass",
            checked_at=checked_at,
        )

    fetcher = http_fetcher or _default_http_fetcher
    resolver = dns_resolver or _default_dns_txt_resolver
    failure_reasons: list[str] = []

    if method in {"auto", "http_well_known"}:
        ok, evidence, reason = _check_http_well_known(
            challenge,
            timeout=timeout_seconds,
            http_fetcher=fetcher,
        )
        if ok:
            return _make_result(
                challenge,
                verified=True,
                method="http_well_known",
                observed_evidence=evidence,
                reason=reason,
                checked_at=checked_at,
            )
        failure_reasons.append(reason)

    if method in {"auto", "dns_txt"}:
        ok, evidence, reason = _check_dns_txt(
            challenge,
            timeout=timeout_seconds,
            dns_resolver=resolver,
        )
        if ok:
            return _make_result(
                challenge,
                verified=True,
                method="dns_txt",
                observed_evidence=evidence,
                reason=reason,
                checked_at=checked_at,
            )
        failure_reasons.append(reason)

    return _make_result(
        challenge,
        verified=False,
        method=method,
        observed_evidence="",
        reason="; ".join(failure_reasons) or "ownership_verification_failed",
        checked_at=checked_at,
    )


def record_ownership_verification(
    result: OwnershipVerificationResult,
    *,
    workspace: object = None,
    audit: object = None,
    engagement_id: UUID | None = None,
) -> Path | None:
    """Persist an auditable ownership verification receipt to workspace and audit log."""
    payload = result.to_dict()
    receipt_path: Path | None = None
    if workspace is not None:
        record_event = getattr(workspace, "record_event", None)
        if callable(record_event):
            record_event(kind="ownership_verification", payload=payload)
        artifacts_dir = getattr(workspace, "artifacts_dir", None)
        if artifacts_dir is not None:
            artifacts_dir.mkdir(parents=True, exist_ok=True)
            receipt_path = artifacts_dir / "ownership-verification.json"
            receipt_path.write_text(
                json.dumps(payload, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
    if audit is not None and engagement_id is not None:
        record = getattr(audit, "record", None)
        if callable(record):
            record(
                engagement_id=engagement_id,
                actor="preflight",
                action="ownership_verification",
                payload=payload,
            )
    return receipt_path


__all__ = [
    "DEFAULT_VERIFY_TIMEOUT_SECONDS",
    "DNS_TXT_PREFIX",
    "MAX_PROOF_BODY_BYTES",
    "OWNERSHIP_TOKEN_PREFIX",
    "OWNERSHIP_VERIFICATION_SCHEMA",
    "WELL_KNOWN_PATH",
    "OwnershipChallenge",
    "OwnershipVerificationError",
    "OwnershipVerificationResult",
    "VerificationMethod",
    "build_ownership_challenge",
    "derive_ownership_token",
    "is_loopback_host",
    "record_ownership_verification",
    "verify_target_ownership",
]
