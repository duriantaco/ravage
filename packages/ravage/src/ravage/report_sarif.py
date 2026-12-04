"""Export the evidence-gated findings in a Ravage report as SARIF 2.1.0."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, get_args
from urllib.parse import parse_qsl, quote, unquote, urlsplit

from pentest_schemas import VulnerabilityClass

from ravage._version import package_version
from ravage.agent_core.source_guided import _validated_source_map
from ravage.agent_core.source_navigation import build_source_navigation_policy
from ravage.repository_context import ContextLimitError, ContextReadError, capture_repository
from ravage.source_analysis import SourceAnalysisError, analyze_source_root
from ravage.traffic.redaction import REDACTED_URL, sanitize_url

SRCROOT_URI_BASE_ID = "%SRCROOT%"
_MAX_SOURCE_LOCATION_PATH_CHARS = 1_024
_MAX_SOURCE_LINE_COUNT_BYTES = 2 * 1024 * 1024
_MAX_SOURCE_MAP_BYTES = 4 * 1024 * 1024
_SOURCE_CANDIDATE_ID_RE = re.compile(r"^src-[0-9a-f]{24}$")
_PARAM_CURLY_RE = re.compile(r"^\{[A-Za-z_][A-Za-z0-9_]*\}$")
_PARAM_ANGLE_RE = re.compile(r"^<(?:(?:(?!path:)[^:<>]+):)?[A-Za-z_][A-Za-z0-9_]*>$")
_PARAM_COLON_RE = re.compile(r"^:[A-Za-z_][A-Za-z0-9_]*$")
_REDACTION_PLACEHOLDERS = ("<SECRET_REDACTED>", "{REDACTED}")
_FINDING_FAMILY_MAP: dict[str, str] = {
    "sqli": "sql_injection",
    "sql_injection": "sql_injection",
    "blind_sqli": "sql_injection",
    "ssti": "ssti",
    "command_injection": "command_injection",
    "cmdi": "command_injection",
    "os_command_injection": "command_injection",
    "path_traversal": "path_traversal",
    "lfi": "path_traversal",
    "ssrf": "ssrf",
}

_CVSS_V3_AV: dict[str, float] = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_CVSS_V3_AC: dict[str, float] = {"L": 0.77, "H": 0.44}
_CVSS_V3_PR_UNCHANGED: dict[str, float] = {"N": 0.85, "L": 0.62, "H": 0.27}
_CVSS_V3_PR_CHANGED: dict[str, float] = {"N": 0.85, "L": 0.68, "H": 0.50}
_CVSS_V3_UI: dict[str, float] = {"N": 0.85, "R": 0.62}
_CVSS_V3_CIA: dict[str, float] = {"H": 0.56, "L": 0.22, "N": 0.0}
_CVSS_V3_REQUIRED_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
_CWE_ID_RE = re.compile(r"^CWE-(\d+)$", re.IGNORECASE)
_OWASP_CODE_RE = re.compile(r"^(A\d{2}:\d{4}|API\d{1,2}:\d{4})\b")


def _cvss_roundup(value: float) -> float:
    """Round up to one decimal place per FIRST.org CVSS v3.1 Appendix A."""
    int_input = round(value * 100_000)
    if (int_input % 10_000) == 0:
        return int_input / 100_000.0
    return (math.floor(int_input / 10_000) + 1) / 10.0


def calculate_cvss_v3_base_score(vector: str) -> float:
    """Calculate the exact FIRST.org CVSS v3.1 base score from a vector string."""
    cleaned = vector.strip()
    if not cleaned.startswith(("CVSS:3.1/", "CVSS:3.0/")):
        msg = f"unsupported CVSS v3 vector prefix: {vector!r}"
        raise ValueError(msg)
    metrics: dict[str, str] = {}
    for part in cleaned.split("/")[1:]:
        if ":" not in part:
            msg = f"malformed CVSS v3 metric segment: {part!r}"
            raise ValueError(msg)
        key, val = part.split(":", 1)
        if key in metrics:
            msg = f"duplicate CVSS v3 metric: {key!r}"
            raise ValueError(msg)
        metrics[key] = val

    missing = [key for key in _CVSS_V3_REQUIRED_METRICS if key not in metrics]
    if missing:
        msg = f"missing required CVSS v3 metrics: {', '.join(missing)}"
        raise ValueError(msg)

    scope = metrics["S"]
    if scope not in {"U", "C"}:
        msg = f"invalid CVSS v3 scope metric: {scope!r}"
        raise ValueError(msg)

    try:
        av = _CVSS_V3_AV[metrics["AV"]]
        ac = _CVSS_V3_AC[metrics["AC"]]
        pr = (_CVSS_V3_PR_CHANGED if scope == "C" else _CVSS_V3_PR_UNCHANGED)[metrics["PR"]]
        ui = _CVSS_V3_UI[metrics["UI"]]
        conf = _CVSS_V3_CIA[metrics["C"]]
        integ = _CVSS_V3_CIA[metrics["I"]]
        avail = _CVSS_V3_CIA[metrics["A"]]
    except KeyError as exc:
        msg = f"invalid CVSS v3 metric value: {exc}"
        raise ValueError(msg) from exc

    iss = 1.0 - ((1.0 - conf) * (1.0 - integ) * (1.0 - avail))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    if impact <= 0.0:
        return 0.0

    exploitability = 8.22 * av * ac * pr * ui
    if scope == "U":
        raw_score = min(impact + exploitability, 10.0)
    else:
        raw_score = min(1.08 * (impact + exploitability), 10.0)
    return _cvss_roundup(raw_score)


def _owasp_tag(category: str) -> str | None:
    match = _OWASP_CODE_RE.match(category.strip())
    if not match:
        return None
    slug = match.group(1).lower().replace(":", "-")
    if slug.startswith("api"):
        return f"external/owasp-api/{slug}"
    return f"external/owasp/{slug}"


@dataclass(frozen=True)
class VulnerabilityMetadata:
    cwe_number: int
    cwe_name: str
    owasp_top_10_2021: str
    cvss_v3_vector: str
    owasp_api_top_10_2023: str | None = None

    @property
    def cwe_id(self) -> str:
        return f"CWE-{self.cwe_number}"

    @property
    def cwe_dict(self) -> dict[str, str]:
        return {"id": self.cwe_id, "name": self.cwe_name}

    @property
    def owasp_categories(self) -> list[str]:
        categories = [self.owasp_top_10_2021]
        if self.owasp_api_top_10_2023:
            categories.append(self.owasp_api_top_10_2023)
        return categories

    @property
    def owasp_sarif_tags(self) -> list[str]:
        tags: list[str] = []
        for category in self.owasp_categories:
            if tag := _owasp_tag(category):
                tags.append(tag)
        return tags

    @property
    def cvss_v3_score(self) -> float:
        return calculate_cvss_v3_base_score(self.cvss_v3_vector)


_SQLI_META = VulnerabilityMetadata(
    cwe_number=89,
    cwe_name="Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
    owasp_top_10_2021="A03:2021 - Injection",
    cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
)
_XSS_META = VulnerabilityMetadata(
    cwe_number=79,
    cwe_name="Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    owasp_top_10_2021="A03:2021 - Injection",
    cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
)
_IDOR_META = VulnerabilityMetadata(
    cwe_number=639,
    cwe_name="Authorization Bypass Through User-Controlled Key",
    owasp_top_10_2021="A01:2021 - Broken Access Control",
    owasp_api_top_10_2023="API1:2023 - Broken Object Level Authorization",
    cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
)

VULNERABILITY_METADATA: dict[str, VulnerabilityMetadata] = {
    "sqli": _SQLI_META,
    "sql_injection": _SQLI_META,
    "blind_sqli": VulnerabilityMetadata(
        cwe_number=89,
        cwe_name=(
            "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')"
        ),
        owasp_top_10_2021="A03:2021 - Injection",
        cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    ),
    "xss": _XSS_META,
    "dom_xss": _XSS_META,
    "ssrf": VulnerabilityMetadata(
        cwe_number=918,
        cwe_name="Server-Side Request Forgery (SSRF)",
        owasp_top_10_2021="A10:2021 - Server-Side Request Forgery (SSRF)",
        owasp_api_top_10_2023="API7:2023 - Server Side Request Forgery",
        cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
    ),
    "ssti": VulnerabilityMetadata(
        cwe_number=1336,
        cwe_name="Improper Neutralization of Special Elements Used in a Template Engine",
        owasp_top_10_2021="A03:2021 - Injection",
        cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    ),
    "xxe": VulnerabilityMetadata(
        cwe_number=611,
        cwe_name="Improper Restriction of XML External Entity Reference",
        owasp_top_10_2021="A05:2021 - Security Misconfiguration",
        cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
    ),
    "idor": _IDOR_META,
    "bola": _IDOR_META,
    "bfla": VulnerabilityMetadata(
        cwe_number=285,
        cwe_name="Improper Authorization",
        owasp_top_10_2021="A01:2021 - Broken Access Control",
        owasp_api_top_10_2023="API5:2023 - Broken Function Level Authorization",
        cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
    ),
    "auth_bypass": VulnerabilityMetadata(
        cwe_number=287,
        cwe_name="Improper Authentication",
        owasp_top_10_2021="A07:2021 - Identification and Authentication Failures",
        owasp_api_top_10_2023="API2:2023 - Broken Authentication",
        cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    ),
    "command_injection": VulnerabilityMetadata(
        cwe_number=78,
        cwe_name=(
            "Improper Neutralization of Special Elements used in an OS Command "
            "('OS Command Injection')"
        ),
        owasp_top_10_2021="A03:2021 - Injection",
        cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    ),
    "rce": VulnerabilityMetadata(
        cwe_number=94,
        cwe_name="Improper Control of Generation of Code ('Code Injection')",
        owasp_top_10_2021="A03:2021 - Injection",
        cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    ),
    "path_traversal": VulnerabilityMetadata(
        cwe_number=22,
        cwe_name="Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
        owasp_top_10_2021="A01:2021 - Broken Access Control",
        cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    ),
    "lfi": VulnerabilityMetadata(
        cwe_number=98,
        cwe_name=(
            "Improper Control of Filename for Include/Require Statement in PHP Program "
            "('Local File Inclusion')"
        ),
        owasp_top_10_2021="A01:2021 - Broken Access Control",
        cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    ),
    "file_upload": VulnerabilityMetadata(
        cwe_number=434,
        cwe_name="Unrestricted Upload of File with Dangerous Type",
        owasp_top_10_2021="A04:2021 - Insecure Design",
        cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    ),
    "jwt": VulnerabilityMetadata(
        cwe_number=347,
        cwe_name="Improper Verification of Cryptographic Signature",
        owasp_top_10_2021="A07:2021 - Identification and Authentication Failures",
        owasp_api_top_10_2023="API2:2023 - Broken Authentication",
        cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
    ),
    "csrf": VulnerabilityMetadata(
        cwe_number=352,
        cwe_name="Cross-Site Request Forgery (CSRF)",
        owasp_top_10_2021="A01:2021 - Broken Access Control",
        cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
    ),
    "graphql": VulnerabilityMetadata(
        cwe_number=200,
        cwe_name="Exposure of Sensitive Information to an Unauthorized Actor",
        owasp_top_10_2021="A05:2021 - Security Misconfiguration",
        owasp_api_top_10_2023="API4:2023 - Unrestricted Resource Consumption",
        cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:L",
    ),
    "insecure_deserialization": VulnerabilityMetadata(
        cwe_number=502,
        cwe_name="Deserialization of Untrusted Data",
        owasp_top_10_2021="A08:2021 - Software and Data Integrity Failures",
        cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    ),
    "information_disclosure": VulnerabilityMetadata(
        cwe_number=200,
        cwe_name="Exposure of Sensitive Information to an Unauthorized Actor",
        owasp_top_10_2021="A01:2021 - Broken Access Control",
        owasp_api_top_10_2023="API3:2023 - Broken Object Property Level Authorization",
        cvss_v3_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
    ),
    "business_logic": VulnerabilityMetadata(
        cwe_number=840,
        cwe_name="Business Logic Errors",
        owasp_top_10_2021="A04:2021 - Insecure Design",
        owasp_api_top_10_2023="API6:2023 - Unrestricted Access to Sensitive Business Flows",
        cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
    ),
    "http_request_smuggling": VulnerabilityMetadata(
        cwe_number=444,
        cwe_name="Inconsistent Interpretation of HTTP Requests ('HTTP Request/Response Smuggling')",
        owasp_top_10_2021="A05:2021 - Security Misconfiguration",
        cvss_v3_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:H/A:N",
    ),
    "race_condition": VulnerabilityMetadata(
        cwe_number=362,
        cwe_name="Concurrent Execution using Shared Resource with Improper Synchronization ('Race Condition')",
        owasp_top_10_2021="A04:2021 - Insecure Design",
        owasp_api_top_10_2023="API6:2023 - Unrestricted Access to Sensitive Business Flows",
        cvss_v3_vector="CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N",
    ),
    "open_redirect": VulnerabilityMetadata(
        cwe_number=601,
        cwe_name="URL Redirection to Untrusted Site ('Open Redirect')",
        owasp_top_10_2021="A01:2021 - Broken Access Control",
        cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    ),
    "cors": VulnerabilityMetadata(
        cwe_number=942,
        cwe_name="Permissive Cross-domain Policy with Untrusted Domains",
        owasp_top_10_2021="A05:2021 - Security Misconfiguration",
        owasp_api_top_10_2023="API8:2023 - Security Misconfiguration",
        cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
    ),
    "nosql_injection": VulnerabilityMetadata(
        cwe_number=943,
        cwe_name="Improper Neutralization of Special Elements in Data Query Logic",
        owasp_top_10_2021="A03:2021 - Injection",
        cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
    ),
    "mass_assignment": VulnerabilityMetadata(
        cwe_number=915,
        cwe_name="Improperly Controlled Modification of Dynamically-Determined Object Attributes",
        owasp_top_10_2021="A01:2021 - Broken Access Control",
        owasp_api_top_10_2023="API3:2023 - Broken Object Property Level Authorization",
        cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N",
    ),
    "prototype_pollution": VulnerabilityMetadata(
        cwe_number=1321,
        cwe_name="Improperly Controlled Modification of Object Prototype Attributes ('Prototype Pollution')",
        owasp_top_10_2021="A03:2021 - Injection",
        cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:L",
    ),
}


def vulnerability_metadata_for(vuln_class: str) -> VulnerabilityMetadata | None:
    normalized = vuln_class.strip().casefold().replace("-", "_")
    return VULNERABILITY_METADATA.get(normalized)


_CLASS_CWE: dict[str, int] = {
    name: meta.cwe_number for name, meta in VULNERABILITY_METADATA.items()
}

_SEVERITY_LEVEL = {
    "Critical": "error",
    "High": "error",
    "Medium": "warning",
    "Low": "note",
    "Informational": "note",
}

_SEVERITY_LEVEL_LOWER = {key.casefold(): level for key, level in _SEVERITY_LEVEL.items()}
_KNOWN_CLASSES = set(get_args(VulnerabilityClass)) | VULNERABILITY_METADATA.keys()
_HTTP_METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE"}


def _artifact_uri(url: str) -> str:
    try:
        safe_url = sanitize_url(url)
        if safe_url == REDACTED_URL:
            return ""
        parts = urlsplit(safe_url)
        if not parts.hostname or parts.scheme not in {"http", "https"}:
            return ""
        host = parts.hostname.encode("idna").decode("ascii")
        if ":" in host:
            host = f"[{host}]"
        netloc = f"{host}:{parts.port}" if parts.port is not None else host
        path = parts.path.replace("[", "%5B").replace("]", "%5D")
        return parts._replace(netloc=netloc, path=path).geturl()
    except ValueError:
        return ""


def _safe_cwe_number(finding: dict[str, Any], meta: VulnerabilityMetadata | None) -> int | None:
    raw_cwe = finding.get("cwe")
    if isinstance(raw_cwe, dict):
        raw_id = str(raw_cwe.get("id") or "").strip()
        if match := _CWE_ID_RE.fullmatch(raw_id):
            return int(match.group(1))
    elif isinstance(raw_cwe, str):
        if match := _CWE_ID_RE.fullmatch(raw_cwe.strip()):
            return int(match.group(1))
    return meta.cwe_number if meta is not None else None


def _safe_cvss_score_and_vector(
    finding: dict[str, Any],
    meta: VulnerabilityMetadata | None,
) -> tuple[float | None, str]:
    raw_vector = finding.get("cvss_v3_vector")
    vector = ""
    derived_score: float | None = None
    if isinstance(raw_vector, str) and raw_vector.strip():
        try:
            derived_score = calculate_cvss_v3_base_score(raw_vector)
            vector = raw_vector.strip()
        except ValueError:
            vector = ""
    raw_score = finding.get("cvss_v3_score")
    if (
        isinstance(raw_score, (int, float))
        and not isinstance(raw_score, bool)
        and math.isfinite(raw_score)
        and 0.0 <= float(raw_score) <= 10.0
    ):
        return round(float(raw_score), 1), vector
    if derived_score is not None:
        return derived_score, vector
    if meta is not None:
        return meta.cvss_v3_score, meta.cvss_v3_vector
    return None, ""


def _safe_owasp_tags(finding: dict[str, Any], meta: VulnerabilityMetadata | None) -> list[str]:
    tags: list[str] = []
    raw_owasp = finding.get("owasp")
    if isinstance(raw_owasp, list):
        for item in raw_owasp:
            if isinstance(item, str) and (tag := _owasp_tag(item)):
                if tag not in tags:
                    tags.append(tag)
    if not tags and meta is not None:
        tags.extend(meta.owasp_sarif_tags)
    return tags


@dataclass(frozen=True, slots=True)
class SourceLocation:
    """Validated repository-relative source file and optional line range."""

    file_path: str
    start_line: int | None = None
    end_line: int | None = None

    def to_json(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"file_path": self.file_path}
        if self.start_line is not None:
            payload["start_line"] = self.start_line
        if self.end_line is not None:
            payload["end_line"] = self.end_line
        return payload


@dataclass(frozen=True, slots=True)
class _IndexedCandidate:
    candidate_id: str
    family: str
    method: str
    route: str
    input_name: str
    route_binding: str
    relative_file: str
    line: int


@dataclass(frozen=True, slots=True)
class _IndexedRoute:
    method: str
    route: str
    route_binding: str
    relative_file: str
    start_line: int
    end_line: int | None = None


def _resolve_safe_source_root(source_root: Path) -> Path | None:
    from ravage.agent_core.ai_agent import resolve_source_root  # noqa: PLC0415

    try:
        resolved = resolve_source_root(explicit=source_root)
        if resolved is None:
            return None
        return resolved.resolve(strict=True)
    except (OSError, RuntimeError, ValueError):
        return None


def _count_fd_lines(
    file_fd: int,
    *,
    max_bytes: int = _MAX_SOURCE_LINE_COUNT_BYTES,
) -> int | None:
    """Return line count for an open regular file fd, -1 if > max_bytes, or None on error."""
    try:
        metadata = os.fstat(file_fd)
        if not stat.S_ISREG(metadata.st_mode):
            return None
        if metadata.st_size > max_bytes:
            return -1
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(file_fd, min(65_536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    except OSError:
        return None
    data = b"".join(chunks)
    if len(data) > max_bytes:
        return -1
    if not data:
        return 0
    return len(data.splitlines())


def validate_source_location(
    raw: Mapping[str, Any] | SourceLocation | None,
    *,
    source_root: Path | None = None,
) -> SourceLocation | None:
    """Validate and optionally ground a repository-relative SourceLocation."""
    if raw is None:
        return None
    if isinstance(raw, SourceLocation):
        raw_file_path: object = raw.file_path
        raw_start_line: object = raw.start_line
        raw_end_line: object = raw.end_line
    elif isinstance(raw, Mapping):
        raw_file_path = raw.get("file_path")
        raw_start_line = raw.get("start_line")
        raw_end_line = raw.get("end_line")
    else:
        return None

    if not isinstance(raw_file_path, str):
        return None
    if (
        not raw_file_path
        or not raw_file_path.strip()
        or len(raw_file_path) > _MAX_SOURCE_LOCATION_PATH_CHARS
        or "\x00" in raw_file_path
        or "\\" in raw_file_path
        or raw_file_path.startswith("/")
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_file_path)
        or any(marker in raw_file_path for marker in _REDACTION_PLACEHOLDERS)
    ):
        return None
    segments = raw_file_path.split("/")
    if not segments or ":" in segments[0]:
        return None
    if any(seg in {"", ".", ".."} for seg in segments):
        return None
    if PurePosixPath(raw_file_path).is_absolute():
        return None

    start_line: int | None = (
        raw_start_line if type(raw_start_line) is int and raw_start_line >= 1 else None
    )
    end_line: int | None = (
        raw_end_line
        if start_line is not None and type(raw_end_line) is int and raw_end_line >= start_line
        else None
    )

    if source_root is None:
        return SourceLocation(file_path=raw_file_path, start_line=start_line, end_line=end_line)

    root = _resolve_safe_source_root(source_root)
    if root is None:
        return None
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    dir_fd: int | None = None
    file_fd: int | None = None
    try:
        dir_fd = os.open(root, dir_flags)
        if not stat.S_ISDIR(os.fstat(dir_fd).st_mode):
            return None
        for segment in segments[:-1]:
            next_fd = os.open(segment, dir_flags, dir_fd=dir_fd)
            old_fd = dir_fd
            dir_fd = next_fd
            os.close(old_fd)
            if not stat.S_ISDIR(os.fstat(dir_fd).st_mode):
                return None
        file_fd = os.open(segments[-1], file_flags, dir_fd=dir_fd)
        if not stat.S_ISREG(os.fstat(file_fd).st_mode):
            return None
        line_count = _count_fd_lines(file_fd, max_bytes=_MAX_SOURCE_LINE_COUNT_BYTES)
    except OSError:
        return None
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if dir_fd is not None:
            os.close(dir_fd)

    if line_count is None:
        return None
    if line_count < 0:
        start_line = None
        end_line = None
    elif start_line is not None:
        if start_line > line_count:
            start_line = None
            end_line = None
        elif end_line is not None and end_line > line_count:
            end_line = line_count

    canonical_rel = "/".join(segments)
    return SourceLocation(file_path=canonical_rel, start_line=start_line, end_line=end_line)


def _normalize_route_path(raw_path: str) -> str:
    text = raw_path.strip()
    if not text:
        return ""
    if not text.startswith("/"):
        text = "/" + text
    if len(text) > 1:
        text = text.rstrip("/")
    return text or "/"


def _is_single_segment_param(segment: str) -> bool:
    return bool(
        _PARAM_CURLY_RE.fullmatch(segment)
        or _PARAM_ANGLE_RE.fullmatch(segment)
        or _PARAM_COLON_RE.fullmatch(segment)
    )


def _route_match_kind(route_pattern: str, url_path: str) -> str | None:
    norm_route = _normalize_route_path(route_pattern)
    norm_path = _normalize_route_path(url_path)
    if not norm_route or not norm_path:
        return None
    route_segs = [] if norm_route == "/" else norm_route.strip("/").split("/")
    path_segs = [] if norm_path == "/" else norm_path.strip("/").split("/")
    has_param = any(_is_single_segment_param(seg) for seg in route_segs)
    if not has_param:
        return "exact" if norm_route == norm_path else None
    if len(route_segs) != len(path_segs):
        return None
    for route_seg, path_seg in zip(route_segs, path_segs, strict=True):
        if _is_single_segment_param(route_seg):
            if not path_seg:
                return None
            continue
        if route_seg != path_seg:
            return None
    return "template"


def _extract_finding_candidate_ids(finding: Mapping[str, Any]) -> tuple[str, ...]:
    raw_items: list[object] = []
    top_ids = finding.get("source_candidate_ids")
    if isinstance(top_ids, list):
        raw_items.extend(top_ids)
    provenance = finding.get("provenance")
    if isinstance(provenance, Mapping):
        prov_ids = provenance.get("source_candidate_ids")
        if isinstance(prov_ids, list):
            raw_items.extend(prov_ids)
    seen: set[str] = set()
    ordered: list[str] = []
    for item in raw_items:
        if isinstance(item, str) and _SOURCE_CANDIDATE_ID_RE.fullmatch(item) and item not in seen:
            seen.add(item)
            ordered.append(item)
    return tuple(ordered)


def _extract_param_names(raw: object) -> list[str]:
    if not isinstance(raw, list):
        return []
    names: list[str] = []
    for item in raw:
        if isinstance(item, str) and item.strip():
            names.append(item.strip())
        elif isinstance(item, Mapping):
            name = item.get("name")
            if isinstance(name, str) and name.strip():
                names.append(name.strip())
    return names


def _extract_finding_context(
    finding: Mapping[str, Any],
) -> tuple[str, str, str, frozenset[str], frozenset[str]]:
    raw_endpoint = finding.get("endpoint")
    endpoint = raw_endpoint if isinstance(raw_endpoint, Mapping) else {}
    raw_input = finding.get("input")
    finding_input = raw_input if isinstance(raw_input, Mapping) else {}

    raw_method = endpoint.get("method") or finding_input.get("method")
    method = raw_method.strip().upper() if isinstance(raw_method, str) else ""
    if method not in _HTTP_METHODS:
        method = ""

    raw_url = endpoint.get("url")
    url_path = ""
    query_params: list[str] = []
    if isinstance(raw_url, str) and raw_url.strip():
        try:
            parts = urlsplit(raw_url.strip())
            if parts.scheme in {"http", "https"} and parts.hostname:
                url_path = _normalize_route_path(unquote(parts.path or "/"))
                query_params = [key for key, _ in parse_qsl(parts.query, keep_blank_values=True) if key]
            elif raw_url.strip().startswith("/"):
                url_path = _normalize_route_path(unquote(parts.path))
                query_params = [key for key, _ in parse_qsl(parts.query, keep_blank_values=True) if key]
        except ValueError:
            url_path = ""

    raw_vuln_class = finding.get("vuln_class") or finding.get("type")
    normalized_class = (
        raw_vuln_class.strip().casefold().replace("-", "_")
        if isinstance(raw_vuln_class, str)
        else ""
    )
    family = _FINDING_FAMILY_MAP.get(normalized_class, normalized_class)

    affected_params = frozenset(_extract_param_names(finding_input.get("affected_parameters")))
    all_params = frozenset(
        [
            *affected_params,
            *_extract_param_names(finding_input.get("parameters")),
            *_extract_param_names(endpoint.get("params")),
            *query_params,
        ]
    )
    return method, url_path, family, affected_params, all_params


class SourceLocationIndex:
    """Deterministic, fail-closed source-location resolver for confirmed findings."""

    def __init__(
        self,
        *,
        source_root: Path | None,
        candidates: tuple[_IndexedCandidate, ...],
        routes: tuple[_IndexedRoute, ...],
    ) -> None:
        self._source_root = source_root
        self._candidates = candidates
        self._routes = routes
        by_id: dict[str, list[_IndexedCandidate]] = {}
        for candidate in candidates:
            by_id.setdefault(candidate.candidate_id, []).append(candidate)
        self._candidates_by_id: dict[str, tuple[_IndexedCandidate, ...]] = {
            cid: tuple(items) for cid, items in by_id.items()
        }

    def resolve(self, finding: Mapping[str, Any]) -> SourceLocation | None:
        """Resolve a finding to a validated repository-relative SourceLocation or None."""
        # Tier 1: pre-attached source_location (validated fail-closed).
        raw_preattached = finding.get("source_location")
        if raw_preattached is not None:
            return validate_source_location(raw_preattached, source_root=self._source_root)

        method, url_path, family, affected_params, all_params = _extract_finding_context(finding)

        # Tier 2: exact source_candidate_ids lookup.
        candidate_ids = _extract_finding_candidate_ids(finding)
        if candidate_ids:
            tier2 = self._resolve_tier2(
                candidate_ids=candidate_ids,
                method=method,
                url_path=url_path,
                family=family,
                affected_params=affected_params,
                all_params=all_params,
            )
            if tier2 is not None:
                return tier2

        if self._source_root is None:
            return None

        # Tier 3: sink candidate match by (method, normalized URL path, vuln_family[, param]).
        if url_path and family:
            tier3 = self._resolve_tier3(
                method=method,
                url_path=url_path,
                family=family,
                affected_params=affected_params,
                all_params=all_params,
            )
            if tier3 is not None:
                return tier3

        # Tier 4: route handler match across SourceNavigationPolicy + SourceMap.routes.
        if url_path:
            return self._resolve_tier4(method=method, url_path=url_path)
        return None

    def _resolve_tier2(
        self,
        *,
        candidate_ids: tuple[str, ...],
        method: str,
        url_path: str,
        family: str,
        affected_params: frozenset[str],
        all_params: frozenset[str],
    ) -> SourceLocation | None:
        pool = list(
            dict.fromkeys(
                candidate
                for cid in candidate_ids
                for candidate in self._candidates_by_id.get(cid, ())
            )
        )
        if not pool:
            return None
        if len({(item.relative_file, item.line) for item in pool}) > 1:
            if method:
                narrowed = [item for item in pool if item.method == method]
                if narrowed:
                    pool = narrowed
            if url_path:
                narrowed = [item for item in pool if _route_match_kind(item.route, url_path) is not None]
                if narrowed:
                    pool = narrowed
            if family:
                narrowed = [item for item in pool if item.family == family]
                if narrowed:
                    pool = narrowed
            if affected_params:
                narrowed = [item for item in pool if item.input_name in affected_params]
                if narrowed:
                    pool = narrowed
            elif all_params:
                narrowed = [item for item in pool if item.input_name in all_params]
                if narrowed:
                    pool = narrowed
        unique_locs = {(item.relative_file, item.line) for item in pool}
        if len(unique_locs) != 1:
            return None
        rel_file, line = next(iter(unique_locs))
        return validate_source_location(
            SourceLocation(file_path=rel_file, start_line=line),
            source_root=self._source_root,
        )

    def _resolve_tier3(
        self,
        *,
        method: str,
        url_path: str,
        family: str,
        affected_params: frozenset[str],
        all_params: frozenset[str],
    ) -> SourceLocation | None:
        ranked: list[tuple[int, int, _IndexedCandidate]] = []
        for candidate in self._candidates:
            if candidate.family != family:
                continue
            if method and candidate.method != method:
                continue
            match_kind = _route_match_kind(candidate.route, url_path)
            if match_kind is None:
                continue
            binding_rank = 0 if candidate.route_binding in {"direct", "mounted"} else 1
            match_rank = 0 if match_kind == "exact" else 1
            ranked.append((binding_rank, match_rank, candidate))
        if not ranked:
            return None
        min_binding = min(item[0] for item in ranked)
        ranked = [item for item in ranked if item[0] == min_binding]
        min_match = min(item[1] for item in ranked)
        candidates = [item[2] for item in ranked if item[1] == min_match]

        if affected_params:
            candidates = [item for item in candidates if item.input_name in affected_params]
        elif all_params:
            candidates = [item for item in candidates if item.input_name in all_params]

        unique_locs = {(item.relative_file, item.line) for item in candidates}
        if len(unique_locs) != 1:
            return None
        rel_file, line = next(iter(unique_locs))
        return validate_source_location(
            SourceLocation(file_path=rel_file, start_line=line),
            source_root=self._source_root,
        )

    def _resolve_tier4(
        self,
        *,
        method: str,
        url_path: str,
    ) -> SourceLocation | None:
        ranked: list[tuple[int, int, _IndexedRoute]] = []
        for route in self._routes:
            if method and route.method != method:
                continue
            match_kind = _route_match_kind(route.route, url_path)
            if match_kind is None:
                continue
            binding_rank = 0 if route.route_binding in {"direct", "mounted"} else 1
            match_rank = 0 if match_kind == "exact" else 1
            ranked.append((binding_rank, match_rank, route))
        if not ranked:
            return None
        min_binding = min(item[0] for item in ranked)
        ranked = [item for item in ranked if item[0] == min_binding]
        min_match = min(item[1] for item in ranked)
        matched_routes = [item[2] for item in ranked if item[1] == min_match]

        unique_locs = {(item.relative_file, item.start_line) for item in matched_routes}
        if len(unique_locs) != 1:
            return None
        rel_file, start_line = next(iter(unique_locs))
        end_lines = {item.end_line for item in matched_routes if item.end_line is not None}
        end_line = next(iter(end_lines)) if len(end_lines) == 1 else None
        return validate_source_location(
            SourceLocation(file_path=rel_file, start_line=start_line, end_line=end_line),
            source_root=self._source_root,
        )


def _read_workspace_source_map_candidates(workspace_dir: Path) -> list[_IndexedCandidate]:
    artifacts_dir = workspace_dir / "artifacts"
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    artifacts_fd: int | None = None
    descriptor: int | None = None
    try:
        artifacts_fd = os.open(artifacts_dir, dir_flags)
        if not stat.S_ISDIR(os.fstat(artifacts_fd).st_mode):
            return []
        descriptor = os.open("source-map.json", file_flags, dir_fd=artifacts_fd)
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > _MAX_SOURCE_MAP_BYTES:
            return []
        chunks: list[bytes] = []
        remaining = _MAX_SOURCE_MAP_BYTES + 1
        while remaining > 0:
            chunk = os.read(descriptor, min(65_536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        if len(raw) > _MAX_SOURCE_MAP_BYTES:
            return []
    except OSError:
        return []
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if artifacts_fd is not None:
            os.close(artifacts_fd)
    try:
        payload = json.loads(raw.decode("utf-8"))
        validated_candidates, _counts, _digest, _contract, _cand_digest = _validated_source_map(
            payload
        )
    except (RecursionError, TypeError, UnicodeDecodeError, ValueError):
        return []
    indexed: list[_IndexedCandidate] = []
    for item in validated_candidates:
        rel_file = str(item.get("relative_file") or "")
        line = item.get("line")
        if not rel_file or type(line) is not int or line < 1:
            continue
        indexed.append(
            _IndexedCandidate(
                candidate_id=str(item["candidate_id"]),
                family=str(item["family"]),
                method=str(item["method"]),
                route=str(item["route"]),
                input_name=str(item["input_name"]),
                route_binding=str(item["route_binding"]),
                relative_file=rel_file,
                line=line,
            )
        )
    return indexed


def build_source_location_index(
    source_root: Path | None = None,
    *,
    workspace_dir: Path | None = None,
) -> SourceLocationIndex:
    """Build a deterministic SourceLocationIndex from workspace artifacts and/or source_root."""
    candidates: list[_IndexedCandidate] = []
    routes: list[_IndexedRoute] = []

    if source_root is None and workspace_dir is not None:
        candidates.extend(_read_workspace_source_map_candidates(workspace_dir))

    resolved_root: Path | None = None
    if source_root is not None:
        resolved_root = _resolve_safe_source_root(source_root)
        if resolved_root is not None:
            source_map_route_keys: set[tuple[str, str, str]] = set()
            try:
                source_map = analyze_source_root(resolved_root)
            except SourceAnalysisError:
                source_map = None
            if source_map is not None:
                for cand in source_map.candidates:
                    candidates.append(
                        _IndexedCandidate(
                            candidate_id=cand.candidate_id,
                            family=cand.family,
                            method=cand.method,
                            route=cand.route,
                            input_name=cand.input_name,
                            route_binding=cand.route_binding,
                            relative_file=cand.relative_file,
                            line=cand.line,
                        )
                    )
                for src_route in source_map.routes:
                    norm_route = _normalize_route_path(src_route.route)
                    source_map_route_keys.add(
                        (src_route.method, norm_route, src_route.relative_file)
                    )
                    routes.append(
                        _IndexedRoute(
                            method=src_route.method,
                            route=src_route.route,
                            route_binding=src_route.route_binding,
                            relative_file=src_route.relative_file,
                            start_line=src_route.start_line,
                            end_line=src_route.end_line,
                        )
                    )
            try:
                nav_policy = build_source_navigation_policy(capture_repository(resolved_root))
            except (ContextLimitError, ContextReadError):
                nav_policy = None
            if nav_policy is not None:
                for nav_route in nav_policy.route_locations():
                    norm_route = _normalize_route_path(nav_route.route)
                    if (nav_route.method, norm_route, nav_route.relative_file) in source_map_route_keys:
                        continue
                    routes.append(
                        _IndexedRoute(
                            method=nav_route.method,
                            route=nav_route.route,
                            route_binding="direct",
                            relative_file=nav_route.relative_file,
                            start_line=nav_route.start_line,
                            end_line=nav_route.end_line,
                        )
                    )

    deduped_candidates = tuple(dict.fromkeys(candidates))
    deduped_routes = tuple(dict.fromkeys(routes))
    return SourceLocationIndex(
        source_root=resolved_root if resolved_root is not None else source_root,
        candidates=deduped_candidates,
        routes=deduped_routes,
    )


def sarif_from_report(
    report: dict[str, Any],
    *,
    source_root: Path | None = None,
) -> dict[str, Any]:
    """Use only normalized, redacted findings from build_pentest_report."""
    location_index = (
        build_source_location_index(source_root=source_root) if source_root is not None else None
    )
    rules: dict[str, dict[str, Any]] = {}
    results = []
    used_srcroot = False
    for finding in report["findings"]:
        raw_vuln_class = finding.get("vuln_class")
        value = (
            raw_vuln_class.casefold().replace("-", "_")
            if isinstance(raw_vuln_class, str)
            else ""
        )
        vuln_class = value if value in _KNOWN_CLASSES else "unspecified"
        meta = vulnerability_metadata_for(vuln_class) if vuln_class != "unspecified" else None
        rule_id = f"ravage/{vuln_class}"
        label = vuln_class.replace("_", " ")
        cwe_number = _safe_cwe_number(finding, meta) if vuln_class != "unspecified" else None
        cvss_score, cvss_vector = (
            _safe_cvss_score_and_vector(finding, meta) if vuln_class != "unspecified" else (None, "")
        )
        owasp_tags = _safe_owasp_tags(finding, meta) if vuln_class != "unspecified" else []
        if rule_id not in rules:
            raw_remediation = finding.get("remediation")
            raw_recommendation = finding.get("recommendation")
            help_text = (
                raw_remediation.strip()
                if isinstance(raw_remediation, str) and raw_remediation.strip()
                else (
                    raw_recommendation.strip()
                    if isinstance(raw_recommendation, str) and raw_recommendation.strip()
                    else f"Investigate and remediate {label}."
                )
            )
            rule: dict[str, Any] = {
                "id": rule_id,
                "shortDescription": {"text": label},
                "help": {"text": help_text},
            }
            rule_props: dict[str, Any] = {}
            tags: list[str] = []
            if cwe_number is not None:
                rule["helpUri"] = f"https://cwe.mitre.org/data/definitions/{cwe_number}.html"
                tags.append(f"external/cwe/cwe-{cwe_number}")
            tags.extend(owasp_tags)
            if tags:
                rule_props["tags"] = tags
            if cvss_score is not None:
                rule_props["security-severity"] = f"{cvss_score:.1f}"
            if rule_props:
                rule["properties"] = rule_props
            rules[rule_id] = rule
        severity = str(finding.get("severity") or "")
        result_props: dict[str, Any] = {
            "findingId": hashlib.sha256(
                str(finding.get("finding_id") or "").encode("utf-8", "surrogatepass")
            ).hexdigest(),
            "status": finding.get("status", "confirmed"),
            "severity": severity,
        }
        if cwe_number is not None:
            result_props["cwe"] = f"CWE-{cwe_number}"
        if cvss_score is not None:
            result_props["cvss_v3_score"] = cvss_score
        if cvss_vector:
            result_props["cvss_v3_vector"] = cvss_vector
        if owasp_tags:
            result_props["owasp"] = owasp_tags
        raw_endpoint = finding.get("endpoint")
        endpoint = raw_endpoint if isinstance(raw_endpoint, dict) else {}
        raw_method = endpoint.get("method")
        method = raw_method.upper() if isinstance(raw_method, str) else ""
        if method in _HTTP_METHODS:
            result_props["method"] = method
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": _SEVERITY_LEVEL_LOWER.get(severity.casefold(), "warning"),
            "message": {"text": f"Confirmed {label}."},
            "properties": result_props,
        }
        raw_url = endpoint.get("url")
        uri = _artifact_uri(raw_url) if isinstance(raw_url, str) else ""
        if location_index is not None:
            resolved_loc = location_index.resolve(finding)
        else:
            resolved_loc = validate_source_location(
                finding.get("source_location"),
                source_root=None,
            )
        if resolved_loc is not None:
            artifact_location: dict[str, Any] = {
                "uri": quote(resolved_loc.file_path, safe="/-._~"),
                "uriBaseId": SRCROOT_URI_BASE_ID,
            }
            physical_location: dict[str, Any] = {"artifactLocation": artifact_location}
            if resolved_loc.start_line is not None and resolved_loc.start_line >= 1:
                region: dict[str, Any] = {"startLine": resolved_loc.start_line}
                if (
                    resolved_loc.end_line is not None
                    and resolved_loc.end_line >= resolved_loc.start_line
                ):
                    region["endLine"] = resolved_loc.end_line
                physical_location["region"] = region
            result["locations"] = [{"physicalLocation": physical_location}]
            if uri:
                result_props["endpointUrl"] = uri
            used_srcroot = True
        elif uri:
            result["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": uri}}}]
        results.append(result)

    invocation, properties = _run_metadata(report)
    run_obj: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "Ravage",
                "version": package_version(),
                "rules": list(rules.values()),
            }
        },
        "invocations": [invocation],
        "results": results,
        "properties": properties,
    }
    if used_srcroot:
        run_obj["originalUriBaseIds"] = {
            SRCROOT_URI_BASE_ID: {
                "description": {
                    "text": "Root directory of the analyzed source tree.",
                }
            }
        }
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run_obj],
    }


def _run_metadata(report: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    complete = report["source_quality"]["status"] == "complete"
    coverage = report["scan_coverage"]
    limited = coverage["status"] in {"partial", "unavailable"}
    properties = {
        "status": report["status"],
        "completed": report["completed"],
        "evidenceStatus": report["source_quality"]["status"],
    }
    invocation: dict[str, Any] = {
        "executionSuccessful": report["completed"]
        and complete
        and not limited
        and not report["error"],
    }
    messages = []
    if not complete:
        messages.append("Some expected finding evidence was missing or invalid.")
    if coverage["status"] != "not_available":
        properties["coverageStatus"] = coverage["status"]
        summary_block = coverage.get("summary")
        count = (
            summary_block.get("completed_probe_count")
            if isinstance(summary_block, dict)
            else None
        )
        if type(count) is int:
            properties["completedProbeCount"] = count
    if limited:
        messages.append("Deterministic scan coverage is partial or unavailable.")
    if messages:
        invocation["toolExecutionNotifications"] = [
            {"level": "warning", "message": {"text": message}} for message in messages
        ]
    return invocation, properties
