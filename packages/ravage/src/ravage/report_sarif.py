"""Export the evidence-gated findings in a Ravage report as SARIF 2.1.0."""

from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass
from typing import Any, get_args
from urllib.parse import urlsplit

from pentest_schemas import VulnerabilityClass

from ravage._version import package_version
from ravage.traffic.redaction import REDACTED_URL, sanitize_url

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


def sarif_from_report(report: dict[str, Any]) -> dict[str, Any]:
    """Use only normalized, redacted findings from build_pentest_report."""
    rules: dict[str, dict[str, Any]] = {}
    results = []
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
        if uri:
            result["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": uri}}}]
        results.append(result)

    invocation, properties = _run_metadata(report)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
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
            },
        ],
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
