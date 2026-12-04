from __future__ import annotations

import json
import sqlite3
from typing import TYPE_CHECKING
from uuid import uuid4

import pytest
from ravage import __main__ as cli
from ravage.ownership_verify import (
    OWNERSHIP_TOKEN_PREFIX,
    OWNERSHIP_VERIFICATION_SCHEMA,
    OwnershipVerificationError,
    build_ownership_challenge,
    derive_ownership_token,
    is_loopback_host,
    record_ownership_verification,
    verify_target_ownership,
)
from ravage.run_data.audit import AuditStore
from ravage.run_data.workspace import AgentWorkspace
from pentest_schemas import Scope

if TYPE_CHECKING:
    from pathlib import Path


def _write_brief(path: Path, target_url: str, engagement_id: str | None = None) -> str:
    eid = engagement_id or str(uuid4())
    path.write_text(
        f"""
engagement_id: {eid}
name: ownership-test
scope:
  in_scope:
    - {target_url}
  out_of_scope: []
roe:
  no_destructive_actions: true
  max_rps: 5
budget:
  max_cost_usd: 1.0
  max_runtime_min: 10
objectives:
  - web_application_assessment
""".lstrip(),
        encoding="utf-8",
    )
    return eid


def test_derive_ownership_token_is_deterministic_and_origin_scoped() -> None:
    eid = str(uuid4())
    t1 = derive_ownership_token(target_url="https://App.Example.com:443/login", engagement_id=eid)
    t2 = derive_ownership_token(target_url="https://app.example.com/admin", engagement_id=eid)
    t3 = derive_ownership_token(target_url="https://app.example.com:8443/", engagement_id=eid)
    t4 = derive_ownership_token(target_url="https://app.example.com/", engagement_id=str(uuid4()))
    t_hmac = derive_ownership_token(
        target_url="https://app.example.com/",
        engagement_id=eid,
        secret_key="tenant-signing-key",
    )

    assert t1.startswith(OWNERSHIP_TOKEN_PREFIX)
    assert t1 == t2
    assert t1 != t3
    assert t1 != t4
    assert t1 != t_hmac


def test_invalid_target_urls_raise_ownership_verification_error() -> None:
    eid = str(uuid4())
    for bad in ("ftp://example.com", "example.com", "https://", "http://example.com:99999"):
        with pytest.raises(OwnershipVerificationError):
            build_ownership_challenge(target_url=bad, engagement_id=eid)


def test_is_loopback_host_detection() -> None:
    assert is_loopback_host("localhost") is True
    assert is_loopback_host("app.localhost") is True
    assert is_loopback_host("127.0.0.1") is True
    assert is_loopback_host("127.0.42.9") is True
    assert is_loopback_host("::1") is True
    assert is_loopback_host("example.com") is False
    assert is_loopback_host("10.0.0.5") is False


def test_verify_loopback_bypass_and_opt_out() -> None:
    eid = str(uuid4())
    bypassed = verify_target_ownership(target_url="http://127.0.0.1:8088", engagement_id=eid)
    assert bypassed.verified is True
    assert bypassed.method == "loopback_bypass"
    assert bypassed.schema_version == OWNERSHIP_VERIFICATION_SCHEMA
    assert len(bypassed.proof_digest) == 64

    enforced = verify_target_ownership(
        target_url="http://127.0.0.1:8088",
        engagement_id=eid,
        allow_loopback=False,
        http_fetcher=lambda _url, _timeout: (404, "text/plain", "not found"),
    )
    assert enforced.verified is False
    assert "http_well_known_status_404" in enforced.reason


def test_http_well_known_matches_exact_line_and_rejects_html_or_substring() -> None:
    eid = str(uuid4())
    challenge = build_ownership_challenge(target_url="https://app.example.com", engagement_id=eid)

    ok = verify_target_ownership(
        target_url="https://app.example.com",
        engagement_id=eid,
        method="http_well_known",
        http_fetcher=lambda url, _t: (
            (200, "text/plain; charset=utf-8", f"# proof\n{challenge.expected_token}\n")
            if url == challenge.well_known_url
            else (404, "text/plain", "")
        ),
    )
    assert ok.verified is True
    assert ok.method == "http_well_known"

    html_spoof = verify_target_ownership(
        target_url="https://app.example.com",
        engagement_id=eid,
        method="http_well_known",
        http_fetcher=lambda _u, _t: (200, "text/html", challenge.expected_token),
    )
    assert html_spoof.verified is False
    assert "disallowed_content_type" in html_spoof.reason

    substring_spoof = verify_target_ownership(
        target_url="https://app.example.com",
        engagement_id=eid,
        method="http_well_known",
        http_fetcher=lambda _u, _t: (
            200,
            "text/plain",
            f"reflected: {challenge.expected_token} in error",
        ),
    )
    assert substring_spoof.verified is False
    assert "token_mismatch" in substring_spoof.reason

    redirect_refused = verify_target_ownership(
        target_url="https://app.example.com",
        engagement_id=eid,
        method="http_well_known",
        http_fetcher=lambda _u, _t: (302, "text/plain", challenge.expected_token),
    )
    assert redirect_refused.verified is False
    assert "status_302" in redirect_refused.reason


def test_auto_mode_falls_back_from_http_to_dns_txt() -> None:
    eid = str(uuid4())
    challenge = build_ownership_challenge(target_url="https://api.example.com", engagement_id=eid)

    result = verify_target_ownership(
        target_url="https://api.example.com",
        engagement_id=eid,
        method="auto",
        http_fetcher=lambda _u, _t: (404, "text/plain", ""),
        dns_resolver=lambda name, _t: (
            [f'"{challenge.expected_token}"'] if name == challenge.dns_record_name else []
        ),
    )
    assert result.verified is True
    assert result.method == "dns_txt"
    assert challenge.dns_record_name == "_ravage-verify.api.example.com"


def test_record_ownership_verification_persists_to_workspace_and_audit(tmp_path: Path) -> None:
    eid = uuid4()
    workspace = AgentWorkspace.open(tmp_path / "workspace")
    audit = AuditStore(tmp_path / "audit.db", scope=Scope(in_scope=["http://127.0.0.1:8088"]))
    try:
        result = verify_target_ownership(
            target_url="http://127.0.0.1:8088",
            engagement_id=eid,
        )
        receipt = record_ownership_verification(
            result,
            workspace=workspace,
            audit=audit,
            engagement_id=eid,
        )
        assert receipt is not None
        assert receipt.is_file()
        saved = json.loads(receipt.read_text(encoding="utf-8"))
        assert saved["proof_digest"] == result.proof_digest
        assert saved["verified"] is True

        events = [
            json.loads(line)
            for line in workspace.events_path.read_text(encoding="utf-8").splitlines()
        ]
        assert any(ev["kind"] == "ownership_verification" for ev in events)
        with sqlite3.connect(tmp_path / "audit.db") as conn:
            actions = [row[0] for row in conn.execute("SELECT action FROM audit_log")]
        assert "ownership_verification" in actions
    finally:
        audit.close()


def test_cli_verify_target_print_token_and_verification(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    brief_path = tmp_path / "brief.yaml"
    eid = _write_brief(brief_path, "https://app.example.com")
    receipt_path = tmp_path / "receipt.json"

    cli.main(
        [
            "verify-target",
            "--brief",
            str(brief_path),
            "--print-token",
            "--json",
            "--output",
            str(receipt_path),
        ]
    )
    printed = json.loads(capsys.readouterr().out)
    assert printed["engagement_id"] == eid
    assert printed["well_known_url"] == "https://app.example.com/.well-known/ravage-verify.txt"
    assert printed["dns_record_name"] == "_ravage-verify.app.example.com"
    assert json.loads(receipt_path.read_text(encoding="utf-8")) == printed

    # Unverified remote target exits 1
    monkeypatch.setattr(
        cli,
        "verify_target_ownership",
        lambda **kwargs: verify_target_ownership(
            **kwargs,
            http_fetcher=lambda _u, _t: (404, "text/plain", ""),
            dns_resolver=lambda _n, _t: [],
        ),
    )
    with pytest.raises(SystemExit) as exc:
        cli.main(["verify-target", "--brief", str(brief_path), "--json"])
    assert exc.value.code == 1
    failed_payload = json.loads(capsys.readouterr().out)
    assert failed_payload["verified"] is False


def test_scan_require_ownership_verification_fails_closed_before_probes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    brief_path = tmp_path / "brief.yaml"
    _write_brief(brief_path, "https://target.example.com")
    probe_called = False

    def fail_if_probed(*_args: object, **_kwargs: object) -> object:
        nonlocal probe_called
        probe_called = True
        raise AssertionError("probes must not run when ownership verification fails")

    monkeypatch.setattr(cli, "run_builtin_probe", fail_if_probed)
    monkeypatch.setattr(
        cli,
        "verify_target_ownership",
        lambda **kwargs: verify_target_ownership(
            **kwargs,
            http_fetcher=lambda _u, _t: (404, "text/plain", ""),
            dns_resolver=lambda _n, _t: [],
        ),
    )
    with pytest.raises(SystemExit) as exc:
        cli.main(
            [
                "scan",
                str(brief_path),
                "--target-url",
                "https://target.example.com",
                "--allow-remote-target",
                "--require-ownership-verification",
                "--run-dir",
                str(tmp_path / "run"),
            ]
        )
    assert exc.value.code == 1
    assert probe_called is False
    assert "ownership verification failed" in capsys.readouterr().err
