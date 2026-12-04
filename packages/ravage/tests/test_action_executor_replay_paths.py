from __future__ import annotations

from ravage.agent_core import action_executor
from ravage.web_core.poc_validator import ValidationResult


def test_path_based_paired_replay_preserves_location_and_changed_query_input() -> None:
    target_url = "https://target.example/"
    control = {
        "method": "GET",
        "path": "/search?q=control",
        "evidence_role": "control",
    }
    exploit = {
        "method": "GET",
        "path": "/search?q=%27%20OR%201%3D1--",
        "evidence_role": "exploit",
    }

    assert action_executor._replay_material(control) != action_executor._replay_material(  # noqa: SLF001
        exploit
    )
    assert "' OR 1=1--" in action_executor._decoded_replay_request_text(exploit)  # noqa: SLF001
    assert action_executor._replay_input_shape(  # noqa: SLF001
        control,
        target_url=target_url,
    ) == ("query:q",)
    assert action_executor._changed_replay_parameters(  # noqa: SLF001
        {"steps": [control, exploit]},
        target_url=target_url,
    ) == [{"name": "q", "location": "query"}]


def test_url_and_path_aliases_have_the_same_replay_material() -> None:
    path_step = {"method": "GET", "path": "/search?q=control"}
    url_step = {"method": "GET", "url": "/search?q=control"}

    assert action_executor._replay_material(path_step) == action_executor._replay_material(  # noqa: SLF001
        url_step
    )


def test_replay_shape_preserves_repeated_query_parameter_multiplicity() -> None:
    target_url = "https://target.example/"
    repeated = {"method": "GET", "path": "/search?q=one&q=two"}
    single = {"method": "GET", "path": "/search?q=one"}

    assert action_executor._replay_input_shape(  # noqa: SLF001
        repeated,
        target_url=target_url,
    ) == ("query:q", "query:q")
    assert action_executor._replay_input_shape(  # noqa: SLF001
        repeated,
        target_url=target_url,
    ) != action_executor._replay_input_shape(  # noqa: SLF001
        single,
        target_url=target_url,
    )


def test_typed_raw_bodies_use_their_physical_named_parameter_shape() -> None:
    target_url = "https://target.example/"
    raw_form = {
        "method": "POST",
        "path": "/search",
        "headers": {"Content-Type": "application/x-www-form-urlencoded"},
        "body": "q=one&q=two&submit=Search",
    }
    raw_json = {
        "method": "POST",
        "path": "/api/search",
        "headers": {"Content-Type": "application/problem+json"},
        "body": '{"q":"one","submit":"Search"}',
    }

    assert action_executor._replay_input_shape(  # noqa: SLF001
        raw_form,
        target_url=target_url,
    ) == (
        "body:q",
        "body:q",
        "body:submit",
        "header:content-type",
    )
    assert action_executor._replay_parameter_values(  # noqa: SLF001
        raw_form,
        target_url=target_url,
    )[("body", "q")] == ("one", "two")
    assert action_executor._replay_input_shape(  # noqa: SLF001
        raw_json,
        target_url=target_url,
    ) == ("body:q", "body:submit", "header:content-type")
    assert action_executor._endpoint_params(  # noqa: SLF001
        "https://target.example/search",
        raw_step=raw_form,
    ) == [
        {"name": "q", "location": "body"},
        {"name": "q", "location": "body"},
        {"name": "submit", "location": "body"},
    ]


def test_paired_replay_rejects_one_sided_empty_input_shape() -> None:
    action = {
        "action": "validate_poc",
        "steps": [
            {
                "method": "POST",
                "path": "/submit",
                "evidence_role": "control",
            },
            {
                "method": "POST",
                "path": "/submit",
                "headers": {"Content-Type": "application/json"},
                "body": "not-json",
                "evidence_role": "exploit",
            },
        ],
    }
    validation = ValidationResult(
        ok=True,
        summary="paired response",
        steps=[
            {
                "index": 1,
                "request": {"method": "POST", "url": "/submit"},
                "response": {"status": 200},
                "checks": [{"kind": "status", "passed": True}],
            },
            {
                "index": 2,
                "request": {"method": "POST", "url": "/submit"},
                "response": {"status": 500},
                "checks": [{"kind": "status", "passed": True}],
            },
        ],
    )

    _step, failures = action_executor._paired_replay_evidence(  # noqa: SLF001
        action,
        validation=validation,
        target_url="https://target.example/",
    )

    assert "control and exploit replays must vary the same input shape" in failures


def test_replay_policy_does_not_url_decode_json_or_logical_form_values() -> None:
    encoded_template = {
        "method": "POST",
        "path": "/render",
        "headers": {"Content-Type": "application/json"},
        "body": '{"q":"%7B%7B7*7%7D%7D"}',
    }
    encoded_sql = {
        **encoded_template,
        "body": '{"q":"%55NION%20SELECT"}',
    }
    logical_form = {
        "method": "POST",
        "path": "/render",
        "form": {"q": "%7B%7B7*7%7D%7D"},
    }

    template_text = action_executor._decoded_replay_request_text(encoded_template)  # noqa: SLF001
    sql_text = action_executor._decoded_replay_request_text(encoded_sql)  # noqa: SLF001
    form_text = action_executor._decoded_replay_request_text(logical_form)  # noqa: SLF001
    assert "{{7*7}}" not in template_text
    assert "%7B%7B7*7%7D%7D" in template_text
    assert "union_select" not in action_executor._sql_injection_input_markers(  # noqa: SLF001
        sql_text
    )
    assert "{{7*7}}" not in form_text


def test_captcha_form_state_and_metered_dom_execution_stay_exact_while_unmetered_browser_records_lower_bound(
    tmp_path: object,
    monkeypatch: object,
) -> None:
    import argparse
    import json
    from pathlib import Path
    from uuid import uuid4

    from ravage.agent_core.agent_state import AgentState
    from ravage.run_data.audit import AuditStore
    from ravage.run_data.workspace import AgentWorkspace
    from ravage.runtime import ToolRuntime
    from ravage.traffic.policy import TrafficPolicyConfig, TrafficPolicyController

    root = Path(str(tmp_path))
    controller = TrafficPolicyController.open(
        root / "traffic.json",
        target_url="http://127.0.0.1/",
        config=TrafficPolicyConfig(),
    )
    captured_inputs: list[dict[str, object]] = []
    dom_responses = [
        {
            "probe": "dom_execution",
            "ok": True,
            "summary": "metered browser render",
            "findings": [],
            "requests": [
                {
                    "input": "q",
                    "method": "GET",
                    "rendered": {
                        "available": True,
                        "url": "http://127.0.0.1/search?q=1",
                        "traffic_metered": True,
                        "metered_request_count": 2,
                        "browser_launched": True,
                        "http_request_count_status": "exact",
                    },
                }
            ],
            "errors": [],
            "http_request_count": 2,
            "http_request_count_status": "exact",
        },
        {
            "probe": "dom_execution",
            "ok": True,
            "summary": "unmetered browser render",
            "findings": [],
            "requests": [
                {
                    "input": "q",
                    "method": "GET",
                    "rendered": {
                        "available": True,
                        "url": "http://127.0.0.1/search?q=1",
                        "traffic_metered": False,
                        "metered_request_count": 0,
                        "browser_launched": True,
                        "http_request_count_status": "lower_bound",
                    },
                }
            ],
            "errors": [],
            "http_request_count": 0,
            "http_request_count_status": "lower_bound",
        },
    ]

    def fake_run(*_args: object, **kwargs: object) -> argparse.Namespace:
        payload = json.loads(str(kwargs["input"]))
        captured_inputs.append(payload)
        probe_name = str(payload["probe"])
        body = (
            dom_responses.pop(0)
            if probe_name == "dom_execution"
            else {
                "probe": probe_name,
                "ok": True,
                "summary": "done",
                "findings": [],
                "requests": [],
                "errors": [],
            }
        )
        return argparse.Namespace(
            returncode=0,
            stdout=json.dumps({"status": "ok", "ok": True, "text": json.dumps(body)}),
            stderr="",
        )

    monkeypatch.setattr("ravage.agent_core.action_executor.subprocess.run", fake_run)  # type: ignore[attr-defined]
    audit = AuditStore(root / "audit.db")
    try:
        captcha_result = action_executor.execute_action(
            {"action": "run_probe", "probe": "captcha_form_state"},
            target_url="http://127.0.0.1/",
            runtime=ToolRuntime(),
            state=AgentState(),
            workspace=AgentWorkspace.open(root / "workspace"),
            audit=audit,
            engagement_id=uuid4(),
            repeat_count=1,
            max_observation_chars=10_000,
            max_transcript_chars=80_000,
            traffic_policy=controller,
        )
        assert captcha_result.ok is True
        after_captcha = controller.snapshot()
        assert after_captcha.unmetered_action_count == 0
        assert after_captcha.accounting_status == "exact"
        assert isinstance(captured_inputs[0]["traffic_policy_reference"], dict)

        metered_dom_result = action_executor.execute_action(
            {"action": "run_probe", "probe": "dom_execution"},
            target_url="http://127.0.0.1/",
            runtime=ToolRuntime(),
            state=AgentState(),
            workspace=AgentWorkspace.open(root / "workspace"),
            audit=audit,
            engagement_id=uuid4(),
            repeat_count=1,
            max_observation_chars=10_000,
            max_transcript_chars=80_000,
            traffic_policy=controller,
        )
        assert metered_dom_result.ok is True
        after_metered_dom = controller.snapshot()
        assert after_metered_dom.unmetered_action_count == 0
        assert after_metered_dom.accounting_status == "exact"
        assert isinstance(captured_inputs[1]["traffic_policy_reference"], dict)

        unmetered_dom_result = action_executor.execute_action(
            {"action": "run_probe", "probe": "dom_execution"},
            target_url="http://127.0.0.1/",
            runtime=ToolRuntime(),
            state=AgentState(),
            workspace=AgentWorkspace.open(root / "workspace"),
            audit=audit,
            engagement_id=uuid4(),
            repeat_count=1,
            max_observation_chars=10_000,
            max_transcript_chars=80_000,
            traffic_policy=controller,
        )
        assert unmetered_dom_result.ok is True
        after_unmetered_dom = controller.snapshot()
        assert after_unmetered_dom.unmetered_action_count == 1
        assert after_unmetered_dom.accounting_status == "lower_bound"
    finally:
        audit.close()
