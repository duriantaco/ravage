from __future__ import annotations

import json
from pathlib import Path

import pytest

from ravage.agent_core.agent_state import AgentState
from ravage.agent_core.surface_graph import SurfaceGraphError, SurfaceGraphState
from ravage.agent_core.surface_graph_ingest import (
    ApiSpecIngestSummary,
    ingest_openapi_document,
    load_api_spec_into_surface,
)
from ravage.scan_planner import (
    ScanPlanStatus,
    build_adaptive_scan_plan,
    seed_scan_state_from_api_specs,
)

TARGET = "http://127.0.0.1:8000"

SAMPLE_OPENAPI_YAML = """
openapi: 3.0.3
info:
  title: Sample App API
  version: 1.0.0
servers:
  - url: https://prod.example.internal/v2
components:
  parameters:
    TenantHeader:
      name: X-Tenant-Id
      in: header
      required: true
      schema:
        type: string
  schemas:
    AuditMetadata:
      type: object
      properties:
        callback_url:
          type: string
          format: uri
          example: https://secret-example.internal/hook
    OrderCreate:
      allOf:
        - $ref: '#/components/schemas/AuditMetadata'
        - type: object
          required:
            - item_id
          properties:
            item_id:
              type: integer
            notes:
              type: string
  requestBodies:
    CreateOrderBody:
      required: true
      content:
        application/json:
          schema:
            $ref: '#/components/schemas/OrderCreate'
paths:
  /orders/{order_id}:
    parameters:
      - name: order_id
        in: path
        required: true
        schema:
          type: integer
      - $ref: '#/components/parameters/TenantHeader'
    get:
      operationId: getOrder
      parameters:
        - name: template
          in: query
          schema:
            type: string
      responses:
        '200':
          description: ok
    post:
      operationId: createOrder
      requestBody:
        $ref: '#/components/requestBodies/CreateOrderBody'
      responses:
        '201':
          description: created
  /auth/login:
    post:
      requestBody:
        content:
          application/x-www-form-urlencoded:
            schema:
              type: object
              required:
                - username
                - password
              properties:
                username:
                  type: string
                password:
                  type: string
"""

SAMPLE_GRAPHQL_SDL = """
type Query {
  user(user_id: ID!): User
  searchOrders(query: String): [Order]
}

type Mutation {
  updateRole(user_id: ID!, role: String!): Boolean
}
"""


def test_ingest_openapi_yaml_resolves_component_refs_and_allof_without_leaking_examples() -> None:
    graph = SurfaceGraphState.for_target(TARGET)

    added = ingest_openapi_document(
        graph,
        SAMPLE_OPENAPI_YAML,
        document_url=f"{TARGET}/openapi.yaml",
        rebase_to_target=True,
    )

    assert added == 3
    operations = list((graph.operations or {}).values())
    by_key = {(op.method, op.route_shape): op for op in operations}

    assert ("GET", "/v2/orders/{id}") in by_key
    assert ("POST", "/v2/orders/{id}") in by_key
    assert ("POST", "/v2/auth/login") in by_key

    post_order = by_key[("POST", "/v2/orders/{id}")]
    param_index = {(p.name, p.location): (p.data_type, p.required) for p in post_order.parameters}
    assert ("order_id", "path") in param_index
    assert ("X-Tenant-Id", "header") in param_index
    assert param_index[("item_id", "body")] == ("integer", True)
    assert param_index[("notes", "body")] == ("string", False)
    assert param_index[("callback_url", "body")] == ("string", False)

    login_op = by_key[("POST", "/v2/auth/login")]
    login_params = {(p.name, p.location) for p in login_op.parameters}
    assert ("username", "form") in login_params
    assert ("password", "form") in login_params

    # Examples must never persist into the value-free surface graph.
    assert "secret-example.internal" not in json.dumps(graph.to_json())


def test_load_api_spec_into_surface_loads_yaml_and_graphql_into_agent_state(tmp_path: Path) -> None:
    openapi_file = tmp_path / "openapi.yaml"
    openapi_file.write_text(SAMPLE_OPENAPI_YAML, encoding="utf-8")
    graphql_file = tmp_path / "schema.graphql"
    graphql_file.write_text(SAMPLE_GRAPHQL_SDL, encoding="utf-8")

    state = AgentState(summary="spec-seeded scan")
    summary = load_api_spec_into_surface(
        state,
        openapi_path=openapi_file,
        graphql_schema_path=graphql_file,
        target_url=TARGET,
        graphql_endpoint="/api/graphql",
    )

    assert isinstance(summary, ApiSpecIngestSummary)
    assert summary.openapi_operations == 3
    assert summary.graphql_operations == 3
    assert summary.total_operations == 6
    assert summary.to_json() == {
        "openapi_operations": 3,
        "graphql_operations": 3,
        "total_operations": 6,
    }

    # Both canonical graph and projected legacy surface are populated.
    assert state.surface_graph.target_origin == TARGET
    assert len(state.surface_graph.operations or {}) == 6
    projected_endpoints = {
        str(item["url"]) for item in state.surface.get("endpoints", [])  # type: ignore[union-attr]
    }
    assert f"{TARGET}/api/graphql" in projected_endpoints
    assert f"{TARGET}/v2/auth/login" in projected_endpoints


def test_load_api_spec_into_surface_supports_json_graphql_introspection(tmp_path: Path) -> None:
    introspection = {
        "data": {
            "__schema": {
                "queryType": {"name": "Query"},
                "types": [
                    {
                        "name": "Query",
                        "fields": [
                            {
                                "name": "account",
                                "args": [
                                    {
                                        "name": "account_id",
                                        "type": {
                                            "kind": "NON_NULL",
                                            "ofType": {"kind": "SCALAR", "name": "ID"},
                                        },
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
        }
    }
    graphql_json = tmp_path / "introspection.json"
    graphql_json.write_text(json.dumps(introspection), encoding="utf-8")

    graph = SurfaceGraphState.for_target(TARGET)
    summary = load_api_spec_into_surface(graph, graphql_schema_path=graphql_json)
    assert summary.graphql_operations == 1
    [op] = (graph.operations or {}).values()
    assert op.selector == "Query.account"
    assert op.parameters[0].name == "account_id"
    assert op.parameters[0].required is True


def test_scan_planner_integrates_openapi_and_graphql_specs_purely_and_via_seeder(
    tmp_path: Path,
) -> None:
    openapi_file = tmp_path / "openapi.yaml"
    openapi_file.write_text(SAMPLE_OPENAPI_YAML, encoding="utf-8")
    graphql_file = tmp_path / "schema.graphql"
    graphql_file.write_text(SAMPLE_GRAPHQL_SDL, encoding="utf-8")

    # Non-mutating hook in build_adaptive_scan_plan.
    state = AgentState(
        summary="adaptive",
        surface_graph=SurfaceGraphState.for_target(TARGET),
    )
    plan = build_adaptive_scan_plan(
        state,
        openapi_path=openapi_file,
        graphql_schema_path=graphql_file,
    )
    assert not (state.surface_graph.operations or {})  # Original state untouched!
    assert "graphql_operation" in plan.evidence_facts
    assert "object_reference" in plan.evidence_facts
    assert "template_input" in plan.evidence_facts
    assert plan.decision_for("graphql_exploit").status is ScanPlanStatus.SELECTED
    assert plan.decision_for("idor_boundary").status is ScanPlanStatus.SELECTED
    assert plan.decision_for("ssti_fingerprint").status is ScanPlanStatus.SELECTED

    # Mutating helper seeds AgentState directly for both scan and attack flows.
    seed_summary = seed_scan_state_from_api_specs(
        state,
        openapi_path=openapi_file,
        graphql_schema_path=graphql_file,
    )
    assert seed_summary.total_operations == 6
    assert len(state.surface_graph.operations or {}) == 6


def test_load_api_spec_errors_on_missing_or_invalid_yaml(tmp_path: Path) -> None:
    graph = SurfaceGraphState.for_target(TARGET)
    with pytest.raises(SurfaceGraphError, match="not found"):
        load_api_spec_into_surface(graph, openapi_path=tmp_path / "missing.yaml")

    broken = tmp_path / "broken.yaml"
    broken.write_text("::::\n  - [unclosed", encoding="utf-8")
    with pytest.raises(SurfaceGraphError, match="invalid OpenAPI"):
        load_api_spec_into_surface(graph, openapi_path=broken)
