from __future__ import annotations

from collections.abc import Mapping

import pytest

from ravage.agent_core.surface_graph import (
    SurfaceGraphError,
    SurfaceGraphState,
    SurfaceParameter,
)
from ravage.agent_core.surface_graph_ingest import (
    ingest_captured_exchanges,
    ingest_javascript_source,
    ingest_probe_result,
)
from ravage.traffic.contracts import build_captured_http_exchange
from ravage.web_core.http_probe import ProbeResponse, ProbeSession
from ravage.web_core.recon import (
    _external_javascript_templates,
    _linkfinder_path_usable,
    parse_javascript_request_templates,
    run_recon,
)

TARGET = "http://127.0.0.1:8000"


class _CustomRouteSession(ProbeSession):
    """In-process ProbeSession stub supporting redirects and custom headers."""

    def __init__(
        self,
        target_url: str,
        routes: Mapping[str, tuple[int, Mapping[str, str], str]],
    ) -> None:
        super().__init__(target_url)
        self._routes = dict(routes)
        self.requested_urls: list[str] = []

    def fork(self, **kwargs: object) -> _CustomRouteSession:
        _ = kwargs
        return self

    def request(  # type: ignore[override]
        self,
        method: str,
        url: str,
        **_kwargs: object,
    ) -> ProbeResponse:
        self.requested_urls.append(url)
        self._physical_request_counter.increment()
        entry = self._routes.get(url)
        if entry is None:
            return ProbeResponse(
                method=method,
                url=url,
                status=404,
                final_url=url,
                elapsed_ms=1,
                headers={"Content-Type": "text/plain"},
                body="not found",
            )
        status, headers, body = entry
        return ProbeResponse(
            method=method,
            url=url,
            status=status,
            final_url=url,
            elapsed_ms=1,
            headers=dict(headers),
            body=body,
        )


def test_ingest_probe_result_skips_unknown_404_guesses_and_keeps_live_and_gated_hits() -> None:
    graph = SurfaceGraphState.for_target(TARGET)
    known_order = graph.add(
        url=f"{TARGET}/api/orders/1",
        method="GET",
        parameters=(SurfaceParameter.create(name="expand", location="query"),),
        source_kind="native_recon",
        access_level="response",
        response_status=200,
    )

    added = ingest_probe_result(
        graph,
        {
            "probe": "exposure_wordlist",
            "requests": [
                # Wordlist 404 misses on unknown paths must NOT create new operations.
                {"method": "GET", "url": f"{TARGET}/.env", "status": 404},
                {"method": "GET", "url": f"{TARGET}/wsdl", "status": "404"},
                {"method": "GET", "url": f"{TARGET}/phpinfo.php?x=1", "status": 404},
                # 404 on an already-known canonical operation MUST still record its observation.
                {"method": "GET", "url": f"{TARGET}/api/orders/99", "status": 404},
                # Non-404 probe responses MUST still be ingested (including gated 302/401/403).
                {"method": "GET", "url": f"{TARGET}/health", "status": 200},
                {"method": "GET", "url": f"{TARGET}/invoices", "status": 302},
                {"method": "GET", "url": f"{TARGET}/api/me", "status": 401},
                {"method": "GET", "url": f"{TARGET}/admin", "status": 403},
                {"method": "POST", "url": f"{TARGET}/api/items", "status": 405},
                {"method": "GET", "url": f"{TARGET}/api/crash", "status": 500},
                # Blocked / unsent requests without status remain preserved.
                {
                    "method": "GET",
                    "url": f"{TARGET}/blocked-route",
                    "status": None,
                    "request_sent": False,
                    "scope_decision": "blocked",
                },
            ],
        },
        identity_alias="anonymous",
        source_observation_id="obs-probe-1",
    )

    assert added == 8
    operations = graph.operations or {}
    routes = {(op.method, op.route_shape) for op in operations.values()}

    # Unverified 404 wordlist guesses were dropped completely.
    assert ("GET", "/.env") not in routes
    assert ("GET", "/wsdl") not in routes
    assert ("GET", "/phpinfo.php") not in routes

    # Live, gated, error, and blocked hits were retained.
    assert ("GET", "/health") in routes
    assert ("GET", "/invoices") in routes
    assert ("GET", "/api/me") in routes
    assert ("GET", "/admin") in routes
    assert ("POST", "/api/items") in routes
    assert ("GET", "/api/crash") in routes
    assert ("GET", "/blocked-route") in routes

    # Known operation retained its metadata AND gained the 404 probe observation.
    merged_order = operations[known_order.operation_id]
    assert merged_order.provenance == ("native_recon", "probe")
    order_statuses = {
        obs.response_status
        for obs in (graph.observations or {}).values()
        if obs.operation_id == known_order.operation_id
    }
    assert order_statuses == {200, 404}


def test_ingest_captured_exchanges_skips_unknown_probe_404_while_preserving_known_and_browser() -> None:
    graph = SurfaceGraphState.for_target(TARGET)
    known = graph.add(
        url=f"{TARGET}/api/invoices/10",
        method="GET",
        source_kind="native_recon",
        access_level="response",
        response_status=200,
    )

    unknown_404_probe = build_captured_http_exchange(
        capture_session_id="cap-1",
        source="native_probe",
        source_observation_id="probe-obs-1",
        method="GET",
        url=f"{TARGET}/.git/config",
        request_sent=True,
        response_status=404,
        scope_decision="allowed",
    ).with_store_identity(exchange_id="rq_0001", sequence=1)

    known_404_probe = build_captured_http_exchange(
        capture_session_id="cap-1",
        source="native_probe",
        source_observation_id="probe-obs-2",
        method="GET",
        url=f"{TARGET}/api/invoices/99",
        request_sent=True,
        response_status=404,
        scope_decision="allowed",
    ).with_store_identity(exchange_id="rq_0002", sequence=2)

    gated_401_probe = build_captured_http_exchange(
        capture_session_id="cap-1",
        source="agent_http",
        source_observation_id="agent-obs-3",
        method="GET",
        url=f"{TARGET}/api/me",
        request_sent=True,
        response_status=401,
        scope_decision="allowed",
    ).with_store_identity(exchange_id="rq_0003", sequence=3)

    browser_404 = build_captured_http_exchange(
        capture_session_id="cap-1",
        source="browser_capture",
        source_observation_id="browser-obs-4",
        method="GET",
        url=f"{TARGET}/spa/missing-view",
        request_sent=True,
        response_status=404,
        scope_decision="allowed",
    ).with_store_identity(exchange_id="rq_0004", sequence=4)

    recon_404 = build_captured_http_exchange(
        capture_session_id="cap-1",
        source="native_recon",
        source_observation_id="recon-obs-5",
        method="GET",
        url=f"{TARGET}/recon-missing",
        request_sent=True,
        response_status=404,
        scope_decision="allowed",
    ).with_store_identity(exchange_id="rq_0005", sequence=5)

    imported = ingest_captured_exchanges(
        graph,
        (unknown_404_probe, known_404_probe, gated_401_probe, browser_404, recon_404),
    )

    assert imported == 4
    routes = {(op.method, op.route_shape) for op in (graph.operations or {}).values()}
    assert ("GET", "/.git/config") not in routes
    assert ("GET", "/api/invoices/{int}") in routes
    assert ("GET", "/api/me") in routes
    assert ("GET", "/spa/missing-view") in routes
    assert ("GET", "/recon-missing") in routes

    invoice_statuses = {
        obs.response_status
        for obs in (graph.observations or {}).values()
        if obs.operation_id == known.operation_id
    }
    assert invoice_statuses == {200, 404}

    # Cross-origin 404 exchanges still fail closed rather than silently being ignored.
    cross_origin_404 = build_captured_http_exchange(
        capture_session_id="cap-1",
        source="native_probe",
        source_observation_id="probe-obs-6",
        method="GET",
        url="http://127.0.0.1:9999/.env",
        request_sent=True,
        response_status=404,
        scope_decision="allowed",
    ).with_store_identity(exchange_id="rq_0006", sequence=6)
    with pytest.raises(SurfaceGraphError, match="another origin"):
        ingest_captured_exchanges(graph, (cross_origin_404,))


def test_run_recon_prioritize_seeds_crawls_gated_seeds_first_and_dedupes_query_variants() -> None:
    base = "http://127.0.0.1:8095"
    html_headers = {"Content-Type": "text/html; charset=utf-8"}
    session = _CustomRouteSession(
        f"{base}/",
        routes={
            f"{base}/": (
                200,
                html_headers,
                "<html><title>Root</title><a href='/public'>Public</a></html>",
            ),
            f"{base}/invoices?id=1": (
                200,
                html_headers,
                (
                    "<html><title>Invoice 1</title>"
                    "<a href='/orders?id=1'>Order 1</a>"
                    "<a href='/orders?id=2'>Order 2</a>"
                    "<a href='/orders?id=3'>Order 3</a>"
                    "<a href='/settings'>Settings</a>"
                    "</html>"
                ),
            ),
            f"{base}/invoices?id=2": (
                200,
                html_headers,
                "<html><title>Invoice 2</title></html>",
            ),
            f"{base}/invoices/": (
                200,
                html_headers,
                "<html><title>Invoices Index</title></html>",
            ),
            f"{base}/admin": (
                200,
                html_headers,
                "<html><title>Admin</title></html>",
            ),
            f"{base}/billing": (
                200,
                html_headers,
                "<html><title>Billing</title></html>",
            ),
            f"{base}/orders?id=1": (
                200,
                html_headers,
                "<html><title>Order 1</title></html>",
            ),
            f"{base}/orders?id=2": (
                200,
                html_headers,
                "<html><title>Order 2</title></html>",
            ),
            f"{base}/settings": (
                200,
                html_headers,
                "<html><title>Settings</title></html>",
            ),
        },
    )

    result = run_recon(
        f"{base}/",
        max_pages=6,
        session=session,
        seed_urls=[
            f"{base}/invoices?id=1",
            f"{base}/invoices?id=2",
            f"{base}/invoices/",
            "/admin",
            f"{base}/billing",
        ],
        prioritize_seeds=True,
        probe_reflections=False,
        fetch_source_maps=False,
    )

    crawled_urls = [page.url for page in result.pages]
    # Deduplicated gated seeds are crawled BEFORE '/', and query variants on both
    # seeds (/invoices?id=2, /invoices/) and discovered links (/orders?id=2, ?id=3)
    # do not starve distinct pages (/admin, /billing, /settings).
    assert crawled_urls == [
        f"{base}/invoices?id=1",
        f"{base}/admin",
        f"{base}/billing",
        f"{base}/",
        f"{base}/orders?id=1",
        f"{base}/settings",
    ]


def test_external_javascript_templates_ignores_html_login_redirect_responses() -> None:
    base = "http://127.0.0.1:8096"
    session = _CustomRouteSession(
        f"{base}/",
        routes={
            f"{base}/": (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                (
                    "<html><body>"
                    "<script src='/assets/private.js'></script>"
                    "<script src='/assets/public.js'></script>"
                    "</body></html>"
                ),
            ),
            f"{base}/assets/private.js": (
                302,
                {"Location": "/login", "Content-Type": "text/html"},
                "",
            ),
            f"{base}/login": (
                200,
                {"Content-Type": "text/html; charset=utf-8"},
                (
                    "<!doctype html><html><body>"
                    "<form action='/login' method='post'></form>"
                    "<script>fetch('/api/should-not-be-extracted-from-html');</script>"
                    "//# sourceMappingURL=login-trap.js.map\n"
                    "</body></html>"
                ),
            ),
            f"{base}/assets/public.js": (
                200,
                {"Content-Type": "application/javascript; charset=utf-8"},
                "const tpl = '<html><body>hi</body></html>'; fetch('/api/public-data');",
            ),
            f"{base}/assets/sso-redirect.js": (
                302,
                {"Location": "https://sso.external.example/login"},
                "fetch('/api/should-not-parse-from-3xx-body');",
            ),
            f"{base}/assets/headerless-login.js": (
                200,
                {},
                "  <!DOCTYPE html><html><body><script>fetch('/api/headerless-trap');</script></body></html>",
            ),
        },
    )

    # 1. Direct helper test: HTML redirect, stopped cross-origin 3xx, and headerless HTML
    # all yield zero templates, zero fetched_assets, zero discovered_scripts, and zero bytes spent.
    fetched_assets: set[str] = set()
    discovered_scripts: list[str] = []
    templates, rem_count, rem_bytes, _map_count, _map_bytes = _external_javascript_templates(
        session,
        [
            f"{base}/assets/private.js",
            f"{base}/assets/sso-redirect.js",
            f"{base}/assets/headerless-login.js",
        ],
        origin=("http", "127.0.0.1", 8096),
        timeout_seconds=5,
        in_scope=(),
        out_of_scope=(),
        fetched_scripts=set(),
        remaining_count=5,
        remaining_bytes=10_000,
        fetched_source_maps=set(),
        remaining_source_map_count=2,
        remaining_source_map_bytes=10_000,
        fetched_assets=fetched_assets,
        discovered_scripts=discovered_scripts,
    )
    assert templates == []
    assert fetched_assets == set()
    assert discovered_scripts == []
    assert rem_count == 2
    assert rem_bytes == 10_000
    assert f"{base}/login-trap.js.map" not in session.requested_urls

    # 2. Full run_recon: /login is never added to assets/scripts, while valid public.js is parsed.
    session.requested_urls.clear()
    result = run_recon(f"{base}/", max_pages=1, session=session, probe_reflections=False)
    assert f"{base}/login" not in result.assets
    assert f"{base}/login" not in result.pages[0].scripts
    extracted_urls = {str(item["url"]) for item in result.pages[0].request_templates}
    assert "/api/public-data" in extracted_urls
    assert "/api/should-not-be-extracted-from-html" not in extracted_urls
    assert f"{base}/login-trap.js.map" not in session.requested_urls


def test_parse_javascript_request_templates_concatenated_and_template_literal_routes() -> None:
    script = """
    // String-concatenated client URLs
    fetch('/api/orders?id=' + id);
    fetch('/api/items?id=' + encodeURIComponent(itemId), {
      method: 'DELETE',
      headers: { 'X-CSRF-Token': 'tok123' }
    });
    fetch(API_BASE + '/api/v1/catalog?sku=' + sku);
    axios.get('/api/accounts?id=' + accountId);
    axios.post('/api/shipments/' + shipmentId, { status: 'sent' });
    axios.request({ url: '/api/reports?id=' + reportId, method: 'PATCH' });
    xhr.open('GET', '/api/records?id=' + recordId, true);
    $.get('/legacy/items?id=' + legacyId);

    // Template literal URLs in client calls and standalone declarations
    fetch(`/api/invoices/${id}`);
    fetch(`/api/invoices/${invoice.id}/pdf`, {
      method: 'POST',
      body: JSON.stringify({ format: 'a4' })
    });
    fetch(`${window.API_ORIGIN}/api/projects/${projectId}/members`);
    axios.delete(`/api/sessions/${sessionId}`);
    axios.request({
      url: `/api/users/${user.id}/role`,
      method: 'PUT',
      data: { role: 'member' }
    });
    xhr.open('PATCH', `/api/tickets/${ticketId}`);

    const endpoint = `/api/subscriptions/${subId}`;
    const prefixedApiEndpoint = `${API_BASE}/api/entitlements/${entId}`;
    const searchEndpoint = `/api/search?q=${query}&page=${page}`;
    const CFG = {
      reportUrl: `/portal/reports/${reportId}`,
      dateLabel: `${year}/01/${day}`,
      badAsset: `/static/avatar-${id}.png`,
      badNodeModule: `/node_modules/${pkg}/index`,
      badTraversal: `/api/../${secret}`,
      badRawBraces: `/api/{raw}/${id}`,
      badSpaces: `/api/invoices/${id} trailing text`,
      badBare: `/${onlyVar}`,
    };
    fetch('not a url ' + suffix);
    fetch('/' + dynamicRoot);
    """

    templates = parse_javascript_request_templates(script)
    by_pair = {(item["method"], item["url"]): item for item in templates}

    # Concatenated client URLs
    assert ("GET", "/api/orders?id=") in by_pair
    assert by_pair[("GET", "/api/orders?id=")]["source"] == "fetch"
    assert ("DELETE", "/api/items?id=") in by_pair
    assert by_pair[("DELETE", "/api/items?id=")]["headers"] == {"X-CSRF-Token": "tok123"}
    assert ("GET", "/api/v1/catalog?sku=") in by_pair
    assert ("GET", "/api/accounts?id=") in by_pair
    assert by_pair[("GET", "/api/accounts?id=")]["source"] == "axios"
    assert ("POST", "/api/shipments/") in by_pair
    assert by_pair[("POST", "/api/shipments/")]["fields"] == {"status": "sent"}
    assert ("PATCH", "/api/reports?id=") in by_pair
    assert ("GET", "/api/records?id=") in by_pair
    assert by_pair[("GET", "/api/records?id=")]["source"] == "xhr"
    assert ("GET", "/legacy/items?id=") in by_pair
    assert by_pair[("GET", "/legacy/items?id=")]["source"] == "jquery_ajax"

    # Template-literal client URLs
    assert ("GET", "/api/invoices/{id}") in by_pair
    assert by_pair[("GET", "/api/invoices/{id}")]["source"] == "fetch"
    # Higher-fidelity fetch call is not duplicated as a js_link
    assert len([t for t in templates if t["url"] == "/api/invoices/{id}"]) == 1

    assert ("POST", "/api/invoices/{id}/pdf") in by_pair
    assert by_pair[("POST", "/api/invoices/{id}/pdf")]["fields"] == {"format": "a4"}
    assert ("GET", "/api/projects/{id}/members") in by_pair
    assert ("DELETE", "/api/sessions/{id}") in by_pair
    assert ("PUT", "/api/users/{id}/role") in by_pair
    assert by_pair[("PUT", "/api/users/{id}/role")]["fields"] == {"role": "member"}
    assert ("PATCH", "/api/tickets/{id}") in by_pair

    # Standalone & object-property template literals via LinkFinder
    assert ("GET", "/api/subscriptions/{id}") in by_pair
    assert by_pair[("GET", "/api/subscriptions/{id}")]["source"] == "js_link"
    assert ("GET", "/api/entitlements/{id}") in by_pair
    assert by_pair[("GET", "/api/entitlements/{id}")]["source"] == "js_link"
    assert ("GET", "/api/search?q={id}&page={id}") in by_pair
    assert by_pair[("GET", "/api/search?q={id}&page={id}")]["fields"] == {
        "q": "ravage",
        "page": "ravage",
    }
    assert ("GET", "/portal/reports/{id}") in by_pair
    assert by_pair[("GET", "/portal/reports/{id}")]["source"] == "js_link"

    # Safety filters remain intact (including non-URL date template `${year}/01/${day}`)
    all_urls = {str(item["url"]) for item in templates}
    for excluded in (
        "/01/{id}",
        "/static/avatar-{id}.png",
        "/node_modules/{id}/index",
        "/api/../{id}",
        "/api/{raw}/{id}",
        "/api/invoices/{id} trailing text",
        "/{id}",
        "/",
        "not a url ",
    ):
        assert excluded not in all_urls

    # Direct safety checks on _linkfinder_path_usable
    assert _linkfinder_path_usable("/api/invoices/{id}") is True
    assert _linkfinder_path_usable("/api/invoices/${id}") is False
    assert _linkfinder_path_usable("/api/invoices/{raw}") is False
    assert _linkfinder_path_usable("/api/invoices/{{id}}") is False
    assert _linkfinder_path_usable("/{id}") is False
    assert _linkfinder_path_usable("/api//invoices/{id}") is False

    # End-to-end surface graph ingest keeps canonical {id} route shapes cleanly
    graph = SurfaceGraphState.for_target(TARGET)
    added = ingest_javascript_source(
        graph,
        script_text="const ep = `/api/invoices/${id}`; fetch('/api/orders?id=' + id);",
        base_url=f"{TARGET}/assets/app.js",
    )
    assert added == 2
    graph_routes = {(op.method, op.route_shape) for op in (graph.operations or {}).values()}
    assert ("GET", "/api/invoices/{id}") in graph_routes
    assert ("GET", "/api/orders") in graph_routes
