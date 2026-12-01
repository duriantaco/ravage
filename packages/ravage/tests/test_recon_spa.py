from __future__ import annotations

import json
from collections.abc import Mapping

from ravage.agent_core.attack_surface import surface_from_recon
from ravage.web_core.http_probe import ProbeResponse, ProbeSession
from ravage.web_core.recon import (
    MAX_EXTERNAL_SCRIPTS_PER_RUN,
    MAX_JS_TEMPLATES_PER_SOURCE,
    parse_javascript_request_templates,
    parse_javascript_source_mapping_urls,
    parse_passive_recon_document,
    parse_source_map_sources,
    parse_source_map_templates,
    run_recon,
)


def test_parse_javascript_request_templates_extracts_modern_spa_clients_and_routes() -> None:
    script = """
    fetch('/api/v1/profile', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-App': 'web' },
      body: JSON.stringify({ display_name: userName, role_id: 2 })
    });

    axios.get('/api/v1/invoices', { params: { page: 1, limit: 20 } });
    axios.post('/api/v1/orders', { item_id: 42, coupon: code }, {
      headers: { 'X-CSRF-Token': 'tok123' }
    });
    axios.delete('/api/v1/sessions/current');
    axios.request({
      url: '/api/v1/settings',
      method: 'PATCH',
      data: { theme: 'dark' }
    });

    const xhr = new XMLHttpRequest();
    xhr.open('PUT', '/api/v1/avatar');
    xhr.send();

    $.ajax({
      url: '/legacy/report',
      type: 'POST',
      data: { format: 'csv', year: 2026 },
      headers: { 'X-Requested-With': 'XMLHttpRequest' }
    });
    $.get('/legacy/status');
    $.post('/legacy/notes', { body: text });

    const routes = [
      { path: '/dashboard/analytics', component: Analytics },
      { path: '/admin/audit-log', component: AuditLog },
      { path: '/static/logo.png', component: IgnoredAsset }
    ];

    const app = (
      <Routes>
        <Route path="/account/security" element={<Security />} />
        <Route path="/billing/invoices/:id" element={<Invoice />} />
      </Routes>
    );
    """

    templates = parse_javascript_request_templates(script)
    by_pair = {(item["method"], item["url"]): item for item in templates}

    assert ("POST", "/api/v1/profile") in by_pair
    assert by_pair[("POST", "/api/v1/profile")]["source"] == "fetch"
    assert by_pair[("POST", "/api/v1/profile")]["fields"] == {
        "display_name": "ravage",
        "role_id": "2",
    }

    assert ("GET", "/api/v1/invoices") in by_pair
    assert by_pair[("GET", "/api/v1/invoices")]["source"] == "axios"
    assert by_pair[("GET", "/api/v1/invoices")]["fields"] == {"page": "1", "limit": "20"}

    assert ("POST", "/api/v1/orders") in by_pair
    assert by_pair[("POST", "/api/v1/orders")]["fields"] == {"item_id": "42", "coupon": "ravage"}
    assert by_pair[("POST", "/api/v1/orders")]["headers"] == {"X-CSRF-Token": "tok123"}

    assert ("DELETE", "/api/v1/sessions/current") in by_pair
    assert ("PATCH", "/api/v1/settings") in by_pair
    assert by_pair[("PATCH", "/api/v1/settings")]["fields"] == {"theme": "dark"}

    assert ("PUT", "/api/v1/avatar") in by_pair
    assert by_pair[("PUT", "/api/v1/avatar")]["source"] == "xhr"

    assert ("POST", "/legacy/report") in by_pair
    assert by_pair[("POST", "/legacy/report")]["source"] == "jquery_ajax"
    assert by_pair[("POST", "/legacy/report")]["fields"] == {"format": "csv", "year": "2026"}
    assert ("GET", "/legacy/status") in by_pair
    assert ("POST", "/legacy/notes") in by_pair

    assert ("GET", "/dashboard/analytics") in by_pair
    assert by_pair[("GET", "/dashboard/analytics")]["source"] == "spa_route"
    assert ("GET", "/admin/audit-log") in by_pair
    assert ("GET", "/account/security") in by_pair
    assert ("GET", "/billing/invoices/:id") in by_pair
    # Static asset paths are filtered out from SPA routes.
    assert ("GET", "/static/logo.png") not in by_pair


def test_parse_source_mapping_urls_and_embedded_sourcemap_templates() -> None:
    bundle = (
        "console.log('app');\n"
        "//# sourceMappingURL=app.bundle.js.map\n"
        "/*# sourceMappingURL=data:application/json;base64,AAAA */\n"
        "//# sourceMappingURL=https://evil.example/leak.js.map\n"
    )
    refs = parse_javascript_source_mapping_urls(bundle)
    assert refs == ["app.bundle.js.map", "https://evil.example/leak.js.map"]

    source_map = json.dumps(
        {
            "version": 3,
            "sources": ["webpack:///src/api/billing.ts", "webpack:///src/router.tsx"],
            "sourcesContent": [
                "export const charge = () => axios.post('/api/internal/charge', { amount: 10 });",
                "export const App = () => <Route path='/internal/webhooks' element={<W />} />;",
            ],
        }
    )
    assert parse_source_map_sources(source_map) == [
        "webpack:///src/api/billing.ts",
        "webpack:///src/router.tsx",
    ]
    templates = parse_source_map_templates(source_map)
    urls = {(item["method"], item["url"]) for item in templates}
    assert ("POST", "/api/internal/charge") in urls
    assert ("GET", "/internal/webhooks") in urls
    assert any(item.get("source_file") == "webpack:///src/api/billing.ts" for item in templates)


class _StubProbeSession(ProbeSession):
    """In-process ProbeSession stub that serves static fixtures without sockets."""

    def __init__(self, target_url: str, routes: Mapping[str, tuple[int, str, str]]) -> None:
        super().__init__(target_url)
        self._routes = dict(routes)
        self.requested_urls: list[str] = []

    def fork(self, **kwargs: object) -> _StubProbeSession:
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
        status, content_type, body = entry
        return ProbeResponse(
            method=method,
            url=url,
            status=status,
            final_url=url,
            elapsed_ms=1,
            headers={"Content-Type": content_type},
            body=body,
        )


def test_run_recon_fetches_same_origin_sourcemap_and_blocks_cross_origin_map() -> None:
    base = "http://127.0.0.1:8080"
    source_map = json.dumps(
        {
            "version": 3,
            "sources": ["src/api/admin.ts"],
            "sourcesContent": [
                "axios.patch('/api/admin/flags', { enabled: true });",
            ],
        }
    )
    session = _StubProbeSession(
        f"{base}/",
        routes={
            f"{base}/": (
                200,
                "text/html; charset=utf-8",
                "<html><script src='/static/app.js'></script></html>",
            ),
            f"{base}/static/app.js": (
                200,
                "application/javascript",
                (
                    "fetch('/api/health');\n"
                    "//# sourceMappingURL=app.js.map\n"
                    "//# sourceMappingURL=https://third-party.example/offscope.js.map\n"
                ),
            ),
            f"{base}/static/app.js.map": (
                200,
                "application/json",
                source_map,
            ),
        },
    )

    result = run_recon(f"{base}/", max_pages=2, session=session)

    assert f"{base}/static/app.js.map" in session.requested_urls
    assert all("third-party.example" not in url for url in session.requested_urls)
    templates = result.pages[0].request_templates
    extracted = {(item["method"], item["url"]) for item in templates}
    assert ("GET", "/api/health") in extracted
    assert ("PATCH", "/api/admin/flags") in extracted
    map_template = next(item for item in templates if item["url"] == "/api/admin/flags")
    assert map_template["source"] == "javascript_external"
    assert map_template["source_map_url"] == f"{base}/static/app.js.map"
    assert map_template["transport"] == "sourcemap:axios"


def test_run_recon_defaults_and_configurable_script_limits() -> None:
    assert MAX_EXTERNAL_SCRIPTS_PER_RUN > 8
    assert MAX_JS_TEMPLATES_PER_SOURCE > 16

    base = "http://127.0.0.1:8081"
    script_tags = "".join(f"<script src='/s{i}.js'></script>" for i in range(12))
    routes: dict[str, tuple[int, str, str]] = {
        f"{base}/": (200, "text/html", f"<html>{script_tags}</html>"),
    }
    for i in range(12):
        routes[f"{base}/s{i}.js"] = (200, "application/javascript", f"fetch('/api/r{i}');")

    # Respects explicit smaller cap.
    capped_session = _StubProbeSession(f"{base}/", routes=routes)
    capped = run_recon(
        f"{base}/",
        max_pages=1,
        session=capped_session,
        max_external_scripts=3,
        fetch_source_maps=False,
    )
    assert len([u for u in capped_session.requested_urls if u.endswith(".js")]) == 3
    assert len(capped.pages[0].request_templates) == 3

    # Default limit comfortably discovers all 12 scripts (> old limit of 8).
    default_session = _StubProbeSession(f"{base}/", routes=routes)
    default_result = run_recon(f"{base}/", max_pages=1, session=default_session)
    assert len([u for u in default_session.requested_urls if u.endswith(".js")]) == 12
    assert len(default_result.pages[0].request_templates) == 12


def test_parse_javascript_request_templates_extracts_linkfinder_config_and_filters_assets() -> None:
    script = """
    const APP_CONFIG = {
      ordersHint: "/api/orders?id=1",
      duplicateOrdersHint: "/api/orders?id=2",
      invoiceUrl: "/v1/invoices",
      debugRoute: "/debug/metrics",
      statementEndpoint: "/billing/statements?month=2026-11&currency=usd",
      customRoute: "/portal/reports",
      logo: "/static/logo.png",
      stylesheet: "/assets/main.css",
      icon: "/icons/check.svg",
      font: "/fonts/inter.woff2",
      favicon: "/favicon.ico",
      moduleAsset: "/node_modules/pkg/index",
      externalApi: "https://external.example/api/telemetry?key=123",
    };

    const healthPath = "/internal/status";
    fetch("/api/already-fetched", { method: "POST", body: JSON.stringify({ name: "a" }) });
    """

    templates = parse_javascript_request_templates(script)
    by_url = {str(item["url"]): item for item in templates}

    # Discovered via LinkFinder with query params preserved and deduplicated by signature.
    assert "/api/orders?id=1" in by_url
    assert by_url["/api/orders?id=1"]["source"] == "js_link"
    assert by_url["/api/orders?id=1"]["method"] == "GET"
    assert by_url["/api/orders?id=1"]["fields"] == {"id": "1"}
    assert "/api/orders?id=2" not in by_url

    assert "/v1/invoices" in by_url
    assert "/debug/metrics" in by_url
    assert "/internal/status" in by_url
    assert "/portal/reports" in by_url
    assert "/billing/statements?month=2026-11&currency=usd" in by_url
    assert by_url["/billing/statements?month=2026-11&currency=usd"]["fields"] == {
        "month": "2026-11",
        "currency": "usd",
    }

    # Higher-fidelity fetch call is not duplicated as a GET js_link.
    already_fetched = [item for item in templates if item["url"] == "/api/already-fetched"]
    assert len(already_fetched) == 1
    assert already_fetched[0]["method"] == "POST"
    assert already_fetched[0]["source"] == "fetch"

    # Static assets, node_modules, and external out-of-origin URLs are excluded.
    for excluded in (
        "/static/logo.png",
        "/assets/main.css",
        "/icons/check.svg",
        "/fonts/inter.woff2",
        "/favicon.ico",
        "/node_modules/pkg/index",
        "https://external.example/api/telemetry?key=123",
    ):
        assert excluded not in by_url


def test_run_recon_linkfinder_external_bundle_populates_surface_and_enforces_scope() -> None:
    base = "http://127.0.0.1:8082"
    session = _StubProbeSession(
        f"{base}/",
        routes={
            f"{base}/": (
                200,
                "text/html; charset=utf-8",
                (
                    "<html><body>"
                    "<script>window.BOOT = { profileUrl: '/account/profile?tab=keys' };</script>"
                    "<script src='/static/bundle.js'></script>"
                    "</body></html>"
                ),
            ),
            f"{base}/static/bundle.js": (
                200,
                "application/javascript",
                (
                    "const CFG = {\n"
                    "  hint: '/api/orders?id=1',\n"
                    "  debug: '/debug/info',\n"
                    "  restricted: '/restricted/secret',\n"
                    "  logo: '/static/logo.png',\n"
                    "};\n"
                    "fetch('https://third-party.example/api/ping');\n"
                ),
            ),
        },
    )

    result = run_recon(
        f"{base}/",
        max_pages=1,
        session=session,
        in_scope=[f"{base}/"],
        out_of_scope=[f"{base}/restricted"],
        fetch_source_maps=False,
    )

    # Inline <script> did not get queued as an external script fetch.
    assert session.requested_urls == [f"{base}/", f"{base}/static/bundle.js"]

    page = result.pages[0]
    urls = {str(item["url"]) for item in page.request_templates}
    assert "/account/profile?tab=keys" in urls
    assert "/api/orders?id=1" in urls
    assert "/debug/info" in urls
    assert "/restricted/secret" not in urls
    assert "/static/logo.png" not in urls
    assert "https://third-party.example/api/ping" not in urls

    assert "id" in page.query_parameter_names
    assert "tab" in page.query_parameter_names
    assert "id" in result.query_parameter_names
    assert "tab" in result.query_parameter_names

    surface = surface_from_recon(
        target_url=f"{base}/",
        description="Generic web application",
        recon_payload=result.to_json(),
    )
    surface_endpoints = {str(item["url"]) for item in surface["endpoints"]}
    surface_params = {str(item["name"]) for item in surface["parameters"]}
    assert f"{base}/api/orders?id=1" in surface_endpoints
    assert f"{base}/debug/info" in surface_endpoints
    assert f"{base}/account/profile?tab=keys" in surface_endpoints
    assert "id" in surface_params
    assert "tab" in surface_params


def test_parse_passive_recon_document_maps_get_linkfinder_params_to_query() -> None:
    html = (
        "<!doctype html><html><body>"
        "<script>const cfg = { hint: '/api/orders?id=1&sort=asc' };</script>"
        "</body></html>"
    )
    document = parse_passive_recon_document(
        "http://127.0.0.1:8082/",
        {"Content-Type": "text/html; charset=utf-8"},
        html,
    )
    matching = [op for op in document.operations if "/api/orders" in op.url]
    assert len(matching) == 1
    assert matching[0].method == "GET"
    assert {(p.name, p.location) for p in matching[0].parameters} == {
        ("id", "query"),
        ("sort", "query"),
    }


def test_run_recon_records_fetched_script_assets_and_endpoints_with_seed_urls() -> None:
    base = "http://127.0.0.1:8083"
    session = _StubProbeSession(
        f"{base}/",
        routes={
            f"{base}/": (
                200,
                "text/html; charset=utf-8",
                "<html><body><a href='/public'>Public</a></body></html>",
            ),
            f"{base}/gated": (
                200,
                "text/html; charset=utf-8",
                (
                    "<html><body>"
                    "<script src='/assets/client.js'></script>"
                    "<script src='https://cdn.third-party.example/analytics.js'></script>"
                    "<script src='/restricted/private.js'></script>"
                    "</body></html>"
                ),
            ),
            f"{base}/assets/client.js": (
                200,
                "text/javascript; charset=utf-8",
                (
                    "window.CLIENT_CFG = {\n"
                    "  recordsApi: '/api/records?id=42',\n"
                    "  debugInfo: '/debug/status'\n"
                    "};\n"
                ),
            ),
        },
    )

    result = run_recon(
        f"{base}/",
        max_pages=2,
        session=session,
        in_scope=[f"{base}/"],
        out_of_scope=[f"{base}/restricted"],
        seed_urls=[f"{base}/gated"],
        probe_reflections=False,
        fetch_source_maps=False,
    )

    # Root canonical target is fetched first, followed by seeded gated page and its script.
    assert session.requested_urls[0] == f"{base}/"
    assert f"{base}/gated" in session.requested_urls
    assert f"{base}/assets/client.js" in session.requested_urls
    assert all("third-party.example" not in u for u in session.requested_urls)
    assert all("/restricted/" not in u for u in session.requested_urls)

    # Fetched same-origin in-scope <script src> assets are recorded, not discarded.
    assert f"{base}/assets/client.js" in result.assets
    assert f"{base}/assets/client.js" in result.endpoints
    assert f"{base}/api/records?id=42" in result.js_endpoints
    assert f"{base}/debug/status" in result.js_endpoints
    assert f"{base}/api/records?id=42" in result.endpoints
    assert f"{base}/debug/status" in result.endpoints
    assert all("third-party.example" not in u for u in result.assets)
    assert all("/restricted/" not in u for u in result.assets)

    payload = result.to_json()
    assert f"{base}/assets/client.js" in payload["assets"]
    assert f"{base}/api/records?id=42" in payload["js_endpoints"]
    assert f"{base}/assets/client.js" in payload["endpoints"]

    surface = surface_from_recon(
        target_url=f"{base}/",
        description="Generic portal",
        recon_payload=payload,
    )
    surface_urls = {str(item["url"]) for item in surface["endpoints"]}
    assert f"{base}/assets/client.js" in surface_urls
    assert f"{base}/api/records?id=42" in surface_urls
    assert f"{base}/debug/status" in surface_urls


def test_run_recon_queues_canonical_target_ahead_of_many_seed_urls() -> None:
    base = "http://127.0.0.1:8084"
    session = _StubProbeSession(
        f"{base}/",
        routes={
            f"{base}/": (200, "text/html", "<html><title>Root</title></html>"),
            f"{base}/seed1": (200, "text/html", "<html><title>Seed 1</title></html>"),
            f"{base}/seed2": (200, "text/html", "<html><title>Seed 2</title></html>"),
            f"{base}/seed3": (200, "text/html", "<html><title>Seed 3</title></html>"),
        },
    )

    result = run_recon(
        f"{base}/",
        max_pages=2,
        session=session,
        seed_urls=[f"{base}/seed1", f"{base}/seed2", f"{base}/seed3"],
        probe_reflections=False,
        fetch_source_maps=False,
    )

    assert [page.url for page in result.pages] == [f"{base}/", f"{base}/seed1"]


def test_run_recon_skips_error_scripts_and_resolves_redirected_and_header_sourcemaps() -> None:
    base = "http://127.0.0.1:8085"
    redirected_map = json.dumps(
        {
            "version": 3,
            "sources": ["src/redirected.ts"],
            "sourcesContent": ["axios.post('/api/from-redirected-map', { ok: true });"],
        }
    )
    header_map = json.dumps(
        {
            "version": 3,
            "sources": ["src/header.ts"],
            "sourcesContent": ["fetch('/api/from-sourcemap-header');"],
        }
    )
    x_header_map = json.dumps(
        {
            "version": 3,
            "sources": ["src/xheader.ts"],
            "sourcesContent": ["fetch('/api/from-x-sourcemap-header');"],
        }
    )

    class _RichStubSession(ProbeSession):
        def __init__(self, target_url: str) -> None:
            super().__init__(target_url)
            self.requested_urls: list[str] = []

        def fork(self, **kwargs: object) -> _RichStubSession:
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
            if url == f"{base}/":
                return ProbeResponse(
                    method=method,
                    url=url,
                    status=200,
                    final_url=url,
                    elapsed_ms=1,
                    headers={"Content-Type": "text/html"},
                    body=(
                        "<html>"
                        "<script src='/missing.js'></script>"
                        "<script src='/legacy.js'></script>"
                        "<script src='/hdr.js'></script>"
                        "<script src='/xhdr.js'></script>"
                        "</html>"
                    ),
                )
            if url == f"{base}/missing.js":
                return ProbeResponse(
                    method=method,
                    url=url,
                    status=404,
                    final_url=url,
                    elapsed_ms=1,
                    headers={"Content-Type": "text/html"},
                    body="fetch('/api/should-not-parse');\n//# sourceMappingURL=missing.js.map\n",
                )
            if url == f"{base}/legacy.js":
                return ProbeResponse(
                    method=method,
                    url=url,
                    status=302,
                    final_url=url,
                    elapsed_ms=1,
                    headers={"Location": "/static/v2/bundle.js"},
                    body="",
                )
            if url == f"{base}/static/v2/bundle.js":
                return ProbeResponse(
                    method=method,
                    url=url,
                    status=200,
                    final_url=url,
                    elapsed_ms=1,
                    headers={"Content-Type": "application/javascript"},
                    body="fetch('/api/v2/ok');\n//# sourceMappingURL=bundle.js.map\n",
                )
            if url == f"{base}/static/v2/bundle.js.map":
                return ProbeResponse(
                    method=method,
                    url=url,
                    status=200,
                    final_url=url,
                    elapsed_ms=1,
                    headers={"Content-Type": "application/json"},
                    body=redirected_map,
                )
            if url == f"{base}/hdr.js":
                return ProbeResponse(
                    method=method,
                    url=url,
                    status=200,
                    final_url=url,
                    elapsed_ms=1,
                    headers={
                        "Content-Type": "application/javascript",
                        "SourceMap": "maps/hdr.js.map",
                    },
                    body="console.log('hdr');",
                )
            if url == f"{base}/maps/hdr.js.map":
                return ProbeResponse(
                    method=method,
                    url=url,
                    status=200,
                    final_url=url,
                    elapsed_ms=1,
                    headers={"Content-Type": "application/json"},
                    body=header_map,
                )
            if url == f"{base}/xhdr.js":
                return ProbeResponse(
                    method=method,
                    url=url,
                    status=200,
                    final_url=url,
                    elapsed_ms=1,
                    headers={
                        "Content-Type": "application/javascript",
                        "X-SourceMap": "/maps/xhdr.js.map",
                    },
                    body="console.log('xhdr');",
                )
            if url == f"{base}/maps/xhdr.js.map":
                return ProbeResponse(
                    method=method,
                    url=url,
                    status=200,
                    final_url=url,
                    elapsed_ms=1,
                    headers={"Content-Type": "application/json"},
                    body=x_header_map,
                )
            return ProbeResponse(
                method=method,
                url=url,
                status=404,
                final_url=url,
                elapsed_ms=1,
                headers={"Content-Type": "text/plain"},
                body="not found",
            )

    session = _RichStubSession(f"{base}/")
    result = run_recon(f"{base}/", max_pages=1, session=session, probe_reflections=False)

    # 1. 404 script was NOT parsed and its fake source map was NOT requested.
    assert f"{base}/missing.js.map" not in session.requested_urls
    urls = {str(item["url"]) for item in result.pages[0].request_templates}
    assert "/api/should-not-parse" not in urls

    # 2. Redirected script resolved relative sourceMappingURL against /static/v2/bundle.js!
    assert f"{base}/static/v2/bundle.js.map" in session.requested_urls
    assert f"{base}/bundle.js.map" not in session.requested_urls
    assert "/api/from-redirected-map" in urls

    # 3. SourceMap and X-SourceMap headers were both honored.
    assert f"{base}/maps/hdr.js.map" in session.requested_urls
    assert f"{base}/maps/xhdr.js.map" in session.requested_urls
    assert "/api/from-sourcemap-header" in urls
    assert "/api/from-x-sourcemap-header" in urls


def test_large_js_bundle_tail_sourcemap_preserved_above_1mb_and_truncated_range() -> None:
    from ravage.web_core.recon import MAX_BODY_BYTES

    # 1. Direct parser inspects tail of >1 MB JS bundle.
    large_bundle = ("a" * (MAX_BODY_BYTES + 20_000)) + "\n//# sourceMappingURL=huge.bundle.js.map\n"
    assert parse_javascript_source_mapping_urls(large_bundle) == ["huge.bundle.js.map"]

    # 2. Truncated >1 MB script response fetches tail via Range request and parses source map.
    base = "http://127.0.0.1:8086"
    huge_map = json.dumps(
        {
            "version": 3,
            "sources": ["src/huge.ts"],
            "sourcesContent": ["fetch('/api/from-huge-tail-map');"],
        }
    )

    class _TruncatedJsSession(ProbeSession):
        def __init__(self, target_url: str) -> None:
            super().__init__(target_url)
            self.range_requests: list[tuple[str, str]] = []

        def fork(self, **kwargs: object) -> _TruncatedJsSession:
            _ = kwargs
            return self

        def request(  # type: ignore[override]
            self,
            method: str,
            url: str,
            *,
            headers: dict[str, str] | None = None,
            **_kwargs: object,
        ) -> ProbeResponse:
            self._physical_request_counter.increment()
            if url == f"{base}/":
                return ProbeResponse(
                    method=method,
                    url=url,
                    status=200,
                    final_url=url,
                    elapsed_ms=1,
                    headers={"Content-Type": "text/html"},
                    body="<html><script src='/static/huge.js'></script></html>",
                )
            if url == f"{base}/static/huge.js":
                range_hdr = (headers or {}).get("Range", "")
                if range_hdr:
                    self.range_requests.append((url, range_hdr))
                    return ProbeResponse(
                        method=method,
                        url=url,
                        status=206,
                        final_url=url,
                        elapsed_ms=1,
                        headers={"Content-Type": "application/javascript"},
                        body="...tail...\n//# sourceMappingURL=huge.js.map\n",
                    )
                return ProbeResponse(
                    method=method,
                    url=url,
                    status=200,
                    final_url=url,
                    elapsed_ms=1,
                    headers={"Content-Type": "application/javascript"},
                    body="fetch('/api/head-endpoint');\n" + ("x" * 1024),
                    truncated=True,
                )
            if url == f"{base}/static/huge.js.map":
                return ProbeResponse(
                    method=method,
                    url=url,
                    status=200,
                    final_url=url,
                    elapsed_ms=1,
                    headers={"Content-Type": "application/json"},
                    body=huge_map,
                )
            return ProbeResponse(
                method=method,
                url=url,
                status=404,
                final_url=url,
                elapsed_ms=1,
                headers={"Content-Type": "text/plain"},
                body="not found",
            )

    session = _TruncatedJsSession(f"{base}/")
    result = run_recon(f"{base}/", max_pages=1, session=session, probe_reflections=False)
    assert len(session.range_requests) == 1
    assert session.range_requests[0][0] == f"{base}/static/huge.js"
    assert session.range_requests[0][1].startswith("bytes=-")
    urls = {str(item["url"]) for item in result.pages[0].request_templates}
    assert "/api/head-endpoint" in urls
    assert "/api/from-huge-tail-map" in urls
