from datetime import datetime, timezone

from aiohttp import web
from pytest_aiohttp import AiohttpServer

from neuro_admin_client import AdminClient, AdminClientDummy


async def test_runtime_http_contract(aiohttp_server: AiohttpServer) -> None:
    async def handler(request: web.Request) -> web.Response:
        assert (
            request.path
            == "/apis/admin/v1/clusters/dev/orgs/org/quota_profiles/runtime"
        )
        assert request.headers["Authorization"] == "Bearer test-token"
        return web.json_response(
            {
                "cluster_name": "dev",
                "org_name": "org",
                "revision": 0,
                "assignments": [],
                "effective_profile": None,
                "evaluated_at": "2026-12-21T00:00:00+00:00",
                "future_field": True,
            }
        )

    app = web.Application()
    app.router.add_get("/{path:.*}", handler)
    server = await aiohttp_server(app)
    async with AdminClient(
        base_url=server.make_url("/apis/admin/v1"), service_token="test-token"
    ) as client:
        view = await client.get_org_quota_runtime("dev", "org")
    assert view.revision == 0
    assert view.evaluated_at == datetime(2026, 12, 21, tzinfo=timezone.utc)


async def test_dummy_runtime_retains_profile() -> None:
    client = AdminClientDummy()
    view = await client.get_org_quota_runtime("default", "org")
    assert view.cluster_name == "default"
    assert view.org_name == "org"
    assert view.effective_profile is not None
    assert view.evaluated_at.tzinfo is not None
