from datetime import datetime, timezone

import pytest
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


async def test_bulk_runtime_http_contract(aiohttp_server: AiohttpServer) -> None:
    calls: list[dict[str, str]] = []

    async def handler(request: web.Request) -> web.Response:
        assert request.path == "/apis/admin/v1/clusters/dev/quota_profiles/runtime"
        assert request.headers["Authorization"] == "Bearer test-token"
        calls.append(dict(request.query))
        org = request.query.get("next_org_name")
        return web.json_response(
            {
                "cluster_name": "dev",
                "items": []
                if org
                else [
                    {
                        "cluster_name": "dev",
                        "org_name": "first",
                        "revision": 0,
                        "effective_profile": None,
                        "next_transition": None,
                        "evaluated_at": "2026-12-21T00:00:00+00:00",
                        "future_field": True,
                    }
                ],
                "next_org_name": None if org else "first",
                "future_field": True,
            }
        )

    app = web.Application()
    app.router.add_get("/{path:.*}", handler)
    server = await aiohttp_server(app)
    async with AdminClient(
        base_url=server.make_url("/apis/admin/v1"), service_token="test-token"
    ) as client:
        page = await client.list_cluster_quota_runtime("dev", page_size=1)
        assert page.items[0].effective_profile is None
        assert page.items[0].evaluated_at == datetime(2026, 12, 21, tzinfo=timezone.utc)
        following = await client.list_cluster_quota_runtime(
            "dev", next_org_name=page.next_org_name, page_size=1
        )
        assert following.items == ()
        assert following.next_org_name is None
    assert calls == [{"page_size": "1"}, {"page_size": "1", "next_org_name": "first"}]


async def test_dummy_bulk_runtime() -> None:
    client = AdminClientDummy()
    page = await client.list_cluster_quota_runtime(
        client.DUMMY_ORG_CLUSTER.cluster_name
    )
    assert len(page.items) == 1
    assert page.items[0].effective_profile is not None
    assert "assignments" not in page.items[0].model_dump()
    following = await client.list_cluster_quota_runtime(
        page.cluster_name, next_org_name=page.items[-1].org_name
    )
    assert following.items == ()


@pytest.mark.parametrize("cluster", ["..", "dev/../other", "dev?query", "dev\x00"])
async def test_bulk_runtime_rejects_unsafe_cluster(cluster: str) -> None:
    with pytest.raises(ValueError, match="single URL-safe path segment"):
        await AdminClientDummy().list_cluster_quota_runtime(cluster)


@pytest.mark.parametrize("page_size", [0, 101, True])
async def test_bulk_runtime_rejects_invalid_page_size(page_size: int) -> None:
    with pytest.raises(ValueError, match="page_size"):
        await AdminClientDummy().list_cluster_quota_runtime(
            "default", page_size=page_size
        )


async def test_bulk_runtime_rejects_nul_cursor() -> None:
    with pytest.raises(ValueError, match="NUL"):
        await AdminClientDummy().list_cluster_quota_runtime(
            "default", next_org_name="org\x00"
        )
