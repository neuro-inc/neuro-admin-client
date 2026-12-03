from unittest.mock import AsyncMock

import aiohttp
import pytest
from aiohttp import web
from pytest_aiohttp.plugin import AiohttpServer
from yarl import URL

from neuro_admin_client import AdminClient, InvalidPermissionResponse, Permission


@pytest.mark.parametrize(
    ("name", "encoded"),
    [
        ("alice", "alice"),
        ("alice/service-accounts/ci", "alice:service-accounts:ci"),
        (
            "alice/service-accounts/ci/service-accounts/nested",
            "alice:service-accounts:ci:service-accounts:nested",
        ),
    ],
)
async def test_get_user_permissions(
    aiohttp_server: AiohttpServer, name: str, encoded: str
) -> None:
    grant = Permission("cluster://example/config", "read")

    async def respond(request: web.Request) -> web.Response:
        assert request.headers["Authorization"] == "Bearer config-token"
        return web.json_response({"permissions": [grant.to_payload()]})

    app = web.Application()
    app.router.add_get(f"/users/{encoded}/permissions", respond)
    server = await aiohttp_server(app)
    async with AdminClient(
        base_url=server.make_url("/"), service_token="config-token"
    ) as admin:
        assert await admin.get_user_permissions(name) == [grant]


async def test_rejects_invalid_permission_listing(
    aiohttp_server: AiohttpServer,
) -> None:
    async def respond(request: web.Request) -> web.Response:
        return web.json_response({"permissions": [{"uri": "cluster:"}]})

    app = web.Application()
    app.router.add_get("/users/alice/permissions", respond)
    server = await aiohttp_server(app)
    async with AdminClient(base_url=server.make_url("/")) as admin:
        with pytest.raises(
            InvalidPermissionResponse, match="Invalid permission listing response"
        ):
            await admin.get_user_permissions("alice")


async def test_raises_for_permission_listing_error(
    aiohttp_server: AiohttpServer,
) -> None:
    async def respond(request: web.Request) -> web.Response:
        return web.json_response({"error": "User not found"}, status=404)

    app = web.Application()
    app.router.add_get("/users/alice/permissions", respond)
    server = await aiohttp_server(app)
    async with AdminClient(base_url=server.make_url("/")) as admin:
        with pytest.raises(aiohttp.ClientResponseError) as exc_info:
            await admin.get_user_permissions("alice")
    assert exc_info.value.status == 404
    assert exc_info.value.message == "User not found"


@pytest.mark.parametrize("status", [200, 403])
async def test_get_missing_user_permissions(
    aiohttp_server: AiohttpServer, status: int
) -> None:
    name = "alice/service-accounts/ci"
    permission = Permission("cluster://example/config", "read")
    payload = [{"uri": "cluster://example/config", "action": "read"}]
    expected = [permission] if status == 403 else []

    async def respond(request: web.Request) -> web.Response:
        assert request.headers["Authorization"] == "Bearer config-token"
        assert await request.json() == payload
        return web.json_response(
            {"missing": payload if status == 403 else []},
            status=status,
            headers={"X-Apolo-Permissions-Evaluated": "true"},
        )

    app = web.Application()
    app.router.add_post("/users/alice:service-accounts:ci/permissions/check", respond)
    server = await aiohttp_server(app)
    async with AdminClient(
        base_url=server.make_url("/"), service_token="config-token"
    ) as admin:
        assert await admin.get_missing_user_permissions(name, (permission,)) == expected
        assert await admin.get_missing_permissions(name, payload=payload) == expected


async def test_get_missing_user_permissions_without_url() -> None:
    permission = Permission("cluster://example/config", "read")
    async with AdminClient(base_url=None) as admin:
        assert await admin.get_missing_user_permissions("alice", [permission]) == []


@pytest.mark.parametrize("delimiter", ["?", "#", "?key=value", "#fragment"])
def test_from_raw_uri_rejects_query_or_fragment(delimiter: str) -> None:
    with pytest.raises(ValueError, match="query or fragment"):
        Permission.from_raw_uri(f"disk://cluster/org/disk{delimiter}", "read")


def test_from_raw_uri_accepts_encoded_delimiters() -> None:
    uri = "disk://cluster/org/disk%3F%23"
    assert Permission.from_raw_uri(uri, "read").to_payload()["uri"] == uri


async def test_get_missing_required_permissions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    required = Permission("cluster://example", "read")
    allowed = Permission("disk://example/org/allowed", "read")
    denied = Permission("disk://example/org/denied", "read")
    denied_alternative = Permission("disk://example/org/alternative", "read")
    check = AsyncMock(return_value=[required, denied, denied_alternative])
    async with AdminClient(base_url=URL("http://localhost")) as admin:
        monkeypatch.setattr(admin, "get_missing_user_permissions", check)
        assert await admin.get_missing_required_permissions(
            "alice", [required, [allowed, denied], [denied_alternative]]
        ) == [required, denied_alternative]
    check.assert_awaited_once_with(
        "alice", [required, allowed, denied, denied_alternative]
    )


@pytest.mark.parametrize(
    ("payload", "content_type"),
    [
        (b'{"missing": [null]}', "application/json"),
        (b'{"missing": [{"uri": "disk:", "action": "invalid"}]}', "application/json"),
        (b"{invalid-json", "application/json"),
        (b"unavailable", "text/plain"),
    ],
)
async def test_rejects_invalid_permission_check_response(
    aiohttp_server: AiohttpServer, payload: bytes, content_type: str
) -> None:
    async def respond(request: web.Request) -> web.Response:
        return web.Response(body=payload, content_type=content_type)

    app = web.Application()
    app.router.add_post("/users/alice/permissions/check", respond)
    server = await aiohttp_server(app)
    async with AdminClient(base_url=server.make_url("/")) as admin:
        with pytest.raises(
            InvalidPermissionResponse, match="Invalid permission check response"
        ):
            await admin.get_missing_user_permissions(
                "alice", [Permission("disk://example", "read")]
            )


@pytest.mark.parametrize("base_url", [None, URL("http://localhost")])
async def test_empty_alternative_group_is_invalid(base_url: URL | None) -> None:
    async with AdminClient(base_url=base_url) as admin:
        with pytest.raises(ValueError, match="alternative groups must not be empty"):
            await admin.get_missing_required_permissions(
                "alice", [[], Permission("disk://example", "read")]
            )


async def test_dummy_client_accepts_valid_requirements() -> None:
    async with AdminClient(base_url=None) as admin:
        assert (
            await admin.get_missing_required_permissions(
                "alice", [[Permission("disk://example", "read")]]
            )
            == []
        )


@pytest.mark.parametrize("status", [403, 502])
async def test_non_object_permission_http_error_keeps_status(
    aiohttp_server: AiohttpServer, status: int
) -> None:
    async def respond(request: web.Request) -> web.Response:
        return web.Response(
            body=b"null", content_type="application/json", status=status
        )

    app = web.Application()
    app.router.add_post("/users/alice/permissions/check", respond)
    server = await aiohttp_server(app)
    async with AdminClient(base_url=server.make_url("/")) as admin:
        with pytest.raises(aiohttp.ClientResponseError) as exc_info:
            await admin.get_missing_user_permissions(
                "alice", [Permission("disk://example", "read")]
            )
    assert exc_info.value.status == status
