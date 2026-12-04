from decimal import Decimal
from typing import Any
from uuid import UUID

import aiohttp
import pytest
from aiohttp import web
from pydantic import ValidationError
from pytest_aiohttp import AiohttpServer

from neuro_admin_client import AdminClient, AdminClientDummy, ProfileDefinition


PROFILE_ID = UUID("bb850b7a-5a39-4a06-bc72-91e415187b2f")
DEFINITION: dict[str, Any] = {
    "name": "dev-cpu",
    "cluster_name": "dev",
    "quotas": [
        {
            "name": "cpu",
            "selectors": [{"service": "compute", "metric": "cpu"}],
            "expected_unit": "count",
            "limit": "4.0000000000000000001",
            "mode": "hard",
        }
    ],
}
PROFILE: dict[str, Any] = {
    **DEFINITION,
    "id": str(PROFILE_ID),
    "version": 1,
    "status": "draft",
    "created_at": "2026-12-01T00:00:00Z",
    "updated_at": "2026-12-01T00:00:00Z",
    "confirmed_at": None,
    "source_id": None,
    "preview": [
        {
            "quota": "cpu",
            "sku_ids": [],
            "empty_selector_indexes": [0],
            "incompatible_sku_ids": [],
        }
    ],
}


@pytest.mark.parametrize("use_response", [False, True])
async def test_profile_http_contract(
    aiohttp_server: AiohttpServer, use_response: bool
) -> None:
    requests: list[tuple[str, str, object]] = []
    snapshot = {key: value for key, value in PROFILE.items() if key != "preview"}
    audit = {
        "id": 1,
        "profile_id": str(PROFILE_ID),
        "actor": "admin",
        "action": "create",
        "recorded_at": "2026-12-01T00:00:00Z",
        "before": None,
        "after": snapshot,
    }

    async def handler(request: web.Request) -> web.Response:
        assert request.headers["Authorization"] == "Bearer test-token"
        body = await request.json() if request.can_read_body else None
        requests.append((request.method, request.path, body))
        if request.method == "DELETE":
            return web.Response(status=204)
        if request.path.endswith("/audit"):
            return web.json_response([audit])
        if request.method == "GET" and request.path.endswith("/quota_profiles"):
            return web.json_response([PROFILE])
        return web.json_response(
            PROFILE, status=201 if request.method == "POST" else 200
        )

    app = web.Application()
    app.router.add_route("*", "/apis/admin/v1/{path:.*}", handler)
    server = await aiohttp_server(app)
    definition = ProfileDefinition.model_validate(DEFINITION)
    async with AdminClient(
        base_url=server.make_url("/apis/admin/v1"), service_token="test-token"
    ) as client:
        profiles = await client.list_quota_profiles()
        assert profiles[0].quotas[0].limit == Decimal("4.0000000000000000001")
        assert profiles[0].preview[0].empty_selector_indexes == (0,)
        profile = await client.get_quota_profile(PROFILE_ID)
        assert profile.id == PROFILE_ID
        request_definition = profile if use_response else definition
        assert (
            await client.create_quota_profile(request_definition)
        ).as_definition() == definition
        await client.update_quota_profile(PROFILE_ID, request_definition)
        await client.duplicate_quota_profile(PROFILE_ID)
        await client.duplicate_quota_profile(PROFILE_ID, name="copy")
        await client.confirm_quota_profile(PROFILE_ID)
        await client.delete_quota_profile(PROFILE_ID)
        history = await client.get_quota_profile_audit(PROFILE_ID)
        assert history[0].before is None
        assert history[0].after is not None
        assert history[0].after.as_definition() == definition
    base = "/apis/admin/v1/quota_profiles"
    path = f"{base}/{PROFILE_ID}"
    assert requests == [
        ("GET", base, None),
        ("GET", path, None),
        ("POST", base, DEFINITION),
        ("PUT", path, DEFINITION),
        ("POST", path + "/duplicate", {}),
        ("POST", path + "/duplicate", {"name": "copy"}),
        ("POST", path + "/confirm", None),
        ("DELETE", path, None),
        ("GET", path + "/audit", None),
    ]


@pytest.mark.parametrize("status", [400, 401, 403, 404])
async def test_profile_errors(aiohttp_server: AiohttpServer, status: int) -> None:
    async def handler(request: web.Request) -> web.Response:
        return web.json_response({"error": "profile operation denied"}, status=status)

    app = web.Application()
    app.router.add_post("/quota_profiles/{id}/confirm", handler)
    server = await aiohttp_server(app)
    async with AdminClient(base_url=server.make_url("/")) as client:
        with pytest.raises(
            aiohttp.ClientResponseError, match="profile operation denied"
        ) as error:
            await client.confirm_quota_profile(PROFILE_ID)
        assert error.value.status == status


@pytest.mark.parametrize("limit", [4, 4.5, True, "-1", "NaN", "Infinity"])
def test_invalid_limits(limit: object) -> None:
    payload = {**DEFINITION, "quotas": [{**DEFINITION["quotas"][0], "limit": limit}]}
    with pytest.raises(ValidationError):
        ProfileDefinition.model_validate(payload)


async def test_dummy_quota_profiles_without_an_api() -> None:
    async with AdminClient(base_url=None) as client:
        assert isinstance(client, AdminClientDummy)
        profiles = await client.list_quota_profiles()
        profile = profiles.pop()
        definition = profile.as_definition()
        assert await client.list_quota_profiles() == [profile]
        assert await client.get_quota_profile(profile.id) == profile
        assert await client.create_quota_profile(definition) == profile
        assert await client.update_quota_profile(profile.id, definition) == profile
        assert await client.duplicate_quota_profile(profile.id) == profile
        assert await client.confirm_quota_profile(profile.id) == profile
        await client.delete_quota_profile(profile.id)
        history = await client.get_quota_profile_audit(profile.id)
        assert history[0].after is not None
        assert history[0].after.as_definition() == definition
        # Returned fixtures can be serialized like real API responses.
        assert history[0].model_dump(mode="json")["after"]["quotas"][0]["limit"] == "4"


@pytest.mark.parametrize(
    "anchor", [0, "1796083200", "2026-12-01T00:00:00", "2026-12-01T00:00:00+02:00"]
)
def test_invalid_fixed_anchor(anchor: object) -> None:
    payload = {
        **DEFINITION,
        "quotas": [
            {
                **DEFINITION["quotas"][0],
                "window": {
                    "kind": "fixed",
                    "duration_seconds": 86400,
                    "anchor": anchor,
                },
            }
        ],
    }
    with pytest.raises(ValidationError):
        ProfileDefinition.model_validate(payload)


@pytest.mark.parametrize(
    "window",
    [
        {"kind": "rolling", "duration_seconds": 3600},
        {
            "kind": "fixed",
            "duration_seconds": 86400,
            "anchor": "2026-12-01T00:00:00+00:00",
        },
    ],
)
def test_window_serialization(window: dict[str, object]) -> None:
    payload = {**DEFINITION, "quotas": [{**DEFINITION["quotas"][0], "window": window}]}
    definition = ProfileDefinition.model_validate(payload)
    assert definition.model_dump(mode="json", exclude_none=True) == payload
