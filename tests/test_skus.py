from collections.abc import Awaitable
from typing import Any, cast
from unittest.mock import patch
from uuid import UUID

import aiohttp
import pytest
from aiohttp import web
from pydantic import ValidationError
from pytest_aiohttp import AiohttpServer
from yarl import URL

from neuro_admin_client import AdminClient, AdminClientDummy, ClusterSKU, SKUDefinition


SKU_ID = UUID("00000000-0000-0000-0000-000000000123")
DEFINITION: dict[str, Any] = {
    "name": "cpu-allocation",
    "service": "compute",
    "tier": "default",
    "metric": {"name": "cpu", "unit": "count"},
    "internal_metric": {"name": "millicpu", "unit": "count"},
    "description": None,
}
SKU = {**DEFINITION, "id": str(SKU_ID), "cluster_name": "dev"}


@pytest.mark.parametrize("cluster_name", ["dev", "us-east-1", "cluster.example"])
@pytest.mark.parametrize("use_response", [False, True])
@pytest.mark.parametrize("extra_fields", [False, True])
async def test_sku_http_contract(
    aiohttp_server: AiohttpServer,
    use_response: bool,
    cluster_name: str,
    extra_fields: bool,
) -> None:
    requests: list[tuple[str, str, object]] = []
    sku_payload = {**SKU, "cluster_name": cluster_name}

    expected = ClusterSKU.model_validate(sku_payload)
    if extra_fields:
        sku_payload = {
            **sku_payload,
            "future": True,
            "metric": {**DEFINITION["metric"], "future": True},
            "internal_metric": {**DEFINITION["internal_metric"], "future": True},
        }

    async def handler(request: web.Request) -> web.Response:
        assert request.headers["Authorization"] == "Bearer test-token"
        payload = await request.json() if request.can_read_body else None
        requests.append((request.method, request.path, payload))
        if request.method == "DELETE":
            return web.Response(status=204)
        if request.method == "GET" and request.path.endswith("/skus"):
            return web.json_response([sku_payload])
        return web.json_response(
            sku_payload, status=201 if request.method == "POST" else 200
        )

    app = web.Application()
    app.router.add_route("*", "/apis/admin/v1/{path:.*}", handler)
    server = await aiohttp_server(app)
    definition = SKUDefinition.model_validate(DEFINITION)
    async with AdminClient(
        base_url=server.make_url("/apis/admin/v1"), service_token="test-token"
    ) as client:
        assert await client.list_cluster_skus(cluster_name) == [expected]
        sku = await client.get_cluster_sku(cluster_name, SKU_ID)
        assert sku == expected
        request_definition = sku if use_response else definition
        assert (
            await client.create_cluster_sku(cluster_name, request_definition)
            == expected
        )
        assert (
            await client.update_cluster_sku(cluster_name, SKU_ID, request_definition)
            == expected
        )
        await client.delete_cluster_sku(cluster_name, SKU_ID)
    path = f"/apis/admin/v1/clusters/{cluster_name}/skus"
    assert requests == [
        ("GET", path, None),
        ("GET", f"{path}/{SKU_ID}", None),
        ("POST", path, DEFINITION),
        ("PUT", f"{path}/{SKU_ID}", DEFINITION),
        ("DELETE", f"{path}/{SKU_ID}", None),
    ]
    assert expected.as_definition() == definition
    assert expected.as_definition().model_dump(mode="json") == DEFINITION


@pytest.mark.parametrize("status", [400, 401, 403, 404, 409])
async def test_sku_server_errors(aiohttp_server: AiohttpServer, status: int) -> None:
    async def handler(request: web.Request) -> web.Response:
        return web.json_response({"error": "SKU cannot be deleted"}, status=status)

    app = web.Application()
    app.router.add_delete("/clusters/dev/skus/{id}", handler)
    server = await aiohttp_server(app)
    async with AdminClient(base_url=server.make_url("/")) as client:
        with pytest.raises(
            aiohttp.ClientResponseError, match="SKU cannot be deleted"
        ) as error:
            await client.delete_cluster_sku("dev", SKU_ID)
        assert error.value.status == status


@pytest.mark.parametrize("operation", ["list", "get", "create", "update", "delete"])
@pytest.mark.parametrize(
    "cluster_name",
    [
        "",
        ".",
        "..",
        "dev/../other",
        "../other",
        "/other",
        "dev%2F..%2Fother",
        "dev\\..\\other",
        "dev?other",
        "dev#other",
        "dev\n",
        " dev",
        "dev\x00",
        "dev\x7f",
        "dev\x85",
    ],
)
async def test_invalid_cluster_never_sends_sku_request(
    operation: str, cluster_name: str
) -> None:
    definition = SKUDefinition.model_validate(DEFINITION)
    async with AdminClient(
        base_url=URL("https://admin.example/apis/admin/v1")
    ) as client:
        call: Awaitable[object]
        if operation == "list":
            call = client.list_cluster_skus(cluster_name)
        elif operation == "get":
            call = client.get_cluster_sku(cluster_name, SKU_ID)
        elif operation == "create":
            call = client.create_cluster_sku(cluster_name, definition)
        elif operation == "update":
            call = client.update_cluster_sku(cluster_name, SKU_ID, definition)
        else:
            call = client.delete_cluster_sku(cluster_name, SKU_ID)
        with (
            patch.object(client, "_request") as request,
            pytest.raises(ValueError, match="Cluster name"),
        ):
            await call
        request.assert_not_called()


@pytest.mark.parametrize(
    "changes",
    [
        {"service": "unknown"},
        {"name": ""},
        {"tier": 123},
        {"metric": {"name": "cpu", "unit": "unknown"}},
        {"internal_metric": {"name": "cpu", "unit": 123}},
        {"id": str(SKU_ID)},
        {"cluster_name": "other"},
    ],
)
def test_sku_definition_rejects_invalid_fields(changes: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        SKUDefinition.model_validate({**DEFINITION, **changes})


async def test_dummy_skus_are_usable_without_api() -> None:
    async with AdminClient(base_url=None) as client:
        assert isinstance(client, AdminClientDummy)
        sku = (await client.list_cluster_skus("default"))[0]
        assert await client.get_cluster_sku("default", sku.id) == sku
        definition = sku.as_definition()
        assert await client.create_cluster_sku("default", definition) == sku
        assert await client.update_cluster_sku("default", sku.id, definition) == sku
        await client.delete_cluster_sku("default", sku.id)
        assert sku.model_dump(mode="json")["metric"]["unit"] == "count"
        profile = (await client.list_quota_profiles())[0]
        quota = profile.quotas[0]
        assert quota.selectors[0].service == sku.service
        assert quota.selectors[0].metric == sku.metric.name
        assert quota.expected_unit == sku.metric.unit
        assert profile.preview[0].sku_ids == (sku.id,)
        assert profile.preview[0].empty_selector_indexes == ()
        assert profile.preview[0].incompatible_sku_ids == ()


@pytest.mark.parametrize("operation", ["get", "update", "delete"])
@pytest.mark.parametrize(
    "sku_id", ["../other", "../../..", "id?query", "id#fragment", "not-a-uuid"]
)
async def test_invalid_sku_id_never_sends_request(operation: str, sku_id: str) -> None:
    # Deliberately bypass static typing to exercise inputs from untyped callers.
    invalid_id = cast(UUID, sku_id)
    async with AdminClient(base_url=URL("https://admin.example")) as client:
        call: Awaitable[object]
        if operation == "get":
            call = client.get_cluster_sku("dev", invalid_id)
        elif operation == "update":
            call = client.update_cluster_sku(
                "dev", invalid_id, SKUDefinition.model_validate(DEFINITION)
            )
        else:
            call = client.delete_cluster_sku("dev", invalid_id)
        with (
            patch.object(client, "_request") as request,
            pytest.raises(ValueError, match="UUID"),
        ):
            await call
        request.assert_not_called()


@pytest.mark.parametrize("metric", ["metric", "internal_metric"])
def test_sku_request_rejects_unknown_nested_fields(metric: str) -> None:
    with pytest.raises(ValidationError):
        SKUDefinition.model_validate(
            {**DEFINITION, metric: {**DEFINITION[metric], "future": True}}
        )
