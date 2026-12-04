from typing import Any
from uuid import UUID

import aiohttp
import pytest
from aiohttp import web
from pydantic import ValidationError
from pytest_aiohttp import AiohttpServer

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


@pytest.mark.parametrize("use_response", [False, True])
async def test_sku_http_contract(
    aiohttp_server: AiohttpServer, use_response: bool
) -> None:
    requests: list[tuple[str, str, object]] = []

    async def handler(request: web.Request) -> web.Response:
        assert request.headers["Authorization"] == "Bearer test-token"
        payload = await request.json() if request.can_read_body else None
        requests.append((request.method, request.path, payload))
        if request.method == "DELETE":
            return web.Response(status=204)
        if request.method == "GET" and request.path.endswith("/skus"):
            return web.json_response([SKU])
        return web.json_response(SKU, status=201 if request.method == "POST" else 200)

    app = web.Application()
    app.router.add_route("*", "/apis/admin/v1/{path:.*}", handler)
    server = await aiohttp_server(app)
    definition = SKUDefinition.model_validate(DEFINITION)
    expected = ClusterSKU.model_validate(SKU)
    async with AdminClient(
        base_url=server.make_url("/apis/admin/v1"), service_token="test-token"
    ) as client:
        assert await client.list_cluster_skus("dev") == [expected]
        sku = await client.get_cluster_sku("dev", SKU_ID)
        assert sku == expected
        request_definition = sku if use_response else definition
        assert await client.create_cluster_sku("dev", request_definition) == expected
        assert (
            await client.update_cluster_sku("dev", SKU_ID, request_definition)
            == expected
        )
        await client.delete_cluster_sku("dev", SKU_ID)
    path = "/apis/admin/v1/clusters/dev/skus"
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
