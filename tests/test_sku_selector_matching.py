from uuid import UUID

import pytest

from neuro_admin_client import ClusterSKU, SKUMetric, SKUSelector


SKU = ClusterSKU(
    id=UUID(int=1),
    cluster_name="dev",
    service="compute",
    tier="default",
    name="cpu-allocation",
    metric=SKUMetric(name="cpu", unit="count"),
    internal_metric=SKUMetric(name="millicpu", unit="count"),
)


@pytest.mark.parametrize(
    ("fields", "expected"),
    [
        ({"sku_id": str(SKU.id)}, True),
        ({"sku_id": str(UUID(int=2))}, False),
        ({"cluster_name": "dev"}, True),
        ({"cluster_name": "other"}, False),
        ({"service": "compute"}, True),
        ({"service": "ai"}, False),
        ({"tier": "default"}, True),
        ({"tier": "other"}, False),
        ({"metric": "cpu"}, True),
        ({"metric": "count"}, False),
        ({"metric": "CPU"}, False),
        ({"metric": " cpu "}, False),
        ({"metric": "c*"}, False),
        ({"internal_metric": "millicpu"}, True),
        ({"internal_metric": "cpu"}, False),
        ({"service": "compute", "tier": "default", "metric": "cpu"}, True),
        ({"service": "compute", "tier": "other", "metric": "cpu"}, False),
        ({"cluster_name": "dev", "internal_metric": "millicpu"}, True),
    ],
)
def test_selector_matches_admin_contract(
    fields: dict[str, str], expected: bool
) -> None:
    assert SKUSelector.model_validate(fields).matches(SKU) is expected
