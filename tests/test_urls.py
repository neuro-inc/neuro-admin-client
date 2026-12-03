import pytest
from yarl import URL

from neuro_admin_client import parse_admin_base_url


@pytest.mark.parametrize(
    "value",
    [
        "http://platform-admin:8080/apis/admin/v1",
        "https://[::1]:8080/admin",
        "https://example.test/encoded%3F%23",
    ],
)
def test_parse_admin_base_url(value: str) -> None:
    assert parse_admin_base_url(value) == URL(value)
    assert parse_admin_base_url(URL(value)) == URL(value)


@pytest.mark.parametrize(
    "value",
    [
        "",
        "/relative",
        "ftp://admin",
        "http:///missing-host",
        "https://admin:invalid",
        "https://xn--/admin",
        URL("https://xn--/admin", encoded=True),
        " https://admin",
        "https://admin\x00",
        "https://admin\x7f",
        "https://admin/path\x80",
        "https://admin/path\x9f",
        "https://untrusted:secret@admin",
        "https://@admin",
        "https://admin?",
        "https://admin#",
        "https://admin?token=secret",
        "https://admin#secret",
        URL("https://untrusted:secret@admin"),
    ],
)
def test_rejects_invalid_admin_base_url(value: str | URL) -> None:
    with pytest.raises(ValueError, match="^Platform Admin URL") as error:
        parse_admin_base_url(value)

    assert "secret" not in str(error.value)
