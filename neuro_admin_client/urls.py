from yarl import URL


def parse_admin_base_url(value: str | URL) -> URL:
    """Parse and validate an Admin API base URL.

    Pass the raw string to detect empty query or fragment delimiters.
    """
    msg = "Platform Admin URL is invalid."
    try:
        raw = str(value)
        if any(c.isspace() or ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in raw):
            raise ValueError(msg)
        url = value if isinstance(value, URL) else URL(value)
        host = url.host
        _ = url.port
    except ValueError:
        raise ValueError(msg) from None

    if url.scheme not in {"http", "https"} or not host:
        msg = "Platform Admin URL must use HTTP or HTTPS and have a host."
        raise ValueError(msg)
    if "?" in raw or "#" in raw:
        msg = "Platform Admin URL must not contain a query or fragment."
        raise ValueError(msg)
    authority = raw.partition("://")[2].split("/", 1)[0]
    if "@" in authority or url.raw_user is not None or url.raw_password is not None:
        msg = "Platform Admin URL must not contain credentials."
        raise ValueError(msg)
    return url
