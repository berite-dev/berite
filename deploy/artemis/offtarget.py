

# Berite (appended to artemis/http_requests.py): a request run.py's proxy refuses as off-target is a 403 answer, not
# an exception, so the module skips that URL instead of crashing its task.
_berite_request = request


def request(method_name: str, url: str, *args: Any, **kwargs: Any) -> HTTPResponse:  # type: ignore[no-redef]
    try:
        return _berite_request(method_name, url, *args, **kwargs)
    except requests.exceptions.ProxyError as e:
        if "403 off-target" not in str(e):
            raise
        return HTTPResponse(status_code=403, content_bytes=b"", encoding="utf-8", is_redirect=False, url=url, headers={})
