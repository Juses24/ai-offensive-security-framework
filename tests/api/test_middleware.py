"""Tests for the HTTP request body size limit middleware."""

import pytest

from api.middleware import RequestBodyLimitMiddleware
from tools.writeup_input import MAX_WRITEUP_SIZE_BYTES


@pytest.mark.anyio
async def test_rejects_oversized_body_without_content_length():
    responses = []
    app_called = False

    async def app(scope, receive, send):
        nonlocal app_called
        app_called = True

    chunks = [
        {
            "type": "http.request",
            "body": b"x" * (MAX_WRITEUP_SIZE_BYTES // 2),
            "more_body": True,
        },
        {
            "type": "http.request",
            "body": b"x" * (MAX_WRITEUP_SIZE_BYTES // 2 + 1),
            "more_body": False,
        },
    ]

    async def receive():
        return chunks.pop(0)

    async def send(message):
        responses.append(message)

    middleware = RequestBodyLimitMiddleware(app)
    await middleware(
        {"type": "http", "headers": []},
        receive,
        send,
    )

    assert not app_called
    assert responses[0]["status"] == 413


@pytest.mark.anyio
async def test_accepts_body_without_content_length_within_limit():
    app_called = False

    async def app(scope, receive, send):
        nonlocal app_called
        app_called = True
        message = await receive()
        assert message["body"] == b"small body"

    async def receive():
        return {
            "type": "http.request",
            "body": b"small body",
            "more_body": False,
        }

    async def send(message):
        pass

    middleware = RequestBodyLimitMiddleware(app)
    await middleware(
        {"type": "http", "headers": []},
        receive,
        send,
    )

    assert app_called


@pytest.mark.anyio
async def test_rejects_declared_oversized_body_without_reading():
    responses = []
    receive_called = False
    app_called = False

    async def app(scope, receive, send):
        nonlocal app_called
        app_called = True

    async def receive():
        nonlocal receive_called
        receive_called = True
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        responses.append(message)

    middleware = RequestBodyLimitMiddleware(app)
    await middleware(
        {
            "type": "http",
            "headers": [
                (
                    b"content-length",
                    str(MAX_WRITEUP_SIZE_BYTES + 1).encode(),
                )
            ],
        },
        receive,
        send,
    )

    assert not receive_called
    assert not app_called
    assert responses[0]["status"] == 413


@pytest.mark.anyio
async def test_rejects_invalid_content_length():
    responses = []
    app_called = False

    async def app(scope, receive, send):
        nonlocal app_called
        app_called = True

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        responses.append(message)

    middleware = RequestBodyLimitMiddleware(app)
    await middleware(
        {
            "type": "http",
            "headers": [(b"content-length", b"invalid")],
        },
        receive,
        send,
    )

    assert not app_called
    assert responses[0]["status"] == 400
