"""Tests for the optional AI-OSF FastAPI application."""

import pytest

pytest.importorskip("fastapi")

from api.main import create_app


def test_create_app_metadata() -> None:
    app = create_app()

    assert app.title == "AI-OSF API"
    assert app.version == "0.1.0"


def test_health_endpoint() -> None:
    app = create_app()

    route = next(
        route
        for route in app.routes
        if getattr(route, "path", None) == "/health"
    )

    assert "GET" in route.methods
    assert route.endpoint() == {"status": "ok"}
