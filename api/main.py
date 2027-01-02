"""FastAPI application entry point for the optional AI-OSF web interface."""

from fastapi import FastAPI

from api.middleware import RequestBodyLimitMiddleware
from api.routes.writeups import router as writeups_router


def create_app() -> FastAPI:
    """Create and configure the AI-OSF API application."""
    app = FastAPI(
        title="AI-OSF API",
        description="Local API for the AI Offensive Security Framework.",
        version="0.1.0",
    )

    @app.get("/health", tags=["health"])
    def health_check() -> dict[str, str]:
        """Return the API health status."""
        return {"status": "ok"}

    app.add_middleware(RequestBodyLimitMiddleware)
    app.include_router(writeups_router)

    return app


app = create_app()
