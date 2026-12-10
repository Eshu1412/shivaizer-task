"""FastAPI application entrypoint for Shivaizer ERP AI Copilot."""
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from app.auth.router import router as auth_router
from app.config import Settings, get_settings
from app.copilot.planner import CopilotPlanner
from app.copilot.router import router as copilot_router
from app.db.tenant_router import TenantDatabaseRouter


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    db_router = TenantDatabaseRouter(settings)
    app.state.db_router = db_router
    app.state.copilot_planner = CopilotPlanner(settings, db_router)
    try:
        yield
    finally:
        db_router.close()


def create_app(settings_override: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI application."""
    settings = settings_override or get_settings()

    @asynccontextmanager
    async def custom_lifespan(app: FastAPI):
        db_router = TenantDatabaseRouter(settings)
        app.state.db_router = db_router
        app.state.copilot_planner = CopilotPlanner(settings, db_router)
        try:
            yield
        finally:
            db_router.close()

    app = FastAPI(
        title="Shivaizer ERP AI Copilot API",
        version="1.0.0",
        lifespan=custom_lifespan if settings_override else lifespan,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list(),
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.include_router(auth_router)
    app.include_router(copilot_router)

    @app.get("/api/health")
    def health(cfg: Settings = Depends(lambda: settings)) -> dict[str, str]:
        return {"status": "ok", "db_mode": cfg.db_mode, "llm_mode": cfg.llm_mode}

    static_dir = settings.resolved_static_dir()
    if static_dir is not None and static_dir.is_dir():
        index_file = (static_dir / "index.html").resolve()

        @app.get("/{full_path:path}", include_in_schema=False)
        def serve_spa(full_path: str) -> FileResponse:
            if full_path == "api" or full_path.startswith("api/"):
                raise HTTPException(status_code=404, detail="Not Found")
            if full_path:
                candidate = (static_dir / full_path).resolve()
                if candidate.is_file() and candidate.is_relative_to(static_dir):
                    return FileResponse(candidate)
            if index_file.is_file():
                return FileResponse(index_file)
            raise HTTPException(status_code=404, detail="Frontend bundle not found")

    return app


app = create_app()
