"""FastAPI application entrypoint for Shivaizer ERP AI Copilot."""
from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from app.auth.router import router as auth_router
from app.config import Settings, get_settings
from app.copilot.planner import CopilotPlanner
from app.copilot.router import router as copilot_router
from app.db.tenant_router import TenantDatabaseRouter


def create_app(settings_override: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI application."""
    settings = settings_override or get_settings()

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        db_router = TenantDatabaseRouter(settings)
        application.state.db_router = db_router
        application.state.copilot_planner = CopilotPlanner(settings, db_router)
        try:
            yield
        finally:
            db_router.close()

    app = FastAPI(
        title="Shivaizer ERP AI Copilot API",
        version="1.0.0",
        lifespan=lifespan,
    )
    if settings_override is not None:
        app.dependency_overrides[get_settings] = lambda: settings_override

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list(),
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Tenant-ID"],
    )
    app.include_router(auth_router)
    app.include_router(copilot_router)

    @app.get("/api/health")
    def health(cfg: Settings = Depends(get_settings)) -> dict[str, str]:
        return {"status": "ok", "db_mode": cfg.db_mode, "llm_mode": cfg.llm_mode}

    static_dir = settings.resolved_static_dir()
    if static_dir is not None and static_dir.is_dir():
        resolved_static = static_dir.resolve()
        index_file = (resolved_static / "index.html").resolve()

        @app.get("/{full_path:path}", include_in_schema=False)
        def serve_spa(full_path: str) -> FileResponse:
            if full_path == "api" or full_path.startswith("api/"):
                raise HTTPException(status_code=404, detail="Not Found")
            if full_path:
                req_parts = Path(full_path).parts
                if any(part.startswith(".") and part != ".well-known" for part in req_parts):
                    raise HTTPException(status_code=404, detail="Not Found")
                candidate = (resolved_static / full_path).resolve()
                if candidate.is_file() and candidate.is_relative_to(resolved_static):
                    return FileResponse(candidate)
            if index_file.is_file():
                return FileResponse(index_file)
            raise HTTPException(status_code=404, detail="Frontend bundle not found")

    return app


app = create_app()
