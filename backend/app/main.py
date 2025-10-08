"""
Cloud Security Assessment Agent - Main FastAPI Application
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
import uvicorn
from contextlib import asynccontextmanager

from app.core.config import settings
from app.core.database import engine, Base
from app.api.routes import security, reports, health


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan management"""
    # Startup
    print("Starting Cloud Security Assessment Agent...")

    # Create database tables
    Base.metadata.create_all(bind=engine)

    print("Database tables created successfully")
    yield

    # Shutdown
    print("Shutting down Cloud Security Assessment Agent...")


# Create FastAPI application
app = FastAPI(
    title="Cloud Security Assessment Agent",
    description="AI-powered cloud security vulnerability detection and remediation",
    version="1.0.0",
    lifespan=lifespan,
)

# Configure CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://frontend:3000",
        "https://cloud-security-frontend-qnrr63hptq-uc.a.run.app",
        "https://cloud-security-frontend-720994977357.us-central1.run.app",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include routers
app.include_router(health.router, prefix="/api/v1", tags=["health"])
app.include_router(security.router, prefix="/api/v1", tags=["security"])
app.include_router(reports.router, prefix="/api/v1", tags=["reports"])


@app.exception_handler(Exception)
async def global_exception_handler(request, exc):
    """Global exception handler"""
    return JSONResponse(
        status_code=500,
        content={
            "error": "Internal server error",
            "detail": (
                str(exc) if settings.DEBUG else "An unexpected error occurred"
            ),
        },
    )


if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host=settings.API_HOST,
        port=settings.API_PORT,
        reload=settings.DEBUG,
    )
