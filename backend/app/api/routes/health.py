"""
Health check endpoints
"""

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.database import get_db, get_redis
from app.core.config import settings
from datetime import datetime

router = APIRouter()


@router.get("/health")
async def health_check():
    """Basic health check endpoint"""
    return {
        "status": "healthy",
        "timestamp": datetime.utcnow().isoformat(),
        "version": "1.0.0",
        "service": "cloud-security-assessment-agent",
    }


@router.get("/health/detailed")
async def detailed_health_check(
    db: AsyncSession = Depends(get_db), redis=Depends(get_redis)
):
    """Detailed health check with database and Redis connectivity"""
    health_status = {
        "status": "healthy",
        "timestamp": datetime.utcnow().isoformat(),
        "version": "1.0.0",
        "service": "cloud-security-assessment-agent",
        "components": {},
    }

    # Check database connectivity
    try:
        await db.execute("SELECT 1")
        health_status["components"]["database"] = {
            "status": "healthy",
            "url": (
                settings.DATABASE_URL.split("@")[-1]
                if "@" in settings.DATABASE_URL
                else "configured"
            ),
        }
    except Exception as e:
        health_status["components"]["database"] = {
            "status": "unhealthy",
            "error": str(e),
        }
        health_status["status"] = "degraded"

    # Check Redis connectivity
    try:
        await redis.ping()
        health_status["components"]["redis"] = {
            "status": "healthy",
            "url": settings.REDIS_URL,
        }
    except Exception as e:
        health_status["components"]["redis"] = {
            "status": "unhealthy",
            "error": str(e),
        }
        health_status["status"] = "degraded"

    # Check external services
    health_status["components"]["external_services"] = {
        "gemini_api": (
            "configured" if settings.GEMINI_API_KEY else "not_configured"
        ),
        "gcp": "configured" if settings.GCP_PROJECT_ID else "not_configured",
        "aws": "configured" if settings.AWS_ACCESS_KEY_ID else "not_configured",
        "databricks": (
            "configured" if settings.DATABRICKS_HOST else "not_configured"
        ),
    }

    return health_status


@router.get("/health/ready")
async def readiness_check(db: AsyncSession = Depends(get_db)):
    """Readiness check for Kubernetes/container orchestration"""
    try:
        # Test database connection
        await db.execute("SELECT 1")
        return {"status": "ready"}
    except Exception as e:
        return {"status": "not_ready", "error": str(e)}


@router.get("/health/live")
async def liveness_check():
    """Liveness check for Kubernetes/container orchestration"""
    return {"status": "alive"}
