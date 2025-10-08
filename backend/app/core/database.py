"""
Database configuration and session management
"""

from sqlalchemy import create_engine
from sqlalchemy.engine.url import make_url
from sqlalchemy.orm import sessionmaker, Session
from sqlalchemy.ext.declarative import declarative_base
from app.core.config import settings
import redis.asyncio as redis


parsed_url = make_url(settings.DATABASE_URL)

# Use SQLite-specific connect_args only for SQLite URLs
sqlite_connect_args = (
    {
        "check_same_thread": False,
        "timeout": 30,
    }
    if parsed_url.get_backend_name() == "sqlite"
    else {}
)

engine = create_engine(
    settings.DATABASE_URL,
    echo=settings.DEBUG,
    connect_args=sqlite_connect_args,
    pool_pre_ping=True,
    pool_recycle=3600,
)

# Create session factory
SessionLocal = sessionmaker(engine, class_=Session, expire_on_commit=False)


Base = declarative_base()


# Redis connection
redis_client = None


async def get_redis():
    """Get Redis client"""
    global redis_client
    if redis_client is None:
        redis_client = redis.from_url(settings.REDIS_URL)
    return redis_client


def get_db():
    """Dependency to get database session"""
    with SessionLocal() as session:
        try:
            yield session
        finally:
            session.close()


def close_db_connections():
    """Close database connections"""
    engine.dispose()
    if redis_client:
        # Note: Redis client cleanup would need to be handled differently for sync
        pass
