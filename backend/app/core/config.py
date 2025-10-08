"""
Configuration management for Cloud Security Assessment Agent
"""

from pydantic_settings import BaseSettings
from typing import Optional


class Settings(BaseSettings):
    """Application settings"""

    # Database Configuration
    DATABASE_URL: str = (
        "postgresql://postgres:postgres@localhost:5432/cloud_security_db"
    )
    REDIS_URL: str = "redis://localhost:6379"

    # GCP Configuration
    GOOGLE_APPLICATION_CREDENTIALS: Optional[str] = None
    GCP_PROJECT_ID: Optional[str] = None
    GCP_ORGANIZATION_ID: Optional[str] = None

    # AWS Configuration
    AWS_ACCESS_KEY_ID: Optional[str] = None
    AWS_SECRET_ACCESS_KEY: Optional[str] = None
    AWS_REGION: str = "us-east-1"

    # Databricks Configuration
    DATABRICKS_HOST: Optional[str] = None
    DATABRICKS_TOKEN: Optional[str] = None

    # Gemini API Configuration
    GEMINI_API_KEY: Optional[str] = None

    # Application Configuration
    SECRET_KEY: str = "your-secret-key-change-in-production"
    DEBUG: bool = True
    API_HOST: str = "0.0.0.0"
    API_PORT: int = 8000

    # Airflow Configuration
    AIRFLOW_HOME: str = "/opt/airflow"
    AIRFLOW__CORE__EXECUTOR: str = "LocalExecutor"
    AIRFLOW__CORE__SQL_ALCHEMY_CONN: str = (
        "postgresql://postgres:postgres@localhost:5432/airflow_db"
    )

    # Security Scan Configuration
    SCAN_INTERVAL_HOURS: int = 24
    MAX_CONCURRENT_SCANS: int = 5

    class Config:
        env_file = ".env"
        case_sensitive = True


# Create settings instance
settings = Settings()
