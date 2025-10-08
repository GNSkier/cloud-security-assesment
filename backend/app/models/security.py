"""
Database models for Cloud Security Assessment Agent
"""

from sqlalchemy import (
    Column,
    Integer,
    String,
    DateTime,
    Text,
    Boolean,
    Float,
    ForeignKey,
    JSON,
)
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from app.core.database import Base
from enum import Enum


class ScanStatus(str, Enum):
    """Scan status enumeration"""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class SeverityLevel(str, Enum):
    """Security finding severity levels"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class CloudProvider(str, Enum):
    """Supported cloud providers"""

    GCP = "gcp"
    AWS = "aws"
    DATABRICKS = "databricks"


class SecurityScan(Base):
    """Security scan execution record"""

    __tablename__ = "security_scans"

    id = Column(Integer, primary_key=True, index=True)
    scan_name = Column(String(255), nullable=False)
    provider = Column(String(50), nullable=False)  # gcp, aws, databricks
    project_id = Column(String(255), nullable=False)
    status = Column(String(50), default=ScanStatus.PENDING)
    started_at = Column(DateTime, default=func.now())
    completed_at = Column(DateTime, nullable=True)
    error_message = Column(Text, nullable=True)
    scan_config = Column(JSON, nullable=True)  # Store scan configuration

    # Relationships
    findings = relationship(
        "SecurityFinding", back_populates="scan", cascade="all, delete-orphan"
    )
    reports = relationship(
        "SecurityReport", back_populates="scan", cascade="all, delete-orphan"
    )


class SecurityFinding(Base):
    """Individual security finding"""

    __tablename__ = "security_findings"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("security_scans.id"), nullable=False)

    # Finding details
    resource_id = Column(String(500), nullable=False)
    resource_type = Column(String(100), nullable=False)
    finding_type = Column(String(100), nullable=False)
    severity = Column(String(20), nullable=False)
    title = Column(String(500), nullable=False)
    description = Column(Text, nullable=False)

    # Location and context
    region = Column(String(100), nullable=True)
    zone = Column(String(100), nullable=True)
    project_id = Column(String(255), nullable=False)

    # Technical details
    recommendation = Column(Text, nullable=True)
    remediation_steps = Column(
        JSON, nullable=True
    )  # AI-generated remediation steps
    terraform_fix = Column(
        Text, nullable=True
    )  # Terraform configuration to fix
    cli_commands = Column(JSON, nullable=True)  # CLI commands to fix

    # Metadata
    detected_at = Column(DateTime, default=func.now())
    is_resolved = Column(Boolean, default=False)
    resolved_at = Column(DateTime, nullable=True)
    resolved_by = Column(String(255), nullable=True)

    # AI Analysis
    ai_analysis = Column(Text, nullable=True)
    risk_score = Column(Float, nullable=True)  # 0-100 risk score

    # Relationships
    scan = relationship("SecurityScan", back_populates="findings")


class SecurityReport(Base):
    """Security assessment reports"""

    __tablename__ = "security_reports"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("security_scans.id"), nullable=False)

    # Report details
    report_name = Column(String(255), nullable=False)
    report_type = Column(
        String(50), nullable=False
    )  # summary, detailed, executive
    generated_at = Column(DateTime, default=func.now())

    # Report content
    executive_summary = Column(Text, nullable=True)
    findings_summary = Column(JSON, nullable=True)  # Count by severity
    recommendations = Column(Text, nullable=True)
    risk_assessment = Column(Text, nullable=True)

    # AI-generated content
    ai_insights = Column(Text, nullable=True)
    compliance_status = Column(JSON, nullable=True)  # CIS benchmarks, etc.

    # Report metadata
    total_findings = Column(Integer, default=0)
    critical_findings = Column(Integer, default=0)
    high_findings = Column(Integer, default=0)
    medium_findings = Column(Integer, default=0)
    low_findings = Column(Integer, default=0)

    # Relationships
    scan = relationship("SecurityScan", back_populates="reports")


class ScanSchedule(Base):
    """Scheduled scan configurations"""

    __tablename__ = "scan_schedules"

    id = Column(Integer, primary_key=True, index=True)
    schedule_name = Column(String(255), nullable=False)
    provider = Column(String(50), nullable=False)
    project_id = Column(String(255), nullable=False)

    # Schedule configuration
    cron_expression = Column(String(100), nullable=False)
    is_active = Column(Boolean, default=True)
    last_run = Column(DateTime, nullable=True)
    next_run = Column(DateTime, nullable=True)

    # Scan configuration
    scan_config = Column(JSON, nullable=True)
    notification_emails = Column(JSON, nullable=True)

    # Metadata
    created_at = Column(DateTime, default=func.now())
    updated_at = Column(DateTime, default=func.now(), onupdate=func.now())


class UserSession(Base):
    """User session management"""

    __tablename__ = "user_sessions"

    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(String(255), unique=True, nullable=False)
    user_id = Column(String(255), nullable=False)

    # Session data
    session_data = Column(JSON, nullable=True)
    is_active = Column(Boolean, default=True)

    # Timestamps
    created_at = Column(DateTime, default=func.now())
    last_accessed = Column(DateTime, default=func.now())
    expires_at = Column(DateTime, nullable=True)
