"""
Security scanning endpoints
"""

from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from sqlalchemy.orm import Session
from sqlalchemy import select, desc
from typing import Optional, List, Dict, Any
from datetime import datetime
import asyncio

from app.core.database import get_db
from app.models.security import (
    SecurityScan,
    SecurityFinding,
    ScanStatus,
    CloudProvider,
)
from app.services.security_scanner import SecurityScannerService

# Inline Pydantic models to replace deleted app.schemas
from pydantic import BaseModel


class ScanRequest(BaseModel):
    scan_name: Optional[str] = None
    provider: str
    project_id: str
    scan_config: Optional[Dict[str, Any]] = None


class ScanResponse(BaseModel):
    id: int
    scan_name: Optional[str] = None
    provider: str
    project_id: str
    status: str
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    error_message: Optional[str] = None
    scan_config: Optional[Dict[str, Any]] = None


class FindingResponse(BaseModel):
    id: int
    scan_id: int
    resource_id: str
    resource_type: str
    finding_type: str
    severity: str
    title: Optional[str] = None
    description: Optional[str] = None
    region: Optional[str] = None
    zone: Optional[str] = None
    project_id: Optional[str] = None
    recommendation: Optional[str] = None
    remediation_steps: Optional[List[str]] = None
    terraform_fix: Optional[str] = None
    cli_commands: Optional[List[str]] = None
    detected_at: Optional[datetime] = None
    is_resolved: Optional[bool] = None
    ai_analysis: Optional[str] = None
    risk_score: Optional[float] = None


class ScanListResponse(BaseModel):
    scans: List[ScanResponse]
    total: int


class FindingListResponse(BaseModel):
    findings: List[FindingResponse]
    total: int


router = APIRouter()


@router.post("/scans", response_model=ScanResponse)
async def create_security_scan(
    scan_request: ScanRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    """Create and start a new security scan"""

    # Validate cloud provider
    if scan_request.provider not in [p.value for p in CloudProvider]:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported cloud provider: {scan_request.provider}",
        )

    # Create scan record
    scan = SecurityScan(
        scan_name=scan_request.scan_name,
        provider=scan_request.provider,
        project_id=scan_request.project_id,
        status=ScanStatus.PENDING,
        scan_config=scan_request.scan_config,
    )

    db.add(scan)
    db.commit()
    db.refresh(scan)

    # Start scan in background
    background_tasks.add_task(
        run_security_scan,
        scan.id,
        scan_request.provider,
        scan_request.project_id,
        scan_request.scan_config,
    )

    return ScanResponse(
        id=scan.id,
        scan_name=scan.scan_name,
        provider=scan.provider,
        project_id=scan.project_id,
        status=scan.status,
        started_at=scan.started_at,
        scan_config=scan.scan_config,
    )


@router.get("/scans", response_model=ScanListResponse)
async def list_security_scans(
    skip: int = 0,
    limit: int = 100,
    provider: Optional[str] = None,
    status: Optional[str] = None,
    db: Session = Depends(get_db),
):
    """List security scans with optional filtering"""

    query = select(SecurityScan)

    if provider:
        query = query.where(SecurityScan.provider == provider)
    if status:
        query = query.where(SecurityScan.status == status)

    query = (
        query.order_by(desc(SecurityScan.started_at)).offset(skip).limit(limit)
    )

    result = db.execute(query)
    scans = result.scalars().all()

    return ScanListResponse(
        scans=[
            ScanResponse(
                id=scan.id,
                scan_name=scan.scan_name,
                provider=scan.provider,
                project_id=scan.project_id,
                status=scan.status,
                started_at=scan.started_at,
                completed_at=scan.completed_at,
                error_message=scan.error_message,
                scan_config=scan.scan_config,
            )
            for scan in scans
        ],
        total=len(scans),
    )


@router.get("/scans/{scan_id}", response_model=ScanResponse)
async def get_security_scan(scan_id: int, db: Session = Depends(get_db)):
    """Get a specific security scan"""

    result = db.execute(select(SecurityScan).where(SecurityScan.id == scan_id))
    scan = result.scalar_one_or_none()

    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    return ScanResponse(
        id=scan.id,
        scan_name=scan.scan_name,
        provider=scan.provider,
        project_id=scan.project_id,
        status=scan.status,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        error_message=scan.error_message,
        scan_config=scan.scan_config,
    )


@router.get("/scans/{scan_id}/findings", response_model=FindingListResponse)
async def get_scan_findings(
    scan_id: int,
    skip: int = 0,
    limit: int = 100,
    severity: Optional[str] = None,
    db: Session = Depends(get_db),
):
    """Get findings for a specific scan"""

    # Verify scan exists
    result = db.execute(select(SecurityScan).where(SecurityScan.id == scan_id))
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    # Get findings
    query = select(SecurityFinding).where(SecurityFinding.scan_id == scan_id)

    if severity:
        query = query.where(SecurityFinding.severity == severity)

    query = (
        query.order_by(desc(SecurityFinding.detected_at))
        .offset(skip)
        .limit(limit)
    )

    result = db.execute(query)
    findings = result.scalars().all()

    return FindingListResponse(
        findings=[
            FindingResponse(
                id=finding.id,
                scan_id=finding.scan_id,
                resource_id=finding.resource_id,
                resource_type=finding.resource_type,
                finding_type=finding.finding_type,
                severity=finding.severity,
                title=finding.title,
                description=finding.description,
                region=finding.region,
                zone=finding.zone,
                project_id=finding.project_id,
                recommendation=finding.recommendation,
                remediation_steps=finding.remediation_steps,
                terraform_fix=finding.terraform_fix,
                cli_commands=finding.cli_commands,
                detected_at=finding.detected_at,
                is_resolved=finding.is_resolved,
                ai_analysis=finding.ai_analysis,
                risk_score=finding.risk_score,
            )
            for finding in findings
        ],
        total=len(findings),
    )


@router.post("/scans/{scan_id}/cancel")
async def cancel_security_scan(scan_id: int, db: Session = Depends(get_db)):
    """Cancel a running security scan"""

    result = db.execute(select(SecurityScan).where(SecurityScan.id == scan_id))
    scan = result.scalar_one_or_none()

    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    if scan.status not in [ScanStatus.PENDING, ScanStatus.RUNNING]:
        raise HTTPException(
            status_code=400,
            detail=f"Cannot cancel scan with status: {scan.status}",
        )

    scan.status = ScanStatus.CANCELLED
    scan.completed_at = datetime.utcnow()

    db.commit()

    return {"message": "Scan cancelled successfully"}


def run_security_scan(
    scan_id: int, provider: str, project_id: str, scan_config: dict
):
    """Background task to run security scan"""
    scanner_service = SecurityScannerService()
    asyncio.run(
        scanner_service.run_scan(scan_id, provider, project_id, scan_config)
    )
