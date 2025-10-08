"""
Security reports endpoints
"""

from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from sqlalchemy.orm import Session
from sqlalchemy import select, desc
from typing import Optional, List, Dict, Any
from datetime import datetime, timedelta
import asyncio

from app.core.database import get_db
from app.models.security import (
    SecurityScan,
    SecurityFinding,
    SecurityReport,
    ScanStatus,
)
from app.services.report_generator import ReportGeneratorService

# Inline Pydantic models to replace deleted app.schemas
from pydantic import BaseModel


class ReportRequest(BaseModel):
    scan_id: int
    report_name: Optional[str] = None
    report_type: str


class ReportResponse(BaseModel):
    id: int
    scan_id: int
    report_name: Optional[str] = None
    report_type: str
    generated_at: Optional[datetime] = None
    executive_summary: Optional[str] = None
    findings_summary: Optional[Dict[str, Any]] = None
    recommendations: Optional[str] = None
    risk_assessment: Optional[str] = None
    ai_insights: Optional[str] = None
    compliance_status: Optional[Dict[str, Any]] = None
    total_findings: Optional[int] = None
    critical_findings: Optional[int] = None
    high_findings: Optional[int] = None
    medium_findings: Optional[int] = None
    low_findings: Optional[int] = None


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


class ReportListResponse(BaseModel):
    reports: List[ReportResponse]
    total: int


class SecuritySummaryResponse(BaseModel):
    total_scans: int
    active_scans: int
    total_findings: int
    findings_by_severity: Dict[str, int]
    findings_by_provider: Dict[str, int]
    recent_scans: List[ScanResponse]
    critical_findings: List[FindingResponse]


router = APIRouter()


@router.post("/reports", response_model=ReportResponse)
async def generate_security_report(
    report_request: ReportRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    """Generate a new security report"""

    # Verify scan exists
    result = db.execute(
        select(SecurityScan).where(SecurityScan.id == report_request.scan_id)
    )
    scan = result.scalar_one_or_none()

    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    # Create report record
    report = SecurityReport(
        scan_id=report_request.scan_id,
        report_name=report_request.report_name,
        report_type=report_request.report_type,
    )

    db.add(report)
    db.commit()
    db.refresh(report)

    # Generate report in background
    background_tasks.add_task(
        generate_report_content,
        report.id,
        report_request.scan_id,
        report_request.report_type,
    )

    return ReportResponse(
        id=report.id,
        scan_id=report.scan_id,
        report_name=report.report_name,
        report_type=report.report_type,
        generated_at=report.generated_at,
        total_findings=report.total_findings,
        critical_findings=report.critical_findings,
        high_findings=report.high_findings,
        medium_findings=report.medium_findings,
        low_findings=report.low_findings,
    )


@router.get("/reports", response_model=ReportListResponse)
async def list_security_reports(
    skip: int = 0,
    limit: int = 100,
    scan_id: Optional[int] = None,
    report_type: Optional[str] = None,
    db: Session = Depends(get_db),
):
    """List security reports with optional filtering"""

    query = select(SecurityReport)

    if scan_id:
        query = query.where(SecurityReport.scan_id == scan_id)
    if report_type:
        query = query.where(SecurityReport.report_type == report_type)

    query = (
        query.order_by(desc(SecurityReport.generated_at))
        .offset(skip)
        .limit(limit)
    )

    result = db.execute(query)
    reports = result.scalars().all()

    return ReportListResponse(
        reports=[
            ReportResponse(
                id=report.id,
                scan_id=report.scan_id,
                report_name=report.report_name,
                report_type=report.report_type,
                generated_at=report.generated_at,
                executive_summary=report.executive_summary,
                findings_summary=report.findings_summary,
                recommendations=report.recommendations,
                risk_assessment=report.risk_assessment,
                ai_insights=report.ai_insights,
                compliance_status=report.compliance_status,
                total_findings=report.total_findings,
                critical_findings=report.critical_findings,
                high_findings=report.high_findings,
                medium_findings=report.medium_findings,
                low_findings=report.low_findings,
            )
            for report in reports
        ],
        total=len(reports),
    )


@router.get("/reports/{report_id}", response_model=ReportResponse)
async def get_security_report(report_id: int, db: Session = Depends(get_db)):
    """Get a specific security report"""

    result = db.execute(
        select(SecurityReport).where(SecurityReport.id == report_id)
    )
    report = result.scalar_one_or_none()

    if not report:
        raise HTTPException(status_code=404, detail="Report not found")

    return ReportResponse(
        id=report.id,
        scan_id=report.scan_id,
        report_name=report.report_name,
        report_type=report.report_type,
        generated_at=report.generated_at,
        executive_summary=report.executive_summary,
        findings_summary=report.findings_summary,
        recommendations=report.recommendations,
        risk_assessment=report.risk_assessment,
        ai_insights=report.ai_insights,
        compliance_status=report.compliance_status,
        total_findings=report.total_findings,
        critical_findings=report.critical_findings,
        high_findings=report.high_findings,
        medium_findings=report.medium_findings,
        low_findings=report.low_findings,
    )


@router.get("/summary", response_model=SecuritySummaryResponse)
async def get_security_summary(days: int = 30, db: Session = Depends(get_db)):
    """Get security summary for the specified time period"""

    since_date = datetime.utcnow() - timedelta(days=days)

    # Get scan statistics
    scan_query = select(SecurityScan).where(
        SecurityScan.started_at >= since_date
    )
    scan_result = db.execute(scan_query)
    scans = scan_result.scalars().all()

    total_scans = len(scans)
    active_scans = len(
        [
            s
            for s in scans
            if s.status in [ScanStatus.PENDING, ScanStatus.RUNNING]
        ]
    )

    # Get finding statistics
    finding_query = select(SecurityFinding).where(
        SecurityFinding.detected_at >= since_date
    )
    finding_result = db.execute(finding_query)
    findings = finding_result.scalars().all()

    total_findings = len(findings)

    # Group findings by severity
    findings_by_severity = {}
    for finding in findings:
        severity = finding.severity
        findings_by_severity[severity] = (
            findings_by_severity.get(severity, 0) + 1
        )

    # Group findings by provider (through scan)
    findings_by_provider = {}
    for finding in findings:
        # Get scan for this finding
        scan_query = select(SecurityScan).where(
            SecurityScan.id == finding.scan_id
        )
        scan_result = db.execute(scan_query)
        scan = scan_result.scalar_one_or_none()
        if scan:
            provider = scan.provider
            findings_by_provider[provider] = (
                findings_by_provider.get(provider, 0) + 1
            )

    # Get recent scans
    recent_scans_query = (
        select(SecurityScan).order_by(desc(SecurityScan.started_at)).limit(5)
    )
    recent_scans_result = db.execute(recent_scans_query)
    recent_scans = recent_scans_result.scalars().all()

    # Get critical findings
    critical_findings_query = (
        select(SecurityFinding)
        .where(SecurityFinding.severity == "critical")
        .order_by(desc(SecurityFinding.detected_at))
        .limit(10)
    )
    critical_findings_result = db.execute(critical_findings_query)
    critical_findings = critical_findings_result.scalars().all()

    return SecuritySummaryResponse(
        total_scans=total_scans,
        active_scans=active_scans,
        total_findings=total_findings,
        findings_by_severity=findings_by_severity,
        findings_by_provider=findings_by_provider,
        recent_scans=[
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
            for scan in recent_scans
        ],
        critical_findings=[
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
            for finding in critical_findings
        ],
    )


def generate_report_content(report_id: int, scan_id: int, report_type: str):
    """Background task to generate report content"""
    report_service = ReportGeneratorService()
    asyncio.run(report_service.generate_report(report_id, scan_id, report_type))
