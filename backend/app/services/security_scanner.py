"""
Security scanner service for cloud security assessment
"""

from typing import Dict, List, Any, Optional
from datetime import datetime
import time
import logging

from app.core.database import SessionLocal
from app.models.security import (
    SecurityScan,
    SecurityFinding,
    ScanStatus,
    SeverityLevel,
)
from app.services.cloud_providers.gcp_scanner import GCPScanner
from app.services.cloud_providers.aws_scanner import AWSScanner
from app.services.cloud_providers.databricks_scanner import DatabricksScanner
from app.services.ai_analyzer import AIAnalyzerService

logger = logging.getLogger(__name__)


class SecurityScannerService:
    """Main service for coordinating security scans across cloud providers"""

    def __init__(self):
        self.scanners = {
            "gcp": GCPScanner(),
            "aws": AWSScanner(),
            "databricks": DatabricksScanner(),
        }
        self.ai_analyzer = AIAnalyzerService()

    async def run_scan(
        self,
        scan_id: int,
        provider: str,
        project_id: str,
        scan_config: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Run a security scan for the specified provider and project"""

        with SessionLocal() as db:
            try:
                # Update scan status to running
                await self._update_scan_status(db, scan_id, ScanStatus.RUNNING)

                # Get the appropriate scanner
                scanner = self.scanners.get(provider)
                if not scanner:
                    raise ValueError(f"Unsupported cloud provider: {provider}")

                logger.info(
                    f"Starting security scan for {provider} project {project_id}"
                )

                # Run the scan
                phase_start = time.monotonic()
                findings = await scanner.scan_project(
                    project_id, scan_config or {}
                )
                logger.info(
                    f"Scan phase completed duration_ms={int((time.monotonic()-phase_start)*1000)} project={project_id}"
                )

                # Process findings with AI analysis
                phase_start = time.monotonic()
                processed_findings = await self._process_findings_with_ai(
                    findings
                )
                logger.info(
                    f"AI phase completed duration_ms={int((time.monotonic()-phase_start)*1000)} project={project_id} findings={len(findings)}"
                )

                # Save findings to database
                await self._save_findings(db, scan_id, processed_findings)

                # Update scan status to completed
                await self._update_scan_status(
                    db, scan_id, ScanStatus.COMPLETED
                )

                logger.info(
                    f"Security scan completed for {provider} project {project_id}"
                )

            except Exception as e:
                logger.error(
                    f"Security scan failed for {provider} project {project_id}: {str(e)}"
                )
                await self._update_scan_status(
                    db, scan_id, ScanStatus.FAILED, str(e)
                )
                raise

    async def _update_scan_status(
        self,
        db,
        scan_id: int,
        status: ScanStatus,
        error_message: Optional[str] = None,
    ) -> None:
        """Update scan status in database"""

        from sqlalchemy import select

        result = db.execute(
            select(SecurityScan).where(SecurityScan.id == scan_id)
        )
        scan = result.scalar_one_or_none()

        if scan:
            scan.status = status
            if error_message:
                scan.error_message = error_message
            if status == ScanStatus.COMPLETED:
                scan.completed_at = datetime.utcnow()

            db.commit()

    async def _process_findings_with_ai(
        self, findings: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """Process findings with AI analysis for enhanced insights"""

        processed_findings = []

        for finding in findings:
            try:
                # Generate AI analysis
                ai_analysis = await self.ai_analyzer.analyze_finding(finding)

                # Generate remediation suggestions
                remediation = await self.ai_analyzer.generate_remediation(
                    finding
                )

                # Calculate risk score
                risk_score = await self.ai_analyzer.calculate_risk_score(
                    finding
                )

                # Enhance finding with AI insights
                enhanced_finding = {
                    **finding,
                    "ai_analysis": ai_analysis,
                    "remediation_steps": remediation.get("steps", []),
                    "terraform_fix": remediation.get("terraform", ""),
                    "cli_commands": remediation.get("cli_commands", []),
                    "risk_score": risk_score,
                }

                processed_findings.append(enhanced_finding)

            except Exception as e:
                logger.warning(f"Failed to process finding with AI: {str(e)}")
                # Add finding without AI enhancement
                processed_findings.append(finding)

        return processed_findings

    async def _save_findings(
        self,
        db,
        scan_id: int,
        findings: List[Dict[str, Any]],
    ) -> None:
        """Save findings to database"""

        for finding_data in findings:
            finding = SecurityFinding(
                scan_id=scan_id,
                resource_id=finding_data.get("resource_id", ""),
                resource_type=finding_data.get("resource_type", ""),
                finding_type=finding_data.get("finding_type", ""),
                severity=finding_data.get("severity", SeverityLevel.MEDIUM),
                title=finding_data.get("title", ""),
                description=finding_data.get("description", ""),
                region=finding_data.get("region"),
                zone=finding_data.get("zone"),
                project_id=finding_data.get("project_id", ""),
                recommendation=finding_data.get("recommendation"),
                remediation_steps=finding_data.get("remediation_steps"),
                terraform_fix=finding_data.get("terraform_fix"),
                cli_commands=finding_data.get("cli_commands"),
                ai_analysis=finding_data.get("ai_analysis"),
                risk_score=finding_data.get("risk_score"),
            )

            db.add(finding)

        db.commit()

    async def get_scan_progress(self, scan_id: int) -> Dict[str, Any]:
        """Get current progress of a scan"""

        with SessionLocal() as db:
            from sqlalchemy import select, func

            # Get scan details
            result = db.execute(
                select(SecurityScan).where(SecurityScan.id == scan_id)
            )
            scan = result.scalar_one_or_none()

            if not scan:
                return {"error": "Scan not found"}

            # Get finding count
            finding_count_result = db.execute(
                select(func.count(SecurityFinding.id)).where(
                    SecurityFinding.scan_id == scan_id
                )
            )
            finding_count = finding_count_result.scalar()

            return {
                "scan_id": scan_id,
                "status": scan.status,
                "progress": {
                    "findings_discovered": finding_count,
                    "started_at": (
                        scan.started_at.isoformat() if scan.started_at else None
                    ),
                    "completed_at": (
                        scan.completed_at.isoformat()
                        if scan.completed_at
                        else None
                    ),
                    "error_message": scan.error_message,
                },
            }
