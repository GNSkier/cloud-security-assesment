"""
Report generation service for security assessments
"""

from typing import Dict, List, Any
import logging
from sqlalchemy import select

from app.core.database import SessionLocal
from app.models.security import SecurityScan, SecurityFinding, SecurityReport
from app.services.ai_analyzer import AIAnalyzerService

logger = logging.getLogger(__name__)


class ReportGeneratorService:
    """Service for generating security assessment reports"""

    def __init__(self):
        self.ai_analyzer = AIAnalyzerService()

    async def generate_report(
        self, report_id: int, scan_id: int, report_type: str
    ) -> None:
        """Generate a security report for a scan"""

        with SessionLocal() as db:
            try:
                # Get the report record
                result = db.execute(
                    select(SecurityReport).where(SecurityReport.id == report_id)
                )
                report = result.scalar_one_or_none()

                if not report:
                    logger.error(f"Report {report_id} not found")
                    return

                # Get scan details
                scan_result = db.execute(
                    select(SecurityScan).where(SecurityScan.id == scan_id)
                )
                scan = scan_result.scalar_one_or_none()

                if not scan:
                    logger.error(f"Scan {scan_id} not found")
                    return

                # Get findings for the scan
                findings_result = db.execute(
                    select(SecurityFinding).where(
                        SecurityFinding.scan_id == scan_id
                    )
                )
                findings = findings_result.scalars().all()

                # Generate report content based on type
                if report_type == "summary":
                    await self._generate_summary_report(
                        db, report, scan, findings
                    )
                elif report_type == "detailed":
                    await self._generate_detailed_report(
                        db, report, scan, findings
                    )
                elif report_type == "executive":
                    await self._generate_executive_report(
                        db, report, scan, findings
                    )
                else:
                    await self._generate_summary_report(
                        db, report, scan, findings
                    )

                logger.info(f"Report {report_id} generated successfully")

            except Exception as e:
                logger.error(f"Error generating report {report_id}: {str(e)}")
                raise

    async def _generate_summary_report(
        self,
        db,
        report: SecurityReport,
        scan: SecurityScan,
        findings: List[SecurityFinding],
    ) -> None:
        """Generate a summary report"""

        # Calculate statistics
        total_findings = len(findings)
        critical_findings = len(
            [f for f in findings if f.severity == "critical"]
        )
        high_findings = len([f for f in findings if f.severity == "high"])
        medium_findings = len([f for f in findings if f.severity == "medium"])
        low_findings = len([f for f in findings if f.severity == "low"])

        # Generate findings summary
        findings_summary = {
            "total": total_findings,
            "critical": critical_findings,
            "high": high_findings,
            "medium": medium_findings,
            "low": low_findings,
            "by_type": {},
            "by_resource": {},
        }

        # Group by finding type
        for finding in findings:
            finding_type = finding.finding_type
            findings_summary["by_type"][finding_type] = (
                findings_summary["by_type"].get(finding_type, 0) + 1
            )

        # Group by resource type
        for finding in findings:
            resource_type = finding.resource_type
            findings_summary["by_resource"][resource_type] = (
                findings_summary["by_resource"].get(resource_type, 0) + 1
            )

        # Generate AI insights
        findings_data = [
            {
                "finding_type": f.finding_type,
                "severity": f.severity,
                "resource_id": f.resource_id,
                "description": f.description,
            }
            for f in findings
        ]

        ai_insights = await self.ai_analyzer.generate_executive_summary(
            findings_data
        )

        # Generate recommendations
        recommendations = self._generate_recommendations(findings)

        # Update report
        report.executive_summary = f"Security scan completed for {scan.provider} project {scan.project_id}. Found {total_findings} security findings with {critical_findings} critical, {high_findings} high, {medium_findings} medium, and {low_findings} low severity issues."
        report.findings_summary = findings_summary
        report.recommendations = recommendations
        report.ai_insights = ai_insights
        report.total_findings = total_findings
        report.critical_findings = critical_findings
        report.high_findings = high_findings
        report.medium_findings = medium_findings
        report.low_findings = low_findings

        db.commit()

    async def _generate_detailed_report(
        self,
        db,
        report: SecurityReport,
        scan: SecurityScan,
        findings: List[SecurityFinding],
    ) -> None:
        """Generate a detailed technical report"""

        # Calculate statistics
        total_findings = len(findings)
        critical_findings = len(
            [f for f in findings if f.severity == "critical"]
        )
        high_findings = len([f for f in findings if f.severity == "high"])
        medium_findings = len([f for f in findings if f.severity == "medium"])
        low_findings = len([f for f in findings if f.severity == "low"])

        # Generate detailed findings summary
        findings_summary = {
            "total": total_findings,
            "critical": critical_findings,
            "high": high_findings,
            "medium": medium_findings,
            "low": low_findings,
            "by_type": {},
            "by_resource": {},
            "by_severity": {
                "critical": [],
                "high": [],
                "medium": [],
                "low": [],
            },
        }

        # Detailed categorization
        for finding in findings:
            finding_type = finding.finding_type
            resource_type = finding.resource_type
            severity = finding.severity

            findings_summary["by_type"][finding_type] = (
                findings_summary["by_type"].get(finding_type, 0) + 1
            )
            findings_summary["by_resource"][resource_type] = (
                findings_summary["by_resource"].get(resource_type, 0) + 1
            )

            findings_summary["by_severity"][severity].append(
                {
                    "id": finding.id,
                    "title": finding.title,
                    "resource_id": finding.resource_id,
                    "description": finding.description,
                    "recommendation": finding.recommendation,
                }
            )

        # Generate risk assessment
        risk_assessment = self._generate_risk_assessment(findings)

        # Generate compliance status
        compliance_status = await self._generate_compliance_status(findings)

        # Update report
        report.executive_summary = f"Detailed security analysis for {scan.provider} project {scan.project_id}. Comprehensive assessment reveals {total_findings} security findings requiring attention."
        report.findings_summary = findings_summary
        report.risk_assessment = risk_assessment
        report.compliance_status = compliance_status
        report.total_findings = total_findings
        report.critical_findings = critical_findings
        report.high_findings = high_findings
        report.medium_findings = medium_findings
        report.low_findings = low_findings

        db.commit()

    async def _generate_executive_report(
        self,
        db,
        report: SecurityReport,
        scan: SecurityScan,
        findings: List[SecurityFinding],
    ) -> None:
        """Generate an executive-level report"""

        # Calculate statistics
        total_findings = len(findings)
        critical_findings = len(
            [f for f in findings if f.severity == "critical"]
        )
        high_findings = len([f for f in findings if f.severity == "high"])

        # Generate executive summary
        executive_summary = f"""
        Executive Summary - Cloud Security Assessment
        
        Project: {scan.project_id}
        Provider: {scan.provider.upper()}
        Scan Date: {scan.started_at.strftime('%Y-%m-%d %H:%M:%S')}
        
        Key Findings:
        • Total Security Issues: {total_findings}
        • Critical Issues: {critical_findings}
        • High Priority Issues: {high_findings}
        
        Risk Level: {'HIGH' if critical_findings > 0 else 'MEDIUM' if high_findings > 0 else 'LOW'}
        
        Immediate Action Required: {'Yes' if critical_findings > 0 else 'No'}
        """

        # Generate AI-powered executive insights
        findings_data = [
            {
                "finding_type": f.finding_type,
                "severity": f.severity,
                "resource_id": f.resource_id,
                "description": f.description,
            }
            for f in findings
        ]

        ai_insights = await self.ai_analyzer.generate_executive_summary(
            findings_data
        )

        # Generate business impact assessment
        business_impact = self._generate_business_impact(findings)

        # Generate recommendations
        recommendations = self._generate_executive_recommendations(findings)

        # Update report
        report.executive_summary = executive_summary
        report.ai_insights = ai_insights
        report.recommendations = recommendations
        report.risk_assessment = business_impact
        report.total_findings = total_findings
        report.critical_findings = critical_findings
        report.high_findings = high_findings
        report.medium_findings = len(
            [f for f in findings if f.severity == "medium"]
        )
        report.low_findings = len([f for f in findings if f.severity == "low"])

        db.commit()

    def _generate_recommendations(self, findings: List[SecurityFinding]) -> str:
        """Generate recommendations based on findings"""

        recommendations = []

        # Group findings by type for recommendations
        finding_types = {}
        for finding in findings:
            finding_type = finding.finding_type
            if finding_type not in finding_types:
                finding_types[finding_type] = []
            finding_types[finding_type].append(finding)

        # Generate recommendations for each finding type
        for finding_type, type_findings in finding_types.items():
            count = len(type_findings)
            # Highest severity available for this group could be used for future prioritization
            _ = max([f.severity for f in type_findings])

            if finding_type == "public_bucket_access":
                recommendations.append(
                    f"• Address {count} public bucket access issues - implement proper IAM controls"
                )
            elif finding_type == "overly_permissive_role":
                recommendations.append(
                    f"• Review {count} overly permissive IAM roles - implement least privilege"
                )
            elif finding_type == "unencrypted_bucket":
                recommendations.append(
                    f"• Enable encryption for {count} unencrypted storage buckets"
                )
            elif finding_type == "admin_access":
                recommendations.append(
                    f"• Remove admin access for {count} users - implement role-based access"
                )
            else:
                recommendations.append(
                    f"• Address {count} {finding_type} issues"
                )

        return "\n".join(recommendations)

    def _generate_risk_assessment(self, findings: List[SecurityFinding]) -> str:
        """Generate risk assessment"""

        critical_count = len([f for f in findings if f.severity == "critical"])
        high_count = len([f for f in findings if f.severity == "high"])

        if critical_count > 0:
            risk_level = "HIGH"
            risk_description = f"Critical security vulnerabilities detected ({critical_count} critical findings)"
        elif high_count > 0:
            risk_level = "MEDIUM"
            risk_description = f"High-priority security issues identified ({high_count} high findings)"
        else:
            risk_level = "LOW"
            risk_description = (
                "No critical or high-priority security issues found"
            )

        return f"Risk Level: {risk_level}\nDescription: {risk_description}"

    async def _generate_compliance_status(
        self, findings: List[SecurityFinding]
    ) -> Dict[str, Any]:
        """Generate compliance status"""

        findings_data = [
            {
                "finding_type": f.finding_type,
                "severity": f.severity,
                "resource_id": f.resource_id,
                "description": f.description,
            }
            for f in findings
        ]

        compliance_report = await self.ai_analyzer.generate_compliance_report(
            findings_data, "CIS"
        )

        return compliance_report

    def _generate_business_impact(self, findings: List[SecurityFinding]) -> str:
        """Generate business impact assessment"""

        critical_count = len([f for f in findings if f.severity == "critical"])
        high_count = len([f for f in findings if f.severity == "high"])

        if critical_count > 0:
            return f"High business impact - {critical_count} critical vulnerabilities could lead to data breaches, compliance violations, and financial losses."
        elif high_count > 0:
            return f"Medium business impact - {high_count} high-priority issues pose significant security risks requiring immediate attention."
        else:
            return "Low business impact - security posture is generally good with minor issues to address."

    def _generate_executive_recommendations(
        self, findings: List[SecurityFinding]
    ) -> str:
        """Generate executive-level recommendations"""

        recommendations = []

        critical_count = len([f for f in findings if f.severity == "critical"])
        high_count = len([f for f in findings if f.severity == "high"])

        if critical_count > 0:
            recommendations.append(
                "1. IMMEDIATE ACTION: Address critical vulnerabilities within 24-48 hours"
            )
            recommendations.append(
                "2. SECURITY REVIEW: Conduct comprehensive security review of affected systems"
            )
            recommendations.append(
                "3. INCIDENT RESPONSE: Prepare incident response procedures"
            )

        if high_count > 0:
            recommendations.append(
                "4. PRIORITY REMEDIATION: Address high-priority issues within 1-2 weeks"
            )
            recommendations.append(
                "5. ACCESS REVIEW: Implement regular access reviews and least privilege principles"
            )

        recommendations.append(
            "6. CONTINUOUS MONITORING: Implement automated security monitoring"
        )
        recommendations.append(
            "7. STAFF TRAINING: Provide security awareness training for development teams"
        )
        recommendations.append(
            "8. COMPLIANCE AUDIT: Schedule regular compliance audits"
        )

        return "\n".join(recommendations)
