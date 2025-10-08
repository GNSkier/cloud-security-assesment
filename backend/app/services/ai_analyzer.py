"""
AI-powered security analysis service using Google Gemini
"""

from typing import Dict, List, Any
import logging
import json
import time

import google.generativeai as genai
from app.core.config import settings

logger = logging.getLogger(__name__)


class AIAnalyzerService:
    """AI service for analyzing security findings and generating insights"""

    def __init__(self):
        self.api_key = settings.GEMINI_API_KEY

        if self.api_key:
            genai.configure(api_key=self.api_key)
            # Use Gemini 2.5 Pro for highest quality
            self.model = genai.GenerativeModel("models/gemini-2.5-pro")
        else:
            logger.warning(
                "Gemini API key not configured, AI features will be disabled"
            )
            self.model = None

    async def analyze_finding(self, finding: Dict[str, Any]) -> str:
        """Analyze a security finding and provide AI insights"""

        if not self.model:
            return "AI analysis not available - API key not configured"

        try:
            start_time = time.monotonic()
            prompt = f"""
            You are a cloud security engineer. Write a readable, concise analysis in three short paragraphs (no markdown, no lists):
            1) Summary: one paragraph describing what the issue is and where.
            2) Impact: one paragraph on risks to confidentiality, integrity, availability.
            3) Fix: one paragraph with high-level remediation guidance (no commands).

            Context:
            Resource: {finding.get('resource_id', 'Unknown')}
            Type: {finding.get('resource_type', 'Unknown')}
            Finding: {finding.get('finding_type', 'Unknown')}
            Severity: {finding.get('severity', 'Unknown')}
            Description: {finding.get('description', 'No description')}
            """

            response = self.model.generate_content(prompt)
            duration_ms = int((time.monotonic() - start_time) * 1000)
            logger.info(
                f"AI analyze_finding duration_ms={duration_ms} model=models/gemini-2.5-pro"
            )
            return response.text

        except Exception as e:
            duration_ms = int((time.monotonic() - start_time) * 1000)
            logger.error(
                f"Error analyzing finding with AI after {duration_ms}ms: {str(e)}"
            )
            logger.error(f"Error analyzing finding with AI: {str(e)}")
            return f"AI analysis failed: {str(e)}"

    async def generate_remediation(
        self, finding: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Generate remediation steps for a security finding"""

        if not self.model:
            return {
                "steps": [
                    "AI remediation not available - API key not configured"
                ],
                "terraform": "# Terraform configuration not available",
                "cli_commands": ["# CLI commands not available"],
            }

        try:
            start_time = time.monotonic()
            prompt = f"""
            Output ONLY executable gcloud commands to remediate this finding. No commentary, no markdown, no JSON, no backticks.
            One command per line. Use the correct project and resource names from context. If the resource is a VPC firewall rule that allows 0.0.0.0/0, update it to a placeholder trusted CIDR (<TRUSTED_CIDR>) or delete if not needed.

            Context:
            Project: {finding.get('project_id', 'Unknown')}
            Resource: {finding.get('resource_id', 'Unknown')}
            Type: {finding.get('resource_type', 'Unknown')}
            Finding: {finding.get('finding_type', 'Unknown')}
            Severity: {finding.get('severity', 'Unknown')}
            Description: {finding.get('description', 'No description')}

            Examples (patterns to mirror exactly; substitute real values from context):
            gcloud compute firewall-rules update <RULE_NAME> --project=<PROJECT> --source-ranges=<TRUSTED_CIDR>
            gcloud compute firewall-rules delete <RULE_NAME> --project=<PROJECT> --quiet
            gcloud storage buckets update gs://<BUCKET> --uniform-bucket-level-access
            gcloud storage buckets remove-iam-policy-binding gs://<BUCKET> --member=allUsers --role=roles/storage.objectViewer
            gcloud run services remove-iam-policy-binding <SERVICE> --region=<REGION> --member=allUsers --role=roles/run.invoker --project=<PROJECT>
            bq remove-iam-policy-binding --dataset_id=<PROJECT>:<DATASET> --member=allUsers --role=roles/bigquery.dataViewer
            gcloud dataproc clusters remove-iam-policy-binding <CLUSTER> --region=<REGION> --member=allUsers --role=roles/viewer --project=<PROJECT>
            """

            response = self.model.generate_content(prompt)
            duration_ms = int((time.monotonic() - start_time) * 1000)
            logger.info(
                f"AI generate_remediation duration_ms={duration_ms} model=models/gemini-2.5-pro"
            )

            # Parse plain-text output into a list of commands (one per non-empty line)
            raw = response.text.strip().replace("```", "")
            lines = [ln.strip() for ln in raw.splitlines()]
            commands = [ln for ln in lines if ln and not ln.startswith("#")]

            # Fallback synthesis for common cases when no commands were returned
            if not commands:
                resource_type = (finding.get("resource_type") or "").lower()
                finding_type = (finding.get("finding_type") or "").lower()
                title = (finding.get("title") or "").lower()
                project = finding.get("project_id", "")
                resource = finding.get("resource_id", "")

                synthesized: List[str] = []
                # 1) Open ingress firewall rule
                if (
                    resource_type == "vpc_firewall_rule"
                    or "firewall" in resource_type
                    or "ingress" in finding_type
                    or "0.0.0.0/0" in title
                ) and resource:
                    if project:
                        synthesized.append(
                            f"gcloud compute firewall-rules update {resource} --project={project} --source-ranges=<TRUSTED_CIDR>"
                        )
                        synthesized.append(
                            f"gcloud compute firewall-rules describe {resource} --project={project}"
                        )
                        synthesized.append(
                            f"gcloud compute firewall-rules delete {resource} --project={project} --quiet"
                        )
                    else:
                        synthesized.append(
                            f"gcloud compute firewall-rules update {resource} --source-ranges=<TRUSTED_CIDR>"
                        )
                        synthesized.append(
                            f"gcloud compute firewall-rules describe {resource}"
                        )
                        synthesized.append(
                            f"gcloud compute firewall-rules delete {resource} --quiet"
                        )

                # 2) GCS bucket public access
                bucket_like = (
                    resource_type in {"gcs_bucket", "bucket", "storage_bucket"}
                    or "bucket" in resource_type
                    or "bucket" in title
                )
                if not synthesized and bucket_like and resource:
                    bucket = resource
                    bucket_uri = (
                        bucket
                        if bucket.startswith("gs://")
                        else f"gs://{bucket}"
                    )
                    synthesized.extend(
                        [
                            f"gcloud storage buckets update {bucket_uri} --uniform-bucket-level-access",
                            f"gcloud storage buckets remove-iam-policy-binding {bucket_uri} --member=allUsers --role=roles/storage.objectViewer",
                            f"gcloud storage buckets get-iam-policy {bucket_uri}",
                        ]
                    )

                # 3) Cloud Run unauthenticated
                cloud_run_like = (
                    resource_type in {"cloud_run_service", "run_service"}
                    or ("cloud run" in title)
                    or ("unauthenticated" in title and "run" in title)
                )
                if not synthesized and cloud_run_like and resource:
                    region = finding.get("region") or "us-central1"
                    if project:
                        synthesized.append(
                            f"gcloud run services remove-iam-policy-binding {resource} --region={region} --member=allUsers --role=roles/run.invoker --project={project}"
                        )
                        synthesized.append(
                            f"gcloud run services get-iam-policy {resource} --region={region} --project={project}"
                        )
                    else:
                        synthesized.append(
                            f"gcloud run services remove-iam-policy-binding {resource} --region={region} --member=allUsers --role=roles/run.invoker"
                        )
                        synthesized.append(
                            f"gcloud run services get-iam-policy {resource} --region={region}"
                        )

                # 4) BigQuery dataset public
                bq_like = (
                    resource_type in {"bigquery_dataset", "bq_dataset"}
                    or (
                        "bigquery" in resource_type
                        and "dataset" in resource_type
                    )
                    or ("bigquery" in title and "dataset" in title)
                )
                if not synthesized and bq_like and resource:
                    dataset_id = (
                        resource
                        if ":" in resource
                        else (
                            f"{project}:{resource}"
                            if project
                            else "<PROJECT>:<DATASET>"
                        )
                    )
                    synthesized.extend(
                        [
                            f"bq remove-iam-policy-binding --dataset_id={dataset_id} --member=allUsers --role=roles/bigquery.dataViewer",
                            f"bq get-iam-policy --dataset_id={dataset_id}",
                        ]
                    )

                # 5) Dataproc cluster public IAM
                dataproc_like = (
                    resource_type in {"dataproc_cluster", "dp_cluster"}
                    or (
                        "dataproc" in resource_type
                        and "cluster" in resource_type
                    )
                    or ("dataproc" in title)
                )
                if not synthesized and dataproc_like and resource:
                    region = finding.get("region") or "us-central1"
                    if project:
                        synthesized.append(
                            f"gcloud dataproc clusters remove-iam-policy-binding {resource} --region={region} --member=allUsers --role=roles/viewer --project={project}"
                        )
                        synthesized.append(
                            f"gcloud dataproc clusters get-iam-policy {resource} --region={region} --project={project}"
                        )
                    else:
                        synthesized.append(
                            f"gcloud dataproc clusters remove-iam-policy-binding {resource} --region={region} --member=allUsers --role=roles/viewer"
                        )
                        synthesized.append(
                            f"gcloud dataproc clusters get-iam-policy {resource} --region={region}"
                        )

                if synthesized:
                    commands = synthesized

            return {
                "steps": ["Run the following commands to remediate the issue."],
                "terraform": "",
                "cli_commands": commands,
            }

        except Exception as e:
            duration_ms = int((time.monotonic() - start_time) * 1000)
            logger.error(
                f"Error generating remediation with AI after {duration_ms}ms: {str(e)}"
            )
            logger.error(f"Error generating remediation with AI: {str(e)}")
            return {
                "steps": [f"Remediation generation failed: {str(e)}"],
                "terraform": "",
                "cli_commands": [],
            }

    async def calculate_risk_score(self, finding: Dict[str, Any]) -> float:
        """Calculate a risk score for a security finding"""

        if not self.model:
            return 50.0  # Default medium risk score

        try:
            start_time = time.monotonic()
            prompt = f"""
            Calculate a risk score (0-100) for this cloud security finding:
            
            Resource: {finding.get('resource_id', 'Unknown')}
            Type: {finding.get('resource_type', 'Unknown')}
            Finding: {finding.get('finding_type', 'Unknown')}
            Severity: {finding.get('severity', 'Unknown')}
            Description: {finding.get('description', 'No description')}
            
            Consider factors like:
            - Potential for data breach
            - Business impact
            - Exploitability
            - Compliance violations
            - Financial impact
            
            Respond with only a number between 0 and 100.
            """

            response = self.model.generate_content(prompt)
            duration_ms = int((time.monotonic() - start_time) * 1000)
            logger.info(
                f"AI calculate_risk_score duration_ms={duration_ms} model=models/gemini-2.5-pro"
            )

            try:
                # Extract number from response
                score_text = response.text.strip()
                score = float(score_text)

                # Ensure score is within valid range
                return max(0.0, min(100.0, score))

            except ValueError:
                # If parsing fails, return default based on severity
                severity_scores = {
                    "critical": 90.0,
                    "high": 75.0,
                    "medium": 50.0,
                    "low": 25.0,
                    "info": 10.0,
                }
                return severity_scores.get(
                    finding.get("severity", "medium"), 50.0
                )

        except Exception as e:
            logger.error(f"Error calculating risk score with AI: {str(e)}")
            # Return default based on severity
            severity_scores = {
                "critical": 90.0,
                "high": 75.0,
                "medium": 50.0,
                "low": 25.0,
                "info": 10.0,
            }
            return severity_scores.get(finding.get("severity", "medium"), 50.0)

    async def generate_executive_summary(
        self, findings: List[Dict[str, Any]]
    ) -> str:
        """Generate an executive summary for security findings"""

        if not self.model:
            return "AI-generated executive summary not available - API key not configured"

        try:
            # Prepare findings summary
            findings_summary = []
            for finding in findings[:10]:  # Limit to first 10 findings
                findings_summary.append(
                    {
                        "type": finding.get("finding_type", "Unknown"),
                        "severity": finding.get("severity", "Unknown"),
                        "resource": finding.get("resource_id", "Unknown"),
                    }
                )

            prompt = f"""
            Generate an executive summary for these cloud security findings:
            
            Total Findings: {len(findings)}
            Sample Findings: {json.dumps(findings_summary, indent=2)}
            
            Please provide:
            1. Overall risk assessment
            2. Key security concerns
            3. Business impact
            4. Recommended actions
            5. Timeline for remediation
            
            Write this for executive leadership - keep it high-level but actionable.
            """

            response = self.model.generate_content(prompt)
            return response.text

        except Exception as e:
            logger.error(
                f"Error generating executive summary with AI: {str(e)}"
            )
            return f"Executive summary generation failed: {str(e)}"

    async def generate_compliance_report(
        self, findings: List[Dict[str, Any]], framework: str = "CIS"
    ) -> Dict[str, Any]:
        """Generate a compliance report for security findings"""

        if not self.model:
            return {
                "framework": framework,
                "overall_score": 0,
                "compliance_status": "AI analysis not available",
                "failed_checks": [],
                "recommendations": [
                    "AI compliance analysis not available - API key not configured"
                ],
            }

        try:
            prompt = f"""
            Analyze these cloud security findings against the {framework} compliance framework:
            
            Findings: {json.dumps(findings[:20], indent=2)}  # Limit to first 20 findings
            
            Please provide:
            1. Overall compliance score (0-100)
            2. Compliance status (Compliant, Partially Compliant, Non-Compliant)
            3. Failed compliance checks
            4. Specific recommendations for compliance
            5. Priority areas for improvement
            
            Format the response as JSON with the following structure:
            {{
                "framework": "{framework}",
                "overall_score": 85,
                "compliance_status": "Partially Compliant",
                "failed_checks": ["check1", "check2"],
                "recommendations": ["rec1", "rec2"],
                "priority_areas": ["area1", "area2"]
            }}
            """

            response = self.model.generate_content(prompt)

            try:
                compliance_data = json.loads(response.text)
                return compliance_data
            except json.JSONDecodeError:
                return {
                    "framework": framework,
                    "overall_score": 0,
                    "compliance_status": "Analysis failed",
                    "failed_checks": [],
                    "recommendations": [
                        "Compliance analysis failed - unable to parse AI response"
                    ],
                }

        except Exception as e:
            logger.error(
                f"Error generating compliance report with AI: {str(e)}"
            )
            return {
                "framework": framework,
                "overall_score": 0,
                "compliance_status": "Analysis failed",
                "failed_checks": [],
                "recommendations": [f"Compliance analysis failed: {str(e)}"],
            }
