"""
Google Cloud Platform security scanner
"""

from typing import Dict, List, Any
import logging
import os

from google.cloud import securitycenter_v1
from google.cloud import asset_v1
from google.cloud import storage
from google.cloud import bigquery
from google.cloud.iam_admin_v1 import IAMClient
from google.cloud import service_usage_v1
from google.cloud import compute_v1
from google.cloud import resourcemanager_v3
from google.oauth2 import service_account
from app.core.config import settings

logger = logging.getLogger(__name__)


class GCPScanner:
    """Security scanner for Google Cloud Platform"""

    def __init__(self):
        self.project_id = settings.GCP_PROJECT_ID
        self.organization_id = settings.GCP_ORGANIZATION_ID

        # Initialize credentials
        self.credentials = self._get_credentials()

        # Initialize GCP clients with the service account credentials
        self.security_client = securitycenter_v1.SecurityCenterClient(
            credentials=self.credentials
        )
        self.asset_client = asset_v1.AssetServiceClient(
            credentials=self.credentials
        )
        self.storage_client = storage.Client(credentials=self.credentials)
        self.bigquery_client = bigquery.Client(credentials=self.credentials)
        self.iam_client = IAMClient(credentials=self.credentials)
        self.service_usage_client = service_usage_v1.ServiceUsageClient(
            credentials=self.credentials
        )
        self.resource_manager_client = resourcemanager_v3.ProjectsClient(
            credentials=self.credentials
        )
        self.compute_firewalls_client = compute_v1.FirewallsClient(
            credentials=self.credentials
        )
        self.compute_instances_client = compute_v1.InstancesClient(
            credentials=self.credentials
        )

    def _get_credentials(self):
        """Get service account credentials from key file"""
        try:
            # Check if we should use service account key
            if os.getenv("USE_SERVICE_ACCOUNT_KEY", "false").lower() == "true":
                key_path = os.getenv(
                    "GOOGLE_APPLICATION_CREDENTIALS",
                    "/etc/secrets/service-account-key.json",
                )

                if os.path.exists(key_path):
                    logger.info(f"Using service account key from {key_path}")
                    return (
                        service_account.Credentials.from_service_account_file(
                            key_path
                        )
                    )
                else:
                    logger.warning(
                        f"Service account key file not found at {key_path}, falling back to default credentials"
                    )

            # Fall back to default credentials
            logger.info("Using default application credentials")
            return None

        except Exception as e:
            logger.error(f"Error loading service account credentials: {str(e)}")
            return None

    async def scan_project(
        self, project_id: str, scan_config: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """Scan a GCP project for security vulnerabilities"""

        findings = []

        try:
            # Automatically grant permissions on target project if needed
            await self._ensure_target_project_permissions(project_id)

            # Check if we have access to the target project
            await self._check_project_access(project_id)

            # Scan Cloud Storage buckets
            storage_findings = await self._scan_storage_buckets(project_id)
            findings.extend(storage_findings)

            # Scan IAM policies
            iam_findings = await self._scan_iam_policies(project_id)
            findings.extend(iam_findings)

            # Scan BigQuery datasets
            bigquery_findings = await self._scan_bigquery_datasets(project_id)
            findings.extend(bigquery_findings)

            # Scan VPC networks
            vpc_findings = await self._scan_vpc_networks(project_id)
            findings.extend(vpc_findings)

            # Scan Compute Engine instances
            compute_findings = await self._scan_compute_instances(project_id)
            findings.extend(compute_findings)

            # Scan Cloud Run services (unauthenticated access)
            cloud_run_findings = await self._scan_cloud_run_services(project_id)
            findings.extend(cloud_run_findings)

            # Scan Firewall rules for open ingress (enhanced using Compute API)
            firewall_findings = await self._scan_firewall_rules_compute(
                project_id
            )
            findings.extend(firewall_findings)

            # Scan Dataproc clusters IAM exposure
            dataproc_findings = await self._scan_dataproc(project_id)
            findings.extend(dataproc_findings)

            # Scan Dataflow jobs IAM exposure
            dataflow_findings = await self._scan_dataflow(project_id)
            findings.extend(dataflow_findings)

            # Use Security Command Center if available
            scc_findings = await self._scan_with_scc(project_id)
            findings.extend(scc_findings)

        except Exception as e:
            logger.error(f"Error scanning GCP project {project_id}: {str(e)}")
            raise

        return findings

    async def _ensure_target_project_permissions(
        self, target_project_id: str
    ) -> None:
        """Automatically grant the service account permissions on the target project"""
        try:
            # Get the current service account email
            service_account_email = (
                f"cloud-security-app@{self.project_id}.iam.gserviceaccount.com"
            )

            logger.info(
                f"Ensuring permissions for {service_account_email} on project {target_project_id}"
            )

            # Enable required APIs on target project
            await self._enable_required_apis(target_project_id)

            # Grant necessary IAM roles on target project
            await self._grant_scanning_permissions(
                target_project_id, service_account_email
            )

            logger.info(
                f"✓ Successfully granted permissions for scanning project {target_project_id}"
            )

        except Exception as e:
            logger.warning(
                f"Could not automatically grant permissions on {target_project_id}: {str(e)}"
            )
            # Continue with scan attempt - might still work if permissions already exist

    async def _enable_required_apis(self, target_project_id: str) -> None:
        """Enable required APIs on the target project"""
        required_apis = [
            "cloudasset.googleapis.com",
            "storage.googleapis.com",
            "run.googleapis.com",
            "compute.googleapis.com",
            "bigquery.googleapis.com",
            "iam.googleapis.com",
        ]

        for api in required_apis:
            try:
                service_name = f"projects/{target_project_id}/services/{api}"
                self.service_usage_client.enable_service(name=service_name)
                logger.info(
                    f"✓ Enabled API {api} on project {target_project_id}"
                )
            except Exception as e:
                logger.warning(
                    f"Could not enable API {api} on {target_project_id}: {str(e)}"
                )

    async def _grant_scanning_permissions(
        self, target_project_id: str, service_account_email: str
    ) -> None:
        """Grant necessary IAM roles on the target project"""
        required_roles = [
            "roles/viewer",
            "roles/cloudasset.viewer",
            "roles/compute.viewer",
            "roles/run.viewer",
            "roles/bigquery.metadataViewer",
            "roles/storage.objectViewer",
        ]

        for role in required_roles:
            try:
                # Get current IAM policy
                project_name = f"projects/{target_project_id}"
                policy = self.resource_manager_client.get_iam_policy(
                    resource=project_name
                )

                # Check if binding already exists
                binding_exists = False
                for binding in policy.bindings:
                    if (
                        binding.role == role
                        and f"serviceAccount:{service_account_email}"
                        in binding.members
                    ):
                        binding_exists = True
                        break

                if not binding_exists:
                    # Add the service account to the role
                    from google.iam.v1 import iam_policy_pb2

                    # Find existing binding or create new one
                    binding = None
                    for b in policy.bindings:
                        if b.role == role:
                            binding = b
                            break

                    if binding is None:
                        binding = iam_policy_pb2.Binding(role=role, members=[])
                        policy.bindings.append(binding)

                    binding.members.append(
                        f"serviceAccount:{service_account_email}"
                    )

                    # Set the updated policy
                    self.resource_manager_client.set_iam_policy(
                        resource=project_name, policy=policy
                    )

                    logger.info(
                        f"✓ Granted {role} to {service_account_email} on {target_project_id}"
                    )
                else:
                    logger.info(
                        f"✓ {service_account_email} already has {role} on {target_project_id}"
                    )

            except Exception as e:
                logger.warning(
                    f"Could not grant {role} to {service_account_email} on {target_project_id}: {str(e)}"
                )

    async def _check_project_access(self, target_project_id: str) -> None:
        """
        Check if we have access to the target project using Application Default Credentials.
        """
        logger.info(f"Checking access to target project: {target_project_id}")

        try:
            # Try to get project info to verify access
            resource_name = f"projects/{target_project_id}"
            get_project_request = resourcemanager_v3.GetProjectRequest(
                name=resource_name
            )
            project = self.resource_manager_client.get_project(
                request=get_project_request
            )
            logger.info(
                f"✓ Successfully accessed project: {project.display_name}"
            )

        except Exception as e:
            logger.error(f"Cannot access project {target_project_id}: {str(e)}")
            raise Exception(
                f"Access denied to project {target_project_id}. "
                f"Please ensure you have the necessary permissions to scan this project. "
                f"Error: {str(e)}"
            )

        # Removed - no longer needed with user credentials
        # async def _enable_required_apis(self, target_project_id: str) -> None:
        """Enable required APIs on the target project"""
        required_apis = [
            "cloudasset.googleapis.com",
            "storage.googleapis.com",
            "run.googleapis.com",
            "compute.googleapis.com",
            "bigquery.googleapis.com",
            "iam.googleapis.com",
        ]

        for api in required_apis:
            try:
                service_name = f"projects/{target_project_id}/services/{api}"

                # Check if API is already enabled
                get_request = service_usage_v1.GetServiceRequest(
                    name=service_name
                )
                service = self.service_usage_client.get_service(
                    request=get_request
                )

                if service.state != service_usage_v1.Service.State.ENABLED:
                    logger.info(
                        f"Enabling API: {api} on project {target_project_id}"
                    )
                    enable_request = service_usage_v1.EnableServiceRequest(
                        name=service_name
                    )
                    self.service_usage_client.enable_service(
                        request=enable_request
                    )
                    logger.info(f"✓ Enabled API: {api}")
                else:
                    logger.debug(
                        f"API {api} already enabled on project {target_project_id}"
                    )

            except Exception as e:
                if "403" in str(e) or "Permission denied" in str(e):
                    logger.warning(
                        f"⚠️  Cannot enable API {api} on project {target_project_id}: Permission denied\n"
                        f"Please enable this API manually:\n"
                        f"gcloud services enable {api} --project={target_project_id}"
                    )
                else:
                    logger.warning(
                        f"Failed to enable API {api} on project {target_project_id}: {str(e)}"
                    )

        # Removed - no longer needed with user credentials
        # async def _grant_scanning_permissions(self, target_project_id: str) -> None:
        """Grant necessary IAM roles on the target project"""
        # Get the service account email for this deployment
        service_account_email = (
            f"cloud-security-app@{self.project_id}.iam.gserviceaccount.com"
        )

        # Required roles for scanning
        required_roles = [
            "roles/viewer",
            "roles/cloudasset.viewer",
            "roles/compute.viewer",
            "roles/run.viewer",
            "roles/bigquery.metadataViewer",
            "roles/storage.objectViewer",
        ]

        try:
            # Check if we can access the target project
            resource_name = f"projects/{target_project_id}"

            # First, try to get the project info to check if we have access
            try:
                get_project_request = resourcemanager_v3.GetProjectRequest(
                    name=resource_name
                )
                project = self.resource_manager_client.get_project(
                    request=get_project_request
                )
                logger.info(
                    f"✓ Successfully accessed project: {project.display_name}"
                )
            except Exception as e:
                logger.error(
                    f"Cannot access project {target_project_id}: {str(e)}"
                )
                logger.warning(
                    f"⚠️  Manual permission setup required for project {target_project_id}!\n"
                    f"Please run the following command to grant permissions:\n"
                    f"gcloud projects add-iam-policy-binding {target_project_id} \\\n"
                    f"    --member='serviceAccount:{service_account_email}' \\\n"
                    f"    --role='roles/viewer'\n"
                    f"gcloud projects add-iam-policy-binding {target_project_id} \\\n"
                    f"    --member='serviceAccount:{service_account_email}' \\\n"
                    f"    --role='roles/cloudasset.viewer'\n"
                    f"gcloud projects add-iam-policy-binding {target_project_id} \\\n"
                    f"    --member='serviceAccount:{service_account_email}' \\\n"
                    f"    --role='roles/storage.objectViewer'"
                )
                return

            # Get current IAM policy
            get_request = resourcemanager_v3.GetIamPolicyRequest(
                resource=resource_name
            )
            policy = self.resource_manager_client.get_iam_policy(
                request=get_request
            )

            # Build a map of existing roles to their members
            role_to_members = {
                binding.role: set(binding.members)
                for binding in policy.bindings
            }

            # Check which roles need to be added
            member = f"serviceAccount:{service_account_email}"
            roles_to_add = []

            for role in required_roles:
                if member not in role_to_members.get(role, set()):
                    roles_to_add.append(role)
                    logger.info(f"Need to add role: {role} for {member}")

            if not roles_to_add:
                logger.info(
                    f"All required roles already granted on project {target_project_id}"
                )
                return

            # Add missing roles
            for role in roles_to_add:
                if role not in role_to_members:
                    role_to_members[role] = set()
                role_to_members[role].add(member)

            # Reconstruct bindings
            new_bindings = []
            for role, members in role_to_members.items():
                new_bindings.append(
                    resourcemanager_v3.Binding(role=role, members=list(members))
                )

            policy.bindings.clear()
            policy.bindings.extend(new_bindings)

            # Update IAM policy
            set_request = resourcemanager_v3.SetIamPolicyRequest(
                resource=resource_name, policy=policy
            )
            self.resource_manager_client.set_iam_policy(request=set_request)

            logger.info(
                f"✓ Successfully granted roles on project {target_project_id}: {roles_to_add}"
            )

        except Exception as e:
            logger.error(
                f"Failed to grant IAM permissions on project {target_project_id}: {str(e)}"
            )
            logger.warning(
                f"⚠️  Manual permission setup required for project {target_project_id}!\n"
                f"Please run the following command to grant permissions:\n"
                f"gcloud projects add-iam-policy-binding {target_project_id} \\\n"
                f"    --member='serviceAccount:{service_account_email}' \\\n"
                f"    --role='roles/viewer'\n"
                f"gcloud projects add-iam-policy-binding {target_project_id} \\\n"
                f"    --member='serviceAccount:{service_account_email}' \\\n"
                f"    --role='roles/cloudasset.viewer'\n"
                f"gcloud projects add-iam-policy-binding {target_project_id} \\\n"
                f"    --member='serviceAccount:{service_account_email}' \\\n"
                f"    --role='roles/storage.objectViewer'"
            )
            # Don't raise - some permissions might already exist

    async def _scan_storage_buckets(
        self, project_id: str
    ) -> List[Dict[str, Any]]:
        """Scan Cloud Storage buckets for security issues"""

        findings = []

        try:
            buckets = self.storage_client.list_buckets(project=project_id)

            for bucket in buckets:
                bucket_name = bucket.name

                # Refresh bucket metadata for accurate checks
                try:
                    bucket.reload()
                except Exception:
                    pass

                # Check if bucket is publicly accessible
                try:
                    policy = bucket.get_iam_policy(requested_policy_version=3)
                    for binding in getattr(policy, "bindings", []):
                        members = set(getattr(binding, "members", []))
                        if (
                            "allUsers" in members
                            or "allAuthenticatedUsers" in members
                        ):
                            findings.append(
                                {
                                    "resource_id": f"gs://{bucket_name}",
                                    "resource_type": "storage_bucket",
                                    "finding_type": "public_bucket_access",
                                    "severity": "high",
                                    "title": f"Public Cloud Storage Bucket: {bucket_name}",
                                    "description": f"Bucket {bucket_name} allows public access, which may expose sensitive data",
                                    "region": getattr(bucket, "location", None)
                                    or "global",
                                    "project_id": project_id,
                                    "recommendation": "Remove public access permissions and implement proper IAM controls",
                                }
                            )
                except Exception:
                    # If policy fetch fails, skip public access check for this bucket
                    pass

                # Check bucket encryption
                if not getattr(bucket, "encryption", None):
                    findings.append(
                        {
                            "resource_id": f"gs://{bucket_name}",
                            "resource_type": "storage_bucket",
                            "finding_type": "unencrypted_bucket",
                            "severity": "medium",
                            "title": f"Unencrypted Cloud Storage Bucket: {bucket_name}",
                            "description": f"Bucket {bucket_name} does not have encryption enabled",
                            "region": bucket.location or "global",
                            "project_id": project_id,
                            "recommendation": "Enable default encryption for the bucket",
                        }
                    )

                # Check bucket versioning
                if not getattr(bucket, "versioning_enabled", False):
                    findings.append(
                        {
                            "resource_id": f"gs://{bucket_name}",
                            "resource_type": "storage_bucket",
                            "finding_type": "versioning_disabled",
                            "severity": "low",
                            "title": f"Versioning Disabled: {bucket_name}",
                            "description": f"Bucket {bucket_name} does not have versioning enabled",
                            "region": bucket.location or "global",
                            "project_id": project_id,
                            "recommendation": "Enable versioning to protect against accidental deletion",
                        }
                    )

        except Exception as e:
            logger.error(f"Error scanning storage buckets: {str(e)}")

        return findings

    async def _scan_cloud_run_services(
        self, project_id: str
    ) -> List[Dict[str, Any]]:
        """Scan Cloud Run services for unauthenticated access using Cloud Asset search"""

        findings: List[Dict[str, Any]] = []

        try:
            scope = f"projects/{project_id}"
            # Search IAM policies that grant Cloud Run invoker to allUsers
            query = 'policy:"roles/run.invoker" AND policy:"allUsers"'
            request = asset_v1.SearchAllIamPoliciesRequest(
                scope=scope,
                query=query,
            )

            for result in self.asset_client.search_all_iam_policies(
                request=request
            ):
                if (
                    result.resource
                    and "run.googleapis.com/Service" in result.resource
                ):
                    findings.append(
                        {
                            "resource_id": result.resource,
                            "resource_type": "cloud_run_service",
                            "finding_type": "unauthenticated_ingress",
                            "severity": "high",
                            "title": "Cloud Run service allows unauthenticated access",
                            "description": f"Service {result.resource} grants roles/run.invoker to allUsers",
                            "project_id": project_id,
                            "recommendation": "Remove public invoker binding or restrict via IAM and ingress settings",
                        }
                    )
        except Exception as e:
            logger.error(f"Error scanning Cloud Run services: {str(e)}")

        return findings

    async def _scan_firewall_rules(
        self, project_id: str
    ) -> List[Dict[str, Any]]:
        """Scan VPC firewall rules for wide open ingress (0.0.0.0/0)"""

        findings: List[Dict[str, Any]] = []

        try:
            scope = f"projects/{project_id}"
            query = 'name:compute.googleapis.com/Firewall AND "0.0.0.0/0"'
            request = asset_v1.SearchAllResourcesRequest(
                scope=scope,
                query=query,
            )

            for result in self.asset_client.search_all_resources(
                request=request
            ):
                findings.append(
                    {
                        "resource_id": result.name,
                        "resource_type": "vpc_firewall_rule",
                        "finding_type": "open_ingress_anywhere",
                        "severity": "high",
                        "title": "Firewall rule allows ingress from 0.0.0.0/0",
                        "description": f"Rule {result.name} appears to allow inbound traffic from anywhere",
                        "project_id": project_id,
                        "recommendation": "Restrict source ranges and limit allowed ports to necessary ranges",
                    }
                )
        except Exception as e:
            logger.error(f"Error scanning firewall rules: {str(e)}")

        return findings

    async def _scan_firewall_rules_compute(
        self, project_id: str
    ) -> List[Dict[str, Any]]:
        """Scan firewall rules using Compute API and correlate to instances by network/tags/SA."""

        findings: List[Dict[str, Any]] = []

        try:
            # List all firewall rules in the project
            rules_iter = self.compute_firewalls_client.list(project=project_id)
            rules: List[compute_v1.Firewall] = list(rules_iter)

            # Build instance index: network -> list of instances with tags and service accounts
            instances_index: Dict[str, List[Dict[str, Any]]] = {}
            agg = self.compute_instances_client.aggregated_list(
                project=project_id
            )
            for zone_name, scoped_list in agg:
                if not scoped_list.instances:
                    continue
                for inst in scoped_list.instances:
                    # Collect instance metadata
                    instance_networks = [
                        ni.network for ni in inst.network_interfaces
                    ]
                    instance_tags = (
                        set(inst.tags.items or []) if inst.tags else set()
                    )
                    instance_sas = set(
                        [
                            se.email
                            for se in (inst.service_accounts or [])
                            if se.email
                        ]
                    )
                    inst_info = {
                        "name": inst.name,
                        "id": inst.id,
                        "zone": inst.zone,
                        "tags": instance_tags,
                        "service_accounts": instance_sas,
                    }
                    for net in instance_networks:
                        instances_index.setdefault(net, []).append(inst_info)

            # Analyze rules
            for rule in rules:
                if rule.disabled:
                    continue
                if (
                    rule.direction != compute_v1.Firewall.Direction.INGRESS.name
                    and rule.direction != "INGRESS"
                ):
                    continue
                src_ranges = set(rule.source_ranges or [])
                if "0.0.0.0/0" not in src_ranges:
                    continue

                allowed = rule.allowed or []
                allowed_desc = []
                risky = False
                risky_ports_summary: List[str] = []
                for a in allowed:
                    proto = a.I_p_protocol or a.IPProtocol  # field alias safety
                    ports = list(a.ports or [])
                    allowed_desc.append(
                        f"{proto}:{','.join(ports) if ports else 'all'}"
                    )
                    # Consider any TCP/UDP port exposure as risky; highlight common admin ports
                    common = {
                        "22",
                        "3389",
                        "80",
                        "443",
                        "8080",
                        "5000",
                        "3000",
                        "8000",
                        "8793",
                        "5555",
                        "6566",
                        "9000",
                    }
                    if proto.lower() in {"tcp", "udp"}:
                        risky = True
                        if ports:
                            risky_ports_summary.extend(
                                [p for p in ports if p in common]
                            )
                        else:
                            risky_ports_summary.append("all")

                if not risky and not allowed_desc:
                    continue

                # Determine targeted instances based on tags/service accounts and network
                target_tags = set(rule.target_tags or [])
                target_sas = set(rule.target_service_accounts or [])
                network = rule.network  # full URL

                matched_instances: List[str] = []
                for inst in instances_index.get(network, []):
                    tag_match = not target_tags or (inst["tags"] & target_tags)
                    sa_match = not target_sas or (
                        inst["service_accounts"] & target_sas
                    )
                    if tag_match and sa_match:
                        matched_instances.append(inst["name"])

                # Compose finding per rule (and indicate matched instances if any)
                title = "Firewall rule allows ingress from 0.0.0.0/0"
                if matched_instances:
                    title += f" to {len(matched_instances)} instance(s)"

                findings.append(
                    {
                        "resource_id": rule.self_link or rule.name,
                        "resource_type": "vpc_firewall_rule",
                        "finding_type": "open_ingress_anywhere",
                        "severity": "high",
                        "title": title,
                        "description": (
                            f"Rule {rule.name} on network {network} allows {', '.join(allowed_desc)} from 0.0.0.0/0."
                            + (
                                f" Targets instances: {', '.join(matched_instances)}"
                                if matched_instances
                                else " Applies broadly to network."
                            )
                        ),
                        "project_id": project_id,
                        "recommendation": "Restrict source ranges and limit allowed ports; use IAP/VPN/Bastion for admin access.",
                    }
                )

        except Exception as e:
            logger.error(
                f"Error scanning firewall rules via Compute API: {str(e)}"
            )

        return findings

    async def _scan_dataproc(self, project_id: str) -> List[Dict[str, Any]]:
        """Scan Dataproc clusters for public IAM exposure"""

        findings: List[Dict[str, Any]] = []

        try:
            scope = f"projects/{project_id}"
            query = 'policy:"allUsers" AND resource:"dataproc.googleapis.com/Cluster"'
            request = asset_v1.SearchAllIamPoliciesRequest(
                scope=scope,
                query=query,
            )

            for result in self.asset_client.search_all_iam_policies(
                request=request
            ):
                findings.append(
                    {
                        "resource_id": result.resource,
                        "resource_type": "dataproc_cluster",
                        "finding_type": "public_iam_access",
                        "severity": "high",
                        "title": "Dataproc cluster IAM grants access to allUsers",
                        "description": f"Resource {result.resource} has public IAM members",
                        "project_id": project_id,
                        "recommendation": "Remove allUsers from IAM policy and grant least privilege",
                    }
                )
        except Exception as e:
            logger.error(f"Error scanning Dataproc clusters: {str(e)}")

        return findings

    async def _scan_dataflow(self, project_id: str) -> List[Dict[str, Any]]:
        """Scan Dataflow jobs for public IAM exposure"""

        findings: List[Dict[str, Any]] = []

        try:
            scope = f"projects/{project_id}"
            query = (
                'policy:"allUsers" AND resource:"dataflow.googleapis.com/Job"'
            )
            request = asset_v1.SearchAllIamPoliciesRequest(
                scope=scope,
                query=query,
            )

            for result in self.asset_client.search_all_iam_policies(
                request=request
            ):
                findings.append(
                    {
                        "resource_id": result.resource,
                        "resource_type": "dataflow_job",
                        "finding_type": "public_iam_access",
                        "severity": "high",
                        "title": "Dataflow job IAM grants access to allUsers",
                        "description": f"Resource {result.resource} has public IAM members",
                        "project_id": project_id,
                        "recommendation": "Remove allUsers from IAM policy and grant least privilege",
                    }
                )
        except Exception as e:
            logger.error(f"Error scanning Dataflow jobs: {str(e)}")

        return findings

    async def _scan_iam_policies(self, project_id: str) -> List[Dict[str, Any]]:
        """Scan IAM policies for security issues"""

        findings = []

        try:
            # Use Cloud Asset API to search for IAM policies
            scope = f"projects/{project_id}"
            asset_types = ["iam.googleapis.com/ServiceAccount"]

            request = asset_v1.SearchAllResourcesRequest(
                scope=scope, asset_types=asset_types, page_size=1000
            )

            response = self.asset_client.search_all_resources(request=request)

            # Check for service accounts with potentially dangerous roles
            dangerous_roles = [
                "roles/owner",
                "roles/editor",
                "roles/iam.serviceAccountAdmin",
                "roles/iam.serviceAccountKeyAdmin",
            ]

            for resource in response:
                if resource.iam_policy:
                    for binding in resource.iam_policy.bindings:
                        if binding.role in dangerous_roles:
                            for member in binding.members:
                                if member.startswith("user:"):
                                    findings.append(
                                        {
                                            "resource_id": f"project/{project_id}/iam/{binding.role}",
                                            "resource_type": "iam_policy",
                                            "finding_type": "overly_permissive_role",
                                            "severity": "high",
                                            "title": f"Overly Permissive IAM Role: {binding.role}",
                                            "description": f"User {member} has overly permissive role {binding.role} on {resource.name}",
                                            "project_id": project_id,
                                            "recommendation": f"Review and reduce permissions for {member} to follow principle of least privilege",
                                        }
                                    )

        except Exception as e:
            logger.error(f"Error scanning IAM policies: {str(e)}")

        return findings

    async def _scan_bigquery_datasets(
        self, project_id: str
    ) -> List[Dict[str, Any]]:
        """Scan BigQuery datasets for security issues"""

        findings = []

        try:
            datasets = list(
                self.bigquery_client.list_datasets(project=project_id)
            )

            for dataset in datasets:
                dataset_id = f"{project_id}.{dataset.dataset_id}"

                # Get dataset access
                dataset_ref = self.bigquery_client.get_dataset(dataset_id)

                # Check for public access
                for access_entry in dataset_ref.access_entries:
                    if (
                        access_entry.entity_type == "specialGroup"
                        and access_entry.special_group
                        == "allAuthenticatedUsers"
                    ):
                        findings.append(
                            {
                                "resource_id": dataset_id,
                                "resource_type": "bigquery_dataset",
                                "finding_type": "public_dataset_access",
                                "severity": "high",
                                "title": f"Public BigQuery Dataset: {dataset.dataset_id}",
                                "description": f"Dataset {dataset.dataset_id} allows access to all authenticated users",
                                "project_id": project_id,
                                "recommendation": "Remove public access and implement proper IAM controls",
                            }
                        )

                # Check for encryption
                if not dataset_ref.default_encryption_configuration:
                    findings.append(
                        {
                            "resource_id": dataset_id,
                            "resource_type": "bigquery_dataset",
                            "finding_type": "unencrypted_dataset",
                            "severity": "medium",
                            "title": f"Unencrypted BigQuery Dataset: {dataset.dataset_id}",
                            "description": f"Dataset {dataset.dataset_id} does not have encryption enabled",
                            "project_id": project_id,
                            "recommendation": "Enable default encryption for the dataset",
                        }
                    )

        except Exception as e:
            logger.error(f"Error scanning BigQuery datasets: {str(e)}")

        return findings

    async def _scan_vpc_networks(self, project_id: str) -> List[Dict[str, Any]]:
        """Scan VPC networks for security issues"""

        findings = []

        try:
            # This would require additional GCP client setup for VPC scanning
            # For now, return empty list as VPC scanning requires more complex setup
            pass

        except Exception as e:
            logger.error(f"Error scanning VPC networks: {str(e)}")

        return findings

    async def _scan_compute_instances(
        self, project_id: str
    ) -> List[Dict[str, Any]]:
        """Scan Compute Engine instances for security issues"""

        findings = []

        try:
            # This would require additional GCP client setup for Compute Engine scanning
            # For now, return empty list as Compute Engine scanning requires more complex setup
            pass

        except Exception as e:
            logger.error(f"Error scanning Compute Engine instances: {str(e)}")

        return findings

    async def _scan_with_scc(self, project_id: str) -> List[Dict[str, Any]]:
        """Scan using Security Command Center"""

        findings = []

        try:
            if not self.organization_id:
                logger.warning(
                    "Organization ID not configured, skipping SCC scan"
                )
                return findings

            # List findings from Security Command Center
            parent = f"organizations/{self.organization_id}/sources/-"

            # Create a request to list findings
            request = securitycenter_v1.ListFindingsRequest(
                parent=parent,
                filter=f'resource.project_display_name="{project_id}"',
            )

            response = self.security_client.list_findings(request=request)

            for finding in response:
                findings.append(
                    {
                        "resource_id": finding.finding.resource_name,
                        "resource_type": "scc_finding",
                        "finding_type": finding.finding.category,
                        "severity": finding.finding.severity.name.lower(),
                        "title": finding.finding.name,
                        "description": finding.finding.description,
                        "project_id": project_id,
                        "recommendation": "Review Security Command Center recommendation",
                    }
                )

        except Exception as e:
            logger.error(
                f"Error scanning with Security Command Center: {str(e)}"
            )

        return findings
