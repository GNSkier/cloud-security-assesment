"""
Databricks security scanner
"""

from typing import Dict, List, Any, Optional
import logging
from datetime import datetime

import requests
from app.core.config import settings

logger = logging.getLogger(__name__)


class DatabricksScanner:
    """Security scanner for Databricks"""

    def __init__(self):
        self.host = settings.DATABRICKS_HOST
        self.token = settings.DATABRICKS_TOKEN

        self.headers = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
        }

    async def scan_project(
        self, project_id: str, scan_config: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """Scan a Databricks workspace for security vulnerabilities"""

        findings = []

        try:
            # Scan Unity Catalog governance
            unity_findings = await self._scan_unity_catalog()
            findings.extend(unity_findings)

            # Scan cluster security
            cluster_findings = await self._scan_cluster_security()
            findings.extend(cluster_findings)

            # Scan workspace access
            access_findings = await self._scan_workspace_access()
            findings.extend(access_findings)

            # Scan data access patterns
            data_findings = await self._scan_data_access()
            findings.extend(data_findings)

        except Exception as e:
            logger.error(f"Error scanning Databricks workspace: {str(e)}")
            raise

        return findings

    async def _scan_unity_catalog(self) -> List[Dict[str, Any]]:
        """Scan Unity Catalog for governance issues"""

        findings = []

        try:
            # Get catalogs
            catalogs_url = f"{self.host}/api/2.1/unity-catalog/catalogs"
            response = requests.get(catalogs_url, headers=self.headers)

            if response.status_code == 200:
                catalogs = response.json().get("catalogs", [])

                for catalog in catalogs:
                    catalog_name = catalog["name"]

                    # Check catalog permissions
                    permissions_url = f"{self.host}/api/2.1/unity-catalog/permissions/catalog/{catalog_name}"
                    perm_response = requests.get(
                        permissions_url, headers=self.headers
                    )

                    if perm_response.status_code == 200:
                        permissions = perm_response.json()

                        # Check for overly permissive access
                        for privilege in permissions.get(
                            "privilege_assignments", []
                        ):
                            if privilege.get("privilege") == "ALL_PRIVILEGES":
                                findings.append(
                                    {
                                        "resource_id": f"unity-catalog/{catalog_name}",
                                        "resource_type": "unity_catalog",
                                        "finding_type": "overly_permissive_catalog_access",
                                        "severity": "high",
                                        "title": f"Overly Permissive Unity Catalog Access: {catalog_name}",
                                        "description": f"Unity Catalog {catalog_name} has ALL_PRIVILEGES granted",
                                        "region": "databricks-workspace",
                                        "project_id": "databricks-workspace",
                                        "recommendation": "Implement least privilege access controls for Unity Catalog",
                                    }
                                )

            # Get schemas
            schemas_url = f"{self.host}/api/2.1/unity-catalog/schemas"
            schemas_response = requests.get(schemas_url, headers=self.headers)

            if schemas_response.status_code == 200:
                schemas = schemas_response.json().get("schemas", [])

                for schema in schemas:
                    schema_name = schema["name"]
                    catalog_name = schema["catalog_name"]

                    # Check schema permissions
                    schema_permissions_url = f"{self.host}/api/2.1/unity-catalog/permissions/schema/{catalog_name}.{schema_name}"
                    schema_perm_response = requests.get(
                        schema_permissions_url, headers=self.headers
                    )

                    if schema_perm_response.status_code == 200:
                        schema_permissions = schema_perm_response.json()

                        # Check for public access
                        for privilege in schema_permissions.get(
                            "privilege_assignments", []
                        ):
                            principal = privilege.get("principal", "")
                            if (
                                principal == "account users"
                                or principal == "workspace users"
                            ):
                                findings.append(
                                    {
                                        "resource_id": f"unity-catalog/{catalog_name}.{schema_name}",
                                        "resource_type": "unity_schema",
                                        "finding_type": "public_schema_access",
                                        "severity": "medium",
                                        "title": f"Public Schema Access: {schema_name}",
                                        "description": f"Schema {schema_name} allows access to all users",
                                        "region": "databricks-workspace",
                                        "project_id": "databricks-workspace",
                                        "recommendation": "Restrict schema access to specific users or groups",
                                    }
                                )

        except Exception as e:
            logger.error(f"Error scanning Unity Catalog: {str(e)}")

        return findings

    async def _scan_cluster_security(self) -> List[Dict[str, Any]]:
        """Scan Databricks clusters for security issues"""

        findings = []

        try:
            # Get clusters
            clusters_url = f"{self.host}/api/2.0/clusters/list"
            response = requests.get(clusters_url, headers=self.headers)

            if response.status_code == 200:
                clusters = response.json().get("clusters", [])

                for cluster in clusters:
                    cluster_id = cluster["cluster_id"]
                    cluster_name = cluster["cluster_name"]

                    # Check for auto-termination
                    if not cluster.get("autotermination_minutes"):
                        findings.append(
                            {
                                "resource_id": f"cluster/{cluster_id}",
                                "resource_type": "databricks_cluster",
                                "finding_type": "no_auto_termination",
                                "severity": "medium",
                                "title": f"Cluster without Auto-termination: {cluster_name}",
                                "description": f"Cluster {cluster_name} does not have auto-termination configured",
                                "region": "databricks-workspace",
                                "project_id": "databricks-workspace",
                                "recommendation": "Configure auto-termination to prevent unnecessary costs",
                            }
                        )

                    # Check for single-user mode
                    if cluster.get("single_user_name"):
                        findings.append(
                            {
                                "resource_id": f"cluster/{cluster_id}",
                                "resource_type": "databricks_cluster",
                                "finding_type": "single_user_cluster",
                                "severity": "low",
                                "title": f"Single-user Cluster: {cluster_name}",
                                "description": f"Cluster {cluster_name} is configured for single-user mode",
                                "region": "databricks-workspace",
                                "project_id": "databricks-workspace",
                                "recommendation": "Consider using shared clusters for better resource utilization",
                            }
                        )

                    # Check for custom images
                    if cluster.get("custom_image"):
                        findings.append(
                            {
                                "resource_id": f"cluster/{cluster_id}",
                                "resource_type": "databricks_cluster",
                                "finding_type": "custom_image_cluster",
                                "severity": "info",
                                "title": f"Custom Image Cluster: {cluster_name}",
                                "description": f"Cluster {cluster_name} uses a custom image",
                                "region": "databricks-workspace",
                                "project_id": "databricks-workspace",
                                "recommendation": "Ensure custom images are regularly updated and scanned for vulnerabilities",
                            }
                        )

        except Exception as e:
            logger.error(f"Error scanning cluster security: {str(e)}")

        return findings

    async def _scan_workspace_access(self) -> List[Dict[str, Any]]:
        """Scan workspace access controls"""

        findings = []

        try:
            # Get workspace users
            users_url = f"{self.host}/api/2.0/preview/scim/v2/Users"
            response = requests.get(users_url, headers=self.headers)

            if response.status_code == 200:
                users = response.json().get("Resources", [])

                for user in users:
                    username = user.get("userName", "")
                    active = user.get("active", True)

                    # Check for inactive users
                    if not active:
                        findings.append(
                            {
                                "resource_id": f"user/{username}",
                                "resource_type": "databricks_user",
                                "finding_type": "inactive_user",
                                "severity": "low",
                                "title": f"Inactive User: {username}",
                                "description": f"User {username} is inactive but still exists in the workspace",
                                "region": "databricks-workspace",
                                "project_id": "databricks-workspace",
                                "recommendation": "Remove inactive users to maintain security hygiene",
                            }
                        )

                    # Check for admin users
                    groups = user.get("groups", [])
                    for group in groups:
                        if "admin" in group.get("display", "").lower():
                            findings.append(
                                {
                                    "resource_id": f"user/{username}",
                                    "resource_type": "databricks_user",
                                    "finding_type": "admin_user",
                                    "severity": "info",
                                    "title": f"Admin User: {username}",
                                    "description": f"User {username} has admin privileges",
                                    "region": "databricks-workspace",
                                    "project_id": "databricks-workspace",
                                    "recommendation": "Regularly review admin user access and implement least privilege",
                                }
                            )

            # Get workspace groups
            groups_url = f"{self.host}/api/2.0/preview/scim/v2/Groups"
            groups_response = requests.get(groups_url, headers=self.headers)

            if groups_response.status_code == 200:
                groups = groups_response.json().get("Resources", [])

                for group in groups:
                    group_name = group.get("displayName", "")
                    members = group.get("members", [])

                    # Check for large groups
                    if len(members) > 50:
                        findings.append(
                            {
                                "resource_id": f"group/{group_name}",
                                "resource_type": "databricks_group",
                                "finding_type": "large_group",
                                "severity": "low",
                                "title": f"Large Group: {group_name}",
                                "description": f"Group {group_name} has {len(members)} members",
                                "region": "databricks-workspace",
                                "project_id": "databricks-workspace",
                                "recommendation": "Consider breaking large groups into smaller, more specific groups",
                            }
                        )

        except Exception as e:
            logger.error(f"Error scanning workspace access: {str(e)}")

        return findings

    async def _scan_data_access(self) -> List[Dict[str, Any]]:
        """Scan data access patterns"""

        findings = []

        try:
            # Get tables
            tables_url = f"{self.host}/api/2.1/unity-catalog/tables"
            response = requests.get(tables_url, headers=self.headers)

            if response.status_code == 200:
                tables = response.json().get("tables", [])

                for table in tables:
                    table_name = table["name"]
                    catalog_name = table["catalog_name"]
                    schema_name = table["schema_name"]

                    # Check table permissions
                    table_permissions_url = f"{self.host}/api/2.1/unity-catalog/permissions/table/{catalog_name}.{schema_name}.{table_name}"
                    table_perm_response = requests.get(
                        table_permissions_url, headers=self.headers
                    )

                    if table_perm_response.status_code == 200:
                        table_permissions = table_perm_response.json()

                        # Check for overly permissive table access
                        for privilege in table_permissions.get(
                            "privilege_assignments", []
                        ):
                            if privilege.get("privilege") == "SELECT":
                                principal = privilege.get("principal", "")
                                if principal == "account users":
                                    findings.append(
                                        {
                                            "resource_id": f"table/{catalog_name}.{schema_name}.{table_name}",
                                            "resource_type": "unity_table",
                                            "finding_type": "public_table_access",
                                            "severity": "high",
                                            "title": f"Public Table Access: {table_name}",
                                            "description": f"Table {table_name} allows SELECT access to all account users",
                                            "region": "databricks-workspace",
                                            "project_id": "databricks-workspace",
                                            "recommendation": "Restrict table access to specific users or groups",
                                        }
                                    )

        except Exception as e:
            logger.error(f"Error scanning data access: {str(e)}")

        return findings
