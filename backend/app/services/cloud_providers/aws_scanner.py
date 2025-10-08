"""
Amazon Web Services security scanner
"""

from typing import Dict, List, Any
import logging
from datetime import datetime

import boto3
from botocore.exceptions import ClientError
from app.core.config import settings

logger = logging.getLogger(__name__)


class AWSScanner:
    """Security scanner for Amazon Web Services"""

    def __init__(self):
        self.aws_access_key_id = settings.AWS_ACCESS_KEY_ID
        self.aws_secret_access_key = settings.AWS_SECRET_ACCESS_KEY
        self.aws_region = settings.AWS_REGION

        # Initialize AWS clients
        self.session = boto3.Session(
            aws_access_key_id=self.aws_access_key_id,
            aws_secret_access_key=self.aws_secret_access_key,
            region_name=self.aws_region,
        )

        self.s3_client = self.session.client("s3")
        self.iam_client = self.session.client("iam")
        self.ec2_client = self.session.client("ec2")
        self.securityhub_client = self.session.client("securityhub")
        self.config_client = self.session.client("config")

    async def scan_project(
        self, project_id: str, scan_config: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """Scan an AWS account for security vulnerabilities"""

        findings = []

        try:
            # Scan S3 buckets
            s3_findings = await self._scan_s3_buckets()
            findings.extend(s3_findings)

            # Scan IAM policies
            iam_findings = await self._scan_iam_policies()
            findings.extend(iam_findings)

            # Scan EC2 instances
            ec2_findings = await self._scan_ec2_instances()
            findings.extend(ec2_findings)

            # Scan Security Groups
            sg_findings = await self._scan_security_groups()
            findings.extend(sg_findings)

            # Scan with Security Hub
            securityhub_findings = await self._scan_with_security_hub()
            findings.extend(securityhub_findings)

        except Exception as e:
            logger.error(f"Error scanning AWS account: {str(e)}")
            raise

        return findings

    async def _scan_s3_buckets(self) -> List[Dict[str, Any]]:
        """Scan S3 buckets for security issues"""

        findings = []

        try:
            response = self.s3_client.list_buckets()

            for bucket in response["Buckets"]:
                bucket_name = bucket["Name"]

                try:
                    # Check bucket policy
                    bucket_policy = self.s3_client.get_bucket_policy(
                        Bucket=bucket_name
                    )
                    policy = bucket_policy.get("Policy", "{}")

                    # Check for public read access
                    if (
                        '"Effect":"Allow"' in policy
                        and '"Principal":"*"' in policy
                    ):
                        findings.append(
                            {
                                "resource_id": f"s3://{bucket_name}",
                                "resource_type": "s3_bucket",
                                "finding_type": "public_bucket_access",
                                "severity": "high",
                                "title": f"Public S3 Bucket: {bucket_name}",
                                "description": f"S3 bucket {bucket_name} allows public access",
                                "region": "us-east-1",  # Default region for S3
                                "project_id": "aws-account",
                                "recommendation": "Remove public access permissions and implement proper bucket policies",
                            }
                        )

                except ClientError as e:
                    if e.response["Error"]["Code"] != "NoSuchBucketPolicy":
                        logger.warning(
                            f"Error checking bucket policy for {bucket_name}: {str(e)}"
                        )

                try:
                    # Check bucket ACL
                    acl = self.s3_client.get_bucket_acl(Bucket=bucket_name)

                    for grant in acl.get("Grants", []):
                        grantee = grant.get("Grantee", {})
                        if (
                            grantee.get("Type") == "Group"
                            and grantee.get("URI")
                            == "http://acs.amazonaws.com/groups/global/AllUsers"
                        ):
                            findings.append(
                                {
                                    "resource_id": f"s3://{bucket_name}",
                                    "resource_type": "s3_bucket",
                                    "finding_type": "public_bucket_acl",
                                    "severity": "high",
                                    "title": f"Public S3 Bucket ACL: {bucket_name}",
                                    "description": f"S3 bucket {bucket_name} has public ACL permissions",
                                    "region": "us-east-1",
                                    "project_id": "aws-account",
                                    "recommendation": "Remove public ACL permissions",
                                }
                            )

                except ClientError as e:
                    logger.warning(
                        f"Error checking bucket ACL for {bucket_name}: {str(e)}"
                    )

                try:
                    # Check bucket encryption
                    encryption = self.s3_client.get_bucket_encryption(
                        Bucket=bucket_name
                    )
                    if not encryption.get("ServerSideEncryptionConfiguration"):
                        findings.append(
                            {
                                "resource_id": f"s3://{bucket_name}",
                                "resource_type": "s3_bucket",
                                "finding_type": "unencrypted_bucket",
                                "severity": "medium",
                                "title": f"Unencrypted S3 Bucket: {bucket_name}",
                                "description": f"S3 bucket {bucket_name} does not have encryption enabled",
                                "region": "us-east-1",
                                "project_id": "aws-account",
                                "recommendation": "Enable server-side encryption for the bucket",
                            }
                        )

                except ClientError as e:
                    if (
                        e.response["Error"]["Code"]
                        == "ServerSideEncryptionConfigurationNotFoundError"
                    ):
                        findings.append(
                            {
                                "resource_id": f"s3://{bucket_name}",
                                "resource_type": "s3_bucket",
                                "finding_type": "unencrypted_bucket",
                                "severity": "medium",
                                "title": f"Unencrypted S3 Bucket: {bucket_name}",
                                "description": f"S3 bucket {bucket_name} does not have encryption enabled",
                                "region": "us-east-1",
                                "project_id": "aws-account",
                                "recommendation": "Enable server-side encryption for the bucket",
                            }
                        )

        except Exception as e:
            logger.error(f"Error scanning S3 buckets: {str(e)}")

        return findings

    async def _scan_iam_policies(self) -> List[Dict[str, Any]]:
        """Scan IAM policies for security issues"""

        findings = []

        try:
            # List all users
            users_response = self.iam_client.list_users()

            for user in users_response["Users"]:
                username = user["UserName"]

                # Check for admin access
                attached_policies = self.iam_client.list_attached_user_policies(
                    UserName=username
                )

                for policy in attached_policies["AttachedPolicies"]:
                    if (
                        policy["PolicyArn"]
                        == "arn:aws:iam::aws:policy/AdministratorAccess"
                    ):
                        findings.append(
                            {
                                "resource_id": f"iam/user/{username}",
                                "resource_type": "iam_user",
                                "finding_type": "admin_access",
                                "severity": "critical",
                                "title": f"Administrator Access: {username}",
                                "description": f"IAM user {username} has Administrator Access policy attached",
                                "project_id": "aws-account",
                                "recommendation": "Remove Administrator Access and implement least privilege permissions",
                            }
                        )

                # Check for inline policies
                inline_policies = self.iam_client.list_user_policies(
                    UserName=username
                )

                for policy_name in inline_policies["PolicyNames"]:
                    policy_doc = self.iam_client.get_user_policy(
                        UserName=username, PolicyName=policy_name
                    )

                    # Check for overly permissive policies
                    policy_statement = policy_doc["PolicyDocument"]
                    if self._is_overly_permissive_policy(policy_statement):
                        findings.append(
                            {
                                "resource_id": f"iam/user/{username}",
                                "resource_type": "iam_user",
                                "finding_type": "overly_permissive_policy",
                                "severity": "high",
                                "title": f"Overly Permissive Policy: {username}",
                                "description": f"IAM user {username} has overly permissive inline policy {policy_name}",
                                "project_id": "aws-account",
                                "recommendation": "Review and restrict permissions in the inline policy",
                            }
                        )

            # Check for access keys older than 90 days
            for user in users_response["Users"]:
                username = user["UserName"]
                access_keys = self.iam_client.list_access_keys(
                    UserName=username
                )

                for key in access_keys["AccessKeyMetadata"]:
                    key_age = datetime.now() - key["CreateDate"].replace(
                        tzinfo=None
                    )
                    if key_age.days > 90:
                        findings.append(
                            {
                                "resource_id": f"iam/user/{username}/access-key/{key['AccessKeyId']}",
                                "resource_type": "iam_access_key",
                                "finding_type": "old_access_key",
                                "severity": "medium",
                                "title": f"Old Access Key: {username}",
                                "description": f"Access key {key['AccessKeyId']} for user {username} is {key_age.days} days old",
                                "project_id": "aws-account",
                                "recommendation": "Rotate access keys regularly (every 90 days)",
                            }
                        )

        except Exception as e:
            logger.error(f"Error scanning IAM policies: {str(e)}")

        return findings

    async def _scan_ec2_instances(self) -> List[Dict[str, Any]]:
        """Scan EC2 instances for security issues"""

        findings = []

        try:
            response = self.ec2_client.describe_instances()

            for reservation in response["Reservations"]:
                for instance in reservation["Instances"]:
                    instance_id = instance["InstanceId"]

                    # Check for public IP
                    if instance.get("PublicIpAddress"):
                        findings.append(
                            {
                                "resource_id": f"ec2/instance/{instance_id}",
                                "resource_type": "ec2_instance",
                                "finding_type": "public_ip",
                                "severity": "medium",
                                "title": f"EC2 Instance with Public IP: {instance_id}",
                                "description": f"EC2 instance {instance_id} has a public IP address",
                                "region": instance.get("Placement", {}).get(
                                    "AvailabilityZone", "unknown"
                                ),
                                "project_id": "aws-account",
                                "recommendation": "Consider using private IPs and NAT Gateway for outbound internet access",
                            }
                        )

                    # Check for unencrypted EBS volumes
                    for block_device in instance.get("BlockDeviceMappings", []):
                        if block_device.get("Ebs"):
                            volume_id = block_device["Ebs"]["VolumeId"]

                            try:
                                volume_response = (
                                    self.ec2_client.describe_volumes(
                                        VolumeIds=[volume_id]
                                    )
                                )
                                volume = volume_response["Volumes"][0]

                                if not volume.get("Encrypted"):
                                    findings.append(
                                        {
                                            "resource_id": f"ec2/volume/{volume_id}",
                                            "resource_type": "ebs_volume",
                                            "finding_type": "unencrypted_volume",
                                            "severity": "high",
                                            "title": f"Unencrypted EBS Volume: {volume_id}",
                                            "description": f"EBS volume {volume_id} is not encrypted",
                                            "region": volume.get(
                                                "AvailabilityZone", "unknown"
                                            ),
                                            "project_id": "aws-account",
                                            "recommendation": "Enable encryption for the EBS volume",
                                        }
                                    )

                            except ClientError as e:
                                logger.warning(
                                    f"Error checking volume {volume_id}: {str(e)}"
                                )

        except Exception as e:
            logger.error(f"Error scanning EC2 instances: {str(e)}")

        return findings

    async def _scan_security_groups(self) -> List[Dict[str, Any]]:
        """Scan Security Groups for security issues"""

        findings = []

        try:
            response = self.ec2_client.describe_security_groups()

            for sg in response["SecurityGroups"]:
                sg_id = sg["GroupId"]

                for rule in sg.get("IpPermissions", []):
                    # Check for overly permissive rules
                    for ip_range in rule.get("IpRanges", []):
                        cidr = ip_range.get("CidrIp", "")

                        if cidr == "0.0.0.0/0":
                            port_range = rule.get("FromPort", "all")
                            to_port = rule.get("ToPort", port_range)

                            findings.append(
                                {
                                    "resource_id": f"ec2/security-group/{sg_id}",
                                    "resource_type": "security_group",
                                    "finding_type": "overly_permissive_rule",
                                    "severity": "high",
                                    "title": f"Overly Permissive Security Group Rule: {sg_id}",
                                    "description": f"Security group {sg_id} allows access from anywhere (0.0.0.0/0) on ports {port_range}-{to_port}",
                                    "region": "us-east-1",  # Security groups are region-specific
                                    "project_id": "aws-account",
                                    "recommendation": "Restrict access to specific IP ranges instead of 0.0.0.0/0",
                                }
                            )

        except Exception as e:
            logger.error(f"Error scanning security groups: {str(e)}")

        return findings

    async def _scan_with_security_hub(self) -> List[Dict[str, Any]]:
        """Scan using AWS Security Hub"""

        findings = []

        try:
            # Get findings from Security Hub
            response = self.securityhub_client.get_findings(
                MaxResults=100,
                Filters={
                    "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}]
                },
            )

            for finding in response["Findings"]:
                findings.append(
                    {
                        "resource_id": finding.get("Resources", [{}])[0].get(
                            "Id", "unknown"
                        ),
                        "resource_type": "security_hub_finding",
                        "finding_type": finding.get("ProductFields", {}).get(
                            "aws/securityhub/ProductName", "unknown"
                        ),
                        "severity": finding.get("Severity", {})
                        .get("Label", "medium")
                        .lower(),
                        "title": finding.get("Title", "Security Hub Finding"),
                        "description": finding.get("Description", ""),
                        "project_id": "aws-account",
                        "recommendation": finding.get("Remediation", {})
                        .get("Recommendation", {})
                        .get("Text", "Review Security Hub recommendation"),
                    }
                )

        except Exception as e:
            logger.error(f"Error scanning with Security Hub: {str(e)}")

        return findings

    def _is_overly_permissive_policy(
        self, policy_document: Dict[str, Any]
    ) -> bool:
        """Check if a policy document is overly permissive"""

        try:
            statements = policy_document.get("Statement", [])

            for statement in statements:
                if statement.get("Effect") == "Allow":
                    actions = statement.get("Action", [])
                    resources = statement.get("Resource", [])

                    # Check for wildcard actions
                    if (
                        "*" in actions
                        or "s3:*" in actions
                        or "iam:*" in actions
                    ):
                        return True

                    # Check for wildcard resources
                    if "*" in resources or "arn:aws:*:*:*:*" in resources:
                        return True

        except Exception as e:
            logger.warning(f"Error analyzing policy document: {str(e)}")

        return False
