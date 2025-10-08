# Terraform module to grant Cloud Security Assessment permissions
# on target projects that need to be scanned

terraform {
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

# Variables
variable "host_project_id" {
  type        = string
  description = "The project ID where the Cloud Security Assessment is hosted"
}

variable "service_account_email" {
  type        = string
  description = "The service account email that will perform the scanning"
}

variable "target_project_id" {
  type        = string
  description = "The project ID to grant permissions on"
}

# Enable required APIs
resource "google_project_service" "required_apis" {
  for_each = toset([
    "cloudasset.googleapis.com",
    "storage.googleapis.com",
    "run.googleapis.com",
    "compute.googleapis.com",
    "bigquery.googleapis.com",
    "iam.googleapis.com"
  ])

  project = var.target_project_id
  service = each.value

  disable_on_destroy = false
}

# Grant necessary IAM roles
resource "google_project_iam_member" "scanner_permissions" {
  for_each = toset([
    "roles/viewer",
    "roles/cloudasset.viewer",
    "roles/compute.viewer",
    "roles/run.viewer",
    "roles/bigquery.metadataViewer",
    "roles/storage.objectViewer"
  ])

  project = var.target_project_id
  role    = each.value
  member  = "serviceAccount:${var.service_account_email}"

  depends_on = [google_project_service.required_apis]
}

# Outputs
output "target_project_id" {
  description = "The target project ID that was configured"
  value       = var.target_project_id
}

output "permissions_granted" {
  description = "List of roles granted to the service account"
  value       = keys(google_project_iam_member.scanner_permissions)
}
