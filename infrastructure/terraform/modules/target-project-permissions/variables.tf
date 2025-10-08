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
