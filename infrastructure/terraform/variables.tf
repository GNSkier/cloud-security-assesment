variable "project_id" {
  type = string
}

variable "region" {
  type    = string
  default = "us-central1"
}

variable "zone" {
  type    = string
  default = "us-central1-a"
}

variable "environment" {
  type    = string
  default = "dev"
}

variable "gemini_api_key" {
  type    = string
  default = ""
}

variable "db_password" {
  type    = string
  default = ""
}

variable "target_project_ids" {
  type        = list(string)
  description = "List of target project IDs to grant scanner permissions to at deploy time"
  default     = []
}

