# Cloud Security Assessment Agent - Terraform Infrastructure
# This configuration deploys the application to Google Cloud Platform

terraform {
  required_version = ">= 1.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 4.0"
    }
  }
}

# Provider configuration
provider "google" {
  project = var.project_id
  region  = var.region
  zone    = var.zone
}

locals {
  required_target_apis = [
    "cloudasset.googleapis.com",
    "storage.googleapis.com",
    "run.googleapis.com",
    "compute.googleapis.com",
    "bigquery.googleapis.com",
    "iam.googleapis.com",
    "serviceusage.googleapis.com",
    "cloudresourcemanager.googleapis.com"
  ]

  required_target_roles = [
    "roles/viewer",
    "roles/cloudasset.viewer",
    "roles/compute.viewer",
    "roles/run.viewer",
    "roles/bigquery.metadataViewer",
    "roles/storage.objectViewer",
    "roles/serviceusage.serviceUsageAdmin",
    "roles/resourcemanager.projectIamAdmin"
  ]
}

# Enable required APIs
resource "google_project_service" "required_apis" {
  for_each = toset([
    "compute.googleapis.com",
    "container.googleapis.com",
    "redis.googleapis.com",
    "sqladmin.googleapis.com",
    "cloudbuild.googleapis.com",
    "artifactregistry.googleapis.com",
    "run.googleapis.com",
    "iam.googleapis.com",
    "storage.googleapis.com",
    "bigquery.googleapis.com",
    "secretmanager.googleapis.com",
    "cloudasset.googleapis.com"
  ])
  
  service = each.value
  disable_on_destroy = false
}

# Cloud SQL Postgres instance
resource "google_sql_database_instance" "postgres" {
  name             = "cloud-security-pg-${var.environment}"
  database_version = "POSTGRES_14"
  region           = var.region
  deletion_protection = false

  settings {
    tier = var.environment == "prod" ? "db-custom-2-7680" : "db-f1-micro"
    ip_configuration {
      ipv4_enabled = true
    }
    availability_type = var.environment == "prod" ? "REGIONAL" : "ZONAL"
  }

  depends_on = [google_project_service.required_apis["sqladmin.googleapis.com"]]
}

resource "google_sql_database" "appdb" {
  name     = "cloudsecurity"
  instance = google_sql_database_instance.postgres.name
}

resource "google_sql_user" "appuser" {
  name     = "appuser"
  instance = google_sql_database_instance.postgres.name
  password = var.db_password != "" ? var.db_password : "changemeTempP4ss123"
}

# VPC Network
resource "google_compute_network" "main" {
  name                    = "cloud-security-vpc"
  auto_create_subnetworks = false
  depends_on              = [google_project_service.required_apis]
}

resource "google_compute_subnetwork" "main" {
  name          = "cloud-security-subnet"
  ip_cidr_range = "10.0.0.0/24"
  region        = var.region
  network       = google_compute_network.main.id
}

# Redis instance
resource "google_redis_instance" "main" {
  name           = "cloud-security-redis-${var.environment}"
  tier           = var.environment == "prod" ? "STANDARD_HA" : "BASIC"
  memory_size_gb = var.environment == "prod" ? 4 : 1
  region         = var.region

  authorized_network = google_compute_network.main.id
  depends_on         = [google_project_service.required_apis]
}

# Artifact Registry for container images
resource "google_artifact_registry_repository" "main" {
  location      = var.region
  repository_id = "cloud-security-images"
  description   = "Container images for Cloud Security Assessment Agent"
  format        = "DOCKER"
  depends_on    = [google_project_service.required_apis]
}

# Get current authenticated user
data "google_client_openid_userinfo" "me" {}

# Service Account for the application
resource "google_service_account" "app" {
  account_id   = "cloud-security-app"
  display_name = "Cloud Security Assessment App"
  description  = "Service account for Cloud Security Assessment Agent"
}

# IAM roles for the service account (simplified)
resource "google_project_iam_member" "app_permissions" {
  for_each = toset([
    "roles/secretmanager.secretAccessor",
    "roles/storage.objectViewer",
    "roles/bigquery.dataViewer",
    "roles/compute.viewer",
    "roles/cloudsql.client",
    "roles/cloudasset.viewer",
    "roles/run.viewer",
    "roles/bigquery.metadataViewer",
    "roles/viewer",
    "roles/serviceusage.serviceUsageAdmin",
    "roles/resourcemanager.projectIamAdmin"
  ])
  
  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.app.email}"
}

# Grant your user account the necessary permissions to scan projects
resource "google_project_iam_member" "user_scan_permissions" {
  for_each = toset([
    "roles/viewer",
    "roles/cloudasset.viewer", 
    "roles/compute.viewer",
    "roles/run.viewer",
    "roles/bigquery.metadataViewer",
    "roles/storage.objectViewer"
  ])
  
  project = var.project_id
  role    = each.value
  member  = "user:${data.google_client_openid_userinfo.me.email}"
}

# Create service account key for authentication
resource "google_service_account_key" "app_key" {
  service_account_id = google_service_account.app.name
}

# Store the service account key in Secret Manager
resource "google_secret_manager_secret" "service_account_key" {
  secret_id = "cloud-security-service-account-key"
  
  replication {
    auto {}
  }
}

resource "google_secret_manager_secret_version" "service_account_key" {
  secret = google_secret_manager_secret.service_account_key.id
  secret_data = base64decode(google_service_account_key.app_key.private_key)
}

# Grant the service account access to the secret
resource "google_secret_manager_secret_iam_member" "service_account_key_access" {
  secret_id = google_secret_manager_secret.service_account_key.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.app.email}"
}

# --- Automatic target project bootstrap ---
# Enable required APIs on each target project
resource "google_project_service" "target_required_apis" {
  for_each = {
    for pair in setproduct(var.target_project_ids, local.required_target_apis) :
    "${pair[0]}|${pair[1]}" => pair
  }

  project                = each.value[0]
  service                = each.value[1]
  disable_on_destroy     = false
  disable_dependent_services = false
}

# Grant scanner service account required roles on each target project
resource "google_project_iam_member" "target_scanner_permissions" {
  for_each = {
    for pair in setproduct(var.target_project_ids, local.required_target_roles) :
    "${pair[0]}|${pair[1]}" => pair
  }

  project = each.value[0]
  role    = each.value[1]
  member  = "serviceAccount:${google_service_account.app.email}"

  depends_on = [
    google_project_service.target_required_apis
  ]
}

# Manual Cloud Build for backend (since we don't have GitHub integration)
resource "null_resource" "backend_build" {
  provisioner "local-exec" {
    command = "gcloud builds submit --config=infrastructure/docker/cloudbuild-backend.yaml --project=${var.project_id}"
    working_dir = "../.."
  }
  
  depends_on = [
    google_artifact_registry_repository.main,
    google_project_service.required_apis["cloudbuild.googleapis.com"]
  ]
}

# Manual Cloud Build for frontend
resource "null_resource" "frontend_build" {
  provisioner "local-exec" {
    command = "gcloud builds submit --config=infrastructure/docker/cloudbuild-frontend.yaml --project=${var.project_id}"
    working_dir = "../.."
  }
  
  depends_on = [
    google_artifact_registry_repository.main,
    google_project_service.required_apis["cloudbuild.googleapis.com"],
    null_resource.backend_build
  ]
}

# Cloud Run service for backend (using external database)
resource "google_cloud_run_service" "backend" {
  name     = "cloud-security-backend"
  location = var.region
  
  depends_on = [
    null_resource.backend_build,
    google_project_service.required_apis,
    google_secret_manager_secret_version.gemini_api_key,
    google_secret_manager_secret_iam_member.app_secret_access
  ]

  template {
    metadata {
      annotations = {
        "autoscaling.knative.dev/maxScale" = "10"
        "run.googleapis.com/execution-environment" = "gen2"
        "run.googleapis.com/cloudsql-instances"   = google_sql_database_instance.postgres.connection_name
      }
    }
    
    spec {
      service_account_name = google_service_account.app.email
      
      containers {
        image = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.main.repository_id}/backend:latest"
        
        ports {
          container_port = 8000
        }
        
        env {
          name  = "DATABASE_URL"
          value = "postgresql+psycopg2://appuser:${var.db_password != "" ? var.db_password : "changemeTempP4ss123"}@/${google_sql_database.appdb.name}?host=/cloudsql/${google_sql_database_instance.postgres.connection_name}"
        }

        
        env {
          name  = "REDIS_URL"
          value = "redis://${google_redis_instance.main.host}:${google_redis_instance.main.port}"
        }
        
        env {
          name  = "GCP_PROJECT_ID"
          value = var.project_id
        }
        
        env {
          name  = "GOOGLE_APPLICATION_CREDENTIALS"
          value = "/etc/secrets/service-account-key.json"
        }
        
        env {
          name  = "USE_SERVICE_ACCOUNT_KEY"
          value = "true"
        }
        
        env {
          name  = "GEMINI_API_KEY"
          value = var.gemini_api_key != "" ? var.gemini_api_key : "placeholder-key-for-now"
        }
        
        resources {
          limits = {
            cpu    = "2"
            memory = "2Gi"
          }
        }
        
        volume_mounts {
          name       = "service-account-key"
          mount_path = "/etc/secrets"
        }
      }
      
      volumes {
        name = "service-account-key"
        secret {
          secret_name = google_secret_manager_secret.service_account_key.secret_id
          items {
            key  = "latest"
            path = "service-account-key.json"
          }
        }
      }
    }
  }

  traffic {
    percent         = 100
    latest_revision = true
  }
}

# Cloud Run service for frontend
resource "google_cloud_run_service" "frontend" {
  name     = "cloud-security-frontend"
  location = var.region
  
  depends_on = [
    null_resource.frontend_build,
    google_project_service.required_apis
  ]

  template {
    metadata {
      annotations = {
        "autoscaling.knative.dev/maxScale" = "5"
        "run.googleapis.com/execution-environment" = "gen2"
      }
    }
    
    spec {
      containers {
        image = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.main.repository_id}/frontend:latest"
        
        ports {
          container_port = 3000
        }
        
        env {
          name  = "REACT_APP_API_URL"
          value = "${google_cloud_run_service.backend.status[0].url}/api/v1"
        }
        
        resources {
          limits = {
            cpu    = "1"
            memory = "1Gi"
          }
        }
      }
    }
  }

  traffic {
    percent         = 100
    latest_revision = true
  }
}

# Cloud Run service for Airflow - commented out for now
# Airflow requires complex setup and can be added later

# Secret Manager secrets
resource "google_secret_manager_secret" "gemini_api_key" {
  secret_id = "gemini-api-key"

  replication {
    auto {}
  }

  depends_on = [google_project_service.required_apis]
}

resource "google_secret_manager_secret_version" "gemini_api_key" {
  secret      = google_secret_manager_secret.gemini_api_key.id
  secret_data = var.gemini_api_key != "" ? var.gemini_api_key : "placeholder-key-for-now"
}

# IAM binding for Cloud Run to access secrets
resource "google_secret_manager_secret_iam_member" "app_secret_access" {
  secret_id = google_secret_manager_secret.gemini_api_key.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.app.email}"
}

# Cloud Storage bucket for scan data and reports
resource "google_storage_bucket" "scan_data" {
  name          = "${var.project_id}-cloud-security-scan-data"
  location      = var.region
  force_destroy = var.environment != "prod"

  uniform_bucket_level_access = true

  lifecycle_rule {
    condition {
      age = 90
    }
    action {
      type = "Delete"
    }
  }
}

# IAM binding for service account to access storage
resource "google_storage_bucket_iam_member" "app_storage_access" {
  bucket = google_storage_bucket.scan_data.name
  role   = "roles/storage.objectAdmin"
  member = "serviceAccount:${google_service_account.app.email}"
}

# Outputs
output "backend_url" {
  description = "Backend service URL"
  value       = google_cloud_run_service.backend.status[0].url
}

output "frontend_url" {
  description = "Frontend service URL"
  value       = google_cloud_run_service.frontend.status[0].url
}

# Airflow URL removed - service commented out

# Allow unauthenticated access to Cloud Run services
resource "google_cloud_run_service_iam_member" "backend_public" {
  service  = google_cloud_run_service.backend.name
  location = google_cloud_run_service.backend.location
  role     = "roles/run.invoker"
  member   = "allUsers"
}

resource "google_cloud_run_service_iam_member" "frontend_public" {
  service  = google_cloud_run_service.frontend.name
  location = google_cloud_run_service.frontend.location
  role     = "roles/run.invoker"
  member   = "allUsers"
}

output "redis_host" {
  description = "Redis instance host"
  value       = google_redis_instance.main.host
}

output "artifact_registry_url" {
  description = "Artifact Registry repository URL"
  value       = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.main.repository_id}"
}
