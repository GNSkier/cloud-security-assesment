#!/bin/bash

# Script to grant the Cloud Security Assessment service account
# the necessary permissions on target projects for scanning using Terraform

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Function to print colored output
print_status() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Function to get current project and service account
get_config() {
    # Get current project (where the security assessment is hosted)
    HOST_PROJECT_ID=$(gcloud config get-value project)
    if [ -z "$HOST_PROJECT_ID" ]; then
        print_error "No project set. Please run 'gcloud config set project <your-project-id>' first."
        exit 1
    fi
    
    # Construct service account email
    SERVICE_ACCOUNT_EMAIL="cloud-security-app@${HOST_PROJECT_ID}.iam.gserviceaccount.com"
    
    print_status "Host project: ${HOST_PROJECT_ID}"
    print_status "Service account: ${SERVICE_ACCOUNT_EMAIL}"
}

# Function to grant permissions using Terraform
grant_permissions_terraform() {
    local target_project=$1
    
    print_status "Granting permissions on project: ${target_project} using Terraform"
    
    # Create a temporary directory for this project's Terraform
    local temp_dir="/tmp/cloud-security-permissions-${target_project}"
    mkdir -p "${temp_dir}"
    
    # Create terraform.tfvars
    cat > "${temp_dir}/terraform.tfvars" << EOF
host_project_id = "${HOST_PROJECT_ID}"
service_account_email = "${SERVICE_ACCOUNT_EMAIL}"
target_project_id = "${target_project}"
EOF

    # Create main.tf that uses our module
    cat > "${temp_dir}/main.tf" << EOF
terraform {
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

module "target_permissions" {
  source = "../../infrastructure/terraform/modules/target-project-permissions"
  
  host_project_id      = var.host_project_id
  service_account_email = var.service_account_email
  target_project_id    = var.target_project_id
}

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
EOF

    # Run terraform
    cd "${temp_dir}"
    
    print_status "Initializing Terraform..."
    terraform init -upgrade
    
    print_status "Planning changes..."
    terraform plan
    
    print_status "Applying changes..."
    terraform apply -auto-approve
    
    print_status "✓ Permissions granted on project: ${target_project}"
    
    # Cleanup
    cd - > /dev/null
    rm -rf "${temp_dir}"
}

# Main function
main() {
    echo "Cloud Security Assessment - Permission Grant Script (Terraform)"
    echo "=============================================================="
    
    # Get configuration
    get_config
    
    # Check if target project is provided
    if [ $# -eq 0 ]; then
        print_error "Usage: $0 <target-project-id> [target-project-id-2] ..."
        print_error "Example: $0 hatchet16"
        print_error "Example: $0 hatchet16 hatchet17 hatchet18"
        exit 1
    fi
    
    # Process each target project
    for target_project in "$@"; do
        echo ""
        print_status "Processing project: ${target_project}"
        
        # Verify project exists and user has access
        if ! gcloud projects describe "${target_project}" --quiet >/dev/null 2>&1; then
            print_error "Project ${target_project} not found or no access. Skipping."
            continue
        fi
        
        # Grant permissions using Terraform
        grant_permissions_terraform "${target_project}"
        
        echo ""
    done
    
    echo ""
    print_status "All projects processed successfully!"
    print_status "You can now scan the following projects: $*"
}

# Run main function with all arguments
main "$@"
