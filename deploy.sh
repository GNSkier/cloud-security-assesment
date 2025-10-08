#!/bin/bash

# Cloud Security Assessment Agent - Simple Deployment Script
# This script provides a clean, straightforward deployment process

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Configuration
DEPLOYMENT_TYPE="docker-compose"  # docker-compose, terraform
PROJECT_ID=""
REGION="us-central1"
ENVIRONMENT="dev"

# Functions
log_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

log_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

log_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

show_help() {
    cat << EOF
Cloud Security Assessment Agent - Simple Deployment

Usage: $0 [OPTIONS]

Options:
  --type TYPE                 Deployment type: docker-compose, terraform (default: docker-compose)
  --project-id PROJECT_ID     GCP Project ID where the app will be deployed (required for terraform)
  --region REGION             GCP Region (default: us-central1)
  --environment ENV           Environment: dev, staging, prod (default: dev)
  --help                      Show this help message

Examples:
  # Local development with Docker Compose
  $0 --type docker-compose

  # Deploy to GCP with Terraform
  $0 --type terraform --project-id your-hosting-project-id

EOF
}

check_prerequisites() {
    log_info "Checking prerequisites..."
    
    case $DEPLOYMENT_TYPE in
        "docker-compose")
            command -v docker >/dev/null 2>&1 || { log_error "Docker is required but not installed. Aborting."; exit 1; }
            command -v docker-compose >/dev/null 2>&1 || { log_error "docker-compose is required but not installed. Aborting."; exit 1; }
            ;;
        "terraform")
            command -v gcloud >/dev/null 2>&1 || { log_error "gcloud CLI is required but not installed. Aborting."; exit 1; }
            command -v terraform >/dev/null 2>&1 || { log_error "Terraform is required but not installed. Aborting."; exit 1; }
            command -v docker >/dev/null 2>&1 || { log_error "Docker is required but not installed. Aborting."; exit 1; }
            
            # Check if user is authenticated with gcloud
            if ! gcloud auth list --filter=status:ACTIVE --format="value(account)" | grep -q .; then
                log_error "Not authenticated with gcloud. Please run 'gcloud auth login'"
                exit 1
            fi
            ;;
        *)
            log_error "Invalid deployment type: $DEPLOYMENT_TYPE"
            exit 1
            ;;
    esac
    
    log_success "Prerequisites check passed"
}

setup_environment() {
    log_info "Setting up environment..."
    
    # Create .env file if it doesn't exist
    if [ ! -f ".env" ]; then
        cp env.example .env
        log_info "Created .env file from template. Please update with your configuration."
    fi
    
    log_success "Environment setup completed"
}

deploy_docker_compose() {
    log_info "Deploying with Docker Compose..."
    
    # Check if docker-compose.yml exists
    if [ ! -f "infrastructure/docker/docker-compose.yml" ]; then
        log_error "Docker Compose file not found."
        exit 1
    fi
    
    # Start services
    docker-compose -f infrastructure/docker/docker-compose.yml up -d
    
    log_success "Docker Compose deployment completed"
}

deploy_terraform() {
    log_info "Deploying with Terraform..."
    
    # Validate required parameters
    if [[ -z "$PROJECT_ID" ]]; then
        log_error "Project ID is required for Terraform deployment. Use --project-id to specify it."
        exit 1
    fi
    
    cd infrastructure/terraform
    
    # Initialize Terraform
    terraform init
    
    # Create terraform.tfvars
    cat > terraform.tfvars << EOF
project_id = "${PROJECT_ID}"
region = "${REGION}"
environment = "${ENVIRONMENT}"
EOF
    
    # Plan and apply
    terraform plan
    terraform apply -auto-approve
    
    # Get outputs
    BACKEND_URL=$(terraform output -raw backend_url)
    FRONTEND_URL=$(terraform output -raw frontend_url)
    AIRFLOW_URL=$(terraform output -raw airflow_url)
    
    cd ../..
    
    log_success "Terraform deployment completed"
    log_info "Backend URL: ${BACKEND_URL}"
    log_info "Frontend URL: ${FRONTEND_URL}"
    log_info "Airflow URL: ${AIRFLOW_URL}"
}

wait_for_services() {
    log_info "Waiting for services to be ready..."
    
    case $DEPLOYMENT_TYPE in
        "docker-compose")
            sleep 30
            log_info "Services should be ready. Check with: docker-compose -f infrastructure/docker/docker-compose.yml ps"
            ;;
        "terraform")
            log_info "Cloud Run services are being deployed. This may take a few minutes."
            ;;
    esac
}

show_deployment_info() {
    log_success "Deployment completed successfully!"
    echo ""
    
    case $DEPLOYMENT_TYPE in
        "docker-compose")
            echo "🌐 Application URLs:"
            echo "  Frontend: http://localhost:3000"
            echo "  Backend:  http://localhost:8000"
            echo "  Airflow:  http://localhost:8080"
            echo ""
            echo "📋 Useful Commands:"
            echo "  View containers: docker-compose -f infrastructure/docker/docker-compose.yml ps"
            echo "  View logs: docker-compose -f infrastructure/docker/docker-compose.yml logs -f"
            echo "  Stop services: docker-compose -f infrastructure/docker/docker-compose.yml down"
            ;;
        "terraform")
            echo "🌐 Application URLs:"
            echo "  Frontend: ${FRONTEND_URL}"
            echo "  Backend:  ${BACKEND_URL}"
            echo "  Airflow:  ${AIRFLOW_URL}"
            echo ""
            echo "📋 Next Steps:"
            echo "  1. Update secrets with your actual cloud provider credentials"
            echo "  2. Configure scan settings in Airflow"
            echo "  3. Create your first security scan"
            ;;
    esac
    
    echo ""
    echo "📚 Documentation:"
    echo "  README.md - Complete setup and usage guide"
    echo "  API Documentation: http://localhost:8000/docs (Docker) or ${BACKEND_URL}/docs (Terraform)"
    echo ""
}

# Main deployment function
main() {
    log_info "Starting Cloud Security Assessment Agent deployment..."
    
    # Parse command line arguments
    while [[ $# -gt 0 ]]; do
        case $1 in
            --type)
                DEPLOYMENT_TYPE="$2"
                shift 2
                ;;
            --project-id)
                PROJECT_ID="$2"
                shift 2
                ;;
            --region)
                REGION="$2"
                shift 2
                ;;
            --environment)
                ENVIRONMENT="$2"
                shift 2
                ;;
            --help)
                show_help
                exit 0
                ;;
            *)
                log_error "Unknown option: $1"
                show_help
                exit 1
                ;;
        esac
    done
    
    # Run deployment steps
    check_prerequisites
    setup_environment
    
    case $DEPLOYMENT_TYPE in
        "docker-compose")
            deploy_docker_compose
            ;;
        "terraform")
            deploy_terraform
            ;;
        *)
            log_error "Invalid deployment type: $DEPLOYMENT_TYPE"
            exit 1
            ;;
    esac
    
    wait_for_services
    show_deployment_info
}

# Run main function
main "$@"