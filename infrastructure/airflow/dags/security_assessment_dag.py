"""
Airflow DAG for scheduled cloud security assessments
"""

from datetime import datetime, timedelta
from airflow import DAG
from airflow.operators.python import PythonOperator
from airflow.operators.bash import BashOperator
from airflow.models import Variable
import requests
import json
import logging

# Default arguments
default_args = {
    "owner": "cloud-security-team",
    "depends_on_past": False,
    "start_date": datetime(2024, 1, 1),
    "email_on_failure": True,
    "email_on_retry": False,
    "retries": 1,
    "retry_delay": timedelta(minutes=5),
    "email": ["security-team@company.com"],
}

# DAG definition
dag = DAG(
    "cloud_security_assessment",
    default_args=default_args,
    description="Scheduled cloud security assessments",
    schedule_interval="0 2 * * *",  # Run daily at 2 AM
    catchup=False,
    max_active_runs=1,
    tags=["security", "cloud", "assessment"],
)


def get_api_base_url():
    """Get API base URL from Airflow variables"""
    return Variable.get(
        "api_base_url", default_var="http://backend:8000/api/v1"
    )


def get_scan_configs():
    """Get scan configurations from Airflow variables"""
    configs_json = Variable.get("scan_configs", default_var="[]")
    return json.loads(configs_json)


def create_security_scan(scan_config):
    """Create a security scan via API"""
    api_url = get_api_base_url()

    scan_data = {
        "scan_name": scan_config["scan_name"],
        "provider": scan_config["provider"],
        "project_id": scan_config["project_id"],
        "scan_config": scan_config.get("scan_config", {}),
    }

    try:
        response = requests.post(f"{api_url}/scans", json=scan_data, timeout=30)
        response.raise_for_status()

        scan_result = response.json()
        logging.info(
            f"Created scan {scan_result['id']} for {scan_config['provider']} project {scan_config['project_id']}"
        )

        return scan_result

    except requests.exceptions.RequestException as e:
        logging.error(
            f"Failed to create scan for {scan_config['provider']}: {str(e)}"
        )
        raise


def monitor_scan_progress(scan_id):
    """Monitor scan progress and wait for completion"""
    api_url = get_api_base_url()

    max_wait_time = 3600  # 1 hour
    check_interval = 30  # 30 seconds
    elapsed_time = 0

    while elapsed_time < max_wait_time:
        try:
            response = requests.get(f"{api_url}/scans/{scan_id}", timeout=10)
            response.raise_for_status()

            scan_data = response.json()
            status = scan_data["status"]

            logging.info(f"Scan {scan_id} status: {status}")

            if status == "completed":
                logging.info(f"Scan {scan_id} completed successfully")
                return scan_data
            elif status == "failed":
                error_msg = scan_data.get("error_message", "Unknown error")
                logging.error(f"Scan {scan_id} failed: {error_msg}")
                raise Exception(f"Scan failed: {error_msg}")
            elif status == "cancelled":
                logging.warning(f"Scan {scan_id} was cancelled")
                return scan_data

            # Wait before next check
            import time

            time.sleep(check_interval)
            elapsed_time += check_interval

        except requests.exceptions.RequestException as e:
            logging.error(f"Error checking scan {scan_id} progress: {str(e)}")
            raise

    # Timeout reached
    raise Exception(
        f"Scan {scan_id} did not complete within {max_wait_time} seconds"
    )


def generate_security_report(scan_id, report_type="summary"):
    """Generate a security report for completed scan"""
    api_url = get_api_base_url()

    report_data = {
        "scan_id": scan_id,
        "report_name": f"Daily Security Report - {datetime.now().strftime('%Y-%m-%d')}",
        "report_type": report_type,
    }

    try:
        response = requests.post(
            f"{api_url}/reports", json=report_data, timeout=30
        )
        response.raise_for_status()

        report_result = response.json()
        logging.info(
            f"Generated report {report_result['id']} for scan {scan_id}"
        )

        return report_result

    except requests.exceptions.RequestException as e:
        logging.error(f"Failed to generate report for scan {scan_id}: {str(e)}")
        raise


def send_notification(scan_results, report_results):
    """Send notification about scan results"""
    # This would integrate with your notification system (Slack, email, etc.)
    total_scans = len(scan_results)
    successful_scans = len(
        [r for r in scan_results if r.get("status") == "completed"]
    )
    failed_scans = total_scans - successful_scans

    message = f"""
    Daily Security Assessment Complete
    
    Total Scans: {total_scans}
    Successful: {successful_scans}
    Failed: {failed_scans}
    
    Reports Generated: {len(report_results)}
    """

    logging.info(f"Notification: {message}")

    # TODO: Implement actual notification sending
    # Example: Send to Slack, email, etc.


def run_security_assessment():
    """Main function to run security assessment for all configured projects"""
    scan_configs = get_scan_configs()

    if not scan_configs:
        logging.warning("No scan configurations found")
        return

    scan_results = []
    report_results = []

    for config in scan_configs:
        try:
            # Create scan
            scan_result = create_security_scan(config)
            scan_id = scan_result["id"]

            # Monitor scan progress
            completed_scan = monitor_scan_progress(scan_id)
            scan_results.append(completed_scan)

            # Generate report if scan completed successfully
            if completed_scan["status"] == "completed":
                report_result = generate_security_report(scan_id)
                report_results.append(report_result)

        except Exception as e:
            logging.error(
                f"Error processing scan for {config['provider']} project {config['project_id']}: {str(e)}"
            )
            scan_results.append(
                {
                    "scan_name": config["scan_name"],
                    "provider": config["provider"],
                    "project_id": config["project_id"],
                    "status": "failed",
                    "error_message": str(e),
                }
            )

    # Send notification
    send_notification(scan_results, report_results)

    return {"scan_results": scan_results, "report_results": report_results}


# Task definitions
check_api_health = BashOperator(
    task_id="check_api_health",
    bash_command="curl -f {{ var.value.api_base_url }}/health || exit 1",
    dag=dag,
)

run_security_assessment_task = PythonOperator(
    task_id="run_security_assessment",
    python_callable=run_security_assessment,
    dag=dag,
)

cleanup_old_data = BashOperator(
    task_id="cleanup_old_data",
    bash_command='echo "Cleaning up old scan data older than 30 days"',
    dag=dag,
)

# Task dependencies
check_api_health >> run_security_assessment_task >> cleanup_old_data
