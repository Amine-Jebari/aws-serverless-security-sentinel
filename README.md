# AWS Root Console Login Sentinel

![Terraform](https://img.shields.io/badge/Infrastructure-Terraform-purple) ![AWS](https://img.shields.io/badge/Cloud-AWS-orange) ![Python](https://img.shields.io/badge/Runtime-Python-blue)

##  Project Overview
**Objective:** Automate the detection of **Root User** activity in an AWS environment.

In a secure cloud environment, the Root User should almost never be used. Manual monitoring is impossible at scale, so I built this event-driven architecture to detect root console logins in real-time and alert the security team immediately.

This isn't just a basic alert; it implements **defense-in-depth** logic to verify the event source and enforces **production-grade security** on the audit logs.

##  Architecture
The system uses an Event-Driven Architecture to minimize cost and latency.

![Architecture Diagram](images/architecture-diagram.png)

### The Workflow
1.  **Capture:** `CloudTrail` records the "ConsoleLogin" event.
2.  **Filter:** `EventBridge` listens specifically for `userIdentity.type == "Root"` and `responseElements.ConsoleLogin == "Success"`.
3.  **Verify:** `Lambda` (Python) performs a secondary integrity check to ensure the event originated from `signin.amazonaws.com`.
4.  **Alert:** `SNS` broadcasts a formatted message to the subscribed email address.

##  Security Decisions
I designed this with a "Security First" mindset, implementing several hardening measures:

* **S3 Log Security:** The audit trail bucket is configured with `AES-256` encryption, versioning, and strict public access blocking.
* **Anti-Spoofing:** The S3 bucket policy restricts writes to `aws:SourceArn` and `aws:SourceAccount`, preventing cross-account data injection.
* **Defense-in-Depth:** Even though EventBridge filters the event, the Lambda function re-validates the payload (`eventName`, `eventSource`) before firing.
* **Least Privilege IAM:** The Lambda role is strictly scoped to write only to its specific Log Group and publish only to the designated SNS topic.
* **Cost & Compliance:** Lifecycle rules auto-expire logs after 90 days to prevent infinite storage costs.

##  Prerequisites
* **Terraform** installed (v1.0+)
* **AWS CLI** configured with appropriate permissions
* **Python 3.12** (Optional, for local testing)

##  How to Deploy

1.  **Clone the repository:**
    ```bash
    git clone https://github.com/Amine-Jebari/aws-serverless-security-sentinel.git
    cd aws-serverless-security-sentinel
    ```

2.  **Configure Email:**
    Open `main.tf` and locate the `aws_sns_topic_subscription` resource. Update the `endpoint` with your email:
    ```hcl
    endpoint = "your-email@example.com"
    ```

3.  **Initialize & Apply:**
    ```bash
    terraform init
    terraform plan
    terraform apply
    ```

4.  **Confirm Subscription:**
    **Critical:** You will receive an email from AWS. Click **"Confirm subscription"** immediately, or you will not receive alerts.

##  How to Test

**Test**
1.  Log out of your AWS account.
2.  Log back in using your **Root User** credentials.
3.  Wait 30-60 seconds.
4.  Check your email for the **CRITICAL SECURITY ALERT**.

**Validation**
* **CloudWatch Logs:** Check the Lambda log group `/aws/lambda/TerraformRootLoginSentinel` for the "Alert sent successfully" message.
* **S3 Bucket:** Verify logs appear under `AWSLogs/<account-id>/CloudTrail/<region>/<YYYY>/<MM>/<DD>/`

##  Evidence of Work
### 1. The Alert
*Received instantly upon Root login.*
![Email Alert](images/email-alert.png)

### 2. The Logic
*CloudWatch logs confirming the event was caught and verified.*
![CloudWatch Logs](images/cloudwatch-success.png)

##  Cleanup
To remove all resources:
```bash
terraform destroy
```



---
