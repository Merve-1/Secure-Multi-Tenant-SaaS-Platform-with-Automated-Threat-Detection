# **Application-Level Threat Detection & Incident Alerting**

- Application-level detection: repeated authz failures and cross-tenant attempts, with configurable thresholds

- Incident Lambda, incident table, deduplication (conditional write on a dedupe key), SNS email subscription


## **1. Detection Logic**

**Purpose:** Detect repeated authorization failures and suspicious cross-tenant access attempts.

- Added `application/core/detection.py` with two detection rules:
  - **Repeated Authorization Failures:** Detects repeated denied actions by the same actor within one organization.
  - **Cross-Tenant Probes:** Detects users attempting to access organizations they do not belong to.
- Added configurable thresholds through environment variables.
- Findings include severity, timestamps, request IDs, and deduplication keys.
- Uses DynamoDB `Query` instead of `Scan` to respect least-privilege IAM permissions.
- Added bounded queries to control read costs.
- Detection rules are pure Python functions and independently unit-testable without AWS access.

**Default thresholds:**

| Setting                       | Default          |
| ----------------------------- | ---------------- |
| Authorization failures        | 5 in 300 seconds |
| Cross-tenant attempts         | 5 in 600 seconds |
| Distinct organizations probed | 3                |

**Severity:** Medium for threshold violations; High for twice the failure threshold or probing multiple organizations.

## **2. Incident Management & Automated Alerting**

**Purpose:** Automatically create security incidents and notify administrators when suspicious activity is detected.

- Added `application/core/incidents.py` for incident creation, deduplication, and notifications.
- Added `application/detector.py` as the Lambda entry point.
- Enabled DynamoDB Streams on the audit table to trigger detection for new denied records.
- Created a dedicated DynamoDB incident table with TTL-based deduplication markers and Point-in-Time Recovery.
- Integrated Amazon SNS for email notifications.
- Implemented conditional transactional writes to prevent duplicate incidents.
- Added retry handling for failed notifications, providing at-least-once email delivery.
- Added a dedicated IAM role with restricted permissions for the detector Lambda.
- Added configurable detection thresholds through CloudFormation parameters.

## **3. Testing**

Added unit tests covering:

- Detection thresholds and severity classification.
- Repeated authorization failures.
- Cross-tenant access attempts.
- Deduplication and incident escalation.
- SNS notification failures and retries.
- DynamoDB Stream event processing.

![alt text](../images/incidentLambda.png)
![alt text](../images/incidentLambda.png)
![alt text](../images/incidentLambda.png)
![alt text](../images/incidentLambda.png)


![alt text](../images/subscription.png)
![alt text](../images/subscription2.png)

Added `tests/e2e/test-incidents.sh` to verify the deployed detection and alerting pipeline.

## **4. AWS Resources**

| Resource                | Purpose                                   |
| ----------------------- | ----------------------------------------- |
| DynamoDB Streams        | Trigger detection from new audit records  |
| Detector Lambda         | Evaluate suspicious activity              |
| DynamoDB Incident Table | Store incidents and deduplication markers |
| Amazon SNS              | Send security alert emails                |
| IAM Detector Role       | Restrict detector permissions             |
| CloudWatch Log Group    | Store detector execution logs             |

## **5. Security Considerations**

- Least-privilege IAM permissions.
- No DynamoDB table scans.
- Findings and email alerts contain IDs only, not passwords, tokens, or email addresses.
- Conditional writes prevent duplicate incidents.
- Severity escalation generates a new incident.
- Detection and alerting do not automatically block users or lock accounts.

