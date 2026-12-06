## 19. Security Testing, Validation & Final Cost Review

- Security tests: expired/missing tokens, cross-tenant access on every operation, role restrictions, invalid transitions
- WAF and validation tests, verify audit records, incident demo, check CloudTrail and Config findings

The final phase focused on validating the security controls implemented throughout the Secure Multi-Tenant SaaS Platform. Testing covered authentication, tenant isolation, authorization, input validation, security monitoring, audit logging, and incident detection and notification.

### 19.1 Application Security Testing

The application security test suite covered the following scenarios:

- **Authentication:** Verify that expired, missing, and invalid tokens are rejected.
- **Multi-Tenant Isolation:** Test cross-tenant access attempts across all applicable API operations to ensure that users cannot access or modify resources belonging to other organizations.
- **Role-Based Access Control (RBAC):** Verify that each role can perform only the operations permitted by its assigned permissions.
- **State Transition Validation:** Ensure that invalid workflow transitions are rejected.
- **Input Validation:** Test malformed requests, unauthorized fields, and invalid input payloads.
- **API Security:** Validate request handling and confirm that unauthorized operations are denied.

### 19.2 Infrastructure & Security Control Validation

Additional testing was performed to verify that the AWS security controls operated as expected:

- **AWS WAF:** Validate rate-based protection and managed rule behavior using test requests.
- **Request Validation:** Verify that malicious and invalid inputs are rejected.
- **Audit Logging:** Confirm that security-relevant application actions generate the expected audit records.
- **CloudTrail:** Review recorded AWS account activity and verify trail configuration.
- **AWS Config:** Review configuration compliance and security findings.
- **Incident Detection:** Generate simulated security events and verify that detection rules identify suspicious activity.
- **Security Notifications:** Validate incident notification delivery through Amazon SNS.

### 19.3 Security Testing Evidence

The following screenshots document the application security tests and their results.

**Application Security Tests**

![Application Security Test Results](../images/testSecurity.png)

![Authentication and Authorization Tests](../images/testSecurity1.png)

![Tenant Isolation Tests](../images/testSecurity2.png)

![Role-Based Access Control Tests](../images/testSecurity3.png)

![Input Validation and Security Tests](../images/testSecurity4.png)

![Additional Security Test Results](../images/testSecurity5.png)

**Test Cases and Cross-Tenant Isolation**

![Security Test Cases](../images/testCases00.png)

![Cross-Tenant Probe Test Cases](../images/crossTenanatProbesTestCase.png)

**Security Findings and Incident Detection**

![Security Findings](../images/checkFindings.png)

![Incident Detection Demonstration](../images/demoIncidents.png)

![Detected Security Incidents](../images/securityIncidnetsScreen.png)

**Audit Logging and Notifications**

![Audit Trail Test](../images/auditTrailTest.png)

![Repeated Authentication Failures Notification](../images/repeatedAuthFailuresNotification.png)

![Security Incident Notification](../images/saasNotification.png)

**Final Automated Test Results**

The final automated test execution was used to verify the implemented application security controls and regression test suite.

![Final Pytest Results](../images/pytestfinal.png)

![Additional Final Pytest Results](../images/pytestfinal0.png)

### 19.4 Final AWS Cost Review

A final AWS billing review was conducted after completing the project and removing the deployed infrastructure.

| Project Detail | Value |
|---|---|
| Project Start Date | 21 November 2026 |
| Infrastructure Teardown Date | 6 December 2026 |
| Total Project Cost | **$1.14 USD** |
| Primary Cost Contributor | AWS WAF |

Most of the recorded AWS expenditure was associated with **AWS WAF**, which was enabled to test web application protection, rate-based rules, and managed security rules.

The final cost reflects the AWS charges recorded for the project during its development and deployment period.

![Final AWS Project Cost](../images/finalCost.png)

### 19.5 Project Completion

The project concluded with the completion of its security testing, monitoring validation, incident demonstration, and final cost review.

The deployed AWS infrastructure was subsequently torn down to prevent unnecessary ongoing charges.

The final validation covered:

- Authentication and authorization enforcement.
- Cross-tenant isolation.
- Role-based permissions.
- Input and workflow validation.
- AWS WAF protection.
- Application audit logging.
- Security incident detection and notification.
- AWS CloudTrail and Config validation.
- Automated regression testing.

**Final Outcome:** The project completed its planned security validation activities with a final recorded AWS cost of **$1.14 USD**.
