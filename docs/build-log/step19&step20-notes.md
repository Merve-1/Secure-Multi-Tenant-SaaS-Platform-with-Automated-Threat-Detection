## Threat Detection & Incident Monitoring
- EventBridge rules, enable GuardDuty and generate sample findings, route to the incident Lambda, send synthetic events
- CloudWatch alarms for errors and failed processing, optional Security Hub, first billing review

### Steps
- Configure Amazon EventBridge rules to capture GuardDuty findings and route them to the Incident Lambda.
- Enable Amazon GuardDuty and generate sample findings for testing.
- Send synthetic security events to validate the incident detection and response workflow.
- Configure CloudWatch alarms to monitor Lambda errors and failed event processing.
- Review optional AWS Security Hub integration.
- Perform the first AWS billing review to monitor project costs.

#### 1. Amazon GuardDuty: Threat Detection

- GuardDuty detector configuration.
- GuardDuty sample findings and test cases.
- Automated GuardDuty testing using scripts.

![GuardDuty Detectors](../images/listGuarddutyDetectors.png)

![GuardDuty Test Cases](../images/guarddutyTestCases.png)

![GuardDuty Testing Results](../images/pytestAfterGuardduty.png)

![GuardDuty Testing Script](../images/guarddutyScript.png)

![Incident Response 1](../images/incident1.png)

![Incident Response 2](../images/incident2.png)

#### 2. Notifications

- SNS email subscription confirmation.

![SNS Confirmation](../images/SNSconfirmation.png)

![SNS Confirmation](../images/SNSconfirmation1.png)

#### 3. AWS Security Hub

- Security Hub availability and configuration.
- Security Hub enablement.
- Security Hub test cases.

![Security Hub Check](../images/checkSecurityHub.png)

![Security Hub Enablement](../images/enableSecurityHub.png)

![Security Hub Test Cases](../images/securityHubTestCases.png)

#### 4. CloudWatch Monitoring

- Validate CloudWatch alarms for monitoring errors and failed processing.

![CloudWatch Alarms Test](../images/alaramsTest.png)

#### 5. AWS Budget & Cost Monitoring

- Review the AWS Budget summary and monitor project spending.

![AWS Budget Summary](../images/budgetSummary0.png)

![AWS Budget Summary](../images/budgetSummary.png)