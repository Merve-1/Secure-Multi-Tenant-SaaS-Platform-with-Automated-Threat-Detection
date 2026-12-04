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

**Output:** Integrated GuardDuty with EventBridge and the Incident Lambda, validated automated security event processing, and established CloudWatch monitoring.

![alt text](../images/listGuarddutyDetectors.png)
![alt text](../images/guarddutyTestCases.png)
![alt text](../images/pytestAfterGuardduty.png)
![alt text](../images/guarddutyScript.png)
![alt text](../images/incident1.png)
![alt text](../images/incident2.png)
