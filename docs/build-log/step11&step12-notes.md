## Application Audit Trail

- Application audit trail (actor, org, action, target, outcome, timestamp), including denied attempts
- Frontend for orgs, tasks, and approvals; quick cross-tenant manual tests

Each audit record contains the following information:

- **Actor:** The user who performed the action.
- **Organization:** The organization associated with the action.
- **Action:** The operation that was performed or attempted.
- **Target:** The resource affected by the action.
- **Outcome:** Whether the operation was successful or denied.
- **Timestamp:** The date and time when the action occurred.

The audit trail also records denied attempts, allowing unauthorized actions to be tracked alongside successful operations. This provides a clearer record of activity and helps identify permission-related events.

### Audit Trail Endpoint and Testing

The audit trail API endpoint was implemented to make the recorded application activity available through the backend.

Test scripts were then used to verify the audit functionality and check that the expected information was recorded, including the actor, organization, action, target, outcome, and timestamp. The tests also covered denied attempts.

The following screenshots show the audit trail test scripts and their results:

![Audit trail test script](../images/AuditTestScript.png)

![Audit trail test script 2](../images/AuditTestScript2.png)

![Audit trail test script 3](../images/AuditTestScript3.png)

## Audit Trail Frontend Integration

The main application frontend, including the organization, task, and approval interfaces, had already been developed in the previous steps.

In this step, the frontend was extended with a dedicated audit trail section. This involved connecting the new audit interface to the audit endpoint implemented in this same step, allowing users to view the recorded application activity through the application.

After adding the audit functionality to the existing frontend, the updated frontend version was deployed.

![Frontend audit deployment](../images/frontendAuditDeploy.png)

The following screenshot shows the audit trail interface added to the application:

![Audit trail frontend](../images/AuditFrontend.png)

### Cross-Tenant Manual Testing

Finally, manual tests were performed across different tenants to check the application's behavior when users from different organizations interacted with the system. This included checking the separation between tenant data and the recording of application activity in the audit trail.