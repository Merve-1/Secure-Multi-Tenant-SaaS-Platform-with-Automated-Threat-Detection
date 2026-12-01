## Security Hardening

- IAM review: one role per function, tighten permissions; confirm encryption at rest; decide on KMS keys; Secrets Manager only if needed
- CloudTrail, restrictive CORS, S3 public-access block, API throttling, input validation review

The security configuration for this project is managed through the AWS SAM
`template.yaml` file. The following steps focus on reducing excessive
permissions, protecting data, and securing API access.

### Step 1: IAM and Data Protection Review

**Objective:** Apply the principle of least privilege and protect sensitive data.

Security tasks:

- Review IAM permissions assigned to Lambda functions.
- Use a separate execution role for each function where appropriate.
- Remove unnecessary permissions and restrict access to required AWS resources.
- Confirm encryption at rest for supported resources, including S3 and DynamoDB.
- Evaluate AWS KMS customer-managed keys where additional control is required.
- Use AWS Secrets Manager only when the application needs to store sensitive credentials or secrets.

![alt text](../images/iamTest1.png)
![alt text](../images/iamTest2.png)
![alt text](../images/iamTest3.png)
![alt text](../images/iamTest4.png)


### Step 2: API and Infrastructure Security Review

**Objective:** Improve visibility, restrict access, and protect the application
against invalid or excessive requests.

Security tasks:

- Enable AWS CloudTrail to record account activity and API calls.
- Configure restrictive CORS rules for the HTTP API.
- Enable S3 Block Public Access to prevent unintended public access.
- Configure API Gateway throttling to limit excessive requests.
- Review application input validation to reject invalid or unexpected data.

**Current API security configuration:**

The HTTP API configuration in `template.yaml` includes:

- CORS allowed origin: the application's CloudFront distribution.
- Allowed headers: `Authorization` and `Content-Type`.
- Allowed methods: `GET`, `POST`, `PATCH`, `DELETE`, and `OPTIONS`.
- CORS preflight cache duration: 600 seconds.
- Default API throttling:
  - Burst limit: 20 requests.
  - Rate limit: 10 requests per second.

![alt text](../images/cloudTrail.png)

### Configuration Location

All AWS infrastructure security changes for these steps are maintained in:

`template.yaml`

After modifying the template, validate and build the application:

```bash
sam validate --lint
sam build
```

Review the CloudFormation changeset before deploying infrastructure updates.
