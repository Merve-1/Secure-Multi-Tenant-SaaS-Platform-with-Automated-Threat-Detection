# AWS WAF & AWS Config Security Controls

- Enable WAF with a minimal rule set (rate-based rule + core managed rules), test blocking
- AWS Config with a few selected rules (S3 public access, encryption, CloudTrail enabled)

## 1. AWS WAF Implementation

Enabled AWS WAF to protect the SaaS API through Amazon CloudFront.

The implementation uses a minimal rule set consisting of:

- **Rate-Based Rule:** Blocks excessive requests from a single source IP (300 requests per 5 minutes).
- **AWS Managed Core Rule Set:** Protects against common web exploits, including suspicious XSS patterns.

### Security Testing

Performed three tests against the CloudFront API endpoint:

| Test | Expected Result | Status |
|---|---|---|
| Normal unauthenticated request | 401 from Cognito | PASS |
| XSS query-string pattern | 403 from WAF | PASS |
| 450 requests from one IP | 403 after rate limiting | PASS |

**Result: 3 passed, 0 failed.**

### Screenshots

**WAF Web ACL configuration**

![WAF Web ACL](../images/waf2.png)

**WAF protection and testing**

![WAF testing](../images/waf.png)

**Configured WAF rules**

![WAF rules](../images/rules.png)

---

## 2. AWS Config Implementation

AWS Config is used to continuously evaluate AWS resource configurations against selected security and compliance requirements.

The selected configuration rules focus on:

| Security Area | Configuration Check | Objective |
|---|---|---|
| S3 Public Access | S3 public access restrictions | Identify publicly accessible S3 buckets |
| Encryption | S3 encryption enabled | Verify encryption at rest |
| CloudTrail | CloudTrail enabled | Verify account activity logging |



---

## 3. Overall Security Benefits

- Web application attack protection through AWS WAF.
- Rate-based traffic protection.
- Continuous infrastructure configuration assessment through AWS Config.
- S3 public-access and encryption compliance checks.
- CloudTrail logging verification.
- Improved security visibility and audit readiness.

