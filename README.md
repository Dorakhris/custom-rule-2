### Part 2: Microsoft Sentinel Alert Configuration
Add this section to your project report to fulfill the custom alert requirement.

*   **Alert Name:** `SOC Alert: Identity Compromise & Data Exfiltration Campaign (Erwin Smith Incident IoCs)`
*   **Description:** `Detects sign-in attempts from known malicious IP addresses (Bulgaria, China, Thailand), the presence of a known malformed Request ID, and unauthorized access to highly sensitive payroll and vulnerability reports in SharePoint.`
*   **Severity:** **High** 
*   **MITRE ATT&CK Tactics:** `Credential Access`, `Lateral Movement`, `Collection`, `Exfiltration`

### Part 3: The All-In-One Master KQL Query


```kusto
let maliciousIPs = dynamic([
    "79.124.60.6", 
    "150.158.77.170", 
    "124.120.140.202"
]);

let sensitiveFiles = dynamic([
    "updated_payroll.xlsx", 
    "vulnerability_report_June2023.docx"
]);

let malformedReqId = "Sdfvasdfv-9423-fsafda-asd-sdafsfsadf";

let signinHits = SigninLogs
| where IPAddress in~ (maliciousIPs)
| project TimeGenerated, AccountName = UserPrincipalName, IPAddress, Location, Action = AppDisplayName, Status = iff(ResultType == "0", "Success", "Failure"), DetectionType = "Malicious IP Sign-in", Evidence = IPAddress;

let reqIdHits = SigninLogs
| where OriginalRequestId =~ malformedReqId or CorrelationId =~ malformedReqId
| project TimeGenerated, AccountName = UserPrincipalName, IPAddress, Location, Action = AppDisplayName, Status = iff(ResultType == "0", "Success", "Failure"), DetectionType = "Malformed Request ID", Evidence = malformedReqId;

let fileHits = OfficeActivity
| where SourceFileName in~ (sensitiveFiles) or OfficeObjectId has_any (sensitiveFiles)
| project TimeGenerated, AccountName = UserId, IPAddress = ClientIP, Location = "SharePoint Online", Action = Operation, Status = "Success", DetectionType = "Targeted Data Access", Evidence = SourceFileName;

union isfuzzy=true signinHits, reqIdHits, fileHits
| sort by TimeGenerated desc
```
