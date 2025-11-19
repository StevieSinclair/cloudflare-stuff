# Cloudflare WAF Logs Integration with Microsoft Sentinel

This guide explains how to ingest Cloudflare WAF logs into Microsoft Sentinel for advanced security monitoring, threat hunting, and incident response.

## Table of Contents
- [Prerequisites](#prerequisites)
- [Architecture Overview](#architecture-overview)
- [Setup Methods](#setup-methods)
- [Method 1: Azure Blob Storage (Recommended)](#method-1-azure-blob-storage-recommended)
- [Method 2: Azure Event Hub](#method-2-azure-event-hub)
- [Method 3: HTTP Data Collector API](#method-3-http-data-collector-api)
- [Log Analytics Workspace Configuration](#log-analytics-workspace-configuration)
- [Data Connector Setup](#data-connector-setup)
- [KQL Query Examples](#kql-query-examples)
- [Workbook Creation](#workbook-creation)
- [Analytics Rules](#analytics-rules)
- [Incident Response Playbooks](#incident-response-playbooks)
- [Best Practices](#best-practices)
- [Troubleshooting](#troubleshooting)

## Prerequisites

### Cloudflare Requirements
- Cloudflare Enterprise plan (required for Logpush)
- Zone with WAF enabled
- API token with permissions:
  - Zone - Logs - Edit
  - Zone - Zone - Read

### Microsoft Azure Requirements
- Azure subscription
- Microsoft Sentinel workspace
- Log Analytics workspace
- Azure Storage Account (for Blob Storage method)
- Azure Event Hub (for Event Hub method)
- Permissions:
  - Microsoft Sentinel Contributor
  - Log Analytics Contributor
  - Storage Account Contributor

## Architecture Overview

### Option 1: Azure Blob Storage (Recommended)
```
Cloudflare Logpush → Azure Blob Storage → Log Analytics Workspace → Microsoft Sentinel
```

### Option 2: Azure Event Hub
```
Cloudflare Logpush → Azure Event Hub → Logic App → Log Analytics Workspace → Sentinel
```

### Option 3: Direct HTTP
```
Cloudflare Logpush → HTTP Endpoint → Log Analytics Workspace → Microsoft Sentinel
```

## Method 1: Azure Blob Storage (Recommended)

This is the most reliable and cost-effective method.

### Step 1: Create Azure Storage Account

```bash
# Azure CLI
RESOURCE_GROUP="cloudflare-logs-rg"
LOCATION="eastus"
STORAGE_ACCOUNT="cloudflarelogs$(date +%s)"

# Create resource group
az group create --name $RESOURCE_GROUP --location $LOCATION

# Create storage account
az storage account create \
  --name $STORAGE_ACCOUNT \
  --resource-group $RESOURCE_GROUP \
  --location $LOCATION \
  --sku Standard_LRS \
  --kind StorageV2
```

### Step 2: Create Blob Container

```bash
CONTAINER_NAME="waf-logs"

az storage container create \
  --name $CONTAINER_NAME \
  --account-name $STORAGE_ACCOUNT \
  --public-access off
```

### Step 3: Generate SAS Token

```bash
# Generate SAS token (valid for 1 year)
END_DATE=$(date -u -d "1 year" '+%Y-%m-%dT%H:%MZ')

SAS_TOKEN=$(az storage container generate-sas \
  --name $CONTAINER_NAME \
  --account-name $STORAGE_ACCOUNT \
  --permissions racwdl \
  --expiry $END_DATE \
  --output tsv)

echo "SAS Token: $SAS_TOKEN"
```

### Step 4: Configure Cloudflare Logpush

```bash
CLOUDFLARE_API_TOKEN="your_cloudflare_api_token"
ZONE_ID="your_zone_id"

# Construct destination URL
DESTINATION_URL="https://${STORAGE_ACCOUNT}.blob.core.windows.net/${CONTAINER_NAME}/cloudflare-waf/{DATE}?${SAS_TOKEN}"

# Create Logpush job
curl -X POST "https://api.cloudflare.com/client/v4/zones/${ZONE_ID}/logpush/jobs" \
  -H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Azure Sentinel WAF Logs",
    "logpull_options": "fields=ClientIP,ClientRequestHost,ClientRequestMethod,ClientRequestURI,EdgeStartTimestamp,EdgeEndTimestamp,EdgeResponseStatus,RayID,WAFAction,WAFFlags,WAFMatchedVar,WAFProfile,WAFRuleID,WAFRuleMessage,ClientCountry,ClientASN,SecurityLevel&timestamps=rfc3339",
    "destination_conf": "'"${DESTINATION_URL}"'",
    "dataset": "firewall_events",
    "enabled": true,
    "frequency": "high"
  }'
```

### Step 5: Create Log Analytics Custom Table

Navigate to Log Analytics Workspace → Tables → Create → Custom Log (MMA-based)

Or use Azure CLI:

```bash
WORKSPACE_NAME="cloudflare-sentinel-workspace"

# Define custom table schema
cat > schema.json <<EOF
{
  "properties": {
    "schema": {
      "name": "CloudflareWAF_CL",
      "columns": [
        {"name": "TimeGenerated", "type": "datetime"},
        {"name": "ClientIP", "type": "string"},
        {"name": "ClientRequestHost", "type": "string"},
        {"name": "ClientRequestMethod", "type": "string"},
        {"name": "ClientRequestURI", "type": "string"},
        {"name": "EdgeStartTimestamp", "type": "datetime"},
        {"name": "EdgeResponseStatus", "type": "int"},
        {"name": "RayID", "type": "string"},
        {"name": "WAFAction", "type": "string"},
        {"name": "WAFRuleID", "type": "string"},
        {"name": "WAFRuleMessage", "type": "string"},
        {"name": "ClientCountry", "type": "string"},
        {"name": "ClientASN", "type": "int"},
        {"name": "SecurityLevel", "type": "string"}
      ]
    }
  }
}
EOF

az monitor log-analytics workspace table create \
  --resource-group $RESOURCE_GROUP \
  --workspace-name $WORKSPACE_NAME \
  --name CloudflareWAF_CL \
  --schema @schema.json
```

### Step 6: Configure Data Ingestion from Blob Storage

Create Azure Logic App or Function App to ingest from Blob:

**Logic App Workflow:**
1. Trigger: When blob is created
2. Action: Parse JSON content
3. Action: Send to Log Analytics using Data Collector API

**Example Function App (Python):**

```python
import azure.functions as func
import logging
import json
import requests
import hmac
import hashlib
import base64
from datetime import datetime

def build_signature(customer_id, shared_key, date, content_length, method, content_type, resource):
    x_headers = f'x-ms-date:{date}'
    string_to_hash = f'{method}\n{content_length}\n{content_type}\n{x_headers}\n{resource}'
    bytes_to_hash = bytes(string_to_hash, encoding="utf-8")
    decoded_key = base64.b64decode(shared_key)
    encoded_hash = base64.b64encode(hmac.new(decoded_key, bytes_to_hash, digestmod=hashlib.sha256).digest()).decode()
    authorization = f'SharedKey {customer_id}:{encoded_hash}'
    return authorization

def post_data(customer_id, shared_key, body, log_type):
    method = 'POST'
    content_type = 'application/json'
    resource = '/api/logs'
    rfc1123date = datetime.utcnow().strftime('%a, %d %b %Y %H:%M:%S GMT')
    content_length = len(body)
    signature = build_signature(customer_id, shared_key, rfc1123date, content_length, method, content_type, resource)
    uri = f'https://{customer_id}.ods.opinsights.azure.com{resource}?api-version=2016-04-01'

    headers = {
        'content-type': content_type,
        'Authorization': signature,
        'Log-Type': log_type,
        'x-ms-date': rfc1123date
    }

    response = requests.post(uri, data=body, headers=headers)
    return response.status_code

def main(myblob: func.InputStream):
    logging.info(f"Processing blob: {myblob.name}")

    # Read blob content
    content = myblob.read().decode('utf-8')
    logs = [json.loads(line) for line in content.split('\n') if line]

    # Send to Log Analytics
    CUSTOMER_ID = os.environ['LOG_ANALYTICS_WORKSPACE_ID']
    SHARED_KEY = os.environ['LOG_ANALYTICS_PRIMARY_KEY']
    LOG_TYPE = 'CloudflareWAF'

    body = json.dumps(logs)
    response_code = post_data(CUSTOMER_ID, SHARED_KEY, body, LOG_TYPE)

    logging.info(f"Response code: {response_code}")
```

## Method 2: Azure Event Hub

### Step 1: Create Event Hub

```bash
EVENTHUB_NAMESPACE="cloudflare-logs-eh"
EVENTHUB_NAME="waf-logs"

# Create Event Hub namespace
az eventhubs namespace create \
  --name $EVENTHUB_NAMESPACE \
  --resource-group $RESOURCE_GROUP \
  --location $LOCATION \
  --sku Standard

# Create Event Hub
az eventhubs eventhub create \
  --name $EVENTHUB_NAME \
  --namespace-name $EVENTHUB_NAMESPACE \
  --resource-group $RESOURCE_GROUP \
  --partition-count 4
```

### Step 2: Get Event Hub Connection String

```bash
az eventhubs namespace authorization-rule keys list \
  --resource-group $RESOURCE_GROUP \
  --namespace-name $EVENTHUB_NAMESPACE \
  --name RootManageSharedAccessKey \
  --query primaryConnectionString \
  --output tsv
```

### Step 3: Configure Cloudflare Logpush to Event Hub

```bash
# Format: azure://<connection-string>
DESTINATION_URL="azure://<connection_string>"

curl -X POST "https://api.cloudflare.com/client/v4/zones/${ZONE_ID}/logpush/jobs" \
  -H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Azure Event Hub WAF Logs",
    "destination_conf": "'"${DESTINATION_URL}"'",
    "dataset": "firewall_events",
    "enabled": true
  }'
```

### Step 4: Stream Event Hub to Sentinel

Configure Event Hub data connector in Sentinel:
1. Navigate to Sentinel → Data connectors
2. Search for "Azure Event Hub"
3. Configure connection to your Event Hub

## Method 3: HTTP Data Collector API

### Step 1: Get Log Analytics Workspace Credentials

```bash
# Get Workspace ID
WORKSPACE_ID=$(az monitor log-analytics workspace show \
  --resource-group $RESOURCE_GROUP \
  --workspace-name $WORKSPACE_NAME \
  --query customerId \
  --output tsv)

# Get Primary Key
WORKSPACE_KEY=$(az monitor log-analytics workspace get-shared-keys \
  --resource-group $RESOURCE_GROUP \
  --workspace-name $WORKSPACE_NAME \
  --query primarySharedKey \
  --output tsv)
```

### Step 2: Create Intermediate Service

Cloudflare doesn't support direct HTTP Data Collector API, so create an Azure Function to receive logs:

```python
import azure.functions as func
import logging
import json
import os
import requests
import hmac
import hashlib
import base64
from datetime import datetime

def build_signature(customer_id, shared_key, date, content_length, method, content_type, resource):
    # Same as previous example
    pass

def main(req: func.HttpRequest) -> func.HttpResponse:
    try:
        logs = req.get_json()

        CUSTOMER_ID = os.environ['LOG_ANALYTICS_WORKSPACE_ID']
        SHARED_KEY = os.environ['LOG_ANALYTICS_PRIMARY_KEY']
        LOG_TYPE = 'CloudflareWAF'

        body = json.dumps(logs)
        response_code = post_data(CUSTOMER_ID, SHARED_KEY, body, LOG_TYPE)

        return func.HttpResponse(f"Status: {response_code}", status_code=200)
    except Exception as e:
        logging.error(f"Error: {str(e)}")
        return func.HttpResponse("Error processing request", status_code=500)
```

## Log Analytics Workspace Configuration

### Create Custom Fields

In Log Analytics, create custom fields for better querying:

```kql
CloudflareWAF_CL
| extend
    ThreatCategory = case(
        WAFRuleMessage contains "SQL", "SQL Injection",
        WAFRuleMessage contains "XSS", "Cross-Site Scripting",
        WAFRuleMessage contains "RCE", "Remote Code Execution",
        WAFRuleMessage contains "LFI", "Local File Inclusion",
        "Other"
    ),
    Severity = case(
        WAFAction == "block", "High",
        WAFAction == "challenge", "Medium",
        WAFAction == "log", "Low",
        "Informational"
    ),
    ThreatScore = case(
        WAFAction == "block" and WAFRuleMessage contains "SQL", 100,
        WAFAction == "block" and WAFRuleMessage contains "XSS", 90,
        WAFAction == "block", 80,
        WAFAction == "challenge", 50,
        10
    )
```

### Create Functions for Reusability

```kql
.create-or-alter function CloudflareWAFThreats() {
    CloudflareWAF_CL
    | where WAFAction in ("block", "challenge")
    | extend ThreatCategory = case(
        WAFRuleMessage contains "SQL", "SQL Injection",
        WAFRuleMessage contains "XSS", "XSS",
        WAFRuleMessage contains "RCE", "RCE",
        "Other"
    )
    | project TimeGenerated, ClientIP, ClientCountry, WAFAction, ThreatCategory, WAFRuleMessage, ClientRequestURI
}
```

## Data Connector Setup

### Configure Sentinel Data Connector

1. Navigate to Microsoft Sentinel → Data connectors
2. Search for "Custom Logs via AMA" or relevant connector
3. Configure connector with:
   - Table name: `CloudflareWAF_CL`
   - Data collection rule
   - Transformation rules if needed

### Verify Data Ingestion

```kql
CloudflareWAF_CL
| where TimeGenerated > ago(1h)
| take 10
```

## KQL Query Examples

### All Blocked Requests

```kql
CloudflareWAF_CL
| where WAFAction == "block"
| where TimeGenerated > ago(24h)
| summarize Count=count() by ClientIP, WAFRuleMessage
| order by Count desc
```

### SQL Injection Attempts

```kql
CloudflareWAF_CL
| where WAFRuleMessage contains "SQL"
| where TimeGenerated > ago(7d)
| project TimeGenerated, ClientIP, ClientCountry, ClientRequestURI, WAFAction
| order by TimeGenerated desc
```

### Top Attacking Countries

```kql
CloudflareWAF_CL
| where WAFAction in ("block", "challenge")
| where TimeGenerated > ago(24h)
| summarize Attacks=count() by ClientCountry
| order by Attacks desc
| take 10
```

### Attack Timeline

```kql
CloudflareWAF_CL
| where WAFAction == "block"
| where TimeGenerated > ago(24h)
| summarize Count=count() by bin(TimeGenerated, 1h), WAFRuleMessage
| render timechart
```

### Specific IP Investigation

```kql
let SuspiciousIP = "203.0.113.1";
CloudflareWAF_CL
| where ClientIP == SuspiciousIP
| project TimeGenerated, ClientRequestMethod, ClientRequestURI, EdgeResponseStatus, WAFAction, WAFRuleMessage
| order by TimeGenerated desc
```

### Failed Challenges

```kql
CloudflareWAF_CL
| where WAFAction == "challenge"
| where EdgeResponseStatus == 403
| summarize FailedChallenges=count() by ClientIP, ClientCountry
| where FailedChallenges > 10
| order by FailedChallenges desc
```

### Bot Detection

```kql
CloudflareWAF_CL
| where WAFRuleMessage contains "bot" or WAFRuleMessage contains "crawler"
| summarize Count=count() by ClientIP, ClientRequestUserAgent
| order by Count desc
```

## Workbook Creation

### Create Cloudflare WAF Workbook

1. Navigate to Sentinel → Workbooks → Add workbook
2. Add visualizations:

#### Visualization 1: WAF Actions Overview

```kql
CloudflareWAF_CL
| where TimeGenerated > ago(24h)
| summarize Count=count() by WAFAction
| render piechart
```

#### Visualization 2: Threats Map

```kql
CloudflareWAF_CL
| where WAFAction in ("block", "challenge")
| where TimeGenerated > ago(24h)
| summarize Threats=count() by ClientCountry
| project ClientCountry, Threats
```

#### Visualization 3: Top Triggered Rules

```kql
CloudflareWAF_CL
| where TimeGenerated > ago(24h)
| summarize Count=count() by WAFRuleID, WAFRuleMessage
| top 10 by Count
| render barchart
```

### Sample Workbook JSON

```json
{
  "version": "Notebook/1.0",
  "items": [
    {
      "type": 1,
      "content": {
        "json": "## Cloudflare WAF Security Dashboard\n\nReal-time monitoring of WAF events and security threats"
      }
    },
    {
      "type": 3,
      "content": {
        "version": "KqlItem/1.0",
        "query": "CloudflareWAF_CL\n| where TimeGenerated > ago(24h)\n| summarize Count=count() by WAFAction\n| render piechart",
        "size": 1,
        "title": "WAF Actions (24h)"
      }
    }
  ]
}
```

## Analytics Rules

### Rule 1: High Volume SQL Injection Attempts

```kql
CloudflareWAF_CL
| where WAFRuleMessage contains "SQL"
| where TimeGenerated > ago(5m)
| summarize Count=count() by ClientIP
| where Count > 10
```

**Configuration:**
- Severity: High
- Tactics: Initial Access
- Frequency: Every 5 minutes
- Alert threshold: > 0 results

### Rule 2: Geographic Anomaly Detection

```kql
let AllowedCountries = dynamic(["US", "CA", "GB"]);
CloudflareWAF_CL
| where ClientCountry !in (AllowedCountries)
| where WAFAction == "block"
| where TimeGenerated > ago(10m)
| summarize Count=count() by ClientCountry, ClientIP
| where Count > 5
```

### Rule 3: Multiple WAF Rule Violations

```kql
CloudflareWAF_CL
| where TimeGenerated > ago(15m)
| summarize UniqueRules=dcount(WAFRuleID) by ClientIP
| where UniqueRules > 5
```

### Rule 4: Brute Force Detection

```kql
CloudflareWAF_CL
| where ClientRequestURI contains "/login" or ClientRequestURI contains "/admin"
| where EdgeResponseStatus in (401, 403)
| where TimeGenerated > ago(10m)
| summarize Attempts=count() by ClientIP
| where Attempts > 20
```

## Incident Response Playbooks

### Playbook 1: Block Malicious IP

Create Logic App workflow:

1. **Trigger**: When Sentinel alert is created
2. **Action**: Parse alert for ClientIP
3. **Action**: Call Cloudflare API to add IP to blocklist
4. **Action**: Update incident with remediation notes

### Playbook 2: Geo-Block Country

1. **Trigger**: Alert for unexpected country traffic
2. **Action**: Extract country code
3. **Action**: Update Cloudflare firewall rule to block country
4. **Action**: Notify SOC team

### Playbook 3: Escalate High-Severity Threats

1. **Trigger**: High severity WAF alert
2. **Action**: Create ServiceNow ticket
3. **Action**: Send Teams notification
4. **Action**: Email security team

## Best Practices

### 1. Data Retention

Configure appropriate retention in Log Analytics:
```bash
az monitor log-analytics workspace update \
  --resource-group $RESOURCE_GROUP \
  --workspace-name $WORKSPACE_NAME \
  --retention-time 90
```

### 2. Cost Optimization

- Enable data sampling for high-volume zones
- Use log filtering to exclude non-security events
- Archive old logs to Azure Storage
- Monitor ingestion costs regularly

### 3. Query Performance

- Use time filters in all queries
- Create summary tables for frequently accessed data
- Limit result sets with `take` or `top`
- Use materialized views for complex queries

### 4. Security

- Use Managed Identity for authentication where possible
- Rotate SAS tokens and keys quarterly
- Implement least privilege access
- Enable diagnostic logging for all Azure resources

### 5. Monitoring

Monitor the integration health:

```kql
CloudflareWAF_CL
| summarize Count=count() by bin(TimeGenerated, 1h)
| render timechart
```

Alert if ingestion stops or drops significantly.

## Troubleshooting

### Logs Not Appearing in Sentinel

**Check Cloudflare Logpush status:**
```bash
curl "https://api.cloudflare.com/client/v4/zones/${ZONE_ID}/logpush/jobs" \
  -H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN}"
```

**Verify Azure Storage:**
```bash
az storage blob list \
  --container-name $CONTAINER_NAME \
  --account-name $STORAGE_ACCOUNT
```

**Check Log Analytics ingestion:**
```kql
CloudflareWAF_CL
| where TimeGenerated > ago(1h)
| count
```

### Missing Fields

Ensure all fields are in `logpull_options`:
```json
"logpull_options": "fields=ClientIP,ClientRequestHost,ClientRequestMethod,ClientRequestURI,EdgeStartTimestamp,EdgeResponseStatus,RayID,WAFAction,WAFRuleID,WAFRuleMessage,ClientCountry&timestamps=rfc3339"
```

### High Ingestion Costs

- Enable sampling in Cloudflare Logpush
- Use workspace-level daily cap
- Implement data collection rules to filter events
- Review and optimize retention policies

### Schema Mismatch

Recreate custom table with correct schema or use transformation rules in data collection.

## Advanced Features

### Threat Intelligence Integration

Enrich logs with threat intelligence:

```kql
CloudflareWAF_CL
| join kind=inner (
    ThreatIntelligenceIndicator
    | where NetworkIP != ""
    | project MaliciousIP = NetworkIP, ThreatType, ConfidenceScore
) on $left.ClientIP == $right.MaliciousIP
```

### UEBA Integration

Create user/entity behavioral analytics:

```kql
CloudflareWAF_CL
| make-series TrendLine=count() default=0 on TimeGenerated from ago(7d) to now() step 1h by ClientIP
| extend (anomalies, score, baseline) = series_decompose_anomalies(TrendLine, 1.5)
```

### Cross-Workspace Queries

Query multiple workspaces:

```kql
union
    workspace("prod-workspace").CloudflareWAF_CL,
    workspace("staging-workspace").CloudflareWAF_CL
| where TimeGenerated > ago(24h)
| summarize Count=count() by WAFAction
```

## Support and Resources

- [Microsoft Sentinel Documentation](https://docs.microsoft.com/azure/sentinel/)
- [Cloudflare Logpush Documentation](https://developers.cloudflare.com/logs/get-started/)
- [KQL Reference](https://docs.microsoft.com/azure/data-explorer/kusto/query/)
- [Azure Monitor Logs](https://docs.microsoft.com/azure/azure-monitor/logs/)

## Appendix: Complete KQL Function Library

```kql
// Function: Get all threats in time range
.create-or-alter function GetThreats(startTime:datetime, endTime:datetime) {
    CloudflareWAF_CL
    | where TimeGenerated between (startTime .. endTime)
    | where WAFAction in ("block", "challenge")
    | project TimeGenerated, ClientIP, ClientCountry, WAFAction, WAFRuleMessage, ClientRequestURI
}

// Function: Top attackers
.create-or-alter function TopAttackers(count:int) {
    CloudflareWAF_CL
    | where WAFAction == "block"
    | summarize Attacks=count() by ClientIP, ClientCountry
    | top count by Attacks
}

// Function: Threat categorization
.create-or-alter function CategorizeThreats() {
    CloudflareWAF_CL
    | extend ThreatCategory = case(
        WAFRuleMessage contains "SQL", "SQL Injection",
        WAFRuleMessage contains "XSS", "Cross-Site Scripting",
        WAFRuleMessage contains "RCE", "Remote Code Execution",
        WAFRuleMessage contains "LFI", "Local File Inclusion",
        WAFRuleMessage contains "RFI", "Remote File Inclusion",
        WAFRuleMessage contains "XXE", "XML External Entity",
        "Other"
    )
}
```
