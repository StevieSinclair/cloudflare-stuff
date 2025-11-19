# Cloudflare WAF Logs Integration with Datadog

This guide explains how to set up Cloudflare WAF logs streaming to Datadog for real-time security monitoring and analysis.

## Table of Contents
- [Prerequisites](#prerequisites)
- [Architecture Overview](#architecture-overview)
- [Setup Steps](#setup-steps)
- [Recommended Tags](#recommended-tags)
- [Log Fields Reference](#log-fields-reference)
- [Datadog Dashboard Setup](#datadog-dashboard-setup)
- [Alerting Configuration](#alerting-configuration)
- [Query Examples](#query-examples)
- [Best Practices](#best-practices)
- [Troubleshooting](#troubleshooting)

## Prerequisites

### Cloudflare Requirements
- Cloudflare Enterprise plan (required for Logpush)
- Zone with WAF enabled
- API token with these permissions:
  - Zone - Logs - Edit
  - Zone - Zone - Read

### Datadog Requirements
- Datadog account with Logs enabled
- Datadog API key
- Sufficient log retention quota

## Architecture Overview

```
Cloudflare WAF → Logpush → Datadog HTTP Endpoint → Datadog Logs
```

Cloudflare Logpush pushes logs to Datadog's HTTP endpoint in real-time. Logs are enriched with tags for filtering and analysis.

## Setup Steps

### Step 1: Obtain Datadog API Key

1. Log into Datadog
2. Navigate to **Organization Settings** → **API Keys**
3. Create or copy an existing API key
4. Note your Datadog site (e.g., `datadoghq.com`, `datadoghq.eu`, `us3.datadoghq.com`)

### Step 2: Create Cloudflare Logpush Job via API

Create a logpush job using the Cloudflare API:

```bash
#!/bin/bash

# Configuration
CLOUDFLARE_API_TOKEN="your_cloudflare_api_token"
ZONE_ID="your_zone_id"
DATADOG_API_KEY="your_datadog_api_key"
DATADOG_SITE="datadoghq.com"  # or datadoghq.eu, us3.datadoghq.com, etc.

# Datadog endpoint
DESTINATION_CONF="https://http-intake.logs.${DATADOG_SITE}/api/v2/logs?dd-api-key=${DATADOG_API_KEY}&ddsource=cloudflare&service=waf"

# Create logpush job
curl -X POST "https://api.cloudflare.com/client/v4/zones/${ZONE_ID}/logpush/jobs" \
  -H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Datadog WAF Logs",
    "logpull_options": "fields=ClientIP,ClientRequestHost,ClientRequestMethod,ClientRequestURI,EdgeStartTimestamp,EdgeEndTimestamp,EdgeResponseStatus,RayID,WAFAction,WAFFlags,WAFMatchedVar,WAFProfile,WAFRuleID,WAFRuleMessage&timestamps=rfc3339",
    "destination_conf": "'"${DESTINATION_CONF}"'",
    "dataset": "firewall_events",
    "enabled": true,
    "frequency": "high"
  }'
```

### Step 3: Verify Logpush Job

Check the job status:

```bash
curl "https://api.cloudflare.com/client/v4/zones/${ZONE_ID}/logpush/jobs" \
  -H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN}"
```

### Step 4: Configure Datadog Tags

Add tags to your Datadog intake URL for better organization:

```
https://http-intake.logs.datadoghq.com/api/v2/logs?dd-api-key=YOUR_KEY&ddsource=cloudflare&service=waf&ddtags=env:production,team:security,zone:example.com
```

## Recommended Tags

### Standard Tags

Use these tags for all Cloudflare logs:

| Tag | Purpose | Example Values |
|-----|---------|----------------|
| `env` | Environment identifier | `production`, `staging`, `qa` |
| `service` | Service name | `waf`, `firewall`, `cdn` |
| `source` | Log source | `cloudflare` |
| `zone` | Domain name | `example.com`, `api.example.com` |
| `team` | Responsible team | `security`, `platform`, `devops` |

### Security-Specific Tags

| Tag | Purpose | Example Values |
|-----|---------|----------------|
| `security_level` | Cloudflare security level | `high`, `medium`, `low` |
| `waf_profile` | WAF profile name | `owasp`, `managed`, `custom` |
| `threat_category` | Type of threat | `sql_injection`, `xss`, `bot` |

### Environment Tags

| Tag | Purpose | Example Values |
|-----|---------|----------------|
| `region` | Geographic region | `us-east`, `eu-west`, `apac` |
| `datacenter` | Cloudflare datacenter | `IAD`, `LHR`, `SIN` |
| `plan` | Cloudflare plan type | `enterprise`, `business`, `pro` |

### Example Tagged URL

```
https://http-intake.logs.datadoghq.com/api/v2/logs?dd-api-key=YOUR_KEY&ddsource=cloudflare&service=waf&ddtags=env:production,team:security,zone:example.com,security_level:high,region:us-east
```

## Log Fields Reference

### Essential WAF Fields

| Field | Description | Example |
|-------|-------------|---------|
| `ClientIP` | Client IP address | `203.0.113.1` |
| `ClientRequestHost` | Hostname requested | `example.com` |
| `ClientRequestMethod` | HTTP method | `GET`, `POST` |
| `ClientRequestURI` | Request URI | `/api/users` |
| `EdgeStartTimestamp` | Request start time | `2025-01-15T10:30:00Z` |
| `EdgeResponseStatus` | HTTP status code | `200`, `403` |
| `RayID` | Cloudflare Ray ID | `7d1234567890abcd` |
| `WAFAction` | Action taken | `block`, `challenge`, `log` |
| `WAFFlags` | WAF flags | `1`, `2`, `4` |
| `WAFMatchedVar` | Matched variable | `ARGS:id` |
| `WAFProfile` | WAF profile | `owasp` |
| `WAFRuleID` | Rule ID that matched | `100000` |
| `WAFRuleMessage` | Rule description | `SQL Injection attempt` |

### Additional Useful Fields

```json
"fields": [
  "ClientCountry",
  "ClientDeviceType",
  "ClientASN",
  "ClientRequestPath",
  "ClientRequestUserAgent",
  "EdgeResponseBytes",
  "OriginResponseStatus",
  "SecurityLevel",
  "ZoneName"
]
```

## Datadog Dashboard Setup

### Create Custom Dashboard

1. Navigate to **Dashboards** → **New Dashboard**
2. Name it "Cloudflare WAF Security Monitoring"
3. Add the following widgets:

#### Widget 1: WAF Actions Over Time

```
Query: source:cloudflare service:waf
Visualization: Timeseries
Group by: @WAFAction
```

#### Widget 2: Top Blocked IPs

```
Query: source:cloudflare service:waf @WAFAction:block
Visualization: Top List
Group by: @ClientIP
```

#### Widget 3: Threat Heatmap by Country

```
Query: source:cloudflare service:waf @WAFAction:(block OR challenge)
Visualization: Geomap
Group by: @ClientCountry
```

#### Widget 4: WAF Rules Triggered

```
Query: source:cloudflare service:waf
Visualization: Top List
Group by: @WAFRuleMessage
```

#### Widget 5: Request Status Codes

```
Query: source:cloudflare service:waf
Visualization: Timeseries
Group by: @EdgeResponseStatus
```

#### Widget 6: Security Events by Severity

```
Query: source:cloudflare service:waf @WAFAction:*
Visualization: Pie Chart
Group by: @WAFAction
```

### Example Dashboard JSON

```json
{
  "title": "Cloudflare WAF Security Monitoring",
  "widgets": [
    {
      "definition": {
        "title": "WAF Actions Over Time",
        "type": "timeseries",
        "requests": [
          {
            "q": "source:cloudflare service:waf",
            "display_type": "bars",
            "style": {
              "palette": "dog_classic"
            }
          }
        ]
      }
    },
    {
      "definition": {
        "title": "Top Blocked IPs",
        "type": "toplist",
        "requests": [
          {
            "q": "top(source:cloudflare service:waf @WAFAction:block by {@ClientIP}.rollup(count), 10, 'sum', 'desc')"
          }
        ]
      }
    },
    {
      "definition": {
        "title": "Threats by Rule",
        "type": "query_value",
        "requests": [
          {
            "q": "source:cloudflare service:waf @WAFAction:(block OR challenge)",
            "aggregator": "count"
          }
        ]
      }
    }
  ]
}
```

## Alerting Configuration

### Alert 1: High Number of Blocked Requests

```yaml
Name: High WAF Block Rate
Query: source:cloudflare service:waf @WAFAction:block
Alert Type: Threshold Alert
Threshold: > 100 requests in 5 minutes
Notification: Slack #security-alerts, PagerDuty
```

### Alert 2: SQL Injection Attempts

```yaml
Name: SQL Injection Detected
Query: source:cloudflare service:waf @WAFRuleMessage:*SQL*
Alert Type: Anomaly Detection
Notification: Email security@example.com
Severity: High
```

### Alert 3: Geographic Anomaly

```yaml
Name: Unexpected Traffic Source
Query: source:cloudflare service:waf @ClientCountry:(CN OR RU OR XX)
Alert Type: Threshold Alert
Threshold: > 50 requests in 10 minutes
Notification: Slack #security-alerts
```

### Alert 4: Failed Challenge Rate

```yaml
Name: High Challenge Failure Rate
Query: source:cloudflare service:waf @WAFAction:challenge
Alert Type: Threshold Alert
Threshold: > 200 requests in 5 minutes
Notification: Email ops@example.com
```

## Query Examples

### Find All Blocked SQL Injection Attempts

```
source:cloudflare service:waf @WAFAction:block @WAFRuleMessage:*SQL*
```

### Analyze XSS Attacks by IP

```
source:cloudflare service:waf @WAFRuleMessage:*XSS* | group by @ClientIP
```

### Monitor Specific Endpoint

```
source:cloudflare service:waf @ClientRequestURI:/api/login
```

### Failed Login Attempts

```
source:cloudflare service:waf @ClientRequestURI:*/login* @EdgeResponseStatus:401
```

### Requests from Specific Country

```
source:cloudflare service:waf @ClientCountry:CN
```

### High-Severity Events (Last Hour)

```
source:cloudflare service:waf @WAFAction:block @WAFFlags:>2
```

### Trace Specific Ray ID

```
source:cloudflare @RayID:7d1234567890abcd
```

## Best Practices

### 1. Log Sampling

For high-traffic sites, consider sampling:

```json
{
  "sampling_rate": 0.1
}
```

This samples 10% of logs to reduce costs.

### 2. Data Retention

Configure appropriate retention in Datadog:
- Security events: 90 days
- General WAF logs: 30 days
- Archive to S3: 1 year

### 3. Index Optimization

Create indexes for frequently queried fields:
- `@ClientIP`
- `@WAFAction`
- `@WAFRuleID`
- `@ClientCountry`
- `@EdgeResponseStatus`

### 4. Cost Management

Monitor log volume and costs:
```
source:cloudflare | stats count by service
```

### 5. Security

- Rotate Datadog API keys quarterly
- Use separate API keys per environment
- Restrict API key permissions to minimum required
- Monitor API key usage

### 6. Tagging Strategy

Maintain consistent tagging:
- Use lowercase for tags
- Use hyphens for multi-word tags (`security-level` not `security_level`)
- Document tag standards in team wiki

## Troubleshooting

### Logs Not Appearing

**Check logpush job status:**
```bash
curl "https://api.cloudflare.com/client/v4/zones/${ZONE_ID}/logpush/jobs" \
  -H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN}"
```

**Verify Datadog API key:**
```bash
curl -X POST "https://http-intake.logs.datadoghq.com/api/v2/logs" \
  -H "DD-API-KEY: ${DATADOG_API_KEY}" \
  -H "Content-Type: application/json" \
  -d '[{"message":"test","service":"test"}]'
```

### Incomplete Log Fields

Ensure your `logpull_options` includes all required fields:
```json
"logpull_options": "fields=ClientIP,ClientRequestHost,ClientRequestMethod,ClientRequestURI,EdgeStartTimestamp,EdgeResponseStatus,RayID,WAFAction,WAFRuleID,WAFRuleMessage"
```

### High Costs

Reduce log volume:
1. Enable sampling
2. Filter out non-security events
3. Reduce field selection
4. Use exclusion filters in Datadog

### Missing Tags

Tags must be added to the intake URL:
```
?ddtags=env:production,team:security
```

Or use Datadog pipelines to add tags post-ingestion.

## Advanced Configuration

### Multi-Zone Setup

For multiple zones, create separate logpush jobs with zone-specific tags:

```bash
for zone in zone1.com zone2.com zone3.com; do
  # Create logpush job with zone tag
  curl -X POST "https://api.cloudflare.com/client/v4/zones/${zone_id}/logpush/jobs" \
    -H "Authorization: Bearer ${token}" \
    -d '{
      "destination_conf": "https://...&ddtags=zone:'"${zone}"'",
      ...
    }'
done
```

### Custom Processors

Create Datadog processors to enrich logs:

1. Go to **Logs** → **Pipelines**
2. Create pipeline for `source:cloudflare`
3. Add processors:
   - Grok parser for custom fields
   - Category processor for threat classification
   - Geo IP parser for location data

### Integration with SIEM

Forward critical events to SIEM:

1. Create Datadog webhook to SIEM
2. Set up log forwarding rule
3. Configure for high-severity events only

## Support and Resources

- [Cloudflare Logpush Documentation](https://developers.cloudflare.com/logs/get-started/)
- [Datadog Logs Documentation](https://docs.datadoghq.com/logs/)
- [Cloudflare API Reference](https://developers.cloudflare.com/api/)
- [Datadog API Reference](https://docs.datadoghq.com/api/)

## Appendix: Complete Field List

```
ClientIP
ClientRequestHost
ClientRequestMethod
ClientRequestURI
ClientRequestPath
ClientRequestQuery
ClientRequestUserAgent
ClientCountry
ClientDeviceType
ClientASN
EdgeStartTimestamp
EdgeEndTimestamp
EdgeResponseStatus
EdgeResponseBytes
OriginResponseStatus
RayID
WAFAction
WAFFlags
WAFMatchedVar
WAFProfile
WAFRuleID
WAFRuleMessage
SecurityLevel
ZoneName
ZoneID
```
