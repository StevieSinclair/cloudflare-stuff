# Cloudflare Rate Limiting Guide

Comprehensive guide to implementing and managing rate limiting rules in Cloudflare to protect your applications from abuse, DDoS attacks, and excessive API usage.

## Table of Contents

- [Overview](#overview)
- [Rate Limiting Types](#rate-limiting-types)
- [When to Use Rate Limiting](#when-to-use-rate-limiting)
- [Rate Limiting Strategies](#rate-limiting-strategies)
- [Best Practices](#best-practices)
- [Implementation Guide](#implementation-guide)
- [Common Use Cases](#common-use-cases)
- [Monitoring and Tuning](#monitoring-and-tuning)
- [Troubleshooting](#troubleshooting)

## Overview

Rate limiting is a critical security control that restricts the number of requests a client can make to your application within a specified time window. Cloudflare offers two rate limiting solutions:

### Legacy Rate Limiting (Older API)
- Available on Pro, Business, and Enterprise plans
- Simpler configuration
- Per-zone pricing
- Limited to basic request counting

### Advanced Rate Limiting (Newer API)
- Part of Cloudflare WAF
- More flexible matching criteria
- Complex expressions using Cloudflare's Rules Language
- Better performance and scalability
- Counting by various dimensions (IP, header, cookie, etc.)

## Rate Limiting Types

### 1. Request-Based Rate Limiting
Limits the number of requests from a single source (IP, user, session) within a time window.

**Use cases:**
- Brute force attack prevention
- API quota enforcement
- General DDoS mitigation

**Example:** Maximum 100 requests per minute from a single IP address

### 2. Bandwidth-Based Rate Limiting
Limits the amount of data transferred rather than request count.

**Use cases:**
- Download throttling
- Large file transfer control
- Cost management for bandwidth-heavy endpoints

**Example:** Maximum 100MB per hour per IP for download endpoints

### 3. Concurrent Request Limiting
Limits simultaneous connections from a single source.

**Use cases:**
- Preventing connection exhaustion
- Protecting against slowloris attacks
- Resource management

**Example:** Maximum 10 concurrent connections per IP

### 4. Complexity-Based Rate Limiting
Uses weighted scoring based on request characteristics.

**Use cases:**
- GraphQL query complexity limiting
- Database-intensive operation throttling
- Adaptive rate limiting based on load

**Example:** Complex GraphQL queries count as 5 points, simple ones as 1 point

## When to Use Rate Limiting

### Critical Endpoints to Protect

#### Authentication & Authorization
- Login pages (`/login`, `/api/auth`)
- Password reset endpoints
- Token generation endpoints
- OAuth callback URLs

**Recommended limits:**
- 5-10 login attempts per minute per IP
- 3-5 password reset requests per hour per email
- Stricter limits during off-hours

#### API Endpoints
- Public APIs
- Internal APIs exposed to partners
- GraphQL endpoints
- WebSocket connections

**Recommended limits:**
- Public APIs: 100-1000 requests per hour per API key
- GraphQL: Query complexity scoring
- WebSocket: 5-10 connections per IP

#### Content Forms
- Comment submission
- Contact forms
- Search functionality
- File uploads

**Recommended limits:**
- 5-20 form submissions per minute per IP
- 30-100 search queries per minute per IP
- 5-10 file uploads per hour per IP

#### E-commerce Operations
- Add to cart actions
- Checkout process
- Price checking
- Inventory queries

**Recommended limits:**
- 30-60 cart operations per minute per session
- Stricter limits on price-checking to prevent scraping
- 5-10 checkout attempts per hour per IP

#### Administrative Areas
- Admin login
- Configuration changes
- Bulk operations
- Export functionality

**Recommended limits:**
- 3-5 admin login attempts per 5 minutes
- 10-20 admin operations per minute
- Strict monitoring and alerting

## Rate Limiting Strategies

### 1. Tiered Rate Limiting
Implement different limits based on user tier or trust level.

```
Free tier:     100 requests/hour
Basic tier:    1,000 requests/hour
Premium tier:  10,000 requests/hour
Enterprise:    Custom limits
```

### 2. Adaptive Rate Limiting
Adjust limits dynamically based on:
- Time of day (stricter during off-hours)
- Traffic patterns (tighter during attacks)
- User behavior (relax for authenticated users)
- Server load (reduce limits when capacity is limited)

### 3. Geographical Rate Limiting
Apply different limits based on:
- Known attack source countries
- Expected user geography
- Compliance requirements
- Business operations regions

### 4. Endpoint-Specific Limits
Customize limits per endpoint based on:
- Computational cost
- Database load
- Business criticality
- Expected usage patterns

### 5. Progressive Response
Escalate responses based on violation severity:

```
Threshold 1 (80%):  Log only
Threshold 2 (100%): Challenge (CAPTCHA)
Threshold 3 (120%): Block temporarily (5-15 minutes)
Threshold 4 (150%): Block extended (1-24 hours)
Threshold 5 (200%): Permanent block + alert
```

## Best Practices

### Configuration Best Practices

#### 1. Start Conservative, Then Optimize
```
Initial:  Be permissive to avoid false positives
Week 1-2: Monitor actual usage patterns
Week 3-4: Tune limits based on data
Ongoing:  Continuously adjust based on metrics
```

#### 2. Use Multiple Time Windows
Implement both short and long time windows:
- **Short windows** (1-5 minutes): Detect rapid attacks
- **Medium windows** (10-60 minutes): Catch sustained abuse
- **Long windows** (1-24 hours): Enforce daily quotas

#### 3. Combine Rate Limiting with Other Security
- Use with WAF rules for comprehensive protection
- Combine with IP reputation services
- Integrate with bot management
- Layer with authentication controls

#### 4. Whitelist Legitimate Traffic
Exempt from rate limiting:
- Known good IPs (office, partners, monitoring services)
- Authenticated and verified users
- Paid API customers with SLAs
- Internal applications

#### 5. Implement Graceful Degradation
When limits are hit:
- Return clear HTTP 429 (Too Many Requests) responses
- Include `Retry-After` header
- Provide helpful error messages
- Log for analysis

### Response Configuration

#### HTTP 429 Response Headers
```
HTTP/1.1 429 Too Many Requests
Retry-After: 60
X-RateLimit-Limit: 100
X-RateLimit-Remaining: 0
X-RateLimit-Reset: 1640000000
Content-Type: application/json

{
  "error": "Rate limit exceeded",
  "message": "Maximum 100 requests per minute allowed",
  "retry_after_seconds": 60
}
```

#### Challenge vs Block Decision Matrix
| Scenario | Recommended Action | Reasoning |
|----------|-------------------|-----------|
| First-time violator | Challenge (CAPTCHA) | May be legitimate user |
| Repeated violations | Block temporarily | Likely malicious |
| Extreme violations | Block extended | Definite attack |
| Known bad IPs | Block immediately | Reputation-based |
| Login endpoints | Challenge | Preserve user experience |
| API endpoints | Block | Clear contract violation |

### Monitoring Best Practices

#### Key Metrics to Track
1. **Rate limit triggers per hour**
2. **Top IPs hitting limits**
3. **Endpoints most frequently limited**
4. **False positive rate** (legitimate users blocked)
5. **Attack traffic blocked percentage**
6. **Average requests per IP/user**

#### Alerting Thresholds
```
Warning:  >100 rate limit triggers per hour (unusual activity)
Critical: >1000 rate limit triggers per hour (potential attack)
Info:     Known good IPs hitting limits (configuration issue)
```

## Implementation Guide

### Using the Rate Limiting Manager

#### 1. List Existing Rate Limiting Rules
```bash
python3 manage_rate_limiting.py --domain example.com --list
```

#### 2. Apply Recommended Profile
```bash
# Apply API protection profile
python3 manage_rate_limiting.py --domain api.example.com --profile rate-limit-profiles/api-protection.json

# Apply e-commerce protection
python3 manage_rate_limiting.py --domain shop.example.com --profile rate-limit-profiles/ecommerce.json

# Apply authentication protection
python3 manage_rate_limiting.py --domain example.com --profile rate-limit-profiles/auth-protection.json
```

#### 3. Create Custom Rate Limit Rule
```bash
# Create simple rate limit
python3 manage_rate_limiting.py \
  --domain example.com \
  --create \
  --path "/api/*" \
  --threshold 100 \
  --period 60 \
  --action challenge

# Create advanced rate limit with custom matching
python3 manage_rate_limiting.py \
  --domain example.com \
  --create \
  --expression '(http.request.uri.path matches "/login" and http.request.method eq "POST")' \
  --threshold 5 \
  --period 300 \
  --action block \
  --description "Login brute force protection"
```

#### 4. Update Existing Rule
```bash
python3 manage_rate_limiting.py \
  --domain example.com \
  --update RULE_ID \
  --threshold 200 \
  --action simulate
```

#### 5. Delete Rate Limit Rule
```bash
python3 manage_rate_limiting.py --domain example.com --delete RULE_ID
```

#### 6. Test Configuration (Dry Run)
```bash
python3 manage_rate_limiting.py \
  --domain example.com \
  --profile rate-limit-profiles/production.json \
  --dry-run
```

### Using Cloudflare Dashboard

1. Navigate to **Security** → **WAF** → **Rate limiting rules**
2. Click **Create rate limiting rule**
3. Configure:
   - **Rule name**: Descriptive name
   - **When incoming requests match**: Define matching criteria
   - **With the same**: Choose counting characteristic (IP, header, etc.)
   - **Requests exceed**: Set threshold and time period
   - **Then take action**: Select action (Block, Challenge, JS Challenge, etc.)
4. Test with **Simulate** action first
5. Monitor and adjust

## Common Use Cases

### 1. API Rate Limiting
```json
{
  "description": "API rate limiting - 1000 requests per hour",
  "expression": "(http.request.uri.path matches \"^/api/\")",
  "characteristics": ["ip.src"],
  "period": 3600,
  "requests_per_period": 1000,
  "action": "block",
  "mitigation_timeout": 3600
}
```

### 2. Login Protection
```json
{
  "description": "Login brute force protection - 5 attempts per 5 minutes",
  "expression": "(http.request.uri.path eq \"/login\" and http.request.method eq \"POST\")",
  "characteristics": ["ip.src"],
  "period": 300,
  "requests_per_period": 5,
  "action": "challenge",
  "mitigation_timeout": 600
}
```

### 3. GraphQL Query Complexity
```json
{
  "description": "GraphQL complexity limiting",
  "expression": "(http.request.uri.path eq \"/graphql\")",
  "characteristics": ["ip.src", "http.request.headers[\"authorization\"]"],
  "period": 60,
  "requests_per_period": 100,
  "action": "challenge",
  "mitigation_timeout": 300,
  "counting_expression": "http.request.body.length"
}
```

### 4. Comment/Form Submission
```json
{
  "description": "Comment submission rate limit - 10 per minute",
  "expression": "(http.request.uri.path matches \"^/api/comments\" and http.request.method eq \"POST\")",
  "characteristics": ["ip.src"],
  "period": 60,
  "requests_per_period": 10,
  "action": "challenge",
  "mitigation_timeout": 120
}
```

### 5. File Upload Limiting
```json
{
  "description": "File upload limit - 10 uploads per hour",
  "expression": "(http.request.uri.path matches \"/upload\" and http.request.method eq \"POST\")",
  "characteristics": ["ip.src"],
  "period": 3600,
  "requests_per_period": 10,
  "action": "block",
  "mitigation_timeout": 1800
}
```

### 6. Search Functionality
```json
{
  "description": "Search rate limiting - 60 searches per minute",
  "expression": "(http.request.uri.path contains \"/search\")",
  "characteristics": ["ip.src"],
  "period": 60,
  "requests_per_period": 60,
  "action": "challenge",
  "mitigation_timeout": 300
}
```

### 7. Admin Area Protection
```json
{
  "description": "Admin area strict rate limiting",
  "expression": "(http.request.uri.path matches \"^/admin/\")",
  "characteristics": ["ip.src"],
  "period": 60,
  "requests_per_period": 30,
  "action": "challenge",
  "mitigation_timeout": 600
}
```

### 8. Password Reset Protection
```json
{
  "description": "Password reset - 3 attempts per hour per email",
  "expression": "(http.request.uri.path eq \"/api/password-reset\" and http.request.method eq \"POST\")",
  "characteristics": ["http.request.body.form[\"email\"]"],
  "period": 3600,
  "requests_per_period": 3,
  "action": "block",
  "mitigation_timeout": 3600
}
```

## Monitoring and Tuning

### Analytics and Reporting

#### View Rate Limiting Events
1. Cloudflare Dashboard → **Security** → **Events**
2. Filter by:
   - Action: Rate limit
   - Time range
   - Specific rules
   - IP addresses

#### Export Rate Limiting Logs
Use Logpush to export rate limiting events to your SIEM:
```bash
# Configure Logpush for firewall events
curl -X POST "https://api.cloudflare.com/client/v4/zones/{zone_id}/logpush/jobs" \
  -H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "destination_conf": "s3://bucket/path?region=us-east-1",
    "dataset": "firewall_events",
    "logpull_options": "fields=RayID,ClientIP,Action,RuleID,Datetime&timestamps=rfc3339",
    "enabled": true
  }'
```

### Performance Metrics

#### Key Performance Indicators
1. **Effectiveness Metrics**
   - Attack requests blocked
   - Reduction in malicious traffic
   - False positive rate
   - True positive rate

2. **Operational Metrics**
   - Average response time
   - Impact on legitimate users
   - Support tickets related to blocks
   - Override/whitelist requests

3. **Business Metrics**
   - Infrastructure cost savings
   - Uptime improvements
   - Reduced abuse-related costs
   - Customer satisfaction scores

### Tuning Guidelines

#### Weekly Review Process
1. **Review top triggered rules**
   - Are limits too strict?
   - Are they catching actual threats?

2. **Analyze false positives**
   - Legitimate users being blocked
   - API clients hitting unexpected limits
   - Monitoring systems triggering limits

3. **Check coverage gaps**
   - New endpoints without protection
   - Emerging attack patterns
   - Seasonal traffic changes

4. **Adjust thresholds**
   - Increase limits if too many false positives
   - Decrease limits if abuse continues
   - Add exemptions for known good actors

#### Seasonal Adjustments
```
Holiday Shopping Season:
  - Increase cart operation limits
  - Relax search rate limits
  - Maintain strict checkout protection

Tax Season (for financial services):
  - Increase form submission limits
  - Relax document upload limits
  - Maintain authentication protection

Low Traffic Periods:
  - Tighten all rate limits
  - Increase monitoring sensitivity
  - More aggressive challenge actions
```

## Troubleshooting

### Common Issues

#### Issue 1: Legitimate Users Being Blocked

**Symptoms:**
- Support tickets about access issues
- High false positive rate
- User complaints about CAPTCHAs

**Solutions:**
1. Review rate limit thresholds - may be too strict
2. Check if corporate networks/VPNs are being affected
3. Implement authenticated user exemptions
4. Use challenge instead of block for first violations
5. Add known good IPs to whitelist

**Prevention:**
```python
# Example: Exempt authenticated users
expression = '(http.request.uri.path matches "^/api/") and not cf.threat_score < 10'
```

#### Issue 2: Rate Limits Not Triggering

**Symptoms:**
- Rules configured but no events
- Continued abuse despite rate limits
- Logs show no rate limit actions

**Solutions:**
1. Verify rule expression syntax
2. Check if rule is enabled
3. Confirm matching criteria are correct
4. Test with simulate action first
5. Verify plan supports feature

**Debugging:**
```bash
# Test rule matching
python3 manage_rate_limiting.py --domain example.com --test-rule RULE_ID --debug
```

#### Issue 3: Uneven Rate Limiting Across CDN

**Symptoms:**
- Rate limits work in some regions, not others
- Inconsistent enforcement
- Users report different experiences

**Solutions:**
1. Cloudflare rate limiting is eventually consistent
2. Allow 60-120 seconds for propagation
3. Check if using legacy vs advanced rate limiting
4. Verify enterprise features if using geo-specific rules

#### Issue 4: API Clients Breaking

**Symptoms:**
- Automated tools failing
- Mobile apps experiencing errors
- Integration partners reporting issues

**Solutions:**
1. Implement exponential backoff in clients
2. Honor Retry-After headers
3. Provide API documentation with rate limits
4. Create higher-tier limits for authenticated APIs
5. Add specific exemptions for known clients

**API Client Best Practice:**
```python
# Example retry logic with exponential backoff
import time
import requests

def api_call_with_retry(url, max_retries=3):
    for attempt in range(max_retries):
        response = requests.get(url)

        if response.status_code == 429:
            retry_after = int(response.headers.get('Retry-After', 60))
            time.sleep(retry_after * (2 ** attempt))
            continue

        return response

    raise Exception("Max retries exceeded")
```

#### Issue 5: High Memory/CPU from Complex Rules

**Symptoms:**
- Slow rule evaluation
- Performance degradation
- Timeouts

**Solutions:**
1. Simplify matching expressions
2. Use IP-based counting when possible
3. Avoid complex body parsing
4. Split complex rules into multiple simpler rules
5. Contact Cloudflare support for optimization

### Testing Rate Limits

#### Manual Testing
```bash
# Test with curl
for i in {1..10}; do
  curl -I https://example.com/api/endpoint
  echo "Request $i"
done

# Test with timing
for i in {1..100}; do
  curl -s -o /dev/null -w "Request $i: %{http_code}\n" https://example.com/api/endpoint
  sleep 0.5
done
```

#### Automated Testing
```python
#!/usr/bin/env python3
import requests
import time

def test_rate_limit(url, num_requests=100, delay=0.1):
    """Test rate limiting on an endpoint"""
    results = {'success': 0, 'blocked': 0, 'challenged': 0}

    for i in range(num_requests):
        try:
            response = requests.get(url, timeout=5)

            if response.status_code == 200:
                results['success'] += 1
            elif response.status_code == 429:
                results['blocked'] += 1
            elif response.status_code in [403, 503]:
                results['challenged'] += 1

            print(f"Request {i+1}: {response.status_code}")
            time.sleep(delay)

        except requests.exceptions.RequestException as e:
            print(f"Request {i+1} failed: {e}")

    return results

# Usage
results = test_rate_limit('https://example.com/api/test')
print(f"\nResults: {results}")
```

## Advanced Topics

### Rate Limiting by Custom Headers

Useful for API key-based limiting:
```json
{
  "description": "API key-based rate limiting",
  "expression": "(http.request.uri.path matches \"^/api/\")",
  "characteristics": ["http.request.headers[\"x-api-key\"]"],
  "period": 3600,
  "requests_per_period": 1000,
  "action": "block"
}
```

### Rate Limiting by Cookie

Useful for session-based limiting:
```json
{
  "description": "Session-based rate limiting",
  "expression": "(http.request.uri.path matches \"^/cart/\")",
  "characteristics": ["http.request.cookies[\"session_id\"]"],
  "period": 60,
  "requests_per_period": 30,
  "action": "challenge"
}
```

### Rate Limiting by JA3 Fingerprint

Useful for bot detection:
```json
{
  "description": "JA3 fingerprint-based limiting",
  "expression": "true",
  "characteristics": ["cf.bot_management.ja3_hash"],
  "period": 300,
  "requests_per_period": 100,
  "action": "challenge"
}
```

### Integration with Bot Management

Combine with bot score for adaptive limiting:
```json
{
  "description": "Strict limits for likely bots",
  "expression": "(cf.bot_management.score lt 30)",
  "characteristics": ["ip.src"],
  "period": 60,
  "requests_per_period": 10,
  "action": "challenge"
}
```

## Plan-Specific Features

### Free Plan
- No built-in rate limiting
- Can use WAF rules to implement basic protection
- Consider upgrading for DDoS protection

### Pro Plan
- Legacy rate limiting: 10 rules
- Basic request counting
- IP-based limiting

### Business Plan
- Legacy rate limiting: 15 rules
- Advanced matching criteria
- Multiple counting characteristics

### Enterprise Plan
- Advanced rate limiting (unlimited rules)
- Custom solutions
- Dedicated support
- Custom cache key rate limiting
- Advanced bot management integration

## Resources

### Cloudflare Documentation
- [Rate Limiting Rules](https://developers.cloudflare.com/waf/rate-limiting-rules/)
- [Rules Language](https://developers.cloudflare.com/ruleset-engine/rules-language/)
- [Best Practices](https://developers.cloudflare.com/fundamentals/reference/policies-compliances/best-practices/)

### Related Security Controls
- [WAF Best Practices](WAF_BEST_PRACTICES.md)
- [Datadog Integration](DATADOG_INTEGRATION.md)
- [Sentinel Integration](SENTINEL_INTEGRATION.md)

### Tools
- `manage_rate_limiting.py` - Comprehensive rate limiting management
- `useful-scripts/rate_limit_rules.py` - Legacy rate limit utility
- `check_security_config.py` - Audit current rate limiting configuration

## Conclusion

Effective rate limiting is essential for protecting your applications from abuse while maintaining a good user experience. Start with conservative limits, monitor closely, and tune based on real-world data. Combine rate limiting with other security controls like WAF, bot management, and IP reputation for comprehensive protection.

Remember:
- Start permissive, tune based on data
- Use multiple time windows
- Monitor and alert on anomalies
- Regularly review and adjust
- Document your configuration and rationale
- Test before deploying to production
