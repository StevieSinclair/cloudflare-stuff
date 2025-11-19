# Cloudflare Bot Management Best Practices

Comprehensive guide for implementing bot detection and management strategies using Cloudflare Bot Management and bot score features.

## Table of Contents

1. [Understanding Bot Scores](#understanding-bot-scores)
2. [Bot Score Ranges](#bot-score-ranges)
3. [Best Practices by Use Case](#best-practices-by-use-case)
4. [Implementation Strategies](#implementation-strategies)
5. [Verified Bots (Good Bots)](#verified-bots-good-bots)
6. [Bot Fight Mode vs Bot Management](#bot-fight-mode-vs-bot-management)
7. [Testing and Tuning](#testing-and-tuning)
8. [Common Patterns](#common-patterns)
9. [Monitoring and Analytics](#monitoring-and-analytics)

## Understanding Bot Scores

Cloudflare Bot Management assigns a score to every request indicating the likelihood that it's from a bot.

### Bot Score Field

The `cf.bot_management.score` field provides a score from **1 to 99**:

- **1**: Definitely a bot
- **99**: Definitely human
- **Values in between**: Varying degrees of certainty

### Key Fields Available

```
cf.bot_management.score           # Bot score (1-99)
cf.bot_management.verified_bot    # Is this a verified good bot? (true/false)
cf.bot_management.ja3_hash        # TLS fingerprint
cf.client.bot                     # Legacy field - verified bots only
cf.threat_score                   # Separate threat score (0-100)
```

## Bot Score Ranges

### Standard Score Interpretation

| Score Range | Interpretation | Recommended Action |
|-------------|----------------|-------------------|
| 1-9         | Definitely bot, high confidence | Block |
| 10-19       | Likely bot | Block or challenge |
| 20-29       | Probably bot | Challenge |
| 30-49       | Suspicious | Challenge or monitor |
| 50-79       | Likely human | Allow (with monitoring) |
| 80-99       | Definitely human | Allow |

### Conservative Approach (Low False Positives)

Recommended for general websites and e-commerce:

```
cf.bot_management.score < 10      # Block
cf.bot_management.score < 30      # Challenge
cf.bot_management.score >= 30     # Allow
```

### Aggressive Approach (Maximum Protection)

Recommended for API endpoints under attack:

```
cf.bot_management.score < 30      # Block
cf.bot_management.score < 50      # Challenge
cf.bot_management.score >= 50     # Allow
```

### Balanced Approach (Recommended)

Good starting point for most applications:

```
cf.bot_management.score < 20      # Block
cf.bot_management.score < 40      # Challenge
cf.bot_management.score >= 40     # Allow
```

## Best Practices by Use Case

### 1. Public Website / Blog

**Goal**: Block malicious bots while allowing search engines and legitimate users

```
# Rule 1: Allow verified good bots (MUST BE FIRST)
(cf.bot_management.verified_bot)
Action: Allow

# Rule 2: Block definite bots
(cf.bot_management.score < 10)
Action: Block

# Rule 3: Challenge suspicious traffic
(cf.bot_management.score >= 10 and cf.bot_management.score < 30)
Action: Managed Challenge

# Rule 4: Allow likely humans
(cf.bot_management.score >= 30)
Action: Allow (implicit)
```

### 2. E-commerce / Checkout Pages

**Goal**: Protect inventory and prevent scalping while not blocking legitimate customers

```
# Rule 1: Allow verified bots
(cf.bot_management.verified_bot)
Action: Allow

# Rule 2: Strict protection for checkout
(http.request.uri.path contains "/checkout" and cf.bot_management.score < 30)
Action: Block

# Rule 3: Protect cart operations
(http.request.uri.path contains "/cart" and cf.bot_management.score < 20)
Action: Managed Challenge

# Rule 4: Challenge suspicious product page views
(http.request.uri.path contains "/product" and cf.bot_management.score < 15)
Action: Challenge
```

### 3. API Endpoints

**Goal**: Allow legitimate API clients while blocking automated abuse

```
# Rule 1: Allow verified bots (if needed)
(cf.bot_management.verified_bot and http.request.uri.path contains "/api/")
Action: Allow

# Rule 2: Block low-score bots on API
(http.request.uri.path contains "/api/" and cf.bot_management.score < 30)
Action: Block

# Rule 3: Challenge medium-risk API requests
(http.request.uri.path contains "/api/" and cf.bot_management.score >= 30 and cf.bot_management.score < 50)
Action: JS Challenge

# Combine with rate limiting for comprehensive protection
```

### 4. Login / Authentication Pages

**Goal**: Prevent credential stuffing and brute force attacks

```
# Rule 1: Block bots on login page
(http.request.uri.path eq "/login" and cf.bot_management.score < 20)
Action: Block

# Rule 2: Challenge suspicious login attempts
(http.request.uri.path eq "/login" and cf.bot_management.score >= 20 and cf.bot_management.score < 40)
Action: Managed Challenge

# Combine with rate limiting:
# 5 attempts per 5 minutes per IP
```

### 5. Form Submissions

**Goal**: Block spam while allowing legitimate submissions

```
# Rule 1: Block bots on form POST
(http.request.method eq "POST" and http.request.uri.path contains "/form" and cf.bot_management.score < 15)
Action: Block

# Rule 2: Challenge suspicious form submissions
(http.request.method eq "POST" and http.request.uri.path contains "/form" and cf.bot_management.score >= 15 and cf.bot_management.score < 35)
Action: Managed Challenge
```

### 6. Content APIs / RSS Feeds

**Goal**: Allow good bots and aggregators while blocking scrapers

```
# Rule 1: Allow verified bots
(cf.bot_management.verified_bot and http.request.uri.path contains "/feed")
Action: Allow

# Rule 2: Rate limit unknown bots
(http.request.uri.path contains "/feed" and cf.bot_management.score < 40)
Action: Challenge + Rate Limit (100 req/hour)
```

### 7. Search Functionality

**Goal**: Prevent search abuse and inventory scanning

```
# Rule 1: Block automated search
(http.request.uri.path contains "/search" and cf.bot_management.score < 15)
Action: Block

# Rule 2: Challenge suspicious search
(http.request.uri.path contains "/search" and cf.bot_management.score >= 15 and cf.bot_management.score < 30)
Action: Managed Challenge

# Combine with rate limiting:
# 20 searches per 10 seconds
```

## Implementation Strategies

### Progressive Implementation

**Phase 1: Monitoring (Week 1-2)**
```
# Log only - gather data
(cf.bot_management.score < 30)
Action: Log
```

Review logs to understand:
- Bot score distribution of your traffic
- Identify false positives
- Determine optimal thresholds

**Phase 2: Challenge (Week 3-4)**
```
# Start with challenges
(cf.bot_management.score < 20)
Action: Managed Challenge
```

Monitor:
- Challenge solve rates
- User complaints
- False positive rate

**Phase 3: Block (Week 5+)**
```
# Block definite bots only
(cf.bot_management.score < 10)
Action: Block

# Challenge suspicious
(cf.bot_management.score >= 10 and cf.bot_management.score < 30)
Action: Managed Challenge
```

### Layered Protection

Combine bot scores with other signals:

```
# Layer 1: Known bad actors
(cf.threat_score > 10 and cf.bot_management.score < 20)
Action: Block

# Layer 2: Suspicious patterns
(cf.bot_management.score < 30 and not cf.bot_management.verified_bot)
Action: Challenge

# Layer 3: Geographic + bot score
(ip.geoip.country in {"CN" "RU"} and cf.bot_management.score < 40)
Action: Challenge
```

## Verified Bots (Good Bots)

### Critical: Allow Verified Bots First

**ALWAYS** create an allow rule for verified bots as your **first rule**:

```
# RULE 1 - MUST BE FIRST
(cf.bot_management.verified_bot)
Action: Allow
```

### Why This Matters

Verified bots include:
- **Search Engines**: Google, Bing, Yandex, Baidu
- **Social Media**: Facebook, Twitter, LinkedIn crawlers
- **Monitoring**: Pingdom, Uptime Robot, StatusCake
- **SEO Tools**: Ahrefs, SEMrush, Moz

Blocking these can:
- Harm SEO rankings
- Break social media previews
- Disable monitoring alerts
- Impact business intelligence tools

### Selective Verified Bot Allowing

If you want to allow only specific verified bots:

```
# Allow only search engines
(cf.bot_management.verified_bot and cf.bot_management.ja3_hash in {googlebot bingbot})
Action: Allow

# Block other verified bots and apply bot score rules
(not cf.bot_management.verified_bot and cf.bot_management.score < 30)
Action: Block
```

## Bot Fight Mode vs Bot Management

### Bot Fight Mode (Free/Pro Plans)

**Features**:
- Automatic bot protection
- No configuration required
- Limited customization
- Cannot allow specific bots

**Recommended for**:
- Small websites
- Blogs
- Simple use cases

**Limitations**:
- May block legitimate bots
- No granular control
- No bot score access

### Bot Management (Business/Enterprise Plans)

**Features**:
- Full bot score access
- Granular rule creation
- Verified bot detection
- JA3 fingerprinting
- Behavioral analysis

**Recommended for**:
- E-commerce sites
- APIs
- High-value targets
- Complex requirements

**Cost**: Additional subscription required

## Testing and Tuning

### Test Your Bot Rules

1. **Use Log Action First**
   ```
   (cf.bot_management.score < 30)
   Action: Log
   ```

2. **Monitor for 1-2 Weeks**
   - Check false positive rate
   - Review blocked legitimate traffic
   - Analyze bot score distribution

3. **Adjust Thresholds**
   - Start with higher thresholds (less aggressive)
   - Lower gradually based on data
   - Monitor impact on legitimate users

### A/B Testing Approach

```
# Test Group A (10% of traffic): Aggressive
(cf.bot_management.score < 30 and cf.client.accept_encoding contains "gzip" starts_with "a")
Action: Block

# Test Group B (10% of traffic): Conservative
(cf.bot_management.score < 10 and cf.client.accept_encoding contains "gzip" starts_with "b")
Action: Block

# Remaining traffic: Monitor
(cf.bot_management.score < 30)
Action: Log
```

### Testing Tools

**Legitimate Traffic Simulation**:
```bash
# Test with various user agents
curl -A "Mozilla/5.0..." https://yoursite.com
curl -A "Googlebot..." https://yoursite.com

# Test from different IPs
# Use VPN or proxy services

# Test with browser automation
# Use Selenium, Playwright, Puppeteer
```

## Common Patterns

### Pattern 1: Protect Without Blocking Verified Bots

```
# Rule 1: Allow verified bots (FIRST)
(cf.bot_management.verified_bot)
Action: Allow

# Rule 2: Block unverified bots
(not cf.bot_management.verified_bot and cf.bot_management.score < 30)
Action: Block
```

### Pattern 2: Geographic + Bot Score

```
# Strict rules for high-risk countries
(ip.geoip.country in {"CN" "RU" "KP"} and cf.bot_management.score < 50)
Action: Challenge
```

### Pattern 3: Time-Based Bot Protection

```
# More aggressive during off-hours (likely bots)
(cf.bot_management.score < 40 and http.request.timestamp.hour >= 2 and http.request.timestamp.hour <= 6)
Action: Challenge
```

### Pattern 4: Method + Score Combination

```
# Block bot POST/PUT/DELETE requests
(http.request.method in {"POST" "PUT" "DELETE"} and cf.bot_management.score < 25)
Action: Block
```

### Pattern 5: API Key + Bot Score

```
# Allow authenticated API requests even with low bot scores
(http.request.uri.path contains "/api/" and http.request.headers["x-api-key"][0] ne "")
Action: Allow

# Block unauthenticated bot API requests
(http.request.uri.path contains "/api/" and cf.bot_management.score < 30)
Action: Block
```

## Monitoring and Analytics

### Key Metrics to Track

1. **Bot Score Distribution**
   - What percentage of traffic falls in each score range?
   - Has distribution changed over time?

2. **Challenge Solve Rate**
   - What percentage of challenged requests solve successfully?
   - Low solve rate may indicate legitimate bot automation

3. **Blocked Request Patterns**
   - Which URLs are blocked most?
   - What user agents are blocked?
   - Geographic distribution of blocked traffic

4. **False Positive Rate**
   - Support tickets related to access issues
   - User complaints
   - Drop in legitimate traffic

### Dashboard Queries

For analytics in Cloudflare or SIEM:

```sql
-- Bot score distribution
SELECT
  FLOOR(BotScore / 10) * 10 as ScoreRange,
  COUNT(*) as Requests
FROM FirewallEvents
WHERE Action = 'log'
GROUP BY ScoreRange
ORDER BY ScoreRange

-- Top blocked IPs with bot scores
SELECT
  ClientIP,
  AVG(BotScore) as AvgScore,
  COUNT(*) as Requests
FROM FirewallEvents
WHERE Action = 'block'
GROUP BY ClientIP
ORDER BY Requests DESC
LIMIT 100

-- Verified bot traffic
SELECT
  UserAgent,
  COUNT(*) as Requests
FROM FirewallEvents
WHERE VerifiedBot = true
GROUP BY UserAgent
ORDER BY Requests DESC
```

### Alert Thresholds

Set up alerts for:

1. **Sudden Traffic Spike**
   - More than 2x normal traffic from low bot scores (<20)
   - Possible bot attack

2. **High Challenge Failure Rate**
   - More than 80% of challenges fail
   - Indicates bot traffic

3. **Verified Bot Blocks**
   - Any blocks of verified bots
   - Indicates misconfiguration

4. **Score Distribution Change**
   - Significant shift in score distribution
   - May indicate new bot patterns

## Advanced Strategies

### Machine Learning Score Adjustment

Cloudflare's bot scores are based on machine learning. Enhance with your own signals:

```
# Combine bot score with custom signals
(
  cf.bot_management.score < 40 and
  (
    http.request.headers["x-requested-with"][0] ne "XMLHttpRequest" or
    http.request.headers["referer"][0] eq "" or
    http.request.headers["accept-language"][0] eq ""
  )
)
Action: Challenge
```

### Session-Based Bot Detection

```
# Challenge bots without cookies
(cf.bot_management.score < 40 and not http.request.cookies contains "session")
Action: Managed Challenge

# More aggressive for cookieless + low score
(cf.bot_management.score < 20 and not http.request.cookies contains any)
Action: Block
```

### Behavioral Patterns

```
# Rapid succession requests (scraping pattern)
# Combine with rate limiting
(
  cf.bot_management.score < 50 and
  http.request.uri.path matches "^/product/[0-9]+"
)
Action: Challenge
Rate Limit: 30 requests per minute
```

## Implementation Checklist

### Initial Setup
- [ ] Enable Bot Management on your zone
- [ ] Create allow rule for verified bots (first rule!)
- [ ] Start with Log action to gather data
- [ ] Review bot score distribution for 1-2 weeks

### Testing Phase
- [ ] Implement challenge rules for low scores
- [ ] Monitor false positive rate
- [ ] Check user experience impact
- [ ] Test with various legitimate tools

### Production Phase
- [ ] Implement block rules for definite bots (score < 10-20)
- [ ] Implement challenge rules for suspicious traffic (score 20-40)
- [ ] Set up monitoring and alerts
- [ ] Document thresholds and rationale

### Ongoing Maintenance
- [ ] Weekly review of blocked traffic
- [ ] Monthly analysis of bot patterns
- [ ] Quarterly threshold adjustment
- [ ] Update rules based on new threats

## Troubleshooting

### Issue: Legitimate Users Being Blocked

**Solutions**:
1. Increase bot score threshold
2. Add IP allowlist for known good IPs
3. Use Managed Challenge instead of Block
4. Check for missing verified bot allowlist

### Issue: Bots Getting Through

**Solutions**:
1. Lower bot score threshold
2. Add rate limiting
3. Combine bot score with other signals
4. Enable additional WAF rules

### Issue: High Challenge Rate

**Solutions**:
1. Review bot score thresholds
2. Check for legitimate automated tools
3. Add exceptions for known automation
4. Use JS Challenge instead of Managed Challenge

## Resources

### Cloudflare Documentation
- [Bot Management](https://developers.cloudflare.com/bots/)
- [Bot Score Field Reference](https://developers.cloudflare.com/ruleset-engine/rules-language/fields/#dynamic-fields)
- [Verified Bots](https://developers.cloudflare.com/bots/concepts/verified-bots/)

### Related Tools in This Toolkit
- `manage_custom_rules.py` - Create bot score-based custom rules
- `check_security_config.py` - Review bot management status
- `list_waf_rules.py` - Inspect WAF rule configurations

### Community Resources
- [Cloudflare Community Forums](https://community.cloudflare.com/)
- [Bot Management Best Practices](https://blog.cloudflare.com/tag/bots/)

## Example Rule Configurations

See `profiles/` directory for complete examples:
- `production.json` - Production-ready bot rules
- `staging.json` - Testing environment rules
- `qa.json` - Development environment rules

---

**Last Updated**: 2025-01-19

For questions or improvements to this guide, please open an issue in the repository.
