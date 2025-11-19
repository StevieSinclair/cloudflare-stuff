# Rate Limiting Configuration Profiles

Pre-configured rate limiting profiles for common use cases. These profiles can be applied directly to your domains or customized for your specific needs.

## Available Profiles

### API Protection (`api-protection.json`)
Comprehensive rate limiting for API endpoints with tiered protection.

**Included Rules:**
- General API rate limit: 1000 requests/hour per IP
- API authentication endpoints: 5 requests/5 minutes (strict)
- GraphQL endpoints: 100 requests/minute with complexity limiting
- POST/PUT/DELETE operations: 30 requests/minute

**Best for:**
- REST APIs
- GraphQL APIs
- Microservices backends
- SaaS platforms

**Usage:**
```bash
python3 manage_rate_limiting.py --domain api.example.com --profile rate-limit-profiles/api-protection.json
```

### Authentication Protection (`auth-protection.json`)
Comprehensive protection for authentication endpoints against brute force attacks.

**Included Rules:**
- Login brute force protection: 5 attempts/5 minutes
- Password reset: 3 attempts/hour
- Registration: 10 attempts/hour
- 2FA/MFA verification: 10 attempts/5 minutes
- OAuth callback protection: 20 requests/minute

**Best for:**
- Applications with user authentication
- Sites with sensitive login areas
- E-commerce platforms
- SaaS applications

**Usage:**
```bash
python3 manage_rate_limiting.py --domain example.com --profile rate-limit-profiles/auth-protection.json
```

### E-commerce Protection (`ecommerce.json`)
Rate limiting for e-commerce sites to prevent scraping, inventory hoarding, and checkout abuse.

**Included Rules:**
- Product page scraping prevention: 120 requests/minute
- Add to cart: 30 requests/minute
- Checkout process: 10 requests/hour
- Price checking API: 60 requests/minute
- Search functionality: 60 requests/minute
- Review submission: 5 requests/hour

**Best for:**
- Online stores
- Marketplace platforms
- Retail websites
- Inventory-based systems

**Usage:**
```bash
python3 manage_rate_limiting.py --domain shop.example.com --profile rate-limit-profiles/ecommerce.json
```

### Content Protection (`content-protection.json`)
Protection for content-heavy sites against form spam, comment abuse, and scraping.

**Included Rules:**
- Comment submission: 5 comments/minute
- Contact forms: 3 submissions/hour
- File uploads: 10 uploads/hour
- Newsletter subscription: 5 requests/hour
- Download limiting: 10 downloads/5 minutes
- Search protection: 30 searches/minute

**Best for:**
- Blogs and news sites
- Content management systems
- Forums and community sites
- Documentation sites

**Usage:**
```bash
python3 manage_rate_limiting.py --domain blog.example.com --profile rate-limit-profiles/content-protection.json
```

### Admin Area Protection (`admin-protection.json`)
Strict rate limiting for administrative areas and sensitive operations.

**Included Rules:**
- Admin login: 3 attempts/5 minutes (very strict)
- General admin access: 30 requests/minute
- Configuration changes: 10 requests/5 minutes
- Bulk operations/exports: 5 requests/hour
- User management: 15 operations/minute

**Best for:**
- WordPress sites
- CMS admin panels
- Application dashboards
- Administrative interfaces

**Usage:**
```bash
python3 manage_rate_limiting.py --domain example.com --profile rate-limit-profiles/admin-protection.json
```

## Customizing Profiles

All profiles are JSON files that can be easily customized. Here's the structure:

```json
{
  "name": "Profile Name",
  "description": "Profile description",
  "rules": [
    {
      "description": "Rule description",
      "expression": "(http.request.uri.path matches \"pattern\")",
      "action": "block|challenge|js_challenge",
      "action_parameters": {
        "response": {
          "status_code": 429,
          "content": "{\"error\": \"Rate limit exceeded\"}",
          "content_type": "application/json"
        },
        "ratelimit": {
          "characteristics": ["ip.src"],
          "period": 60,
          "requests_per_period": 100,
          "mitigation_timeout": 300
        }
      },
      "enabled": true
    }
  ]
}
```

### Key Parameters

#### Expression
Uses Cloudflare's Rules Language to match requests:
- `http.request.uri.path matches "pattern"` - URL path matching
- `http.request.method eq "POST"` - HTTP method
- `http.request.headers["name"]` - Header values
- Combine with `and`, `or`, `not`

#### Action
- `block` - Immediately block the request
- `challenge` - Show CAPTCHA challenge
- `js_challenge` - JavaScript challenge
- `managed_challenge` - Cloudflare managed challenge

#### Characteristics
What to count by:
- `ip.src` - Source IP address
- `http.request.headers["authorization"]` - API key/token
- `http.request.cookies["session_id"]` - Session cookie
- `cf.bot_management.ja3_hash` - TLS fingerprint

#### Timing
- `period` - Time window in seconds
- `requests_per_period` - Maximum requests allowed
- `mitigation_timeout` - How long to block after violation (seconds)

## Combining Profiles

You can apply multiple profiles to the same domain. For example:

```bash
# Apply both authentication and API protection
python3 manage_rate_limiting.py --domain app.example.com --profile rate-limit-profiles/auth-protection.json
python3 manage_rate_limiting.py --domain app.example.com --profile rate-limit-profiles/api-protection.json
```

## Testing Profiles

Always test with dry-run first:

```bash
python3 manage_rate_limiting.py \
  --domain example.com \
  --profile rate-limit-profiles/api-protection.json \
  --dry-run
```

This shows what rules would be created without actually creating them.

## Best Practices

1. **Start Conservative**: Begin with higher limits and tune down based on actual traffic
2. **Monitor Closely**: Watch for false positives after applying profiles
3. **Use Simulate First**: Test with `action: "simulate"` before blocking
4. **Layer Protection**: Combine multiple profiles for comprehensive coverage
5. **Document Changes**: Keep track of which profiles are applied to which domains
6. **Review Regularly**: Adjust limits based on traffic patterns and business needs

## Creating Custom Profiles

To create a custom profile:

1. Copy an existing profile as a template
2. Modify the rules for your specific needs
3. Test with dry-run mode
4. Apply to a test domain first
5. Monitor and adjust
6. Roll out to production

## Support

For more information:
- [Rate Limiting Guide](../RATE_LIMITING.md)
- [Cloudflare Rules Language](https://developers.cloudflare.com/ruleset-engine/rules-language/)
- [Rate Limiting Rules Documentation](https://developers.cloudflare.com/waf/rate-limiting-rules/)

## Legacy Rate Limiting

These profiles use Cloudflare's newer WAF-based rate limiting (available on all plans). If you need legacy rate limiting rules (for specific plan features), see the documentation in `RATE_LIMITING.md`.
