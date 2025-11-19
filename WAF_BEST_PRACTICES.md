# Cloudflare WAF Best Practices and Recommended Rules

This document outlines security best practices for Cloudflare WAF configuration based on industry standards, OWASP guidelines, and community best practices.

## Sources

This guide is compiled from:
- [Cloudflare Official Documentation](https://developers.cloudflare.com/waf/)
- [OWASP Core Rule Set](https://owasp.org/www-project-modsecurity-core-rule-set/)
- [sefinek/Cloudflare-WAF-Expressions](https://github.com/sefinek/Cloudflare-WAF-Expressions) - Community WAF expressions
- [Cloudflare Blog - Security Best Practices](https://blog.cloudflare.com/)
- OWASP Top 10 Web Application Security Risks

## WAF Architecture Best Practices

### 1. Layered Security Approach

Deploy multiple security layers in the following order:

1. **Allow Known Good Bots First** (Critical: Must be first rule)
   - Whitelist verified bots (Google, Bing, etc.)
   - Prevents blocking legitimate crawlers

2. **Cloudflare Managed Ruleset** (Recommended)
   - Created and maintained by Cloudflare security team
   - Updated frequently for new vulnerabilities
   - Lower false positive rate than OWASP

3. **OWASP Core Ruleset** (Optional, Advanced)
   - More aggressive protection
   - Higher false positive rate
   - Deploy with caution and monitoring

4. **Custom Rules** (As needed)
   - Application-specific protections
   - Rate limiting
   - Geographic restrictions

### 2. Environment-Specific Configuration

#### Development/QA
- **Sensitivity**: Low
- **Action Mode**: Simulate (log only)
- **Purpose**: Prevent blocking development work
- **Monitoring**: Review logs to tune production rules

#### Staging
- **Sensitivity**: Medium
- **Action Mode**: Challenge
- **Purpose**: Test security measures with realistic traffic
- **Validation**: Verify no false positives before production

#### Production
- **Sensitivity**: High
- **Action Mode**: Block
- **Purpose**: Maximum protection
- **Monitoring**: Continuous monitoring for false positives

### 3. OWASP Core Ruleset Configuration

#### Paranoia Levels (PL)

**PL1 (Default - Recommended for most sites)**
- Balanced protection with minimal false positives
- Suitable for production environments
- Score threshold: Medium (40+)

**PL2 (Enhanced Protection)**
- Increased protection, some false positives
- Recommended for high-security requirements
- Consider using Challenge action instead of Block

**PL3 (High Protection)**
- Aggressive protection, more false positives
- Recommended action: Managed Challenge or Log
- Monitor before enabling Block action

**PL4 (Maximum Protection)**
- Very aggressive, high false positive rate
- Recommended action: Log only
- Use for monitoring and rule tuning

#### Multi-Configuration Strategy

Deploy OWASP ruleset multiple times with different settings:
```
1. PL1 with action: Block (baseline protection)
2. PL2 with action: Challenge (enhanced protection)
3. PL3 with action: Log (monitoring only)
```

This provides layered protection while minimizing false positives.

### 4. Technology-Specific Rules

Enable rules matching your technology stack:

#### WordPress Sites
- Enable rules tagged with: `wordpress`
- Focus on: Plugin vulnerabilities, XML-RPC attacks, wp-admin protection
- Additional: Limit wp-login.php access

#### Drupal Sites
- Enable rules tagged with: `drupal`
- Focus on: Core vulnerabilities, module exploits
- Additional: Protect admin paths

#### Joomla Sites
- Enable rules tagged with: `joomla`
- Focus on: Component vulnerabilities, admin panel protection

#### E-commerce (Magento, WooCommerce, Shopify)
- Enable rules tagged with platform
- Additional: Payment page protection, checkout security
- Rate limiting on search and cart operations

#### Custom Applications
- Enable: Generic web application rules
- Focus on: SQL injection, XSS, RCE, LFI/RFI
- Custom rules for API endpoints

## Threat Categories to Address

### 1. OWASP Top 10 (2021)

1. **A01:2021 – Broken Access Control**
   - Path traversal protection
   - Authentication bypass prevention
   - Forced browsing protection

2. **A02:2021 – Cryptographic Failures**
   - Enforce HTTPS (Always Use HTTPS: On)
   - SSL/TLS: Full (Strict) mode recommended
   - HSTS headers enabled

3. **A03:2021 – Injection**
   - SQL injection protection (High priority)
   - Command injection blocking
   - LDAP injection prevention
   - XML injection protection

4. **A04:2021 – Insecure Design**
   - Rate limiting rules
   - Business logic protection via custom rules

5. **A05:2021 – Security Misconfiguration**
   - Block access to configuration files (.env, .git, etc.)
   - Prevent directory listing
   - Block debug endpoints in production

6. **A06:2021 – Vulnerable and Outdated Components**
   - Enable technology-specific rules
   - Regular rule updates
   - Monitor security advisories

7. **A07:2021 – Identification and Authentication Failures**
   - Rate limit login endpoints
   - Bot Management for credential stuffing
   - Challenge suspicious authentication attempts

8. **A08:2021 – Software and Data Integrity Failures**
   - Content integrity via custom rules
   - Validate file uploads

9. **A09:2021 – Security Logging and Monitoring Failures**
   - Enable logging for all WAF rules
   - Regular log review
   - Alert on blocked requests

10. **A10:2021 – Server-Side Request Forgery (SSRF)**
    - Block internal IP ranges in URLs
    - Validate redirect parameters

### 2. Common Attack Vectors

#### SQL Injection
- **Priority**: Critical
- **Rules**: Enable all SQL injection rules
- **Action**: Block
- **Additional**: Log queries for analysis

#### Cross-Site Scripting (XSS)
- **Priority**: Critical
- **Rules**: Enable all XSS rules
- **Action**: Block
- **Additional**: Content Security Policy headers

#### Remote Code Execution (RCE)
- **Priority**: Critical
- **Rules**: Enable RCE prevention rules
- **Action**: Block
- **Additional**: Disable dangerous PHP functions

#### Path Traversal / Local File Inclusion (LFI)
- **Priority**: High
- **Rules**: Enable path traversal rules
- **Action**: Block
- **Additional**: Restrict file access patterns

#### Remote File Inclusion (RFI)
- **Priority**: High
- **Rules**: Enable RFI prevention
- **Action**: Block

#### XML External Entity (XXE)
- **Priority**: High (if using XML)
- **Rules**: Enable XXE protection
- **Action**: Block

#### Server-Side Template Injection (SSTI)
- **Priority**: High
- **Rules**: Enable template injection rules
- **Action**: Block

### 3. Malicious Traffic Patterns

#### Scanners and Reconnaissance
- **Detection**: Unusual URL patterns, scanner signatures
- **Action**: Block or Challenge
- **Rules**: Enable scanner detection rules

#### Bot Traffic
- **Good Bots**: Allow (Google, Bing, etc.) - FIRST RULE
- **Bad Bots**: Block malicious crawlers
- **Unknown Bots**: Challenge or use Bot Management

#### Suspicious Referrers
- **Block**: Known malicious sites, spam referrers
- **Monitor**: Unusual referrer patterns

#### Anomalous User-Agents
- **Block**: Empty User-Agents, CLI tools (curl, wget in production)
- **Challenge**: Outdated browsers (security risk)

#### Geographic Threats
- **Optional**: Block countries with no legitimate traffic
- **Caution**: Can cause false positives

### 4. Advanced Threats

#### Tor and Proxy Networks
- **Action**: Challenge or Block (depending on threat model)
- **Consideration**: May block legitimate privacy-conscious users

#### Known Malicious IPs
- **Action**: Block
- **Source**: Threat intelligence feeds
- **Maintenance**: Regular updates

#### DDoS Protection
- **Layer 7 DDoS**: Enable DDoS managed ruleset
- **Rate Limiting**: 200 requests per 10 seconds (recommended baseline)
- **Challenge**: During attack patterns

## Rate Limiting Recommendations

### General Web Applications
```
- Homepage: 100 requests per 10 seconds
- API endpoints: 60 requests per minute
- Search: 20 requests per 10 seconds
- Login page: 5 attempts per minute
```

### E-commerce
```
- Product pages: 100 requests per 10 seconds
- Cart operations: 30 requests per minute
- Checkout: 10 requests per minute
- Payment: 3 attempts per minute
```

### APIs
```
- Public APIs: 60-100 requests per minute
- Authenticated APIs: 1000 requests per minute
- Batch operations: 10 requests per minute
```

## Configuration File Locations

This toolkit includes pre-configured profiles:

- `profiles/production.json` - Production environment (high security)
- `profiles/staging.json` - Staging environment (medium security)
- `profiles/qa.json` - QA/development environment (low security)
- `recommended-rules/owasp-top10.json` - OWASP Top 10 protections
- `recommended-rules/cms-wordpress.json` - WordPress-specific rules
- `recommended-rules/cms-drupal.json` - Drupal-specific rules
- `recommended-rules/cms-joomla.json` - Joomla-specific rules
- `recommended-rules/api-security.json` - API protection rules
- `recommended-rules/ecommerce.json` - E-commerce security rules

## Implementation Checklist

### Initial Setup
- [ ] Enable Cloudflare Managed Ruleset
- [ ] Configure good bot allowlist (first rule)
- [ ] Set appropriate security level (High for production)
- [ ] Enable Always Use HTTPS
- [ ] Configure SSL/TLS to Full (Strict)

### WAF Configuration
- [ ] Choose appropriate sensitivity level for environment
- [ ] Enable technology-specific rule tags
- [ ] Configure action mode (simulate/challenge/block)
- [ ] Set up rate limiting rules
- [ ] Enable Bot Management (if available)

### OWASP Configuration (Optional)
- [ ] Start with PL1, score threshold Medium (40)
- [ ] Deploy in Log mode initially
- [ ] Monitor for false positives (1-2 weeks)
- [ ] Adjust to Challenge or Block based on findings
- [ ] Consider multi-PL deployment strategy

### Monitoring and Maintenance
- [ ] Set up security event logging
- [ ] Configure alerts for blocked requests
- [ ] Weekly review of WAF logs
- [ ] Monthly rule effectiveness review
- [ ] Quarterly security posture assessment
- [ ] Update rules after software/CMS updates

### Testing
- [ ] Test WAF in staging before production
- [ ] Verify legitimate traffic not blocked
- [ ] Test common attack vectors are blocked
- [ ] Load test with WAF enabled
- [ ] Document whitelist requirements

## Security Considerations

1. **Origin Server Protection**
   - Configure server to accept ONLY Cloudflare IPs
   - Direct access to origin should be impossible
   - Use Cloudflare Tunnel for additional security

2. **API Token Security**
   - Use tokens with minimal required permissions
   - Never commit tokens to repositories
   - Rotate tokens regularly (quarterly)
   - Use separate tokens per environment

3. **False Positive Management**
   - Always test in staging first
   - Start with Log action, not Block
   - Document legitimate patterns that trigger rules
   - Create specific bypass rules when needed

4. **Compliance Requirements**
   - PCI DSS: Requires WAF for payment systems
   - HIPAA: Enhanced protection for health data
   - GDPR: Consider data residency rules

## Continuous Improvement

1. **Regular Reviews**
   - Weekly: Review blocked requests
   - Monthly: Analyze attack patterns
   - Quarterly: Update rule configurations
   - Annually: Complete security audit

2. **Stay Updated**
   - Subscribe to Cloudflare security updates
   - Monitor OWASP advisories
   - Follow security blogs and communities
   - Track CVEs for your technology stack

3. **Incident Response**
   - Document security incidents
   - Update rules based on learnings
   - Share knowledge with team
   - Maintain runbook for common issues

## Additional Resources

- [Cloudflare WAF Documentation](https://developers.cloudflare.com/waf/)
- [OWASP Core Rule Set Project](https://owasp.org/www-project-modsecurity-core-rule-set/)
- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [Cloudflare Community](https://community.cloudflare.com/)
- [WAF Rule Expression Examples](https://github.com/sefinek/Cloudflare-WAF-Expressions)

## Support

For issues with these configurations:
1. Review logs for specific blocked requests
2. Test in lower environment first
3. Consult WAF_BEST_PRACTICES.md
4. Check Cloudflare community forums
5. Contact Cloudflare support for plan-specific features
