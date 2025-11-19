# Recommended WAF Rule Configurations

This directory contains curated WAF rule configurations based on security best practices from OWASP, Cloudflare, and the security community.

## Available Configurations

### General Security

#### `owasp-top10.json`
**OWASP Top 10 Protection**
- Comprehensive protection against OWASP Top 10 2021 vulnerabilities
- Critical protections: SQL injection, XSS, RCE, path traversal
- Scanner detection and protocol attack prevention
- **Recommended for**: All production environments
- **Source**: OWASP Top 10 2021 + Cloudflare Best Practices

### Content Management Systems

#### `cms-wordpress.json`
**WordPress Security**
- WordPress-specific vulnerability protection
- wp-login.php brute force prevention
- XML-RPC protection
- wp-admin area hardening
- Plugin vulnerability protection
- **Recommended for**: WordPress sites
- **Source**: Cloudflare WordPress Best Practices

#### `cms-drupal.json`
**Drupal Security**
- Drupal core and module protection
- Admin area hardening
- Configuration file protection
- Update/install script protection
- **Recommended for**: Drupal 8, 9, and 10 sites
- **Source**: Cloudflare Drupal Best Practices

#### `cms-joomla.json`
**Joomla Security**
- Joomla component and extension protection
- Administrator backend security
- Configuration file protection
- Installation directory blocking
- **Recommended for**: Joomla 3.x and 4.x sites
- **Source**: Cloudflare Joomla Best Practices

### Application Types

#### `api-security.json`
**API Security**
- REST, GraphQL, and WebSocket API protection
- OWASP API Security Top 10 coverage
- Rate limiting for different endpoint types
- Authentication endpoint protection
- Payload size limits
- **Recommended for**: API servers, microservices
- **Source**: OWASP API Security Top 10 + Cloudflare API Best Practices

#### `ecommerce.json`
**E-commerce Security**
- Payment and checkout protection
- PCI DSS compliance support
- Inventory scraping prevention
- Rate limiting for cart and checkout
- Account protection
- Coupon abuse prevention
- **Recommended for**: Online stores, e-commerce platforms
- **Source**: PCI DSS Requirements + E-commerce Security Best Practices

## How to Use

### 1. List Available Configurations

```bash
python3 apply_recommended_rules.py --list
```

### 2. View Configuration Details

```bash
python3 apply_recommended_rules.py --show owasp-top10
```

### 3. Apply Configuration (Dry Run First!)

```bash
# Test what would be applied
python3 apply_recommended_rules.py --domain example.com --config owasp-top10 --dry-run

# Apply the configuration
python3 apply_recommended_rules.py --domain example.com --config owasp-top10
```

### 4. Apply to Multiple Domains

```bash
python3 apply_recommended_rules.py --domain site1.com site2.com --config cms-wordpress
```

## Configuration Structure

Each configuration file contains:

```json
{
  "name": "Human-readable name",
  "description": "Detailed description",
  "source": "Where these recommendations come from",
  "technology_stack": "wordpress|drupal|api|etc",
  "waf_package": {
    "sensitivity": "low|medium|high",
    "action_mode": "simulate|challenge|block"
  },
  "waf_rules": [
    {
      "comment": "What this rule does",
      "pattern": "pattern to match",
      "mode": "block|challenge|simulate"
    }
  ],
  "custom_rules": [
    {
      "name": "Rule name",
      "description": "What it does",
      "expression": "Cloudflare rule expression",
      "action": "block|challenge|etc"
    }
  ],
  "notes": [
    "Important implementation notes"
  ]
}
```

## Important Notes

### Custom Rules
Most configurations include **custom rules** that cannot be automatically applied. These must be created manually via:
1. Cloudflare Dashboard → Security → WAF → Custom Rules
2. Cloudflare API (see Cloudflare docs)

### Testing Recommendations
1. **Always test in staging first**
2. **Use dry-run mode** to see what will change
3. **Monitor logs** after applying for false positives
4. **Start with simulate mode**, then move to challenge/block

### Rate Limits
Rate limits in the configurations are conservative defaults. Adjust based on your actual traffic patterns.

### Sensitivity Levels
- **Low**: Development/testing environments
- **Medium**: Staging environments
- **High**: Production environments

## Combining Configurations

You can layer multiple configurations:

```bash
# Apply base OWASP protection
python3 apply_recommended_rules.py --domain example.com --config owasp-top10

# Then apply WordPress-specific rules
python3 apply_recommended_rules.py --domain example.com --config cms-wordpress
```

## Sources and References

All configurations are based on:

- [OWASP Top 10 (2021)](https://owasp.org/www-project-top-ten/)
- [OWASP API Security Top 10](https://owasp.org/www-project-api-security/)
- [OWASP Core Rule Set](https://owasp.org/www-project-modsecurity-core-rule-set/)
- [Cloudflare WAF Documentation](https://developers.cloudflare.com/waf/)
- [PCI DSS Requirements](https://www.pcisecuritystandards.org/)
- Community best practices from security professionals

## Creating Custom Configurations

You can create your own configuration files in this directory:

1. Copy an existing configuration as a template
2. Modify rules to match your needs
3. Save with a descriptive name (e.g., `my-app-security.json`)
4. Apply using: `python3 apply_recommended_rules.py --domain example.com --config my-app-security`

## Maintenance

These configurations are based on best practices as of 2025. Regular updates are recommended to:
- Address new vulnerabilities
- Incorporate new OWASP guidelines
- Adapt to Cloudflare feature updates

## Support

For questions or issues:
1. Review [WAF_BEST_PRACTICES.md](../WAF_BEST_PRACTICES.md) in the root directory
2. Check [Cloudflare Community Forums](https://community.cloudflare.com/)
3. Consult [Cloudflare Documentation](https://developers.cloudflare.com/waf/)

## Contributing

To contribute new configurations or improvements:
1. Ensure rules are based on recognized security standards
2. Include source references
3. Test thoroughly in non-production environments
4. Document any platform-specific considerations
