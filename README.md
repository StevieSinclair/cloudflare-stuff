# Cloudflare Reporting Setup

A collection of Python scripts to enumerate Cloudflare domains and check their security configurations including bot detection, WAF setup, and custom firewall rules.

## Features

- **Domain Enumeration**: List all domains (zones) in your Cloudflare account
- **Security Configuration Checking**: Comprehensive analysis of security settings including:
  - Bot Management/Detection status
  - WAF (Web Application Firewall) packages and rules
  - Custom firewall rules
  - Rate limiting rules
  - General security settings (SSL, security level, browser checks, etc.)
- **WAF Management**: Configure and manage WAF settings across environments
  - Per-domain WAF configuration
  - Environment-based profiles (QA, Staging, Production)
  - Clone WAF settings between domains
  - List and search WAF rules
- **Custom Firewall Rules Management**: Create and manage custom rules with templates
  - 15+ built-in templates for common scenarios
  - Geographic, IP-based, and path-based rules
  - Bot protection and threat score rules
  - Export/import functionality
- **Managed WAF Rules Management**: Enhanced interface for managed rulesets
  - Bulk enable/disable operations by rule groups
  - Search and filter rules by pattern
  - Rule statistics and reporting
  - Export customized configurations
- **IP Access Lists Management**: Comprehensive IP allowlist/blocklist management
  - Bulk operations with CSV/JSON import/export
  - IP, IP range, country, and ASN support
  - Zone-level and account-level rules
  - Statistics and filtering
- **WAF Exclusions Management**: Create exclusion rules to prevent false positives
  - Template-based exclusion creation
  - Path, IP, and user agent-based exclusions
  - Selective rule skipping
- **Rate Limiting Management**: Comprehensive rate limiting protection for APIs, authentication, and content
  - Pre-configured profiles for common use cases (API, Auth, E-commerce, Admin)
  - Custom rate limit rule creation
  - Both legacy and advanced rate limiting support
  - Dry-run testing before applying changes
  - Export and import configurations
- **Domain List Management**: Manage lists of domains for batch operations
  - Create domain lists from Cloudflare account or manually
  - Validate domains before deployment
  - Filter, merge, and compare domain lists
  - Version control friendly JSON format
- **Bot Management Best Practices**: Complete guide for bot detection and management
  - Bot score thresholds and recommendations
  - Use case-specific patterns
  - Progressive implementation strategies
  - Testing and tuning guidelines
- **Recommended Security Rules**: Pre-configured rule sets based on industry best practices
  - OWASP Top 10 protection
  - CMS-specific rules (WordPress, Drupal, Joomla)
  - API security configurations
  - E-commerce protection
- **Useful Scripts Collection**: 15+ utility scripts for common Cloudflare management tasks
  - DNS record management
  - SSL/TLS monitoring
  - Cache purging
  - Analytics and reporting
  - Zone settings backup/restore
- **SIEM Integration Guides**: Complete setup documentation for log forwarding
  - Datadog integration with tagging strategies
  - Microsoft Sentinel with KQL queries and workbooks

## ⚠️ Important: Subdomain-Based Operations

**This toolkit operates on EXPLICIT LISTS OF DOMAINS, not your entire Cloudflare deployment.**

- Scripts require you to specify which domains to target
- No "apply to all" or wildcard operations by default
- Always validate domain lists before deployment
- See **[DEPLOYMENT.md](DEPLOYMENT.md)** for complete deployment workflows and safety practices

### Exception: Account-Level Operations

Some IP access rules can be applied at account-level using `--scope account`, which affects ALL zones. See [DEPLOYMENT.md](DEPLOYMENT.md) for details and warnings.

## Prerequisites

- Python 3.6 or higher
- Cloudflare API credentials (API Token or Email + API Key)

## Installation

1. Clone this repository:
```bash
git clone <repository-url>
cd cloudflare-reporting-setup
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

## Configuration

You need to provide Cloudflare API credentials. There are two authentication methods:

### Method 1: API Token (Recommended)

Create an API token in your Cloudflare dashboard with the following permissions:
- Zone - Zone - Read
- Zone - Zone Settings - Read
- Zone - Firewall Services - Read
- Zone - Firewall Services - Edit (for WAF management)
- Zone - Bot Management - Read (if available)

Set the environment variable:
```bash
export CLOUDFLARE_API_TOKEN="your_api_token_here"
```

### Method 2: Legacy Auth (Email + API Key)

Set the environment variables:
```bash
export CLOUDFLARE_EMAIL="your_email@example.com"
export CLOUDFLARE_API_KEY="your_global_api_key"
```

## Usage

### 1. Enumerate Domains

First, enumerate all domains in your Cloudflare account:

```bash
python3 enumerate_domains.py
```

This will:
- Fetch all zones from your Cloudflare account
- Display domain information in the console
- Save detailed information to `cloudflare_domains.json`

**Output includes**:
- Domain name
- Zone ID
- Status
- Plan type
- Name servers
- Account information
- Creation and modification dates

### 2. Check Security Configuration

After enumerating domains, check their security configurations:

```bash
python3 check_security_config.py
```

This will:
- Read domains from `cloudflare_domains.json`
- Check security configurations for each domain
- Display comprehensive security summaries
- Save detailed results to `cloudflare_security_config.json`

**Security checks include**:

#### General Settings
- Security level
- Browser integrity check
- Challenge TTL
- SSL/TLS mode
- Always Use HTTPS status
- Opportunistic encryption

#### Bot Management
- Bot detection status
- Bot management configuration
- Available features

#### WAF (Web Application Firewall)
- Active WAF packages
- Detection mode
- Sensitivity settings
- Action mode
- Total and active WAF rules per package

#### Custom Firewall Rules
- All custom rules with descriptions
- Rule actions (allow, block, challenge, etc.)
- Filter expressions
- Enabled/disabled status
- Priority settings

#### Rate Limiting
- Rate limiting rules
- Request thresholds
- Time periods
- Actions on threshold breach
- Match conditions

### 3. WAF Management

The toolkit includes several scripts for managing WAF configurations across your domains and environments.

#### Configure WAF for Specific Domains

Apply WAF settings to one or more domains:

```bash
# Configure with a profile file
python3 configure_waf.py --domain example.com --profile profiles/production.json

# Configure multiple domains at once
python3 configure_waf.py --domain example.com staging.example.com --profile profiles/staging.json

# Quick configuration with command-line options
python3 configure_waf.py --domain example.com --sensitivity high --action-mode block
```

#### Manage WAF by Environment

Use the environment manager to apply consistent WAF configurations across QA, staging, and production:

1. **Create your environment configuration**:
```bash
cp environments.json.example environments.json
# Edit environments.json with your domains
```

2. **Show current configuration**:
```bash
python3 manage_waf_environments.py --config environments.json --show
```

3. **Apply configuration to an environment** (with dry-run first):
```bash
# Dry run to see what would change
python3 manage_waf_environments.py --config environments.json --environment production --dry-run

# Apply the configuration
python3 manage_waf_environments.py --config environments.json --environment production
```

4. **Apply to all environments**:
```bash
python3 manage_waf_environments.py --config environments.json --all
```

#### Clone WAF Settings Between Domains

Copy WAF configuration from one domain to another:

```bash
# Clone all settings from production to staging
python3 clone_waf_settings.py --source production.example.com --target staging.example.com

# Clone only package settings (not individual rules)
python3 clone_waf_settings.py --source production.example.com --target staging.example.com --skip-rules

# Clone to multiple domains
python3 clone_waf_settings.py --source production.example.com --target staging.example.com qa.example.com

# Export WAF config to file
python3 clone_waf_settings.py --source production.example.com --export-only --output prod-waf.json

# Import WAF config from file
python3 clone_waf_settings.py --target staging.example.com --import-from prod-waf.json
```

#### List and Search WAF Rules

Find specific WAF rules to enable or disable:

```bash
# List all rules for a domain
python3 list_waf_rules.py --domain example.com

# Show summary statistics only
python3 list_waf_rules.py --domain example.com --summary

# Search for rules containing "SQL"
python3 list_waf_rules.py --domain example.com --search SQL

# Search in group names
python3 list_waf_rules.py --domain example.com --search XSS --search-field group

# List only active rules (not in default mode)
python3 list_waf_rules.py --domain example.com --active-only

# Filter by specific mode
python3 list_waf_rules.py --domain example.com --mode block

# Export rules to JSON
python3 list_waf_rules.py --domain example.com --output rules.json
```

#### Manage Custom Firewall Rules

Create and manage custom firewall rules with built-in templates for common use cases:

```bash
# List available rule templates
python3 manage_custom_rules.py --list-templates

# Create rule from template to block a country
python3 manage_custom_rules.py --domain example.com --template block_country --country CN

# Create rule to allow specific IP range (whitelist)
python3 manage_custom_rules.py --domain example.com --template allow_ip_range --ip_range "10.0.0.0/24"

# Create custom rule with expression
python3 manage_custom_rules.py --domain example.com --create \
  --expression '(http.request.uri.path contains "/admin")' \
  --action challenge \
  --description "Challenge admin area"

# List all custom rules
python3 manage_custom_rules.py --domain example.com --list

# Enable/disable rules
python3 manage_custom_rules.py --domain example.com --enable RULE_ID
python3 manage_custom_rules.py --domain example.com --disable RULE_ID

# Export and import rules
python3 manage_custom_rules.py --domain example.com --export rules.json
python3 manage_custom_rules.py --domain example.com --import rules.json --dry-run
```

**Available Templates**:
- `block_country` / `allow_country` - Geographic filtering
- `block_ip_range` / `allow_ip_range` - IP-based access control
- `block_user_agent` / `block_empty_user_agent` - User agent filtering
- `challenge_suspicious_paths` - Protect admin paths
- `allow_verified_bots` - Allow search engines and verified bots
- `block_tor` - Block Tor exit nodes
- `challenge_high_threat_score` - Challenge suspicious visitors
- `protect_api_endpoint` - API authentication check
- `block_file_extensions` - Protect sensitive files (.env, .git, etc.)

#### Manage Managed WAF Rules

Enhanced interface for enabling/disabling managed ruleset rules with bulk operations:

```bash
# List all managed rules
python3 manage_managed_rules.py --domain example.com --list

# Show statistics about rules
python3 manage_managed_rules.py --domain example.com --stats

# Search for specific rules
python3 manage_managed_rules.py --domain example.com --search "sql injection"

# Enable all SQL injection rules
python3 manage_managed_rules.py --domain example.com --enable-group sql_injection --mode block

# Enable all XSS rules
python3 manage_managed_rules.py --domain example.com --enable-group xss --mode block

# Disable all WordPress rules (if not using WordPress)
python3 manage_managed_rules.py --domain example.com --disable-group wordpress

# Enable/disable specific rule
python3 manage_managed_rules.py --domain example.com --enable-rule RULE_ID --mode challenge

# Reset all rules to default
python3 manage_managed_rules.py --domain example.com --reset-all --dry-run

# Export customized rules
python3 manage_managed_rules.py --domain example.com --export rules.json --only-customized

# List available rule groups
python3 manage_managed_rules.py --list-groups
```

**Available Rule Groups**:
- `sql_injection` - SQL injection protection
- `xss` - Cross-site scripting protection
- `rce` - Remote code execution protection
- `lfi` / `rfi` - File inclusion attacks
- `wordpress` / `drupal` / `joomla` - CMS-specific rules
- `scanner` - Scanner and reconnaissance detection
- `protocol` - HTTP protocol attacks
- `php` - PHP-specific vulnerabilities

#### Manage IP Access Lists

Enhanced IP management with bulk operations, CSV/JSON import/export, and allowlist/blocklist support:

```bash
# List all IP access rules
python3 manage_ip_lists.py --domain example.com --list

# Show statistics
python3 manage_ip_lists.py --domain example.com --stats

# Add single IP to block list
python3 manage_ip_lists.py --domain example.com --add 192.168.1.1 --mode block --notes "Malicious IP"

# Add IP to allow list (whitelist)
python3 manage_ip_lists.py --domain example.com --add 10.0.0.1 --mode whitelist --notes "Office IP"

# Add IP range
python3 manage_ip_lists.py --domain example.com --add 192.168.1.0/24 --target ip_range --mode block

# Block by country code
python3 manage_ip_lists.py --domain example.com --add CN --target country --mode block

# Bulk import from CSV
python3 manage_ip_lists.py --domain example.com --import-csv blocklist.csv

# Export to CSV
python3 manage_ip_lists.py --domain example.com --export-csv current_rules.csv

# Export to JSON (includes rule IDs for backup)
python3 manage_ip_lists.py --domain example.com --export-json backup.json --include-ids

# Delete specific rule
python3 manage_ip_lists.py --domain example.com --delete RULE_ID

# Clear all block rules (with dry-run first!)
python3 manage_ip_lists.py --domain example.com --clear-all --mode-filter block --dry-run

# Add rule at account level (applies to all zones)
python3 manage_ip_lists.py --domain example.com --add 1.2.3.4 --mode block --scope account
```

**CSV Format for Import**:
```csv
mode,target,value,notes
block,ip,192.168.1.1,Malicious IP
whitelist,ip_range,10.0.0.0/24,Office network
challenge,country,CN,Challenge China traffic
block,asn,AS12345,Block specific ASN
```

#### Manage WAF Exclusions

Create WAF exclusion rules to prevent false positives for trusted traffic:

```bash
# List available templates
python3 manage_waf_exclusions.py --list-templates

# List current exclusions
python3 manage_waf_exclusions.py --domain example.com --list

# Skip WAF for trusted IP
python3 manage_waf_exclusions.py --domain example.com --template skip_waf_for_ip --ip '"1.2.3.4"'

# Skip WAF for specific path
python3 manage_waf_exclusions.py --domain example.com --template skip_waf_for_path --path '/admin/upload'

# Skip WAF for IP range
python3 manage_waf_exclusions.py --domain example.com --template skip_waf_for_ip_range --ip_range '10.0.0.0/24'

# Create custom exclusion
python3 manage_waf_exclusions.py --domain example.com --create \
  --expression '(ip.src in {10.0.0.0/24})' \
  --description "Skip for office network" \
  --skip-all

# Delete exclusion rule
python3 manage_waf_exclusions.py --domain example.com --delete RULE_ID

# Export exclusions
python3 manage_waf_exclusions.py --domain example.com --export exclusions.json
```

**Available Exclusion Templates**:
- `skip_waf_for_ip` - Skip WAF for trusted IP
- `skip_waf_for_ip_range` - Skip WAF for IP range
- `skip_waf_for_path` - Skip WAF for specific URL path
- `skip_waf_for_user_agent` - Skip WAF for specific user agent
- `skip_waf_for_admin_ip` - Skip WAF for admin IPs
- `skip_sqli_for_api` - Skip SQL injection rules for API (use carefully!)
- `skip_xss_for_wysiwyg` - Skip XSS rules for WYSIWYG editor

⚠️ **Important**: WAF exclusions reduce security. Use them sparingly and with specific conditions. Always test thoroughly.

### Environment Profiles

The toolkit includes three pre-configured WAF profiles:

#### QA Profile (`profiles/qa.json`)
- **Sensitivity**: Low
- **Action Mode**: Simulate (log only, don't block)
- **Use Case**: Development and testing environments where false positives should not block work

#### Staging Profile (`profiles/staging.json`)
- **Sensitivity**: Medium
- **Action Mode**: Challenge
- **Use Case**: Pre-production environment to test security measures with user experience

#### Production Profile (`profiles/production.json`)
- **Sensitivity**: High
- **Action Mode**: Block
- **Use Case**: Live production environment with maximum security

You can customize these profiles or create new ones based on your specific requirements.

### WAF Profile Structure

Profiles are JSON files with the following structure:

```json
{
  "name": "Environment Name",
  "description": "Profile description",
  "waf_package": {
    "sensitivity": "low|medium|high",
    "action_mode": "simulate|challenge|block"
  },
  "waf_rules": [
    {
      "comment": "Optional description",
      "id": "rule_id",
      "mode": "default|disable|simulate|block|challenge"
    },
    {
      "comment": "Enable rules by pattern matching",
      "pattern": "SQL injection",
      "mode": "block"
    }
  ]
}
```

### 4. Rate Limiting Management

The toolkit provides comprehensive rate limiting capabilities to protect your applications from abuse, brute force attacks, and API overuse.

#### List Existing Rate Limiting Rules

```bash
# View all rate limiting rules for a domain
python3 manage_rate_limiting.py --domain example.com --list
```

This displays both legacy and advanced (WAF-based) rate limiting rules with their configurations.

#### Apply Pre-configured Profiles

The toolkit includes ready-to-use rate limiting profiles for common scenarios:

```bash
# API protection - 1000 req/hour, strict auth limits, GraphQL protection
python3 manage_rate_limiting.py --domain api.example.com --profile rate-limit-profiles/api-protection.json

# Authentication protection - brute force, password reset, 2FA protection
python3 manage_rate_limiting.py --domain example.com --profile rate-limit-profiles/auth-protection.json

# E-commerce protection - cart, checkout, price scraping prevention
python3 manage_rate_limiting.py --domain shop.example.com --profile rate-limit-profiles/ecommerce.json

# Content protection - comments, forms, uploads, downloads
python3 manage_rate_limiting.py --domain blog.example.com --profile rate-limit-profiles/content-protection.json

# Admin area protection - strict login limits, config change protection
python3 manage_rate_limiting.py --domain example.com --profile rate-limit-profiles/admin-protection.json
```

#### Test Before Applying (Dry Run)

Always test configurations before applying them:

```bash
python3 manage_rate_limiting.py \
  --domain example.com \
  --profile rate-limit-profiles/api-protection.json \
  --dry-run
```

#### Export Current Configuration

Save your current rate limiting setup:

```bash
python3 manage_rate_limiting.py --domain example.com --export rate-limits-backup.json
```

#### Delete Rate Limiting Rules

```bash
# Delete a legacy rate limit rule
python3 manage_rate_limiting.py --domain example.com --delete RULE_ID --type legacy

# Delete an advanced rate limit rule
python3 manage_rate_limiting.py --domain example.com --delete RULE_ID --type advanced
```

#### Available Rate Limiting Profiles

The `rate-limit-profiles/` directory contains five pre-configured profiles:

| Profile | Use Case | Key Protections |
|---------|----------|-----------------|
| **api-protection.json** | REST/GraphQL APIs | 1000 req/hr general, 5 auth attempts/5min, POST/PUT/DELETE limits |
| **auth-protection.json** | Login & authentication | Brute force (5/5min), password reset (3/hr), 2FA protection |
| **ecommerce.json** | Online stores | Cart ops (30/min), checkout (10/hr), price scraping prevention |
| **content-protection.json** | Blogs, CMS, forums | Comments (5/min), forms (3/hr), uploads (10/hr), downloads |
| **admin-protection.json** | Admin panels | Login (3/5min), config changes (10/5min), bulk ops (5/hr) |

See [rate-limit-profiles/README.md](rate-limit-profiles/README.md) and [RATE_LIMITING.md](RATE_LIMITING.md) for complete documentation.

#### Combining Multiple Profiles

You can apply multiple profiles to the same domain for comprehensive protection:

```bash
# Apply both authentication and API protection
python3 manage_rate_limiting.py --domain app.example.com --profile rate-limit-profiles/auth-protection.json
python3 manage_rate_limiting.py --domain app.example.com --profile rate-limit-profiles/api-protection.json
```

### 5. Apply Recommended WAF Security Rules

The toolkit includes curated WAF rule configurations based on security best practices from OWASP, Cloudflare, and the security community.

#### List Available Configurations

```bash
python3 apply_recommended_rules.py --list
```

#### View Configuration Details

```bash
python3 apply_recommended_rules.py --show owasp-top10
```

#### Apply Recommended Rules

```bash
# Always dry-run first to see what will change
python3 apply_recommended_rules.py --domain example.com --config owasp-top10 --dry-run

# Apply OWASP Top 10 protection
python3 apply_recommended_rules.py --domain example.com --config owasp-top10

# Apply WordPress security rules
python3 apply_recommended_rules.py --domain blog.example.com --config cms-wordpress

# Apply API security configuration
python3 apply_recommended_rules.py --domain api.example.com --config api-security

# Apply e-commerce protection
python3 apply_recommended_rules.py --domain shop.example.com --config ecommerce

# Apply to multiple domains
python3 apply_recommended_rules.py --domain site1.com site2.com --config cms-drupal
```

### Recommended Rule Configurations

The following pre-configured rule sets are available in the `recommended-rules/` directory:

#### General Security
- **owasp-top10.json** - Comprehensive OWASP Top 10 2021 protection
  - SQL injection, XSS, RCE prevention
  - Path traversal and file inclusion blocking
  - Protocol attack prevention

#### CMS Security
- **cms-wordpress.json** - WordPress-specific security
  - wp-login.php brute force protection
  - XML-RPC hardening
  - Plugin vulnerability protection
  - Admin area security

- **cms-drupal.json** - Drupal-specific security
  - Core and module protection
  - Configuration file blocking
  - Admin area hardening

- **cms-joomla.json** - Joomla-specific security
  - Component and extension protection
  - Administrator backend security
  - Installation directory blocking

#### Application Security
- **api-security.json** - API protection (REST, GraphQL, WebSocket)
  - OWASP API Security Top 10 coverage
  - Rate limiting per endpoint type
  - Authentication protection
  - Payload validation

- **ecommerce.json** - E-commerce and payment security
  - PCI DSS compliance support
  - Checkout and payment protection
  - Inventory scraping prevention
  - Rate limiting for cart operations

See [recommended-rules/README.md](recommended-rules/README.md) and [WAF_BEST_PRACTICES.md](WAF_BEST_PRACTICES.md) for detailed information.

### 6. Useful Scripts Collection

The `useful-scripts/` directory contains 15+ utility scripts for common Cloudflare management tasks:

#### DNS Management
- **bulk_dns_manager.py** - Export and import DNS records in bulk
  ```bash
  python useful-scripts/bulk_dns_manager.py --domain example.com --export
  ```

#### SSL/TLS
- **ssl_checker.py** - Check SSL certificate status across all zones
- **custom_hostname_checker.py** - Verify custom hostname SSL status

#### Cache Management
- **cache_purge.py** - Purge cache for URLs, files, or entire zones
  ```bash
  python useful-scripts/cache_purge.py --domain example.com --everything
  ```

#### Analytics & Monitoring
- **analytics_reporter.py** - Generate analytics reports
- **firewall_events_monitor.py** - Analyze firewall events
- **security_level_auditor.py** - Audit security levels across all zones

#### Configuration Management
- **page_rules_manager.py** - Export and manage page rules
- **rate_limit_rules.py** - Manage rate limiting rules
- **zone_settings_backup.py** - Backup and restore zone settings
- **ip_access_rules.py** - Manage IP whitelist/blacklist

#### Advanced Features
- **worker_routes_manager.py** - Manage Cloudflare Workers routes
- **load_balancer_manager.py** - Manage load balancers and pools
- **spectrum_app_manager.py** - Manage Spectrum applications
- **argo_tunnel_inspector.py** - Inspect Cloudflare Tunnels

See [useful-scripts/README.md](useful-scripts/README.md) for complete documentation.

## SIEM Integration

### Datadog Integration

Complete guide for streaming Cloudflare WAF logs to Datadog:
- Logpush configuration
- Recommended tagging strategies
- Dashboard creation
- Alert configuration
- KQL query examples

See [DATADOG_INTEGRATION.md](DATADOG_INTEGRATION.md) for step-by-step setup.

### Microsoft Sentinel Integration

Complete guide for ingesting Cloudflare WAF logs into Microsoft Sentinel:
- Three integration methods (Blob Storage, Event Hub, HTTP API)
- Log Analytics Workspace setup
- KQL query examples
- Workbook templates
- Analytics rules
- Incident response playbooks

See [SENTINEL_INTEGRATION.md](SENTINEL_INTEGRATION.md) for detailed instructions.

## Output Files

- `cloudflare_domains.json`: Complete list of all domains with metadata
- `cloudflare_security_config.json`: Detailed security configuration for all domains

## Example Output

```
======================================================================
Cloudflare Domain Enumeration
======================================================================

Fetching zones from Cloudflare...
Found 3 zone(s)

======================================================================

Domain: example.com
  Zone ID: abc123...
  Status: active
  Plan: Free Plan
  Name Servers: ns1.cloudflare.com, ns2.cloudflare.com
  Created: 2024-01-01T00:00:00Z
  Account: My Account (account123)

======================================================================

Domain information saved to: cloudflare_domains.json
```

## Troubleshooting

### Authentication Errors

If you receive authentication errors:
1. Verify your API token/key is correct
2. Check that your API token has the required permissions
3. Ensure environment variables are properly set

### Missing Features

Some security features may not be available depending on your Cloudflare plan:
- Bot Management requires Bot Management subscription
- Advanced WAF features require Pro plan or higher
- Rate limiting availability depends on plan type

The scripts will note when features are not available.

## Security Considerations

- Keep your API credentials secure and never commit them to version control
- Use API tokens with minimal required permissions
- Regularly rotate your API credentials
- Review the security configurations regularly

## Documentation

### Deployment Guide
- **[DEPLOYMENT.md](DEPLOYMENT.md)** - **READ THIS FIRST** - Complete deployment workflows and safety practices
  - Subdomain-based operation workflows
  - Domain list management
  - Progressive deployment strategies
  - Safety practices and rollback procedures
  - Example deployments and troubleshooting

### Security Guides
- **[Bot Management Best Practices](BOT_MANAGEMENT.md)** - Complete guide for bot detection and management
  - Understanding bot scores and thresholds
  - Use case-specific implementation patterns
  - Progressive deployment strategies
  - Testing, tuning, and monitoring guidelines
- **[Rate Limiting Guide](RATE_LIMITING.md)** - Comprehensive guide to implementing rate limiting
  - Rate limiting strategies and best practices
  - Common use cases and examples
  - Monitoring and tuning guidelines
  - Troubleshooting and testing
- **[WAF Best Practices](WAF_BEST_PRACTICES.md)** - Web Application Firewall configuration and optimization

### SIEM Integration
- **[Datadog Integration](DATADOG_INTEGRATION.md)** - Complete setup guide for Datadog log forwarding
- **[Sentinel Integration](SENTINEL_INTEGRATION.md)** - Microsoft Sentinel integration with KQL queries

### Configuration References
- **[Rate Limiting Profiles](rate-limit-profiles/README.md)** - Pre-configured rate limiting profiles
- **[Recommended WAF Rules](recommended-rules/README.md)** - Pre-configured WAF rule sets
- **[Useful Scripts](useful-scripts/README.md)** - Utility scripts documentation

### Management Scripts
- **domain_list_manager.py** - Create and validate domain lists for batch operations
- **manage_custom_rules.py** - Create and manage custom firewall rules with 15+ templates
- **manage_managed_rules.py** - Bulk enable/disable managed WAF rules by group
- **manage_ip_lists.py** - IP allowlist/blocklist management with CSV/JSON import/export
- **manage_waf_exclusions.py** - Create WAF exclusions to prevent false positives
- **configure_waf.py** - Configure WAF package settings across environments
- **list_waf_rules.py** - List and search WAF rules
- **manage_rate_limiting.py** - Rate limiting rule management
- **apply_recommended_rules.py** - Apply pre-configured security rule sets

## Quick Start

⚠️ **Before you begin**: Read [DEPLOYMENT.md](DEPLOYMENT.md) for complete deployment workflows and safety practices.

### 1. Create a Domain List

```bash
# Option 1: From specific domains
python3 domain_list_manager.py --create domains.json \
  --domains example.com www.example.com api.example.com

# Option 2: From all Cloudflare domains
python3 domain_list_manager.py --create all-domains.json --from-cloudflare
```

### 2. Validate the List

```bash
python3 domain_list_manager.py --validate domains.json
```

### 3. Test on Staging First

```bash
# Always test on staging/dev domains first
python3 manage_custom_rules.py --domain staging.example.com \
  --template block_country --country XX --dry-run
```

### 4. Deploy to Production

```bash
# Use a loop to apply to multiple domains from your list
for domain in $(jq -r '.domains[]' domains.json); do
  python3 manage_custom_rules.py --domain "$domain" \
    --template block_country --country XX
done
```

### 5. Verify and Monitor

```bash
# Check rules were created
for domain in $(jq -r '.domains[]' domains.json); do
  python3 manage_custom_rules.py --domain "$domain" --list
done

# Monitor Cloudflare dashboard for false positives
```

See [DEPLOYMENT.md](DEPLOYMENT.md) for detailed workflows, safety practices, and rollback procedures.

## License

MIT License

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.
