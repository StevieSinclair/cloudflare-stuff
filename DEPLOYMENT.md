# Cloudflare Security Deployment Guide

## ⚠️ IMPORTANT: Subdomain-Based Operations

**This toolkit is designed to work on SPECIFIC LISTS OF SUBDOMAINS, not your entire Cloudflare deployment.**

### Critical Warnings

1. **🚨 Scripts operate on EXPLICIT domain lists only** - They will NOT automatically apply changes to all domains in your account
2. **🚨 You must specify which domains to target** - Either via command-line arguments or domain list files
3. **🚨 Always validate domain lists before operations** - Use `domain_list_manager.py --validate` to ensure accuracy

### Exceptions - Account-Level Operations

**The following operations CAN affect all zones when using `--scope account`:**

| Script | Operation | Warning |
|--------|-----------|---------|
| `manage_ip_lists.py` | IP access rules with `--scope account` | ⚠️ Rules apply to ALL zones in account |

**When to use account-level scope:**
- Blocking malicious IPs across all properties
- Whitelisting office IPs for all domains
- Global security policies

**When NOT to use account-level scope:**
- Domain-specific access controls
- Testing new rules
- Production deployments (use zone-level first)

---

## Table of Contents

1. [Core Principles](#core-principles)
2. [Domain List Management](#domain-list-management)
3. [Deployment Workflows](#deployment-workflows)
4. [Safety Practices](#safety-practices)
5. [Example Deployments](#example-deployments)
6. [Rollback Procedures](#rollback-procedures)
7. [Monitoring After Deployment](#monitoring-after-deployment)

---

## Core Principles

### 1. Explicit Domain Targeting

**Every operation requires you to specify domains:**

```bash
# ✓ CORRECT: Explicit domain specification
python3 manage_custom_rules.py --domain example.com api.example.com --list

# ✓ CORRECT: Using domain list file
python3 manage_custom_rules.py --domains-file production-domains.json --list

# ✗ WRONG: This does NOT work (no wildcard operations)
python3 manage_custom_rules.py --all-domains --list  # Does not exist!
```

### 2. Domain List Files (Recommended)

Create and maintain domain list files for repeatable operations:

```json
{
  "name": "Production API Domains",
  "domains": [
    "api.example.com",
    "api-v2.example.com",
    "graphql.example.com"
  ],
  "count": 3
}
```

### 3. Progressive Deployment

Always follow this pattern:
1. **List** → 2. **Dry-run** → 3. **Single domain test** → 4. **Batch deployment**

### 4. Version Control

Keep domain lists and configurations in version control:
```bash
git add domains-production.json
git commit -m "Update production domain list - add new API endpoint"
```

---

## Domain List Management

### Creating Domain Lists

#### Option 1: From All Cloudflare Domains

```bash
# Fetch all domains from your account and create a list
python3 domain_list_manager.py --create all-domains.json --from-cloudflare
```

#### Option 2: Manual Domain List

```bash
# Create list from specific domains
python3 domain_list_manager.py --create production.json \
  --domains example.com www.example.com api.example.com \
  --name "Production Domains"
```

#### Option 3: Copy and Edit Template

```bash
# Copy example file
cp domains.json.example domains-production.json

# Edit with your domains
nano domains-production.json
```

### Validating Domain Lists

**ALWAYS validate before deployment:**

```bash
# Validate that all domains exist in your Cloudflare account
python3 domain_list_manager.py --validate domains-production.json
```

Output:
```
Validating: domains-production.json
Loaded 10 domains

======================================================================
Validation Results
======================================================================

Total: 10
Valid: 9
Invalid: 1

Invalid domains:
  ✗ old-api.example.com

✓ All 9 domains are valid
```

### Filtering Domain Lists

```bash
# Filter domains by pattern
python3 domain_list_manager.py \
  --filter "api" all-domains.json \
  -o api-domains.json

# Filter for staging environments
python3 domain_list_manager.py \
  --filter "staging" all-domains.json \
  -o staging-domains.json
```

### Merging Domain Lists

```bash
# Combine multiple domain lists
python3 domain_list_manager.py \
  --merge production-web.json production-api.json \
  -o production-all.json \
  --name "All Production Domains"
```

### Comparing Domain Lists

```bash
# See what changed between two lists
python3 domain_list_manager.py \
  --diff before-deployment.json after-deployment.json
```

---

## Deployment Workflows

### Workflow 1: Custom Firewall Rules

#### Step 1: Review Current Rules

```bash
# Check existing rules on target domains
python3 manage_custom_rules.py --domain example.com --list
```

#### Step 2: Test on Single Domain

```bash
# Create rule on one domain first
python3 manage_custom_rules.py --domain staging.example.com \
  --template block_country --country CN \
  --description "Block China traffic"
```

#### Step 3: Deploy to Domain List

Create `domains-production.json`:
```json
{
  "domains": [
    "example.com",
    "www.example.com",
    "api.example.com"
  ]
}
```

**Note:** Most scripts require iterating over domains from the file:

```bash
# Read domains from file and apply to each
for domain in $(jq -r '.domains[]' domains-production.json); do
  python3 manage_custom_rules.py --domain "$domain" \
    --template block_country --country CN \
    --description "Block China traffic"
done
```

Or use scripts that support multiple domains directly:

```bash
# configure_waf.py supports multiple domains
python3 configure_waf.py \
  --domain $(jq -r '.domains[]' domains-production.json | tr '\n' ' ') \
  --profile profiles/production.json
```

#### Step 4: Verify Deployment

```bash
# Check rules were created
for domain in $(jq -r '.domains[]' domains-production.json); do
  echo "=== $domain ==="
  python3 manage_custom_rules.py --domain "$domain" --list
done
```

### Workflow 2: Managed WAF Rules

#### Step 1: Dry-run

```bash
# See what would change
python3 manage_managed_rules.py --domain example.com \
  --enable-group sql_injection --dry-run
```

#### Step 2: Apply to Staging First

```bash
# Test on staging domains
for domain in staging.example.com staging-api.example.com; do
  python3 manage_managed_rules.py --domain "$domain" \
    --enable-group sql_injection --mode block
done
```

#### Step 3: Monitor for 24-48 Hours

Check Cloudflare dashboard for:
- False positives
- Blocked legitimate traffic
- Performance impact

#### Step 4: Deploy to Production

```bash
# Apply to production domains
for domain in $(jq -r '.domains[]' domains-production.json); do
  echo "Processing: $domain"
  python3 manage_managed_rules.py --domain "$domain" \
    --enable-group sql_injection --mode block
done
```

### Workflow 3: IP Allow/Block Lists

#### Step 1: Prepare CSV File

Create `blocklist.csv`:
```csv
mode,target,value,notes
block,ip,192.168.1.1,Malicious scanner
block,ip_range,10.20.30.0/24,Bot network
block,country,CN,Block China
```

#### Step 2: Import to Single Domain (Test)

```bash
# Test import on staging
python3 manage_ip_lists.py --domain staging.example.com \
  --import-csv blocklist.csv --dry-run

# Apply if looks good
python3 manage_ip_lists.py --domain staging.example.com \
  --import-csv blocklist.csv
```

#### Step 3: Deploy to Domain List

```bash
# Deploy to all production domains
for domain in $(jq -r '.domains[]' domains-production.json); do
  echo "Importing IP rules to: $domain"
  python3 manage_ip_lists.py --domain "$domain" \
    --import-csv blocklist.csv
done
```

#### Option: Account-Level (All Zones)

**⚠️ WARNING: This applies to ALL zones in your account!**

```bash
# Apply to entire account (use with extreme caution)
python3 manage_ip_lists.py --domain example.com \
  --import-csv blocklist.csv \
  --scope account
```

### Workflow 4: WAF Exclusions

#### Step 1: Identify False Positives

Review Cloudflare logs for legitimate traffic blocked by WAF.

#### Step 2: Create Exclusion (Single Domain)

```bash
# Create exclusion for office IP
python3 manage_waf_exclusions.py --domain example.com \
  --template skip_waf_for_ip --ip '"203.0.113.50"'
```

#### Step 3: Test Thoroughly

Verify that:
- False positives are resolved
- WAF still blocks malicious traffic
- No unintended side effects

#### Step 4: Deploy to Other Domains

```bash
# Apply same exclusion to other domains
for domain in api.example.com app.example.com; do
  python3 manage_waf_exclusions.py --domain "$domain" \
    --template skip_waf_for_ip --ip '"203.0.113.50"'
done
```

### Workflow 5: Rate Limiting

#### Step 1: Apply Profile with Dry-run

```bash
python3 manage_rate_limiting.py --domain api.example.com \
  --profile rate-limit-profiles/api-protection.json \
  --dry-run
```

#### Step 2: Deploy to Domain List

```bash
# Read API domains from list
for domain in $(jq -r '.domains[]' domains-api.json); do
  python3 manage_rate_limiting.py --domain "$domain" \
    --profile rate-limit-profiles/api-protection.json
done
```

---

## Safety Practices

### 1. Always Validate Before Deployment

```bash
# Validate domain list
python3 domain_list_manager.py --validate domains.json

# Dry-run the operation
python3 manage_custom_rules.py --domain example.com \
  --template block_country --country XX --dry-run
```

### 2. Test on Staging First

Maintain separate domain lists:
- `domains-staging.json`
- `domains-production.json`

Deploy to staging first:
```bash
# Staging deployment
for domain in $(jq -r '.domains[]' domains-staging.json); do
  python3 manage_custom_rules.py --domain "$domain" ...
done

# Wait 24-48 hours, monitor

# Production deployment
for domain in $(jq -r '.domains[]' domains-production.json); do
  python3 manage_custom_rules.py --domain "$domain" ...
done
```

### 3. Progressive Rollout

```bash
# Start with 1 production domain
python3 manage_custom_rules.py --domain example.com ...

# Expand to 25% of domains
# Monitor for issues

# Expand to 50%, then 100%
```

### 4. Export Before Making Changes

```bash
# Backup current configuration
python3 manage_custom_rules.py --domain example.com \
  --export backup-$(date +%Y%m%d).json

# Apply changes
# ...

# Keep backups for rollback
```

### 5. Version Control for Domain Lists

```bash
# Track changes to domain lists
git add domains-production.json
git commit -m "Add new API subdomain to production list"
git push

# Review history
git log --oneline domains-production.json
```

### 6. Document Deployments

Create deployment log:
```bash
# deployment-log.md
## 2025-01-19 - Enable SQL Injection Protection

**Domains**: api.example.com, api-v2.example.com
**Changes**: Enabled sql_injection rule group in block mode
**Validation**: Tested on staging for 48 hours, no false positives
**Rollback**: python3 manage_managed_rules.py --domain api.example.com --disable-group sql_injection
```

---

## Example Deployments

### Example 1: Block Country Across Multiple Domains

```bash
# 1. Create domain list
cat > domains-public.json <<EOF
{
  "name": "Public Facing Domains",
  "domains": ["example.com", "www.example.com", "blog.example.com"]
}
EOF

# 2. Validate list
python3 domain_list_manager.py --validate domains-public.json

# 3. Apply rule to each domain
for domain in $(jq -r '.domains[]' domains-public.json); do
  echo "Blocking country for: $domain"
  python3 manage_custom_rules.py --domain "$domain" \
    --template block_country --country KP \
    --description "Block North Korea"
done

# 4. Verify
for domain in $(jq -r '.domains[]' domains-public.json); do
  echo "=== Rules for $domain ==="
  python3 manage_custom_rules.py --domain "$domain" --list | grep "Korea"
done
```

### Example 2: Enable OWASP Protection

```bash
# 1. Test on staging
python3 apply_recommended_rules.py \
  --domain staging.example.com staging-api.example.com \
  --config owasp-top10 --dry-run

# 2. Apply to staging
python3 apply_recommended_rules.py \
  --domain staging.example.com staging-api.example.com \
  --config owasp-top10

# 3. Monitor for 72 hours
# Check Cloudflare Analytics → Security Events

# 4. Deploy to production (supports multiple domains)
python3 apply_recommended_rules.py \
  --domain example.com www.example.com api.example.com \
  --config owasp-top10
```

### Example 3: Bulk IP Block List

```bash
# 1. Create blocklist CSV
cat > malicious-ips.csv <<EOF
mode,target,value,notes
block,ip,192.0.2.1,Scanner bot
block,ip,192.0.2.2,Brute force attempt
block,ip_range,198.51.100.0/24,Bot network
EOF

# 2. Import to each domain
for domain in $(jq -r '.domains[]' domains-production.json); do
  echo "Importing blocklist to: $domain"
  python3 manage_ip_lists.py --domain "$domain" \
    --import-csv malicious-ips.csv

  # Verify
  python3 manage_ip_lists.py --domain "$domain" --stats
done
```

---

## Rollback Procedures

### Rollback Method 1: Disable Rules

```bash
# Disable specific custom rule
python3 manage_custom_rules.py --domain example.com --disable RULE_ID

# Disable managed rule group
python3 manage_managed_rules.py --domain example.com \
  --disable-group sql_injection
```

### Rollback Method 2: Delete Rules

```bash
# Delete custom rule
python3 manage_custom_rules.py --domain example.com --delete RULE_ID

# Delete WAF exclusion
python3 manage_waf_exclusions.py --domain example.com --delete RULE_ID
```

### Rollback Method 3: Import from Backup

```bash
# Restore from exported backup
python3 manage_custom_rules.py --domain example.com \
  --import backup-20250119.json
```

### Rollback Method 4: Reset to Default

```bash
# Reset all managed rules to default
python3 manage_managed_rules.py --domain example.com --reset-all
```

### Emergency Rollback Script

Create `emergency-rollback.sh`:
```bash
#!/bin/bash
DOMAIN_LIST="domains-production.json"

echo "⚠️  EMERGENCY ROLLBACK INITIATED"
echo "This will disable all custom firewall rules"
read -p "Continue? [y/N] " -n 1 -r
echo

if [[ $REPLY =~ ^[Yy]$ ]]; then
  for domain in $(jq -r '.domains[]' $DOMAIN_LIST); do
    echo "Rolling back: $domain"

    # Export current state
    python3 manage_custom_rules.py --domain "$domain" \
      --export "rollback-$domain-$(date +%Y%m%d-%H%M).json"

    # Get all rule IDs
    RULE_IDS=$(python3 manage_custom_rules.py --domain "$domain" --list | \
               grep "^ID:" | awk '{print $2}')

    # Disable each rule
    for rule_id in $RULE_IDS; do
      python3 manage_custom_rules.py --domain "$domain" --disable "$rule_id"
    done
  done

  echo "✓ Rollback complete"
fi
```

---

## Monitoring After Deployment

### Check Security Events

```bash
# Use Cloudflare dashboard
# Navigate to: Security → Analytics → Security Events

# Filter by:
# - Action: Block
# - Source: Firewall Rules
# - Time range: Last 24 hours
```

### Monitor False Positives

Look for:
- Legitimate traffic being blocked
- Increased support tickets
- Drop in conversion rates
- API errors from partners

### Automated Monitoring

Set up alerts in Cloudflare:
1. Go to Notifications
2. Create alert for:
   - Spike in blocked requests (>2x normal)
   - Verified bot blocks (indicates misconfiguration)
   - High challenge solve failure rate (>80%)

### Weekly Review

```bash
# Export statistics for each domain
for domain in $(jq -r '.domains[]' domains-production.json); do
  echo "=== $domain Statistics ==="

  echo "Custom Rules:"
  python3 manage_custom_rules.py --domain "$domain" --list

  echo "Managed Rules:"
  python3 manage_managed_rules.py --domain "$domain" --stats

  echo "IP Rules:"
  python3 manage_ip_lists.py --domain "$domain" --stats

  echo ""
done > weekly-report-$(date +%Y%m%d).txt
```

---

## Best Practices Checklist

### Before Deployment
- [ ] Domain list created and validated
- [ ] Changes tested in dry-run mode
- [ ] Deployed to staging environment first
- [ ] Monitored staging for 24-48 hours
- [ ] Current configuration exported as backup
- [ ] Rollback procedure documented
- [ ] Team notified of upcoming changes

### During Deployment
- [ ] Progressive rollout (1 domain → few domains → all domains)
- [ ] Monitoring dashboard open
- [ ] Support team on standby
- [ ] Deployment documented in changelog

### After Deployment
- [ ] Verification that rules are active
- [ ] Security events monitored for 72 hours
- [ ] False positive rate checked
- [ ] Performance impact assessed
- [ ] Documentation updated

---

## Troubleshooting

### Issue: "Domain not found"

**Cause**: Domain not in your Cloudflare account or typo in domain list

**Solution**:
```bash
# Validate domain list
python3 domain_list_manager.py --validate domains.json

# List all available domains
python3 domain_list_manager.py --list-all
```

### Issue: "Cannot apply to all domains at once"

**Cause**: Script doesn't support `nargs='+'` for multiple domains

**Solution**: Use a loop
```bash
for domain in $(jq -r '.domains[]' domains.json); do
  python3 script.py --domain "$domain" [args]
done
```

### Issue: Account-level rules affecting unintended domains

**Cause**: Used `--scope account` which applies to all zones

**Solution**: Delete account-level rule and recreate at zone-level
```bash
# First, find account ID
ACCOUNT_ID=$(python3 -c "
from manage_ip_lists import IPListsManager
manager = IPListsManager()
zone_id = manager.get_zone_id('example.com')
print(manager.get_account_id(zone_id))
")

# Then delete the account-level rule
python3 manage_ip_lists.py --domain example.com \
  --delete RULE_ID --scope account

# Recreate at zone-level for specific domains only
for domain in specific1.com specific2.com; do
  python3 manage_ip_lists.py --domain "$domain" \
    --add 1.2.3.4 --mode block --scope zone
done
```

---

## Additional Resources

- **[WAF Best Practices](WAF_BEST_PRACTICES.md)** - WAF configuration guidelines
- **[Bot Management](BOT_MANAGEMENT.md)** - Bot score implementation
- **[Rate Limiting Guide](RATE_LIMITING.md)** - Rate limiting strategies
- **[README.md](README.md)** - Complete toolkit documentation

---

**Last Updated**: 2025-01-19

For questions or improvements to this guide, please open an issue in the repository.
