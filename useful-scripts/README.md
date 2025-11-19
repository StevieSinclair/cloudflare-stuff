# Cloudflare Useful Scripts Collection

A collection of utility scripts for managing various Cloudflare features and services.

## Scripts Overview

### DNS Management
- **bulk_dns_manager.py** - Export and import DNS records in bulk
  ```bash
  python bulk_dns_manager.py --domain example.com --export --output dns_backup.json
  python bulk_dns_manager.py --domain example.com --import dns_backup.json
  ```

### SSL/TLS
- **ssl_checker.py** - Check SSL certificate status and configuration across all zones
  ```bash
  python ssl_checker.py
  ```

- **custom_hostname_checker.py** - Check custom hostname SSL verification status
  ```bash
  python custom_hostname_checker.py example.com
  ```

### Cache Management
- **cache_purge.py** - Purge cache for specific URLs, files, or entire zones
  ```bash
  python cache_purge.py --domain example.com --everything
  python cache_purge.py --domain example.com --files https://example.com/style.css
  ```

### Analytics & Monitoring
- **analytics_reporter.py** - Generate analytics reports for bandwidth, requests, and threats
  ```bash
  python analytics_reporter.py example.com
  ```

- **firewall_events_monitor.py** - Monitor and analyze firewall events
  ```bash
  python firewall_events_monitor.py example.com
  ```

### Configuration Management
- **page_rules_manager.py** - Export and manage page rules
  ```bash
  python page_rules_manager.py example.com
  ```

- **rate_limit_rules.py** - Create and manage rate limiting rules
  ```bash
  python rate_limit_rules.py example.com
  ```

- **zone_settings_backup.py** - Backup and restore all zone settings
  ```bash
  python zone_settings_backup.py example.com
  ```

### Security
- **ip_access_rules.py** - Manage IP whitelist/blacklist rules
  ```bash
  python ip_access_rules.py example.com
  ```

- **security_level_auditor.py** - Audit security levels across all zones
  ```bash
  python security_level_auditor.py
  ```

### Advanced Features
- **worker_routes_manager.py** - List and manage Cloudflare Workers routes
  ```bash
  python worker_routes_manager.py example.com
  ```

- **load_balancer_manager.py** - Manage load balancers and pools
  ```bash
  python load_balancer_manager.py example.com
  ```

- **spectrum_app_manager.py** - Manage Spectrum applications (TCP/UDP proxy)
  ```bash
  python spectrum_app_manager.py example.com
  ```

- **argo_tunnel_inspector.py** - List and inspect Cloudflare Tunnels
  ```bash
  python argo_tunnel_inspector.py
  ```

## Prerequisites

All scripts require:
- Python 3.6+
- `requests` library: `pip install requests`
- Cloudflare API token set as environment variable: `export CLOUDFLARE_API_TOKEN="your_token"`

## API Token Permissions

Create a Cloudflare API token with these permissions:
- Zone - Zone - Read
- Zone - Zone Settings - Read/Edit
- Zone - DNS - Read/Edit
- Zone - Firewall Services - Read/Edit
- Zone - Analytics - Read
- Zone - Workers Routes - Read
- Account - Load Balancers - Read
- Account - Cloudflare Tunnel - Read

## Usage Patterns

### Export/Backup
Most scripts support exporting configurations to JSON:
```bash
python <script>.py <domain> > output.json
```

### Bulk Operations
Scripts can be combined with shell loops for bulk operations:
```bash
for domain in site1.com site2.com site3.com; do
    python ssl_checker.py $domain
done
```

### Integration with CI/CD
Scripts can be integrated into CI/CD pipelines:
```yaml
# Example GitHub Actions
- name: Backup DNS
  run: python useful-scripts/bulk_dns_manager.py --domain ${{ secrets.DOMAIN }} --export
```

## Security Best Practices

1. **Never commit API tokens** to version control
2. **Use environment variables** for credentials
3. **Restrict API token permissions** to minimum required
4. **Rotate tokens regularly** (quarterly recommended)
5. **Test in staging** before running on production zones

## Error Handling

All scripts include basic error handling. Common issues:

- **Authentication errors**: Check API token is valid and has required permissions
- **Zone not found**: Verify domain name is correct and exists in your account
- **Rate limiting**: Some operations may hit API rate limits; add delays between bulk operations
- **Feature not available**: Some features require specific Cloudflare plans (noted in script comments)

## Contributing

When adding new scripts:
1. Follow the existing naming convention
2. Include docstring with description and usage
3. Add error handling
4. Update this README
5. Use environment variables for credentials

## Support

For issues with Cloudflare API:
- [Cloudflare API Documentation](https://developers.cloudflare.com/api/)
- [Cloudflare Community](https://community.cloudflare.com/)

For script-specific issues, refer to the main project documentation.
