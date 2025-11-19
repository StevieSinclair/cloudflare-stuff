#!/usr/bin/env python3
"""
Cloudflare Security Configuration Checker

This script checks security configurations for Cloudflare domains including:
- Bot Management/Detection
- WAF (Web Application Firewall) settings
- Custom firewall rules
- Rate limiting rules
- Security level settings
"""

import os
import sys
import json
import requests
from typing import List, Dict, Optional
from datetime import datetime


class CloudflareSecurityChecker:
    """Client for checking Cloudflare security configurations"""

    BASE_URL = "https://api.cloudflare.com/client/v4"

    def __init__(self, api_token: Optional[str] = None, api_email: Optional[str] = None, api_key: Optional[str] = None):
        """
        Initialize Cloudflare security checker with API credentials.

        Args:
            api_token: Cloudflare API Token (preferred method)
            api_email: Cloudflare account email (for legacy auth)
            api_key: Cloudflare API Key (for legacy auth)
        """
        self.api_token = api_token or os.getenv('CLOUDFLARE_API_TOKEN')
        self.api_email = api_email or os.getenv('CLOUDFLARE_EMAIL')
        self.api_key = api_key or os.getenv('CLOUDFLARE_API_KEY')

        if not self.api_token and not (self.api_email and self.api_key):
            raise ValueError(
                "Either CLOUDFLARE_API_TOKEN or both CLOUDFLARE_EMAIL and "
                "CLOUDFLARE_API_KEY must be provided"
            )

    def _get_headers(self) -> Dict[str, str]:
        """Get authentication headers for API requests"""
        if self.api_token:
            return {
                'Authorization': f'Bearer {self.api_token}',
                'Content-Type': 'application/json'
            }
        else:
            return {
                'X-Auth-Email': self.api_email,
                'X-Auth-Key': self.api_key,
                'Content-Type': 'application/json'
            }

    def _make_request(self, endpoint: str, method: str = 'GET', params: Optional[Dict] = None) -> Dict:
        """
        Make API request to Cloudflare.

        Args:
            endpoint: API endpoint
            method: HTTP method
            params: Query parameters

        Returns:
            API response data
        """
        url = f"{self.BASE_URL}/{endpoint}"

        try:
            response = requests.request(
                method=method,
                url=url,
                headers=self._get_headers(),
                params=params
            )
            response.raise_for_status()
            data = response.json()

            if not data.get('success'):
                errors = data.get('errors', [])
                # Some endpoints return errors for features not available on plan
                return {'result': None, 'errors': errors}

            return data

        except requests.exceptions.RequestException as e:
            print(f"Error making request to {endpoint}: {e}", file=sys.stderr)
            return {'result': None, 'errors': [str(e)]}

    def get_zone_settings(self, zone_id: str) -> Dict:
        """Get general zone settings including security level"""
        endpoint = f"zones/{zone_id}/settings"
        response = self._make_request(endpoint)

        settings = {}
        if response.get('result'):
            for setting in response['result']:
                settings[setting['id']] = {
                    'value': setting.get('value'),
                    'editable': setting.get('editable'),
                    'modified_on': setting.get('modified_on')
                }

        return settings

    def get_bot_management(self, zone_id: str) -> Dict:
        """Check Bot Management configuration"""
        endpoint = f"zones/{zone_id}/bot_management"
        response = self._make_request(endpoint)

        return {
            'enabled': response.get('result') is not None,
            'config': response.get('result'),
            'errors': response.get('errors', [])
        }

    def get_firewall_rules(self, zone_id: str) -> List[Dict]:
        """Get custom firewall rules"""
        endpoint = f"zones/{zone_id}/firewall/rules"
        response = self._make_request(endpoint)

        rules = response.get('result', [])
        formatted_rules = []

        for rule in rules:
            formatted_rules.append({
                'id': rule.get('id'),
                'description': rule.get('description'),
                'action': rule.get('action'),
                'filter': rule.get('filter', {}).get('expression'),
                'enabled': rule.get('paused') == False,
                'priority': rule.get('priority'),
                'created_on': rule.get('created_on'),
                'modified_on': rule.get('modified_on')
            })

        return formatted_rules

    def get_waf_packages(self, zone_id: str) -> List[Dict]:
        """Get WAF managed rulesets (packages)"""
        endpoint = f"zones/{zone_id}/firewall/waf/packages"
        response = self._make_request(endpoint)

        packages = response.get('result', [])
        formatted_packages = []

        for pkg in packages:
            formatted_packages.append({
                'id': pkg.get('id'),
                'name': pkg.get('name'),
                'description': pkg.get('description'),
                'detection_mode': pkg.get('detection_mode'),
                'sensitivity': pkg.get('sensitivity'),
                'action_mode': pkg.get('action_mode')
            })

        return formatted_packages

    def get_rate_limits(self, zone_id: str) -> List[Dict]:
        """Get rate limiting rules"""
        endpoint = f"zones/{zone_id}/rate_limits"
        response = self._make_request(endpoint)

        rules = response.get('result', [])
        formatted_rules = []

        for rule in rules:
            formatted_rules.append({
                'id': rule.get('id'),
                'description': rule.get('description'),
                'threshold': rule.get('threshold'),
                'period': rule.get('period'),
                'action': rule.get('action'),
                'enabled': rule.get('disabled') == False,
                'match': rule.get('match')
            })

        return formatted_rules

    def get_waf_rules(self, zone_id: str, package_id: str) -> Dict:
        """Get WAF rules for a specific package"""
        endpoint = f"zones/{zone_id}/firewall/waf/packages/{package_id}/rules"
        params = {'per_page': 100}
        response = self._make_request(endpoint, params=params)

        rules = response.get('result', [])

        enabled_count = sum(1 for r in rules if r.get('mode') not in ['default', 'disable'])

        return {
            'total': len(rules),
            'enabled': enabled_count,
            'package_id': package_id
        }

    def check_zone_security(self, zone_id: str, zone_name: str) -> Dict:
        """
        Comprehensive security check for a zone.

        Args:
            zone_id: Cloudflare zone ID
            zone_name: Domain name

        Returns:
            Dictionary containing all security configurations
        """
        print(f"\nChecking security configuration for: {zone_name}")
        print("-" * 70)

        security_config = {
            'zone_id': zone_id,
            'zone_name': zone_name,
            'checked_at': datetime.utcnow().isoformat(),
            'settings': {},
            'bot_management': {},
            'firewall_rules': [],
            'waf_packages': [],
            'waf_rules_summary': [],
            'rate_limits': []
        }

        # Get zone settings
        print("  - Fetching zone settings...")
        settings = self.get_zone_settings(zone_id)
        security_config['settings'] = {
            'security_level': settings.get('security_level', {}).get('value'),
            'browser_check': settings.get('browser_check', {}).get('value'),
            'challenge_ttl': settings.get('challenge_ttl', {}).get('value'),
            'privacy_pass': settings.get('privacy_pass', {}).get('value'),
            'security_header': settings.get('security_header', {}).get('value'),
            'ssl': settings.get('ssl', {}).get('value'),
            'always_use_https': settings.get('always_use_https', {}).get('value'),
            'opportunistic_encryption': settings.get('opportunistic_encryption', {}).get('value'),
        }

        # Check Bot Management
        print("  - Checking Bot Management...")
        security_config['bot_management'] = self.get_bot_management(zone_id)

        # Get Firewall Rules
        print("  - Fetching custom firewall rules...")
        security_config['firewall_rules'] = self.get_firewall_rules(zone_id)

        # Get WAF Packages
        print("  - Fetching WAF packages...")
        waf_packages = self.get_waf_packages(zone_id)
        security_config['waf_packages'] = waf_packages

        # Get WAF rules summary for each package
        if waf_packages:
            print("  - Fetching WAF rules summary...")
            for pkg in waf_packages:
                rules_summary = self.get_waf_rules(zone_id, pkg['id'])
                security_config['waf_rules_summary'].append(rules_summary)

        # Get Rate Limits
        print("  - Fetching rate limiting rules...")
        security_config['rate_limits'] = self.get_rate_limits(zone_id)

        return security_config


def print_security_summary(config: Dict):
    """Print a human-readable summary of security configuration"""
    print(f"\n{'=' * 70}")
    print(f"Security Summary for: {config['zone_name']}")
    print(f"{'=' * 70}")

    # General Settings
    print("\n[General Security Settings]")
    settings = config['settings']
    print(f"  Security Level: {settings.get('security_level', 'N/A')}")
    print(f"  Browser Integrity Check: {settings.get('browser_check', 'N/A')}")
    print(f"  Challenge TTL: {settings.get('challenge_ttl', 'N/A')} seconds")
    print(f"  SSL Mode: {settings.get('ssl', 'N/A')}")
    print(f"  Always Use HTTPS: {settings.get('always_use_https', 'N/A')}")

    # Bot Management
    print("\n[Bot Management]")
    bot_mgmt = config['bot_management']
    if bot_mgmt.get('enabled') and bot_mgmt.get('config'):
        print(f"  Status: ENABLED")
        if bot_mgmt['config']:
            print(f"  Configuration: {json.dumps(bot_mgmt['config'], indent=4)}")
    else:
        print(f"  Status: NOT ENABLED or NOT AVAILABLE")
        if bot_mgmt.get('errors'):
            print(f"  Note: {bot_mgmt['errors']}")

    # Firewall Rules
    print("\n[Custom Firewall Rules]")
    fw_rules = config['firewall_rules']
    if fw_rules:
        print(f"  Total Rules: {len(fw_rules)}")
        enabled_rules = [r for r in fw_rules if r['enabled']]
        print(f"  Enabled Rules: {len(enabled_rules)}")
        for rule in fw_rules:
            status = "ENABLED" if rule['enabled'] else "DISABLED"
            print(f"\n  - [{status}] {rule['description'] or 'No description'}")
            print(f"    Action: {rule['action']}")
            print(f"    Expression: {rule['filter']}")
    else:
        print("  No custom firewall rules configured")

    # WAF
    print("\n[WAF (Web Application Firewall)]")
    waf_packages = config['waf_packages']
    if waf_packages:
        print(f"  Total Packages: {len(waf_packages)}")
        for pkg in waf_packages:
            print(f"\n  - {pkg['name']}")
            print(f"    Mode: {pkg.get('detection_mode', 'N/A')}")
            print(f"    Sensitivity: {pkg.get('sensitivity', 'N/A')}")
            print(f"    Action: {pkg.get('action_mode', 'N/A')}")

        # WAF Rules Summary
        waf_summary = config['waf_rules_summary']
        if waf_summary:
            print("\n  WAF Rules Summary:")
            for summary in waf_summary:
                print(f"    Package: {summary['package_id']}")
                print(f"      Total Rules: {summary['total']}")
                print(f"      Active Rules: {summary['enabled']}")
    else:
        print("  No WAF packages configured or available")

    # Rate Limiting
    print("\n[Rate Limiting Rules]")
    rate_limits = config['rate_limits']
    if rate_limits:
        print(f"  Total Rules: {len(rate_limits)}")
        enabled_rl = [r for r in rate_limits if r['enabled']]
        print(f"  Enabled Rules: {len(enabled_rl)}")
        for rule in rate_limits:
            status = "ENABLED" if rule['enabled'] else "DISABLED"
            print(f"\n  - [{status}] {rule.get('description', 'No description')}")
            print(f"    Threshold: {rule['threshold']} requests per {rule['period']} seconds")
            print(f"    Action: {rule['action'].get('mode', 'N/A')}")
    else:
        print("  No rate limiting rules configured")

    print(f"\n{'=' * 70}\n")


def main():
    """Main execution function"""
    print("=" * 70)
    print("Cloudflare Security Configuration Checker")
    print("=" * 70)

    try:
        # Initialize checker
        checker = CloudflareSecurityChecker()

        # Check if domains file exists
        domains_file = 'cloudflare_domains.json'
        if not os.path.exists(domains_file):
            print(f"\nError: {domains_file} not found.", file=sys.stderr)
            print("Please run enumerate_domains.py first to generate the domains list.", file=sys.stderr)
            sys.exit(1)

        # Load domains
        with open(domains_file, 'r') as f:
            domains = json.load(f)

        if not domains:
            print("No domains found in the domains file.")
            return

        print(f"\nFound {len(domains)} domain(s) to check")

        # Check security for each domain
        all_configs = []
        for domain in domains:
            zone_id = domain['id']
            zone_name = domain['name']

            config = checker.check_zone_security(zone_id, zone_name)
            all_configs.append(config)

            # Print summary for this domain
            print_security_summary(config)

        # Save detailed results to JSON
        output_file = 'cloudflare_security_config.json'
        with open(output_file, 'w') as f:
            json.dump(all_configs, f, indent=2)

        print(f"\nDetailed security configuration saved to: {output_file}")

    except ValueError as e:
        print(f"Configuration Error: {e}", file=sys.stderr)
        print("\nPlease set one of the following:", file=sys.stderr)
        print("  - CLOUDFLARE_API_TOKEN environment variable", file=sys.stderr)
        print("  - CLOUDFLARE_EMAIL and CLOUDFLARE_API_KEY environment variables", file=sys.stderr)
        sys.exit(1)
    except FileNotFoundError as e:
        print(f"File Error: {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
