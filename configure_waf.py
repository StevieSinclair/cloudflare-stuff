#!/usr/bin/env python3
"""
Cloudflare WAF Configuration Script

This script configures WAF (Web Application Firewall) settings for specific domains.
It can set WAF package settings, sensitivity levels, and action modes.
"""

import os
import sys
import json
import requests
import argparse
from typing import List, Dict, Optional


class CloudflareWAFManager:
    """Manager for Cloudflare WAF configurations"""

    BASE_URL = "https://api.cloudflare.com/client/v4"

    def __init__(self, api_token: Optional[str] = None, api_email: Optional[str] = None, api_key: Optional[str] = None):
        """
        Initialize Cloudflare WAF manager with API credentials.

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

    def _make_request(self, endpoint: str, method: str = 'GET', params: Optional[Dict] = None, data: Optional[Dict] = None) -> Dict:
        """
        Make API request to Cloudflare.

        Args:
            endpoint: API endpoint
            method: HTTP method
            params: Query parameters
            data: Request body data

        Returns:
            API response data
        """
        url = f"{self.BASE_URL}/{endpoint}"

        try:
            response = requests.request(
                method=method,
                url=url,
                headers=self._get_headers(),
                params=params,
                json=data
            )
            response.raise_for_status()
            api_response = response.json()

            if not api_response.get('success'):
                errors = api_response.get('errors', [])
                raise Exception(f"API request failed: {errors}")

            return api_response

        except requests.exceptions.RequestException as e:
            print(f"Error making request to {endpoint}: {e}", file=sys.stderr)
            raise

    def get_zone_id(self, domain_name: str) -> Optional[str]:
        """
        Get zone ID for a domain name.

        Args:
            domain_name: Domain name to look up

        Returns:
            Zone ID or None if not found
        """
        endpoint = "zones"
        params = {'name': domain_name}
        response = self._make_request(endpoint, params=params)

        zones = response.get('result', [])
        if zones:
            return zones[0]['id']
        return None

    def get_waf_packages(self, zone_id: str) -> List[Dict]:
        """
        Get WAF packages for a zone.

        Args:
            zone_id: Cloudflare zone ID

        Returns:
            List of WAF packages
        """
        endpoint = f"zones/{zone_id}/firewall/waf/packages"
        response = self._make_request(endpoint)
        return response.get('result', [])

    def update_waf_package(self, zone_id: str, package_id: str, sensitivity: str = None, action_mode: str = None) -> Dict:
        """
        Update WAF package settings.

        Args:
            zone_id: Cloudflare zone ID
            package_id: WAF package ID
            sensitivity: Sensitivity level (low, medium, high, off)
            action_mode: Action mode (simulate, block, challenge)

        Returns:
            Updated package information
        """
        endpoint = f"zones/{zone_id}/firewall/waf/packages/{package_id}"
        data = {}

        if sensitivity:
            data['sensitivity'] = sensitivity
        if action_mode:
            data['action_mode'] = action_mode

        if not data:
            raise ValueError("Either sensitivity or action_mode must be provided")

        response = self._make_request(endpoint, method='PATCH', data=data)
        return response.get('result', {})

    def get_waf_rules(self, zone_id: str, package_id: str) -> List[Dict]:
        """
        Get WAF rules for a package.

        Args:
            zone_id: Cloudflare zone ID
            package_id: WAF package ID

        Returns:
            List of WAF rules
        """
        endpoint = f"zones/{zone_id}/firewall/waf/packages/{package_id}/rules"
        all_rules = []
        page = 1
        per_page = 100

        while True:
            params = {'page': page, 'per_page': per_page}
            response = self._make_request(endpoint, params=params)
            rules = response.get('result', [])
            all_rules.extend(rules)

            result_info = response.get('result_info', {})
            if page >= result_info.get('total_pages', 1):
                break
            page += 1

        return all_rules

    def update_waf_rule(self, zone_id: str, package_id: str, rule_id: str, mode: str) -> Dict:
        """
        Update WAF rule mode.

        Args:
            zone_id: Cloudflare zone ID
            package_id: WAF package ID
            rule_id: WAF rule ID
            mode: Rule mode (default, disable, simulate, block, challenge, on)

        Returns:
            Updated rule information
        """
        endpoint = f"zones/{zone_id}/firewall/waf/packages/{package_id}/rules/{rule_id}"
        data = {'mode': mode}

        response = self._make_request(endpoint, method='PATCH', data=data)
        return response.get('result', {})

    def update_waf_rules_bulk(self, zone_id: str, package_id: str, rules: List[Dict]) -> List[Dict]:
        """
        Update multiple WAF rules at once.

        Args:
            zone_id: Cloudflare zone ID
            package_id: WAF package ID
            rules: List of rule updates [{"id": "rule_id", "mode": "block"}, ...]

        Returns:
            List of updated rules
        """
        updated_rules = []
        for rule in rules:
            try:
                updated = self.update_waf_rule(zone_id, package_id, rule['id'], rule['mode'])
                updated_rules.append(updated)
                print(f"  ✓ Updated rule {rule['id']} to mode: {rule['mode']}")
            except Exception as e:
                print(f"  ✗ Failed to update rule {rule['id']}: {e}", file=sys.stderr)

        return updated_rules

    def configure_waf_from_profile(self, zone_id: str, profile: Dict) -> Dict:
        """
        Configure WAF settings based on a profile.

        Args:
            zone_id: Cloudflare zone ID
            profile: Configuration profile dictionary

        Returns:
            Configuration results
        """
        results = {
            'zone_id': zone_id,
            'packages_updated': [],
            'rules_updated': [],
            'errors': []
        }

        # Get available WAF packages
        packages = self.get_waf_packages(zone_id)

        if not packages:
            results['errors'].append("No WAF packages available for this zone")
            return results

        # Update package settings
        package_config = profile.get('waf_package', {})
        if package_config:
            for package in packages:
                try:
                    sensitivity = package_config.get('sensitivity')
                    action_mode = package_config.get('action_mode')

                    if sensitivity or action_mode:
                        updated = self.update_waf_package(
                            zone_id,
                            package['id'],
                            sensitivity=sensitivity,
                            action_mode=action_mode
                        )
                        results['packages_updated'].append({
                            'package_id': package['id'],
                            'name': package['name'],
                            'sensitivity': updated.get('sensitivity'),
                            'action_mode': updated.get('action_mode')
                        })
                        print(f"  ✓ Updated WAF package: {package['name']}")
                except Exception as e:
                    error_msg = f"Failed to update package {package['id']}: {e}"
                    results['errors'].append(error_msg)
                    print(f"  ✗ {error_msg}", file=sys.stderr)

        # Update specific rules if configured
        rules_config = profile.get('waf_rules', [])
        if rules_config and packages:
            for package in packages:
                package_rules = self.get_waf_rules(zone_id, package['id'])

                for rule_config in rules_config:
                    rule_id = rule_config.get('id')
                    rule_pattern = rule_config.get('pattern')
                    mode = rule_config.get('mode')

                    # Find matching rules
                    matching_rules = []
                    if rule_id:
                        matching_rules = [r for r in package_rules if r['id'] == rule_id]
                    elif rule_pattern:
                        matching_rules = [r for r in package_rules if rule_pattern.lower() in r.get('description', '').lower()]

                    # Update matching rules
                    for rule in matching_rules:
                        try:
                            updated = self.update_waf_rule(zone_id, package['id'], rule['id'], mode)
                            results['rules_updated'].append({
                                'rule_id': rule['id'],
                                'description': rule.get('description'),
                                'mode': mode
                            })
                        except Exception as e:
                            error_msg = f"Failed to update rule {rule['id']}: {e}"
                            results['errors'].append(error_msg)

        return results


def load_profile(profile_path: str) -> Dict:
    """Load WAF configuration profile from JSON file"""
    with open(profile_path, 'r') as f:
        return json.load(f)


def main():
    """Main execution function"""
    parser = argparse.ArgumentParser(
        description='Configure Cloudflare WAF settings for domains',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Configure WAF for a single domain using a profile
  python3 configure_waf.py --domain example.com --profile profiles/production.json

  # Configure WAF for multiple domains
  python3 configure_waf.py --domain example.com staging.example.com --profile profiles/staging.json

  # Update WAF package sensitivity
  python3 configure_waf.py --domain example.com --sensitivity high --action-mode block
        """
    )

    parser.add_argument('--domain', '-d', nargs='+', required=True,
                        help='Domain name(s) to configure')
    parser.add_argument('--profile', '-p', type=str,
                        help='Path to WAF configuration profile JSON file')
    parser.add_argument('--sensitivity', '-s', choices=['low', 'medium', 'high', 'off'],
                        help='WAF sensitivity level')
    parser.add_argument('--action-mode', '-a', choices=['simulate', 'block', 'challenge'],
                        help='WAF action mode')
    parser.add_argument('--output', '-o', type=str,
                        help='Output file for configuration results (JSON)')

    args = parser.parse_args()

    print("=" * 70)
    print("Cloudflare WAF Configuration")
    print("=" * 70)

    try:
        manager = CloudflareWAFManager()

        # Build profile from arguments or file
        if args.profile:
            print(f"\nLoading profile from: {args.profile}")
            profile = load_profile(args.profile)
        else:
            profile = {
                'waf_package': {}
            }
            if args.sensitivity:
                profile['waf_package']['sensitivity'] = args.sensitivity
            if args.action_mode:
                profile['waf_package']['action_mode'] = args.action_mode

            if not profile['waf_package']:
                print("Error: Either --profile or --sensitivity/--action-mode must be provided", file=sys.stderr)
                sys.exit(1)

        all_results = []

        # Configure each domain
        for domain in args.domain:
            print(f"\n{'=' * 70}")
            print(f"Configuring WAF for: {domain}")
            print(f"{'=' * 70}")

            # Get zone ID
            print(f"\nLooking up zone ID for {domain}...")
            zone_id = manager.get_zone_id(domain)

            if not zone_id:
                print(f"Error: Domain {domain} not found in your Cloudflare account", file=sys.stderr)
                continue

            print(f"Zone ID: {zone_id}")

            # Apply configuration
            print(f"\nApplying WAF configuration...")
            results = manager.configure_waf_from_profile(zone_id, profile)
            results['domain'] = domain
            all_results.append(results)

            # Print summary
            print(f"\n--- Configuration Summary for {domain} ---")
            print(f"Packages updated: {len(results['packages_updated'])}")
            print(f"Rules updated: {len(results['rules_updated'])}")
            if results['errors']:
                print(f"Errors: {len(results['errors'])}")
                for error in results['errors']:
                    print(f"  - {error}")

        # Save results if output file specified
        if args.output:
            with open(args.output, 'w') as f:
                json.dump(all_results, f, indent=2)
            print(f"\nConfiguration results saved to: {args.output}")

        print("\n" + "=" * 70)
        print("WAF configuration complete!")
        print("=" * 70)

    except ValueError as e:
        print(f"Configuration Error: {e}", file=sys.stderr)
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
