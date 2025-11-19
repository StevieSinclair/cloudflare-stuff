#!/usr/bin/env python3
"""
Cloudflare Rate Limiting Manager

Comprehensive tool for managing Cloudflare rate limiting rules including:
- Listing existing rules
- Creating new rate limit rules
- Applying pre-configured profiles
- Testing and dry-run capabilities
- Support for both legacy and advanced rate limiting APIs
"""

import os
import sys
import json
import requests
import argparse
from datetime import datetime


class RateLimitingManager:
    """Manager for Cloudflare rate limiting rules"""

    BASE_URL = "https://api.cloudflare.com/client/v4"

    def __init__(self, api_token=None, email=None, api_key=None):
        """Initialize with Cloudflare credentials"""
        self.api_token = api_token or os.getenv('CLOUDFLARE_API_TOKEN')
        self.email = email or os.getenv('CLOUDFLARE_EMAIL')
        self.api_key = api_key or os.getenv('CLOUDFLARE_API_KEY')

        if not self.api_token and not (self.email and self.api_key):
            raise ValueError(
                "Either CLOUDFLARE_API_TOKEN or both CLOUDFLARE_EMAIL "
                "and CLOUDFLARE_API_KEY must be provided"
            )

    def _headers(self):
        """Generate request headers with authentication"""
        if self.api_token:
            return {
                'Authorization': f'Bearer {self.api_token}',
                'Content-Type': 'application/json'
            }
        else:
            return {
                'X-Auth-Email': self.email,
                'X-Auth-Key': self.api_key,
                'Content-Type': 'application/json'
            }

    def _handle_response(self, response, error_message="API request failed"):
        """Handle API response and errors"""
        try:
            data = response.json()
            if not data.get('success', False):
                errors = data.get('errors', [])
                error_messages = [e.get('message', str(e)) for e in errors]
                raise Exception(f"{error_message}: {', '.join(error_messages)}")
            return data
        except json.JSONDecodeError:
            raise Exception(f"{error_message}: Invalid JSON response")

    def get_zone_id(self, domain):
        """Get zone ID for a domain"""
        response = requests.get(
            f"{self.BASE_URL}/zones?name={domain}",
            headers=self._headers()
        )
        data = self._handle_response(response, f"Failed to get zone ID for {domain}")

        if not data['result']:
            raise Exception(f"Zone not found for domain: {domain}")

        return data['result'][0]['id']

    def list_rate_limits_legacy(self, zone_id):
        """List legacy rate limiting rules"""
        response = requests.get(
            f"{self.BASE_URL}/zones/{zone_id}/rate_limits",
            headers=self._headers()
        )
        data = self._handle_response(response, "Failed to fetch legacy rate limits")
        return data['result']

    def list_rate_limits_advanced(self, zone_id):
        """List advanced rate limiting rules (WAF-based)"""
        response = requests.get(
            f"{self.BASE_URL}/zones/{zone_id}/rulesets/phases/http_ratelimit/entrypoint",
            headers=self._headers()
        )

        # Advanced rate limiting may not be configured yet
        if response.status_code == 404:
            return []

        data = self._handle_response(response, "Failed to fetch advanced rate limits")
        return data.get('result', {}).get('rules', [])

    def list_all_rate_limits(self, domain):
        """List all rate limiting rules (both legacy and advanced)"""
        zone_id = self.get_zone_id(domain)

        print(f"\n{'='*70}")
        print(f"Rate Limiting Rules for {domain}")
        print(f"Zone ID: {zone_id}")
        print(f"{'='*70}\n")

        # Legacy rate limits
        try:
            legacy_rules = self.list_rate_limits_legacy(zone_id)
            if legacy_rules:
                print(f"Legacy Rate Limiting Rules ({len(legacy_rules)}):")
                print("-" * 70)
                for rule in legacy_rules:
                    self._print_legacy_rule(rule)
            else:
                print("No legacy rate limiting rules found.\n")
        except Exception as e:
            print(f"Could not fetch legacy rate limits: {e}\n")

        # Advanced rate limits
        try:
            advanced_rules = self.list_rate_limits_advanced(zone_id)
            if advanced_rules:
                print(f"\nAdvanced Rate Limiting Rules ({len(advanced_rules)}):")
                print("-" * 70)
                for rule in advanced_rules:
                    self._print_advanced_rule(rule)
            else:
                print("\nNo advanced rate limiting rules found.\n")
        except Exception as e:
            print(f"Could not fetch advanced rate limits: {e}\n")

        return {
            'legacy': legacy_rules if 'legacy_rules' in locals() else [],
            'advanced': advanced_rules if 'advanced_rules' in locals() else []
        }

    def _print_legacy_rule(self, rule):
        """Print legacy rate limit rule details"""
        print(f"\nRule ID: {rule['id']}")
        print(f"Description: {rule.get('description', 'N/A')}")
        print(f"Threshold: {rule['threshold']} requests per {rule['period']}s")
        print(f"Action: {rule['action']['mode']}")

        if 'match' in rule:
            match = rule['match']
            if 'request' in match:
                print(f"Match URL: {match['request'].get('url', 'N/A')}")
                if 'methods' in match['request']:
                    print(f"Methods: {', '.join(match['request']['methods'])}")

        print(f"Disabled: {rule.get('disabled', False)}")

    def _print_advanced_rule(self, rule):
        """Print advanced rate limit rule details"""
        print(f"\nRule ID: {rule['id']}")
        print(f"Description: {rule.get('description', 'N/A')}")
        print(f"Expression: {rule.get('expression', 'N/A')}")

        if 'action_parameters' in rule:
            params = rule['action_parameters']
            if 'response' in params:
                resp = params['response']
                print(f"Action: {resp.get('status_code', 'N/A')}")

            # Rate limiting specific parameters
            if 'ratelimit' in params:
                rl = params['ratelimit']
                print(f"Requests: {rl.get('requests_per_period', 'N/A')} per {rl.get('period', 'N/A')}s")
                if 'characteristics' in rl:
                    print(f"Characteristics: {', '.join(rl['characteristics'])}")
                if 'mitigation_timeout' in rl:
                    print(f"Mitigation Timeout: {rl['mitigation_timeout']}s")

        print(f"Enabled: {rule.get('enabled', True)}")

    def create_legacy_rate_limit(self, zone_id, config):
        """Create a legacy rate limiting rule"""
        response = requests.post(
            f"{self.BASE_URL}/zones/{zone_id}/rate_limits",
            headers=self._headers(),
            json=config
        )
        data = self._handle_response(response, "Failed to create legacy rate limit")
        return data['result']

    def create_advanced_rate_limit(self, zone_id, config):
        """Create an advanced rate limiting rule"""
        # First, get existing ruleset or create new one
        response = requests.get(
            f"{self.BASE_URL}/zones/{zone_id}/rulesets/phases/http_ratelimit/entrypoint",
            headers=self._headers()
        )

        if response.status_code == 404:
            # Create new ruleset
            ruleset_data = {
                "name": "Rate limiting rules",
                "kind": "zone",
                "phase": "http_ratelimit",
                "rules": [config]
            }
            response = requests.post(
                f"{self.BASE_URL}/zones/{zone_id}/rulesets/phases/http_ratelimit/entrypoint",
                headers=self._headers(),
                json=ruleset_data
            )
        else:
            # Add to existing ruleset
            data = response.json()
            ruleset_id = data['result']['id']
            response = requests.post(
                f"{self.BASE_URL}/zones/{zone_id}/rulesets/{ruleset_id}/rules",
                headers=self._headers(),
                json=config
            )

        data = self._handle_response(response, "Failed to create advanced rate limit")
        return data['result']

    def apply_profile(self, domain, profile_path, dry_run=False):
        """Apply a rate limiting profile from JSON file"""
        zone_id = self.get_zone_id(domain)

        print(f"\n{'='*70}")
        print(f"Applying Rate Limiting Profile to {domain}")
        print(f"Profile: {profile_path}")
        if dry_run:
            print("DRY RUN MODE - No changes will be made")
        print(f"{'='*70}\n")

        # Load profile
        try:
            with open(profile_path, 'r') as f:
                profile = json.load(f)
        except FileNotFoundError:
            raise Exception(f"Profile file not found: {profile_path}")
        except json.JSONDecodeError as e:
            raise Exception(f"Invalid JSON in profile file: {e}")

        print(f"Profile Name: {profile.get('name', 'Unnamed')}")
        print(f"Description: {profile.get('description', 'N/A')}")
        print(f"Rules to apply: {len(profile.get('rules', []))}\n")

        # Apply each rule
        results = []
        for i, rule_config in enumerate(profile.get('rules', []), 1):
            print(f"Rule {i}: {rule_config.get('description', 'Unnamed rule')}")

            if dry_run:
                print(f"  [DRY RUN] Would create: {json.dumps(rule_config, indent=2)}")
                results.append({'status': 'dry_run', 'config': rule_config})
            else:
                try:
                    # Determine if legacy or advanced based on config structure
                    if 'expression' in rule_config:
                        result = self.create_advanced_rate_limit(zone_id, rule_config)
                        print(f"  ✓ Created advanced rate limit rule")
                    else:
                        result = self.create_legacy_rate_limit(zone_id, rule_config)
                        print(f"  ✓ Created legacy rate limit rule")

                    results.append({'status': 'success', 'result': result})
                except Exception as e:
                    print(f"  ✗ Failed: {e}")
                    results.append({'status': 'error', 'error': str(e)})

            print()

        # Summary
        print(f"{'='*70}")
        print("Summary:")
        if dry_run:
            print(f"  Total rules that would be created: {len(results)}")
        else:
            success = sum(1 for r in results if r['status'] == 'success')
            failed = sum(1 for r in results if r['status'] == 'error')
            print(f"  Successfully created: {success}")
            print(f"  Failed: {failed}")
        print(f"{'='*70}\n")

        return results

    def delete_rate_limit(self, domain, rule_id, rule_type='legacy'):
        """Delete a rate limiting rule"""
        zone_id = self.get_zone_id(domain)

        if rule_type == 'legacy':
            response = requests.delete(
                f"{self.BASE_URL}/zones/{zone_id}/rate_limits/{rule_id}",
                headers=self._headers()
            )
        else:
            # For advanced rules, need to get ruleset first
            response = requests.get(
                f"{self.BASE_URL}/zones/{zone_id}/rulesets/phases/http_ratelimit/entrypoint",
                headers=self._headers()
            )
            data = self._handle_response(response)
            ruleset_id = data['result']['id']

            response = requests.delete(
                f"{self.BASE_URL}/zones/{zone_id}/rulesets/{ruleset_id}/rules/{rule_id}",
                headers=self._headers()
            )

        self._handle_response(response, f"Failed to delete rate limit rule {rule_id}")
        print(f"✓ Successfully deleted rate limit rule: {rule_id}")

    def export_config(self, domain, output_file):
        """Export current rate limiting configuration to JSON file"""
        rules = self.list_all_rate_limits(domain)

        export_data = {
            'domain': domain,
            'exported_at': datetime.utcnow().isoformat(),
            'legacy_rules': rules.get('legacy', []),
            'advanced_rules': rules.get('advanced', [])
        }

        with open(output_file, 'w') as f:
            json.dump(export_data, f, indent=2)

        print(f"\n✓ Configuration exported to: {output_file}")


def main():
    parser = argparse.ArgumentParser(
        description='Manage Cloudflare rate limiting rules',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # List all rate limiting rules
  %(prog)s --domain example.com --list

  # Apply a profile
  %(prog)s --domain example.com --profile rate-limit-profiles/api-protection.json

  # Dry run (test without applying)
  %(prog)s --domain example.com --profile rate-limit-profiles/production.json --dry-run

  # Delete a rule
  %(prog)s --domain example.com --delete RULE_ID --type legacy

  # Export current configuration
  %(prog)s --domain example.com --export output.json
        """
    )

    parser.add_argument('--domain', required=True, help='Domain name')
    parser.add_argument('--list', action='store_true', help='List all rate limiting rules')
    parser.add_argument('--profile', help='Path to rate limiting profile JSON file')
    parser.add_argument('--dry-run', action='store_true', help='Test without making changes')
    parser.add_argument('--delete', help='Delete rate limit rule by ID')
    parser.add_argument('--type', choices=['legacy', 'advanced'], default='legacy',
                       help='Rule type for delete operation')
    parser.add_argument('--export', help='Export configuration to JSON file')

    args = parser.parse_args()

    try:
        manager = RateLimitingManager()

        if args.list:
            manager.list_all_rate_limits(args.domain)

        elif args.profile:
            manager.apply_profile(args.domain, args.profile, args.dry_run)

        elif args.delete:
            manager.delete_rate_limit(args.domain, args.delete, args.type)

        elif args.export:
            manager.export_config(args.domain, args.export)

        else:
            parser.print_help()

    except Exception as e:
        print(f"\n❌ Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
