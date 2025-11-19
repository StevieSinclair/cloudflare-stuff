#!/usr/bin/env python3
"""
Cloudflare Custom Firewall Rules Manager

Manage custom firewall rules with templates for common use cases.
Supports creating, listing, updating, deleting, and bulk operations.
"""

import os
import sys
import json
import argparse
import requests
from typing import List, Dict, Optional


class CustomRulesManager:
    """Manager for Cloudflare custom firewall rules"""

    BASE_URL = "https://api.cloudflare.com/client/v4"

    # Rule templates for common scenarios
    TEMPLATES = {
        "block_country": {
            "name": "Block Country",
            "description": "Block traffic from specific country",
            "expression": '(ip.geoip.country eq "{country}")',
            "action": "block"
        },
        "allow_country": {
            "name": "Allow Country",
            "description": "Allow traffic only from specific country",
            "expression": '(ip.geoip.country ne "{country}")',
            "action": "block"
        },
        "block_ip_range": {
            "name": "Block IP Range",
            "description": "Block specific IP range",
            "expression": '(ip.src in {{{ip_range}}})',
            "action": "block"
        },
        "allow_ip_range": {
            "name": "Allow IP Range (Whitelist)",
            "description": "Allow specific IPs to bypass all rules",
            "expression": '(ip.src in {{{ip_range}}})',
            "action": "allow"
        },
        "rate_limit_path": {
            "name": "Rate Limit Specific Path",
            "description": "Rate limit requests to specific path",
            "expression": '(http.request.uri.path eq "{path}")',
            "action": "challenge"
        },
        "block_user_agent": {
            "name": "Block User Agent",
            "description": "Block specific user agent",
            "expression": '(http.user_agent contains "{user_agent}")',
            "action": "block"
        },
        "block_empty_user_agent": {
            "name": "Block Empty User Agent",
            "description": "Block requests with empty user agent",
            "expression": '(http.user_agent eq "")',
            "action": "block"
        },
        "challenge_suspicious_paths": {
            "name": "Challenge Admin Paths",
            "description": "Challenge requests to admin paths",
            "expression": '(http.request.uri.path contains "/admin" or http.request.uri.path contains "/wp-admin")',
            "action": "challenge"
        },
        "block_sql_injection_attempt": {
            "name": "Block SQL Injection Patterns",
            "description": "Block common SQL injection patterns in query string",
            "expression": '(http.request.uri.query contains "union select" or http.request.uri.query contains "drop table")',
            "action": "block"
        },
        "challenge_non_browser": {
            "name": "Challenge Non-Browser Traffic",
            "description": "Challenge requests without browser characteristics",
            "expression": '(not cf.client.bot and http.user_agent contains "curl" or http.user_agent contains "wget" or http.user_agent contains "python")',
            "action": "challenge"
        },
        "allow_verified_bots": {
            "name": "Allow Verified Bots",
            "description": "Allow verified good bots (Google, Bing, etc.)",
            "expression": '(cf.client.bot)',
            "action": "allow"
        },
        "block_tor": {
            "name": "Block Tor Network",
            "description": "Block traffic from Tor exit nodes",
            "expression": '(cf.threat_score > 10 and ip.geoip.is_tor)',
            "action": "block"
        },
        "challenge_high_threat_score": {
            "name": "Challenge High Threat Score",
            "description": "Challenge visitors with high threat score",
            "expression": '(cf.threat_score > 50)',
            "action": "challenge"
        },
        "protect_api_endpoint": {
            "name": "Protect API Endpoint",
            "description": "Protect API with authentication check",
            "expression": '(http.request.uri.path contains "/api/" and not http.request.headers["authorization"][0] eq "")',
            "action": "block"
        },
        "block_file_extensions": {
            "name": "Block File Extensions",
            "description": "Block access to sensitive file extensions",
            "expression": '(http.request.uri.path contains ".env" or http.request.uri.path contains ".git" or http.request.uri.path contains ".sql")',
            "action": "block"
        }
    }

    def __init__(self, api_token: Optional[str] = None):
        """Initialize with API token"""
        self.api_token = api_token or os.getenv('CLOUDFLARE_API_TOKEN')
        if not self.api_token:
            raise ValueError("CLOUDFLARE_API_TOKEN must be provided")

    def _headers(self) -> Dict[str, str]:
        """Get API headers"""
        return {
            'Authorization': f'Bearer {self.api_token}',
            'Content-Type': 'application/json'
        }

    def _make_request(self, endpoint: str, method: str = 'GET', data: Optional[Dict] = None) -> Dict:
        """Make API request"""
        url = f"{self.BASE_URL}/{endpoint}"
        try:
            response = requests.request(
                method=method,
                url=url,
                headers=self._headers(),
                json=data
            )
            response.raise_for_status()
            api_response = response.json()

            if not api_response.get('success'):
                errors = api_response.get('errors', [])
                raise Exception(f"API request failed: {errors}")

            return api_response

        except requests.exceptions.RequestException as e:
            print(f"Error: {e}", file=sys.stderr)
            raise

    def get_zone_id(self, domain: str) -> Optional[str]:
        """Get zone ID for domain"""
        response = self._make_request("zones", params={'name': domain})
        zones = response.get('result', [])
        return zones[0]['id'] if zones else None

    def list_rules(self, zone_id: str) -> List[Dict]:
        """List all custom firewall rules"""
        response = self._make_request(f"zones/{zone_id}/firewall/rules")
        return response.get('result', [])

    def get_rule(self, zone_id: str, rule_id: str) -> Dict:
        """Get specific rule"""
        response = self._make_request(f"zones/{zone_id}/firewall/rules/{rule_id}")
        return response.get('result', {})

    def create_rule(self, zone_id: str, expression: str, action: str, description: str = "", priority: int = None) -> Dict:
        """Create a custom firewall rule"""
        # First create a filter
        filter_data = {
            "expression": expression,
            "description": f"Filter for: {description}" if description else "Custom filter"
        }

        filter_response = self._make_request(
            f"zones/{zone_id}/filters",
            method='POST',
            data=[filter_data]
        )

        if not filter_response.get('result'):
            raise Exception("Failed to create filter")

        filter_id = filter_response['result'][0]['id']

        # Create the firewall rule
        rule_data = {
            "filter": {"id": filter_id},
            "action": action,
            "description": description
        }

        if priority is not None:
            rule_data["priority"] = priority

        rule_response = self._make_request(
            f"zones/{zone_id}/firewall/rules",
            method='POST',
            data=[rule_data]
        )

        return rule_response.get('result', [{}])[0]

    def update_rule(self, zone_id: str, rule_id: str, expression: str = None, action: str = None, description: str = None, enabled: bool = None) -> Dict:
        """Update existing rule"""
        # Get current rule
        rule = self.get_rule(zone_id, rule_id)
        filter_id = rule['filter']['id']

        # Update filter if expression changed
        if expression:
            filter_data = {"expression": expression}
            self._make_request(
                f"zones/{zone_id}/filters/{filter_id}",
                method='PUT',
                data=filter_data
            )

        # Update rule
        rule_data = {}
        if action:
            rule_data['action'] = action
        if description:
            rule_data['description'] = description
        if enabled is not None:
            rule_data['paused'] = not enabled

        if rule_data:
            response = self._make_request(
                f"zones/{zone_id}/firewall/rules/{rule_id}",
                method='PUT',
                data=rule_data
            )
            return response.get('result', {})

        return rule

    def delete_rule(self, zone_id: str, rule_id: str) -> bool:
        """Delete a rule"""
        try:
            self._make_request(
                f"zones/{zone_id}/firewall/rules/{rule_id}",
                method='DELETE'
            )
            return True
        except Exception as e:
            print(f"Failed to delete rule: {e}", file=sys.stderr)
            return False

    def enable_rule(self, zone_id: str, rule_id: str) -> Dict:
        """Enable a rule"""
        return self.update_rule(zone_id, rule_id, enabled=True)

    def disable_rule(self, zone_id: str, rule_id: str) -> Dict:
        """Disable a rule"""
        return self.update_rule(zone_id, rule_id, enabled=False)

    def list_templates(self) -> Dict:
        """List available rule templates"""
        return self.TEMPLATES

    def create_from_template(self, zone_id: str, template_name: str, **kwargs) -> Dict:
        """Create rule from template"""
        if template_name not in self.TEMPLATES:
            raise ValueError(f"Template '{template_name}' not found")

        template = self.TEMPLATES[template_name].copy()

        # Replace placeholders
        expression = template['expression'].format(**kwargs)
        description = kwargs.get('description', template['description'])
        action = kwargs.get('action', template['action'])

        return self.create_rule(zone_id, expression, action, description)

    def export_rules(self, zone_id: str, output_file: str):
        """Export rules to JSON file"""
        rules = self.list_rules(zone_id)
        with open(output_file, 'w') as f:
            json.dump(rules, f, indent=2)
        return len(rules)

    def import_rules(self, zone_id: str, input_file: str, dry_run: bool = False) -> List[Dict]:
        """Import rules from JSON file"""
        with open(input_file, 'r') as f:
            rules = json.load(f)

        created_rules = []
        for rule in rules:
            if dry_run:
                print(f"[DRY RUN] Would create: {rule.get('description')}")
                continue

            try:
                created = self.create_rule(
                    zone_id,
                    rule['filter']['expression'],
                    rule['action'],
                    rule.get('description', ''),
                    rule.get('priority')
                )
                created_rules.append(created)
                print(f"✓ Created: {rule.get('description')}")
            except Exception as e:
                print(f"✗ Failed to create rule: {e}", file=sys.stderr)

        return created_rules


def main():
    """Main execution"""
    parser = argparse.ArgumentParser(
        description='Manage Cloudflare custom firewall rules',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # List all custom rules
  python3 manage_custom_rules.py --domain example.com --list

  # List available templates
  python3 manage_custom_rules.py --list-templates

  # Create rule from template
  python3 manage_custom_rules.py --domain example.com --template block_country --country US

  # Create custom rule
  python3 manage_custom_rules.py --domain example.com --create \\
    --expression '(ip.geoip.country eq "CN")' \\
    --action block \\
    --description "Block China"

  # Enable/disable rule
  python3 manage_custom_rules.py --domain example.com --enable RULE_ID
  python3 manage_custom_rules.py --domain example.com --disable RULE_ID

  # Delete rule
  python3 manage_custom_rules.py --domain example.com --delete RULE_ID

  # Export rules
  python3 manage_custom_rules.py --domain example.com --export rules.json

  # Import rules
  python3 manage_custom_rules.py --domain example.com --import rules.json
        """
    )

    parser.add_argument('--domain', '-d', type=str, help='Domain name')
    parser.add_argument('--list', '-l', action='store_true', help='List all rules')
    parser.add_argument('--list-templates', action='store_true', help='List available templates')
    parser.add_argument('--template', '-t', type=str, help='Template name to use')
    parser.add_argument('--create', '-c', action='store_true', help='Create custom rule')
    parser.add_argument('--expression', '-e', type=str, help='Rule expression')
    parser.add_argument('--action', '-a', choices=['allow', 'block', 'challenge', 'js_challenge', 'managed_challenge', 'log'], help='Rule action')
    parser.add_argument('--description', type=str, help='Rule description')
    parser.add_argument('--priority', type=int, help='Rule priority')
    parser.add_argument('--enable', type=str, metavar='RULE_ID', help='Enable rule by ID')
    parser.add_argument('--disable', type=str, metavar='RULE_ID', help='Disable rule by ID')
    parser.add_argument('--delete', type=str, metavar='RULE_ID', help='Delete rule by ID')
    parser.add_argument('--export', type=str, metavar='FILE', help='Export rules to JSON file')
    parser.add_argument('--import', dest='import_file', type=str, metavar='FILE', help='Import rules from JSON file')
    parser.add_argument('--dry-run', action='store_true', help='Dry run mode (for import)')
    parser.add_argument('--output', '-o', type=str, help='Output format (json, text)')

    # Template parameters
    parser.add_argument('--country', type=str, help='Country code for templates')
    parser.add_argument('--ip_range', type=str, help='IP range for templates')
    parser.add_argument('--path', type=str, help='URL path for templates')
    parser.add_argument('--user_agent', type=str, help='User agent for templates')

    args = parser.parse_args()

    try:
        manager = CustomRulesManager()

        # List templates
        if args.list_templates:
            print("=" * 70)
            print("Available Rule Templates")
            print("=" * 70)
            for name, template in manager.TEMPLATES.items():
                print(f"\n{name}")
                print(f"  Name: {template['name']}")
                print(f"  Description: {template['description']}")
                print(f"  Action: {template['action']}")
                print(f"  Expression: {template['expression']}")
            return

        # Require domain for other operations
        if not args.domain and not args.list_templates:
            parser.error("--domain is required")

        zone_id = manager.get_zone_id(args.domain)
        if not zone_id:
            print(f"Error: Domain not found: {args.domain}", file=sys.stderr)
            sys.exit(1)

        # List rules
        if args.list:
            rules = manager.list_rules(zone_id)
            print("=" * 70)
            print(f"Custom Firewall Rules for {args.domain}")
            print("=" * 70)
            print(f"\nTotal rules: {len(rules)}\n")

            for rule in rules:
                enabled = "ENABLED" if not rule.get('paused') else "DISABLED"
                print(f"ID: {rule['id']}")
                print(f"  Description: {rule.get('description', 'N/A')}")
                print(f"  Action: {rule['action']}")
                print(f"  Status: {enabled}")
                print(f"  Expression: {rule['filter']['expression']}")
                print()

        # Create from template
        elif args.template:
            template_params = {}
            if args.country:
                template_params['country'] = args.country
            if args.ip_range:
                template_params['ip_range'] = args.ip_range
            if args.path:
                template_params['path'] = args.path
            if args.user_agent:
                template_params['user_agent'] = args.user_agent
            if args.description:
                template_params['description'] = args.description
            if args.action:
                template_params['action'] = args.action

            print(f"Creating rule from template: {args.template}")
            rule = manager.create_from_template(zone_id, args.template, **template_params)
            print(f"✓ Created rule: {rule['id']}")
            print(f"  Description: {rule.get('description')}")
            print(f"  Action: {rule['action']}")

        # Create custom rule
        elif args.create:
            if not args.expression or not args.action:
                parser.error("--create requires --expression and --action")

            print("Creating custom rule...")
            rule = manager.create_rule(
                zone_id,
                args.expression,
                args.action,
                args.description or "",
                args.priority
            )
            print(f"✓ Created rule: {rule['id']}")
            print(f"  Description: {rule.get('description')}")
            print(f"  Action: {rule['action']}")
            print(f"  Expression: {args.expression}")

        # Enable rule
        elif args.enable:
            print(f"Enabling rule: {args.enable}")
            manager.enable_rule(zone_id, args.enable)
            print("✓ Rule enabled")

        # Disable rule
        elif args.disable:
            print(f"Disabling rule: {args.disable}")
            manager.disable_rule(zone_id, args.disable)
            print("✓ Rule disabled")

        # Delete rule
        elif args.delete:
            print(f"Deleting rule: {args.delete}")
            if manager.delete_rule(zone_id, args.delete):
                print("✓ Rule deleted")
            else:
                print("✗ Failed to delete rule", file=sys.stderr)
                sys.exit(1)

        # Export rules
        elif args.export:
            count = manager.export_rules(zone_id, args.export)
            print(f"✓ Exported {count} rules to {args.export}")

        # Import rules
        elif args.import_file:
            if args.dry_run:
                print("=== DRY RUN MODE ===")
            rules = manager.import_rules(zone_id, args.import_file, args.dry_run)
            if not args.dry_run:
                print(f"\n✓ Imported {len(rules)} rules")

    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
