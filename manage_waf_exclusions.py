#!/usr/bin/env python3
"""
Cloudflare WAF Exclusions Manager

Manage WAF exclusions (skip rules) to prevent false positives.
Create rules that bypass WAF checks for specific conditions.
"""

import os
import sys
import json
import argparse
import requests
from typing import List, Dict, Optional


class WAFExclusionsManager:
    """Manager for WAF exclusions and skip rules"""

    BASE_URL = "https://api.cloudflare.com/client/v4"

    # Common exclusion templates
    TEMPLATES = {
        "skip_waf_for_ip": {
            "name": "Skip WAF for Trusted IP",
            "description": "Skip WAF checks for trusted IP address",
            "expression": '(ip.src eq {ip})',
            "action": "skip",
            "action_parameters": {
                "ruleset": "current"
            }
        },
        "skip_waf_for_ip_range": {
            "name": "Skip WAF for IP Range",
            "description": "Skip WAF checks for IP range",
            "expression": '(ip.src in {{{ip_range}}})',
            "action": "skip",
            "action_parameters": {
                "ruleset": "current"
            }
        },
        "skip_waf_for_user_agent": {
            "name": "Skip WAF for User Agent",
            "description": "Skip WAF checks for specific user agent",
            "expression": '(http.user_agent eq "{user_agent}")',
            "action": "skip",
            "action_parameters": {
                "ruleset": "current"
            }
        },
        "skip_waf_for_path": {
            "name": "Skip WAF for Path",
            "description": "Skip WAF checks for specific URL path",
            "expression": '(http.request.uri.path eq "{path}")',
            "action": "skip",
            "action_parameters": {
                "ruleset": "current"
            }
        },
        "skip_specific_rules_for_path": {
            "name": "Skip Specific Rules for Path",
            "description": "Skip specific WAF rules for a path",
            "expression": '(http.request.uri.path eq "{path}")',
            "action": "skip",
            "action_parameters": {
                "rules": {
                    "{rule_id}": True
                }
            }
        },
        "skip_sqli_for_api": {
            "name": "Skip SQLi Rules for API",
            "description": "Skip SQL injection rules for API endpoint (use carefully!)",
            "expression": '(http.request.uri.path contains "/api/")',
            "action": "skip",
            "action_parameters": {
                "rulesets": ["efb7b8c949ac4650a09736fc376e9aee"]  # OWASP ModSecurity Core Rule Set
            }
        },
        "skip_waf_for_admin_ip": {
            "name": "Skip WAF for Admin IP",
            "description": "Skip all WAF rules for admin IP addresses",
            "expression": '(ip.src in {{{admin_ips}}})',
            "action": "skip",
            "action_parameters": {
                "ruleset": "current"
            }
        },
        "skip_xss_for_wysiwyg": {
            "name": "Skip XSS for WYSIWYG Editor",
            "description": "Skip XSS rules for WYSIWYG editor paths",
            "expression": '(http.request.uri.path contains "{editor_path}")',
            "action": "skip",
            "action_parameters": {
                "rulesets": ["efb7b8c949ac4650a09736fc376e9aee"]
            }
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

    def list_rulesets(self, zone_id: str) -> List[Dict]:
        """List all rulesets for zone"""
        response = self._make_request(f"zones/{zone_id}/rulesets")
        return response.get('result', [])

    def get_zone_ruleset(self, zone_id: str) -> Optional[Dict]:
        """Get the zone-level ruleset (entry point for WAF)"""
        rulesets = self.list_rulesets(zone_id)

        # Look for zone-level ruleset with phase http_request_firewall_custom
        for ruleset in rulesets:
            if ruleset.get('phase') == 'http_request_firewall_custom':
                return ruleset

        return None

    def get_ruleset_details(self, zone_id: str, ruleset_id: str) -> Dict:
        """Get detailed ruleset information including all rules"""
        response = self._make_request(f"zones/{zone_id}/rulesets/{ruleset_id}")
        return response.get('result', {})

    def create_skip_rule(self, zone_id: str, expression: str, description: str, action_parameters: Dict, position: Dict = None) -> Dict:
        """Create a WAF skip rule (exclusion)"""
        # Get or create zone ruleset
        ruleset = self.get_zone_ruleset(zone_id)

        rule_data = {
            "action": "skip",
            "expression": expression,
            "description": description,
            "action_parameters": action_parameters
        }

        if position:
            rule_data['position'] = position

        if ruleset:
            # Update existing ruleset
            ruleset_id = ruleset['id']
            ruleset_details = self.get_ruleset_details(zone_id, ruleset_id)

            rules = ruleset_details.get('rules', [])
            rules.append(rule_data)

            update_data = {
                "rules": rules
            }

            response = self._make_request(
                f"zones/{zone_id}/rulesets/{ruleset_id}",
                method='PUT',
                data=update_data
            )
        else:
            # Create new ruleset
            create_data = {
                "name": "Zone-level Custom Ruleset",
                "kind": "zone",
                "phase": "http_request_firewall_custom",
                "rules": [rule_data]
            }

            response = self._make_request(
                f"zones/{zone_id}/rulesets",
                method='POST',
                data=create_data
            )

        return response.get('result', {})

    def list_skip_rules(self, zone_id: str) -> List[Dict]:
        """List all WAF skip rules"""
        ruleset = self.get_zone_ruleset(zone_id)

        if not ruleset:
            return []

        ruleset_details = self.get_ruleset_details(zone_id, ruleset['id'])
        rules = ruleset_details.get('rules', [])

        # Filter for skip rules only
        skip_rules = [r for r in rules if r.get('action') == 'skip']

        return skip_rules

    def delete_skip_rule(self, zone_id: str, rule_id: str) -> bool:
        """Delete a skip rule"""
        ruleset = self.get_zone_ruleset(zone_id)

        if not ruleset:
            return False

        ruleset_id = ruleset['id']
        ruleset_details = self.get_ruleset_details(zone_id, ruleset_id)

        # Remove the rule
        rules = [r for r in ruleset_details.get('rules', []) if r.get('id') != rule_id]

        update_data = {
            "rules": rules
        }

        try:
            self._make_request(
                f"zones/{zone_id}/rulesets/{ruleset_id}",
                method='PUT',
                data=update_data
            )
            return True
        except Exception:
            return False

    def update_skip_rule(self, zone_id: str, rule_id: str, expression: str = None, description: str = None, action_parameters: Dict = None) -> Dict:
        """Update an existing skip rule"""
        ruleset = self.get_zone_ruleset(zone_id)

        if not ruleset:
            raise Exception("No ruleset found")

        ruleset_id = ruleset['id']
        ruleset_details = self.get_ruleset_details(zone_id, ruleset_id)

        # Find and update the rule
        rules = ruleset_details.get('rules', [])
        updated_rules = []

        for rule in rules:
            if rule.get('id') == rule_id:
                if expression:
                    rule['expression'] = expression
                if description:
                    rule['description'] = description
                if action_parameters:
                    rule['action_parameters'] = action_parameters

            updated_rules.append(rule)

        update_data = {
            "rules": updated_rules
        }

        response = self._make_request(
            f"zones/{zone_id}/rulesets/{ruleset_id}",
            method='PUT',
            data=update_data
        )

        return response.get('result', {})

    def create_from_template(self, zone_id: str, template_name: str, **kwargs) -> Dict:
        """Create skip rule from template"""
        if template_name not in self.TEMPLATES:
            raise ValueError(f"Template '{template_name}' not found")

        template = self.TEMPLATES[template_name].copy()

        # Replace placeholders
        expression = template['expression'].format(**kwargs)
        description = kwargs.get('description', template['description'])
        action_parameters = template['action_parameters'].copy()

        # Replace placeholders in action_parameters if needed
        if 'rule_id' in kwargs and 'rules' in action_parameters:
            action_parameters['rules'] = {kwargs['rule_id']: True}

        return self.create_skip_rule(zone_id, expression, description, action_parameters)

    def list_templates(self) -> Dict:
        """List available templates"""
        return self.TEMPLATES

    def export_rules(self, zone_id: str, output_file: str):
        """Export skip rules to JSON"""
        rules = self.list_skip_rules(zone_id)
        with open(output_file, 'w') as f:
            json.dump(rules, f, indent=2)
        return len(rules)


def main():
    """Main execution"""
    parser = argparse.ArgumentParser(
        description='Manage Cloudflare WAF exclusions (skip rules)',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # List all WAF exclusion rules
  python3 manage_waf_exclusions.py --domain example.com --list

  # List available templates
  python3 manage_waf_exclusions.py --list-templates

  # Skip WAF for trusted IP
  python3 manage_waf_exclusions.py --domain example.com --template skip_waf_for_ip --ip '"1.2.3.4"'

  # Skip WAF for IP range
  python3 manage_waf_exclusions.py --domain example.com --template skip_waf_for_ip_range --ip_range '1.2.3.0/24'

  # Skip WAF for specific path
  python3 manage_waf_exclusions.py --domain example.com --template skip_waf_for_path --path '/admin/upload'

  # Create custom skip rule
  python3 manage_waf_exclusions.py --domain example.com --create \\
    --expression '(ip.src eq "1.2.3.4")' \\
    --description "Skip for office IP" \\
    --skip-all

  # Delete skip rule
  python3 manage_waf_exclusions.py --domain example.com --delete RULE_ID

  # Export rules
  python3 manage_waf_exclusions.py --domain example.com --export exclusions.json

Note: WAF exclusions should be used carefully as they reduce security.
Always use the most specific conditions possible.
        """
    )

    parser.add_argument('--domain', '-d', type=str, help='Domain name')
    parser.add_argument('--list', '-l', action='store_true', help='List all exclusion rules')
    parser.add_argument('--list-templates', action='store_true', help='List available templates')
    parser.add_argument('--template', '-t', type=str, help='Template name to use')
    parser.add_argument('--create', '-c', action='store_true', help='Create custom exclusion rule')
    parser.add_argument('--expression', '-e', type=str, help='Rule expression')
    parser.add_argument('--description', type=str, help='Rule description')
    parser.add_argument('--skip-all', action='store_true', help='Skip all WAF rules (use with caution!)')
    parser.add_argument('--skip-rules', type=str, nargs='+', help='Specific rule IDs to skip')
    parser.add_argument('--delete', type=str, metavar='RULE_ID', help='Delete exclusion rule')
    parser.add_argument('--export', type=str, metavar='FILE', help='Export rules to JSON')

    # Template parameters
    parser.add_argument('--ip', type=str, help='IP address for templates')
    parser.add_argument('--ip_range', type=str, help='IP range for templates')
    parser.add_argument('--admin_ips', type=str, help='Admin IP range for templates')
    parser.add_argument('--path', type=str, help='URL path for templates')
    parser.add_argument('--user_agent', type=str, help='User agent for templates')
    parser.add_argument('--editor_path', type=str, help='Editor path for templates')
    parser.add_argument('--rule_id', type=str, help='Specific rule ID to skip')

    parser.add_argument('--verbose', '-v', action='store_true', help='Verbose output')

    args = parser.parse_args()

    try:
        manager = WAFExclusionsManager()

        # List templates
        if args.list_templates:
            print("=" * 70)
            print("Available WAF Exclusion Templates")
            print("=" * 70)
            for name, template in manager.TEMPLATES.items():
                print(f"\n{name}")
                print(f"  Name: {template['name']}")
                print(f"  Description: {template['description']}")
                print(f"  Expression: {template['expression']}")
            print("\n⚠️  Note: WAF exclusions reduce security. Use carefully!")
            return

        if not args.domain:
            parser.error("--domain is required (except for --list-templates)")

        zone_id = manager.get_zone_id(args.domain)
        if not zone_id:
            print(f"Error: Domain not found: {args.domain}", file=sys.stderr)
            sys.exit(1)

        # List rules
        if args.list:
            rules = manager.list_skip_rules(zone_id)
            print("=" * 70)
            print(f"WAF Exclusion Rules for {args.domain}")
            print("=" * 70)
            print(f"\nTotal exclusion rules: {len(rules)}\n")

            if not rules:
                print("No exclusion rules configured.")
                return

            for rule in rules:
                print(f"ID: {rule.get('id')}")
                print(f"  Description: {rule.get('description', 'N/A')}")
                print(f"  Expression: {rule.get('expression')}")

                action_params = rule.get('action_parameters', {})
                if action_params.get('ruleset') == 'current':
                    print(f"  Scope: Skip all WAF rules")
                elif 'rules' in action_params:
                    print(f"  Scope: Skip specific rules: {list(action_params['rules'].keys())}")
                elif 'rulesets' in action_params:
                    print(f"  Scope: Skip rulesets: {action_params['rulesets']}")

                if args.verbose:
                    print(f"  Full action parameters: {json.dumps(action_params, indent=4)}")

                print()

        # Create from template
        elif args.template:
            template_params = {}
            if args.ip:
                template_params['ip'] = args.ip
            if args.ip_range:
                template_params['ip_range'] = args.ip_range
            if args.admin_ips:
                template_params['admin_ips'] = args.admin_ips
            if args.path:
                template_params['path'] = args.path
            if args.user_agent:
                template_params['user_agent'] = args.user_agent
            if args.editor_path:
                template_params['editor_path'] = args.editor_path
            if args.rule_id:
                template_params['rule_id'] = args.rule_id
            if args.description:
                template_params['description'] = args.description

            print(f"Creating exclusion rule from template: {args.template}")
            print("⚠️  Warning: This will reduce WAF protection")

            result = manager.create_from_template(zone_id, args.template, **template_params)
            print(f"✓ Created exclusion rule")
            print(f"  Ruleset ID: {result.get('id')}")

        # Create custom rule
        elif args.create:
            if not args.expression:
                parser.error("--create requires --expression")

            if not args.description:
                args.description = "Custom WAF exclusion"

            # Build action parameters
            action_parameters = {}
            if args.skip_all:
                action_parameters['ruleset'] = 'current'
            elif args.skip_rules:
                action_parameters['rules'] = {rule_id: True for rule_id in args.skip_rules}
            else:
                parser.error("--create requires either --skip-all or --skip-rules")

            print("Creating custom exclusion rule...")
            print("⚠️  Warning: This will reduce WAF protection")

            result = manager.create_skip_rule(zone_id, args.expression, args.description, action_parameters)
            print(f"✓ Created exclusion rule")
            print(f"  Ruleset ID: {result.get('id')}")

        # Delete rule
        elif args.delete:
            print(f"Deleting exclusion rule: {args.delete}")
            if manager.delete_skip_rule(zone_id, args.delete):
                print("✓ Exclusion rule deleted")
            else:
                print("✗ Failed to delete rule", file=sys.stderr)
                sys.exit(1)

        # Export rules
        elif args.export:
            count = manager.export_rules(zone_id, args.export)
            print(f"✓ Exported {count} exclusion rules to {args.export}")

    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
