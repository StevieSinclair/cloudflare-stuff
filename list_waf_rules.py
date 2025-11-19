#!/usr/bin/env python3
"""
Cloudflare WAF Rules Listing and Search Script

This script lists and searches WAF rules for domains.
Useful for finding specific rules to enable/disable.
"""

import os
import sys
import json
import argparse
from typing import List, Dict
from configure_waf import CloudflareWAFManager


def format_rule(rule: Dict, package_name: str = None) -> str:
    """Format rule information for display"""
    lines = []
    lines.append(f"Rule ID: {rule['id']}")
    if package_name:
        lines.append(f"Package: {package_name}")
    lines.append(f"Description: {rule.get('description', 'N/A')}")
    lines.append(f"Mode: {rule.get('mode', 'N/A')}")
    lines.append(f"Group: {rule.get('group', {}).get('name', 'N/A')}")
    lines.append(f"Priority: {rule.get('priority', 'N/A')}")

    if rule.get('allowed_modes'):
        lines.append(f"Allowed Modes: {', '.join(rule['allowed_modes'])}")

    return '\n  '.join(lines)


def search_rules(rules: List[Dict], search_term: str, search_field: str = 'description') -> List[Dict]:
    """
    Search rules by field.

    Args:
        rules: List of rules
        search_term: Search term
        search_field: Field to search in (description, group, id)

    Returns:
        List of matching rules
    """
    search_term_lower = search_term.lower()
    matching_rules = []

    for rule in rules:
        if search_field == 'description':
            if search_term_lower in rule.get('description', '').lower():
                matching_rules.append(rule)
        elif search_field == 'group':
            group_name = rule.get('group', {}).get('name', '').lower()
            if search_term_lower in group_name:
                matching_rules.append(rule)
        elif search_field == 'id':
            if search_term_lower in rule.get('id', '').lower():
                matching_rules.append(rule)

    return matching_rules


def filter_by_mode(rules: List[Dict], mode: str) -> List[Dict]:
    """Filter rules by mode"""
    return [r for r in rules if r.get('mode') == mode]


def main():
    """Main execution function"""
    parser = argparse.ArgumentParser(
        description='List and search Cloudflare WAF rules',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # List all WAF rules for a domain
  python3 list_waf_rules.py --domain example.com

  # Search for rules containing "SQL"
  python3 list_waf_rules.py --domain example.com --search SQL

  # Search in group names
  python3 list_waf_rules.py --domain example.com --search XSS --search-field group

  # List only active rules (not in default or disable mode)
  python3 list_waf_rules.py --domain example.com --active-only

  # List rules in specific mode
  python3 list_waf_rules.py --domain example.com --mode block

  # Export rules to JSON
  python3 list_waf_rules.py --domain example.com --output rules.json
        """
    )

    parser.add_argument('--domain', '-d', type=str, required=True,
                        help='Domain name')
    parser.add_argument('--search', '-s', type=str,
                        help='Search term')
    parser.add_argument('--search-field', choices=['description', 'group', 'id'],
                        default='description',
                        help='Field to search in (default: description)')
    parser.add_argument('--mode', '-m', choices=['default', 'disable', 'simulate', 'block', 'challenge', 'on'],
                        help='Filter by rule mode')
    parser.add_argument('--active-only', action='store_true',
                        help='Show only active rules (not default or disabled)')
    parser.add_argument('--package', '-p', type=str,
                        help='Filter by package name (partial match)')
    parser.add_argument('--output', '-o', type=str,
                        help='Output file for rules (JSON)')
    parser.add_argument('--summary', action='store_true',
                        help='Show summary statistics only')

    args = parser.parse_args()

    print("=" * 70)
    print("Cloudflare WAF Rules")
    print("=" * 70)

    try:
        manager = CloudflareWAFManager()

        # Get zone ID
        print(f"\nDomain: {args.domain}")
        zone_id = manager.get_zone_id(args.domain)

        if not zone_id:
            print(f"Error: Domain not found: {args.domain}", file=sys.stderr)
            sys.exit(1)

        print(f"Zone ID: {zone_id}")

        # Get WAF packages
        print("\nFetching WAF packages and rules...")
        packages = manager.get_waf_packages(zone_id)

        if not packages:
            print("No WAF packages available for this domain")
            return

        # Filter packages if specified
        if args.package:
            packages = [p for p in packages if args.package.lower() in p['name'].lower()]

        all_rules = []
        package_stats = []

        for package in packages:
            print(f"  Fetching rules for: {package['name']}...")
            rules = manager.get_waf_rules(zone_id, package['id'])

            # Add package info to each rule
            for rule in rules:
                rule['_package_name'] = package['name']
                rule['_package_id'] = package['id']

            all_rules.extend(rules)

            # Calculate statistics
            active_rules = [r for r in rules if r.get('mode') not in ['default', 'disable']]
            package_stats.append({
                'name': package['name'],
                'total_rules': len(rules),
                'active_rules': len(active_rules),
                'sensitivity': package.get('sensitivity'),
                'action_mode': package.get('action_mode')
            })

        print(f"\nTotal rules fetched: {len(all_rules)}")

        # Apply filters
        filtered_rules = all_rules

        if args.search:
            filtered_rules = search_rules(filtered_rules, args.search, args.search_field)
            print(f"Matching rules: {len(filtered_rules)}")

        if args.mode:
            filtered_rules = filter_by_mode(filtered_rules, args.mode)
            print(f"Rules in mode '{args.mode}': {len(filtered_rules)}")

        if args.active_only:
            filtered_rules = [r for r in filtered_rules if r.get('mode') not in ['default', 'disable']]
            print(f"Active rules: {len(filtered_rules)}")

        # Show summary if requested
        if args.summary:
            print("\n" + "=" * 70)
            print("Package Summary")
            print("=" * 70)

            for stats in package_stats:
                print(f"\n{stats['name']}")
                print(f"  Total Rules: {stats['total_rules']}")
                print(f"  Active Rules: {stats['active_rules']}")
                print(f"  Sensitivity: {stats['sensitivity']}")
                print(f"  Action Mode: {stats['action_mode']}")

            return

        # Display rules
        if filtered_rules:
            print("\n" + "=" * 70)
            print(f"Rules ({len(filtered_rules)})")
            print("=" * 70)

            for i, rule in enumerate(filtered_rules, 1):
                print(f"\n[{i}] {format_rule(rule, rule.get('_package_name'))}")

        # Export if requested
        if args.output:
            # Prepare rules for export
            export_data = {
                'domain': args.domain,
                'zone_id': zone_id,
                'total_rules': len(all_rules),
                'filtered_rules': len(filtered_rules),
                'filters': {
                    'search': args.search,
                    'search_field': args.search_field,
                    'mode': args.mode,
                    'active_only': args.active_only,
                    'package': args.package
                },
                'packages': package_stats,
                'rules': filtered_rules
            }

            with open(args.output, 'w') as f:
                json.dump(export_data, f, indent=2)

            print(f"\nRules exported to: {args.output}")

    except ValueError as e:
        print(f"Configuration Error: {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
