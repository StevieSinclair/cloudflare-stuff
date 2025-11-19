#!/usr/bin/env python3
"""
Cloudflare Managed Rules Manager

Enhanced interface for managing WAF managed rulesets.
Supports bulk enable/disable operations, rule inspection, and presets.
"""

import os
import sys
import json
import argparse
import requests
from typing import List, Dict, Optional
from configure_waf import CloudflareWAFManager


class ManagedRulesManager(CloudflareWAFManager):
    """Extended manager for WAF managed rules"""

    # Common rule groups for bulk operations
    RULE_GROUPS = {
        "sql_injection": ["sql injection", "sqli"],
        "xss": ["xss", "cross-site scripting", "cross site scripting"],
        "rce": ["remote code execution", "rce", "command injection"],
        "lfi": ["local file inclusion", "lfi", "path traversal", "directory traversal"],
        "rfi": ["remote file inclusion", "rfi"],
        "php": ["php injection", "php vulnerabilities"],
        "wordpress": ["wordpress", "wp-"],
        "drupal": ["drupal"],
        "joomla": ["joomla"],
        "scanner": ["scanner", "reconnaissance"],
        "protocol": ["protocol attack", "http protocol"],
        "anomaly": ["anomaly", "malformed"],
    }

    def search_rules_by_pattern(self, zone_id: str, package_id: str, patterns: List[str]) -> List[Dict]:
        """Search for rules matching patterns"""
        all_rules = self.get_waf_rules(zone_id, package_id)
        matching_rules = []

        for rule in all_rules:
            description = rule.get('description', '').lower()
            group_name = rule.get('group', {}).get('name', '').lower()

            for pattern in patterns:
                pattern_lower = pattern.lower()
                if pattern_lower in description or pattern_lower in group_name:
                    matching_rules.append(rule)
                    break

        return matching_rules

    def get_rules_by_group(self, zone_id: str, package_id: str, group_name: str) -> List[Dict]:
        """Get rules by predefined group"""
        if group_name not in self.RULE_GROUPS:
            raise ValueError(f"Unknown group: {group_name}. Available: {', '.join(self.RULE_GROUPS.keys())}")

        patterns = self.RULE_GROUPS[group_name]
        return self.search_rules_by_pattern(zone_id, package_id, patterns)

    def bulk_update_rules(self, zone_id: str, package_id: str, rule_ids: List[str], mode: str, dry_run: bool = False) -> Dict:
        """Bulk update multiple rules"""
        results = {
            'success': [],
            'failed': [],
            'total': len(rule_ids)
        }

        for rule_id in rule_ids:
            if dry_run:
                print(f"[DRY RUN] Would update rule {rule_id} to mode: {mode}")
                results['success'].append(rule_id)
            else:
                try:
                    self.update_waf_rule(zone_id, package_id, rule_id, mode)
                    results['success'].append(rule_id)
                    print(f"✓ Updated rule {rule_id} to {mode}")
                except Exception as e:
                    results['failed'].append({'id': rule_id, 'error': str(e)})
                    print(f"✗ Failed to update {rule_id}: {e}", file=sys.stderr)

        return results

    def enable_rules_by_group(self, zone_id: str, package_id: str, group_name: str, mode: str = 'block', dry_run: bool = False) -> Dict:
        """Enable all rules in a group"""
        rules = self.get_rules_by_group(zone_id, package_id, group_name)
        rule_ids = [r['id'] for r in rules]

        print(f"Found {len(rules)} rules in group '{group_name}'")

        return self.bulk_update_rules(zone_id, package_id, rule_ids, mode, dry_run)

    def disable_rules_by_group(self, zone_id: str, package_id: str, group_name: str, dry_run: bool = False) -> Dict:
        """Disable all rules in a group"""
        return self.enable_rules_by_group(zone_id, package_id, group_name, 'disable', dry_run)

    def reset_rules_to_default(self, zone_id: str, package_id: str, rule_ids: List[str] = None, dry_run: bool = False) -> Dict:
        """Reset rules to default mode"""
        if rule_ids is None:
            # Get all rules
            all_rules = self.get_waf_rules(zone_id, package_id)
            rule_ids = [r['id'] for r in all_rules]

        return self.bulk_update_rules(zone_id, package_id, rule_ids, 'default', dry_run)

    def get_rule_statistics(self, zone_id: str, package_id: str) -> Dict:
        """Get statistics about rules"""
        rules = self.get_waf_rules(zone_id, package_id)

        stats = {
            'total': len(rules),
            'by_mode': {},
            'by_group': {},
            'active': 0,  # not default or disabled
            'customized': 0  # not in default mode
        }

        for rule in rules:
            mode = rule.get('mode', 'unknown')
            group = rule.get('group', {}).get('name', 'unknown')

            # Count by mode
            stats['by_mode'][mode] = stats['by_mode'].get(mode, 0) + 1

            # Count by group
            stats['by_group'][group] = stats['by_group'].get(group, 0) + 1

            # Count active and customized
            if mode not in ['default', 'disable']:
                stats['active'] += 1
            if mode != 'default':
                stats['customized'] += 1

        return stats

    def export_rule_config(self, zone_id: str, package_id: str, output_file: str, only_customized: bool = False):
        """Export rule configuration"""
        rules = self.get_waf_rules(zone_id, package_id)

        if only_customized:
            rules = [r for r in rules if r.get('mode') != 'default']

        export_data = {
            'package_id': package_id,
            'total_rules': len(rules),
            'rules': [
                {
                    'id': r['id'],
                    'description': r.get('description'),
                    'mode': r.get('mode'),
                    'group': r.get('group', {}).get('name'),
                    'priority': r.get('priority')
                }
                for r in rules
            ]
        }

        with open(output_file, 'w') as f:
            json.dump(export_data, f, indent=2)

        return len(rules)

    def list_rule_groups_available(self) -> Dict:
        """List available predefined rule groups"""
        return self.RULE_GROUPS


def main():
    """Main execution"""
    parser = argparse.ArgumentParser(
        description='Manage Cloudflare WAF managed rules',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # List all managed rules
  python3 manage_managed_rules.py --domain example.com --list

  # Show statistics
  python3 manage_managed_rules.py --domain example.com --stats

  # Search for specific rules
  python3 manage_managed_rules.py --domain example.com --search "sql injection"

  # Enable all SQL injection rules
  python3 manage_managed_rules.py --domain example.com --enable-group sql_injection --mode block

  # Disable all WordPress rules
  python3 manage_managed_rules.py --domain example.com --disable-group wordpress

  # Enable specific rule by ID
  python3 manage_managed_rules.py --domain example.com --enable-rule RULE_ID --mode block

  # Reset all rules to default
  python3 manage_managed_rules.py --domain example.com --reset-all

  # Export customized rules
  python3 manage_managed_rules.py --domain example.com --export rules.json --only-customized

  # List available groups
  python3 manage_managed_rules.py --list-groups

  # Dry run mode
  python3 manage_managed_rules.py --domain example.com --enable-group xss --dry-run
        """
    )

    parser.add_argument('--domain', '-d', type=str, help='Domain name')
    parser.add_argument('--list', '-l', action='store_true', help='List all managed rules')
    parser.add_argument('--stats', '-s', action='store_true', help='Show rule statistics')
    parser.add_argument('--list-groups', action='store_true', help='List available rule groups')
    parser.add_argument('--search', type=str, help='Search for rules by pattern')
    parser.add_argument('--enable-group', type=str, help='Enable all rules in group')
    parser.add_argument('--disable-group', type=str, help='Disable all rules in group')
    parser.add_argument('--enable-rule', type=str, metavar='RULE_ID', help='Enable specific rule')
    parser.add_argument('--disable-rule', type=str, metavar='RULE_ID', help='Disable specific rule')
    parser.add_argument('--mode', '-m', choices=['default', 'disable', 'simulate', 'block', 'challenge'], default='block', help='Rule mode (default: block)')
    parser.add_argument('--reset-all', action='store_true', help='Reset all rules to default')
    parser.add_argument('--package', '-p', type=str, help='Specific package ID (optional)')
    parser.add_argument('--export', '-e', type=str, metavar='FILE', help='Export rules to file')
    parser.add_argument('--only-customized', action='store_true', help='Export only customized rules')
    parser.add_argument('--dry-run', action='store_true', help='Dry run mode')
    parser.add_argument('--verbose', '-v', action='store_true', help='Verbose output')

    args = parser.parse_args()

    try:
        manager = ManagedRulesManager()

        # List groups
        if args.list_groups:
            print("=" * 70)
            print("Available Rule Groups")
            print("=" * 70)
            for group_name, patterns in manager.RULE_GROUPS.items():
                print(f"\n{group_name}:")
                print(f"  Patterns: {', '.join(patterns)}")
            return

        # Require domain for other operations
        if not args.domain:
            parser.error("--domain is required (except for --list-groups)")

        zone_id = manager.get_zone_id(args.domain)
        if not zone_id:
            print(f"Error: Domain not found: {args.domain}", file=sys.stderr)
            sys.exit(1)

        # Get packages
        packages = manager.get_waf_packages(zone_id)
        if not packages:
            print("No WAF packages available for this domain", file=sys.stderr)
            sys.exit(1)

        # Use specified package or first available
        if args.package:
            package = next((p for p in packages if p['id'] == args.package), None)
            if not package:
                print(f"Package {args.package} not found", file=sys.stderr)
                sys.exit(1)
        else:
            package = packages[0]

        package_id = package['id']
        package_name = package['name']

        print(f"Using package: {package_name} ({package_id})")

        # List rules
        if args.list:
            print("\n" + "=" * 70)
            print("Managed WAF Rules")
            print("=" * 70)

            rules = manager.get_waf_rules(zone_id, package_id)
            print(f"\nTotal rules: {len(rules)}\n")

            for rule in rules:
                mode_display = rule.get('mode', 'N/A')
                if mode_display not in ['default', 'disable']:
                    mode_display = f"**{mode_display}**"

                print(f"ID: {rule['id']}")
                print(f"  Description: {rule.get('description', 'N/A')}")
                print(f"  Mode: {mode_display}")
                print(f"  Group: {rule.get('group', {}).get('name', 'N/A')}")

                if args.verbose:
                    print(f"  Priority: {rule.get('priority', 'N/A')}")
                    print(f"  Allowed Modes: {', '.join(rule.get('allowed_modes', []))}")

                print()

        # Show statistics
        elif args.stats:
            print("\n" + "=" * 70)
            print("Rule Statistics")
            print("=" * 70)

            stats = manager.get_rule_statistics(zone_id, package_id)

            print(f"\nTotal Rules: {stats['total']}")
            print(f"Active Rules: {stats['active']} ({stats['active']/stats['total']*100:.1f}%)")
            print(f"Customized Rules: {stats['customized']} ({stats['customized']/stats['total']*100:.1f}%)")

            print("\n--- Rules by Mode ---")
            for mode, count in sorted(stats['by_mode'].items()):
                percentage = count / stats['total'] * 100
                print(f"{mode:15} {count:5} ({percentage:5.1f}%)")

            print("\n--- Top 10 Rule Groups ---")
            sorted_groups = sorted(stats['by_group'].items(), key=lambda x: x[1], reverse=True)[:10]
            for group, count in sorted_groups:
                percentage = count / stats['total'] * 100
                print(f"{group:40} {count:5} ({percentage:5.1f}%)")

        # Search rules
        elif args.search:
            print(f"\nSearching for: {args.search}")
            rules = manager.search_rules_by_pattern(zone_id, package_id, [args.search])
            print(f"Found {len(rules)} matching rules\n")

            for rule in rules:
                print(f"ID: {rule['id']}")
                print(f"  Description: {rule.get('description')}")
                print(f"  Mode: {rule.get('mode')}")
                print(f"  Group: {rule.get('group', {}).get('name')}")
                print()

        # Enable group
        elif args.enable_group:
            if args.dry_run:
                print("=== DRY RUN MODE ===\n")

            print(f"Enabling rule group: {args.enable_group}")
            print(f"Mode: {args.mode}\n")

            results = manager.enable_rules_by_group(zone_id, package_id, args.enable_group, args.mode, args.dry_run)

            print(f"\n--- Results ---")
            print(f"Total: {results['total']}")
            print(f"Success: {len(results['success'])}")
            print(f"Failed: {len(results['failed'])}")

            if results['failed']:
                print("\nFailed rules:")
                for failed in results['failed']:
                    print(f"  {failed['id']}: {failed['error']}")

        # Disable group
        elif args.disable_group:
            if args.dry_run:
                print("=== DRY RUN MODE ===\n")

            print(f"Disabling rule group: {args.disable_group}\n")

            results = manager.disable_rules_by_group(zone_id, package_id, args.disable_group, args.dry_run)

            print(f"\n--- Results ---")
            print(f"Total: {results['total']}")
            print(f"Success: {len(results['success'])}")
            print(f"Failed: {len(results['failed'])}")

        # Enable single rule
        elif args.enable_rule:
            print(f"Enabling rule: {args.enable_rule}")
            manager.update_waf_rule(zone_id, package_id, args.enable_rule, args.mode)
            print(f"✓ Rule enabled with mode: {args.mode}")

        # Disable single rule
        elif args.disable_rule:
            print(f"Disabling rule: {args.disable_rule}")
            manager.update_waf_rule(zone_id, package_id, args.disable_rule, 'disable')
            print("✓ Rule disabled")

        # Reset all
        elif args.reset_all:
            if args.dry_run:
                print("=== DRY RUN MODE ===\n")

            print("Resetting all rules to default...\n")
            results = manager.reset_rules_to_default(zone_id, package_id, dry_run=args.dry_run)

            print(f"\n--- Results ---")
            print(f"Total: {results['total']}")
            print(f"Success: {len(results['success'])}")
            print(f"Failed: {len(results['failed'])}")

        # Export
        elif args.export:
            count = manager.export_rule_config(zone_id, package_id, args.export, args.only_customized)
            print(f"✓ Exported {count} rules to {args.export}")

    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
