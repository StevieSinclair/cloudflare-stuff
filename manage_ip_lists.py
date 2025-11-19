#!/usr/bin/env python3
"""
Cloudflare IP Lists Manager

Enhanced IP access rules management with bulk operations, CSV import/export,
and support for both allow lists (whitelist) and block lists (blacklist).
"""

import os
import sys
import csv
import json
import argparse
import requests
from typing import List, Dict, Optional
from datetime import datetime


class IPListsManager:
    """Manager for Cloudflare IP access rules"""

    BASE_URL = "https://api.cloudflare.com/client/v4"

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

    def _make_request(self, endpoint: str, method: str = 'GET', data: Optional[Dict] = None, params: Optional[Dict] = None) -> Dict:
        """Make API request"""
        url = f"{self.BASE_URL}/{endpoint}"
        try:
            response = requests.request(
                method=method,
                url=url,
                headers=self._headers(),
                json=data,
                params=params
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

    def get_account_id(self, zone_id: str) -> Optional[str]:
        """Get account ID for zone"""
        response = self._make_request(f"zones/{zone_id}")
        zone = response.get('result', {})
        return zone.get('account', {}).get('id')

    def list_zone_rules(self, zone_id: str) -> List[Dict]:
        """List IP access rules for zone"""
        all_rules = []
        page = 1
        per_page = 100

        while True:
            params = {'page': page, 'per_page': per_page}
            response = self._make_request(
                f"zones/{zone_id}/firewall/access_rules/rules",
                params=params
            )
            rules = response.get('result', [])
            all_rules.extend(rules)

            result_info = response.get('result_info', {})
            if page >= result_info.get('total_pages', 1):
                break
            page += 1

        return all_rules

    def list_account_rules(self, account_id: str) -> List[Dict]:
        """List IP access rules for account (applies to all zones)"""
        all_rules = []
        page = 1
        per_page = 100

        while True:
            params = {'page': page, 'per_page': per_page}
            response = self._make_request(
                f"accounts/{account_id}/firewall/access_rules/rules",
                params=params
            )
            rules = response.get('result', [])
            all_rules.extend(rules)

            result_info = response.get('result_info', {})
            if page >= result_info.get('total_pages', 1):
                break
            page += 1

        return all_rules

    def add_zone_rule(self, zone_id: str, target: str, value: str, mode: str, notes: str = "") -> Dict:
        """Add IP access rule to zone"""
        data = {
            'mode': mode,
            'configuration': {
                'target': target,  # ip, ip_range, country, asn
                'value': value
            },
            'notes': notes
        }

        response = self._make_request(
            f"zones/{zone_id}/firewall/access_rules/rules",
            method='POST',
            data=data
        )
        return response.get('result', {})

    def add_account_rule(self, account_id: str, target: str, value: str, mode: str, notes: str = "") -> Dict:
        """Add IP access rule to account (applies to all zones)"""
        data = {
            'mode': mode,
            'configuration': {
                'target': target,
                'value': value
            },
            'notes': notes
        }

        response = self._make_request(
            f"accounts/{account_id}/firewall/access_rules/rules",
            method='POST',
            data=data
        )
        return response.get('result', {})

    def delete_zone_rule(self, zone_id: str, rule_id: str) -> bool:
        """Delete IP access rule from zone"""
        try:
            self._make_request(
                f"zones/{zone_id}/firewall/access_rules/rules/{rule_id}",
                method='DELETE'
            )
            return True
        except Exception:
            return False

    def delete_account_rule(self, account_id: str, rule_id: str) -> bool:
        """Delete IP access rule from account"""
        try:
            self._make_request(
                f"accounts/{account_id}/firewall/access_rules/rules/{rule_id}",
                method='DELETE'
            )
            return True
        except Exception:
            return False

    def bulk_add_rules(self, zone_id: str, rules: List[Dict], scope: str = 'zone', dry_run: bool = False) -> Dict:
        """Bulk add IP access rules"""
        results = {
            'success': [],
            'failed': [],
            'total': len(rules)
        }

        account_id = None
        if scope == 'account':
            account_id = self.get_account_id(zone_id)

        for rule in rules:
            target = rule.get('target', 'ip')
            value = rule.get('value')
            mode = rule.get('mode', 'block')
            notes = rule.get('notes', '')

            if not value:
                results['failed'].append({'rule': rule, 'error': 'Missing value'})
                continue

            if dry_run:
                print(f"[DRY RUN] Would add {mode} rule for {value}")
                results['success'].append(value)
                continue

            try:
                if scope == 'account':
                    result = self.add_account_rule(account_id, target, value, mode, notes)
                else:
                    result = self.add_zone_rule(zone_id, target, value, mode, notes)

                results['success'].append(result)
                print(f"✓ Added {mode} rule for {value}")
            except Exception as e:
                results['failed'].append({'rule': rule, 'error': str(e)})
                print(f"✗ Failed to add rule for {value}: {e}", file=sys.stderr)

        return results

    def bulk_delete_rules(self, zone_id: str, rule_ids: List[str], scope: str = 'zone', dry_run: bool = False) -> Dict:
        """Bulk delete IP access rules"""
        results = {
            'success': [],
            'failed': [],
            'total': len(rule_ids)
        }

        account_id = None
        if scope == 'account':
            account_id = self.get_account_id(zone_id)

        for rule_id in rule_ids:
            if dry_run:
                print(f"[DRY RUN] Would delete rule {rule_id}")
                results['success'].append(rule_id)
                continue

            try:
                if scope == 'account':
                    success = self.delete_account_rule(account_id, rule_id)
                else:
                    success = self.delete_zone_rule(zone_id, rule_id)

                if success:
                    results['success'].append(rule_id)
                    print(f"✓ Deleted rule {rule_id}")
                else:
                    results['failed'].append({'id': rule_id, 'error': 'Delete failed'})
            except Exception as e:
                results['failed'].append({'id': rule_id, 'error': str(e)})
                print(f"✗ Failed to delete {rule_id}: {e}", file=sys.stderr)

        return results

    def export_to_csv(self, rules: List[Dict], output_file: str, include_ids: bool = False):
        """Export rules to CSV"""
        with open(output_file, 'w', newline='') as f:
            fieldnames = ['mode', 'target', 'value', 'notes']
            if include_ids:
                fieldnames.insert(0, 'id')

            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()

            for rule in rules:
                row = {
                    'mode': rule.get('mode'),
                    'target': rule.get('configuration', {}).get('target'),
                    'value': rule.get('configuration', {}).get('value'),
                    'notes': rule.get('notes', '')
                }
                if include_ids:
                    row['id'] = rule.get('id')

                writer.writerow(row)

    def import_from_csv(self, input_file: str) -> List[Dict]:
        """Import rules from CSV"""
        rules = []
        with open(input_file, 'r') as f:
            reader = csv.DictReader(f)
            for row in reader:
                rule = {
                    'mode': row.get('mode', 'block'),
                    'target': row.get('target', 'ip'),
                    'value': row['value'],
                    'notes': row.get('notes', '')
                }
                rules.append(rule)

        return rules

    def export_to_json(self, rules: List[Dict], output_file: str):
        """Export rules to JSON"""
        with open(output_file, 'w') as f:
            json.dump(rules, f, indent=2)

    def import_from_json(self, input_file: str) -> List[Dict]:
        """Import rules from JSON"""
        with open(input_file, 'r') as f:
            return json.load(f)

    def clear_all_rules(self, zone_id: str, scope: str = 'zone', mode_filter: str = None, dry_run: bool = False) -> Dict:
        """Clear all rules (optionally filtered by mode)"""
        if scope == 'account':
            account_id = self.get_account_id(zone_id)
            rules = self.list_account_rules(account_id)
        else:
            rules = self.list_zone_rules(zone_id)

        if mode_filter:
            rules = [r for r in rules if r.get('mode') == mode_filter]

        rule_ids = [r['id'] for r in rules]

        print(f"Found {len(rule_ids)} rules to delete")
        if mode_filter:
            print(f"(filtered by mode: {mode_filter})")

        return self.bulk_delete_rules(zone_id, rule_ids, scope, dry_run)

    def get_statistics(self, rules: List[Dict]) -> Dict:
        """Get statistics about rules"""
        stats = {
            'total': len(rules),
            'by_mode': {},
            'by_target': {},
            'with_notes': 0
        }

        for rule in rules:
            mode = rule.get('mode', 'unknown')
            target = rule.get('configuration', {}).get('target', 'unknown')

            stats['by_mode'][mode] = stats['by_mode'].get(mode, 0) + 1
            stats['by_target'][target] = stats['by_target'].get(target, 0) + 1

            if rule.get('notes'):
                stats['with_notes'] += 1

        return stats


def main():
    """Main execution"""
    parser = argparse.ArgumentParser(
        description='Manage Cloudflare IP access rules (allow/block lists)',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # List all IP rules
  python3 manage_ip_lists.py --domain example.com --list

  # Show statistics
  python3 manage_ip_lists.py --domain example.com --stats

  # Add single IP to block list
  python3 manage_ip_lists.py --domain example.com --add 192.168.1.1 --mode block --notes "Malicious IP"

  # Add IP to allow list (whitelist)
  python3 manage_ip_lists.py --domain example.com --add 10.0.0.1 --mode whitelist --notes "Office IP"

  # Add IP range
  python3 manage_ip_lists.py --domain example.com --add 192.168.1.0/24 --target ip_range --mode block

  # Bulk import from CSV
  python3 manage_ip_lists.py --domain example.com --import-csv blocklist.csv

  # Bulk import from JSON
  python3 manage_ip_lists.py --domain example.com --import-json rules.json

  # Export to CSV
  python3 manage_ip_lists.py --domain example.com --export-csv rules.csv

  # Export to JSON (with IDs for backup)
  python3 manage_ip_lists.py --domain example.com --export-json rules.json --include-ids

  # Delete specific rule
  python3 manage_ip_lists.py --domain example.com --delete RULE_ID

  # Clear all block rules
  python3 manage_ip_lists.py --domain example.com --clear-all --mode-filter block --dry-run

  # Add rule at account level (applies to all zones)
  python3 manage_ip_lists.py --domain example.com --add 1.2.3.4 --mode block --scope account

CSV Format:
  mode,target,value,notes
  block,ip,192.168.1.1,Malicious IP
  whitelist,ip_range,10.0.0.0/24,Office network
  challenge,country,CN,Challenge China traffic
        """
    )

    parser.add_argument('--domain', '-d', type=str, help='Domain name')
    parser.add_argument('--list', '-l', action='store_true', help='List all IP rules')
    parser.add_argument('--stats', '-s', action='store_true', help='Show statistics')
    parser.add_argument('--add', type=str, help='Add single IP/range/country')
    parser.add_argument('--delete', type=str, metavar='RULE_ID', help='Delete specific rule')
    parser.add_argument('--mode', '-m', choices=['block', 'challenge', 'whitelist', 'js_challenge', 'managed_challenge'], default='block', help='Rule mode')
    parser.add_argument('--target', '-t', choices=['ip', 'ip_range', 'country', 'asn'], default='ip', help='Target type (default: ip)')
    parser.add_argument('--notes', '-n', type=str, default='', help='Notes for the rule')
    parser.add_argument('--scope', choices=['zone', 'account'], default='zone', help='Rule scope (zone or account)')
    parser.add_argument('--import-csv', type=str, metavar='FILE', help='Import rules from CSV')
    parser.add_argument('--import-json', type=str, metavar='FILE', help='Import rules from JSON')
    parser.add_argument('--export-csv', type=str, metavar='FILE', help='Export rules to CSV')
    parser.add_argument('--export-json', type=str, metavar='FILE', help='Export rules to JSON')
    parser.add_argument('--include-ids', action='store_true', help='Include rule IDs in export')
    parser.add_argument('--clear-all', action='store_true', help='Clear all rules (use with caution!)')
    parser.add_argument('--mode-filter', type=str, help='Filter by mode when clearing')
    parser.add_argument('--dry-run', action='store_true', help='Dry run mode')
    parser.add_argument('--verbose', '-v', action='store_true', help='Verbose output')

    args = parser.parse_args()

    try:
        manager = IPListsManager()

        if not args.domain:
            parser.error("--domain is required")

        zone_id = manager.get_zone_id(args.domain)
        if not zone_id:
            print(f"Error: Domain not found: {args.domain}", file=sys.stderr)
            sys.exit(1)

        # Determine scope
        if args.scope == 'account':
            account_id = manager.get_account_id(zone_id)
            print(f"Scope: Account ({account_id})")
            rules = manager.list_account_rules(account_id)
        else:
            print(f"Scope: Zone ({zone_id})")
            rules = manager.list_zone_rules(zone_id)

        # List rules
        if args.list:
            print("\n" + "=" * 70)
            print("IP Access Rules")
            print("=" * 70)
            print(f"\nTotal rules: {len(rules)}\n")

            for rule in rules:
                config = rule.get('configuration', {})
                mode_display = f"[{rule.get('mode').upper()}]"

                print(f"{mode_display} {config.get('value')}")
                print(f"  ID: {rule['id']}")
                print(f"  Target: {config.get('target')}")
                if rule.get('notes'):
                    print(f"  Notes: {rule['notes']}")

                if args.verbose:
                    print(f"  Created: {rule.get('created_on')}")
                    print(f"  Modified: {rule.get('modified_on')}")

                print()

        # Show statistics
        elif args.stats:
            print("\n" + "=" * 70)
            print("IP Access Rules Statistics")
            print("=" * 70)

            stats = manager.get_statistics(rules)

            print(f"\nTotal Rules: {stats['total']}")
            print(f"Rules with Notes: {stats['with_notes']}")

            print("\n--- By Mode ---")
            for mode, count in sorted(stats['by_mode'].items()):
                print(f"{mode:20} {count:5}")

            print("\n--- By Target Type ---")
            for target, count in sorted(stats['by_target'].items()):
                print(f"{target:20} {count:5}")

        # Add single rule
        elif args.add:
            if args.dry_run:
                print("=== DRY RUN MODE ===\n")

            print(f"Adding {args.mode} rule for {args.add}")
            print(f"Target type: {args.target}")
            print(f"Scope: {args.scope}")

            if not args.dry_run:
                if args.scope == 'account':
                    account_id = manager.get_account_id(zone_id)
                    result = manager.add_account_rule(account_id, args.target, args.add, args.mode, args.notes)
                else:
                    result = manager.add_zone_rule(zone_id, args.target, args.add, args.mode, args.notes)

                print(f"✓ Rule created: {result['id']}")

        # Delete rule
        elif args.delete:
            print(f"Deleting rule: {args.delete}")

            if args.scope == 'account':
                account_id = manager.get_account_id(zone_id)
                success = manager.delete_account_rule(account_id, args.delete)
            else:
                success = manager.delete_zone_rule(zone_id, args.delete)

            if success:
                print("✓ Rule deleted")
            else:
                print("✗ Failed to delete rule", file=sys.stderr)
                sys.exit(1)

        # Import from CSV
        elif args.import_csv:
            if args.dry_run:
                print("=== DRY RUN MODE ===\n")

            print(f"Importing rules from: {args.import_csv}")
            rules_to_import = manager.import_from_csv(args.import_csv)
            print(f"Found {len(rules_to_import)} rules to import\n")

            results = manager.bulk_add_rules(zone_id, rules_to_import, args.scope, args.dry_run)

            print(f"\n--- Results ---")
            print(f"Total: {results['total']}")
            print(f"Success: {len(results['success'])}")
            print(f"Failed: {len(results['failed'])}")

            if results['failed']:
                print("\nFailed rules:")
                for failed in results['failed']:
                    print(f"  {failed.get('rule', {}).get('value')}: {failed['error']}")

        # Import from JSON
        elif args.import_json:
            if args.dry_run:
                print("=== DRY RUN MODE ===\n")

            print(f"Importing rules from: {args.import_json}")
            rules_to_import = manager.import_from_json(args.import_json)
            print(f"Found {len(rules_to_import)} rules to import\n")

            # Convert JSON format to expected format
            converted_rules = []
            for rule in rules_to_import:
                converted = {
                    'mode': rule.get('mode'),
                    'target': rule.get('configuration', {}).get('target', 'ip'),
                    'value': rule.get('configuration', {}).get('value'),
                    'notes': rule.get('notes', '')
                }
                converted_rules.append(converted)

            results = manager.bulk_add_rules(zone_id, converted_rules, args.scope, args.dry_run)

            print(f"\n--- Results ---")
            print(f"Total: {results['total']}")
            print(f"Success: {len(results['success'])}")
            print(f"Failed: {len(results['failed'])}")

        # Export to CSV
        elif args.export_csv:
            manager.export_to_csv(rules, args.export_csv, args.include_ids)
            print(f"✓ Exported {len(rules)} rules to {args.export_csv}")

        # Export to JSON
        elif args.export_json:
            manager.export_to_json(rules, args.export_json)
            print(f"✓ Exported {len(rules)} rules to {args.export_json}")

        # Clear all rules
        elif args.clear_all:
            if args.dry_run:
                print("=== DRY RUN MODE ===\n")

            print("⚠️  WARNING: This will delete rules!")
            if args.mode_filter:
                print(f"Filtered by mode: {args.mode_filter}")

            results = manager.clear_all_rules(zone_id, args.scope, args.mode_filter, args.dry_run)

            print(f"\n--- Results ---")
            print(f"Total: {results['total']}")
            print(f"Success: {len(results['success'])}")
            print(f"Failed: {len(results['failed'])}")

    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
