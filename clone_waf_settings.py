#!/usr/bin/env python3
"""
Cloudflare WAF Settings Clone Script

This script clones WAF settings from one domain (source) to another domain (target).
Useful for replicating configurations from production to staging/qa or vice versa.
"""

import os
import sys
import json
import argparse
from typing import Dict, List
from configure_waf import CloudflareWAFManager


class WAFCloner:
    """Clone WAF settings between domains"""

    def __init__(self):
        """Initialize WAF cloner"""
        self.manager = CloudflareWAFManager()

    def export_waf_config(self, zone_id: str) -> Dict:
        """
        Export WAF configuration from a zone.

        Args:
            zone_id: Cloudflare zone ID

        Returns:
            WAF configuration dictionary
        """
        config = {
            'zone_id': zone_id,
            'packages': []
        }

        # Get WAF packages
        packages = self.manager.get_waf_packages(zone_id)

        for package in packages:
            package_config = {
                'id': package['id'],
                'name': package['name'],
                'description': package.get('description'),
                'detection_mode': package.get('detection_mode'),
                'sensitivity': package.get('sensitivity'),
                'action_mode': package.get('action_mode'),
                'rules': []
            }

            # Get rules for this package
            rules = self.manager.get_waf_rules(zone_id, package['id'])

            # Only export rules that are not in 'default' mode
            for rule in rules:
                mode = rule.get('mode')
                if mode and mode != 'default':
                    package_config['rules'].append({
                        'id': rule['id'],
                        'description': rule.get('description'),
                        'mode': mode,
                        'group': rule.get('group', {}).get('name'),
                        'priority': rule.get('priority')
                    })

            config['packages'].append(package_config)

        return config

    def import_waf_config(self, zone_id: str, source_config: Dict, skip_rules: bool = False) -> Dict:
        """
        Import WAF configuration to a zone.

        Args:
            zone_id: Target Cloudflare zone ID
            source_config: Source WAF configuration
            skip_rules: If True, only import package settings, not individual rules

        Returns:
            Import results
        """
        results = {
            'zone_id': zone_id,
            'packages_updated': [],
            'rules_updated': [],
            'errors': []
        }

        # Get target packages
        target_packages = self.manager.get_waf_packages(zone_id)

        if not target_packages:
            results['errors'].append("No WAF packages available on target zone")
            return results

        # Map source packages to target packages by name
        source_packages_by_name = {pkg['name']: pkg for pkg in source_config['packages']}

        for target_package in target_packages:
            package_name = target_package['name']
            source_package = source_packages_by_name.get(package_name)

            if not source_package:
                print(f"  ⊘ Package '{package_name}' not found in source config, skipping")
                continue

            print(f"\n  Processing package: {package_name}")

            # Update package settings
            try:
                sensitivity = source_package.get('sensitivity')
                action_mode = source_package.get('action_mode')

                if sensitivity or action_mode:
                    updated = self.manager.update_waf_package(
                        zone_id,
                        target_package['id'],
                        sensitivity=sensitivity,
                        action_mode=action_mode
                    )
                    results['packages_updated'].append({
                        'package_id': target_package['id'],
                        'name': package_name,
                        'sensitivity': updated.get('sensitivity'),
                        'action_mode': updated.get('action_mode')
                    })
                    print(f"    ✓ Updated package settings")
            except Exception as e:
                error_msg = f"Failed to update package {package_name}: {e}"
                results['errors'].append(error_msg)
                print(f"    ✗ {error_msg}", file=sys.stderr)
                continue

            # Update rules if not skipped
            if not skip_rules and source_package.get('rules'):
                print(f"    Updating {len(source_package['rules'])} rules...")

                # Get target rules
                target_rules = self.manager.get_waf_rules(zone_id, target_package['id'])
                target_rules_by_id = {rule['id']: rule for rule in target_rules}

                rules_updated = 0
                rules_skipped = 0

                for source_rule in source_package['rules']:
                    rule_id = source_rule['id']
                    mode = source_rule['mode']

                    if rule_id not in target_rules_by_id:
                        rules_skipped += 1
                        continue

                    try:
                        updated = self.manager.update_waf_rule(
                            zone_id,
                            target_package['id'],
                            rule_id,
                            mode
                        )
                        results['rules_updated'].append({
                            'package': package_name,
                            'rule_id': rule_id,
                            'description': source_rule.get('description'),
                            'mode': mode
                        })
                        rules_updated += 1
                    except Exception as e:
                        error_msg = f"Failed to update rule {rule_id}: {e}"
                        results['errors'].append(error_msg)

                print(f"    ✓ Updated {rules_updated} rules")
                if rules_skipped > 0:
                    print(f"    ⊘ Skipped {rules_skipped} rules (not found in target)")

        return results

    def clone_waf_settings(self, source_domain: str, target_domain: str, skip_rules: bool = False) -> Dict:
        """
        Clone WAF settings from source domain to target domain.

        Args:
            source_domain: Source domain name
            target_domain: Target domain name
            skip_rules: If True, only clone package settings, not individual rules

        Returns:
            Cloning results
        """
        print(f"Source Domain: {source_domain}")
        print(f"Target Domain: {target_domain}")
        print(f"Clone Rules: {'No' if skip_rules else 'Yes'}")

        # Get zone IDs
        print("\nLooking up zone IDs...")
        source_zone_id = self.manager.get_zone_id(source_domain)
        if not source_zone_id:
            raise ValueError(f"Source domain not found: {source_domain}")
        print(f"  Source Zone ID: {source_zone_id}")

        target_zone_id = self.manager.get_zone_id(target_domain)
        if not target_zone_id:
            raise ValueError(f"Target domain not found: {target_domain}")
        print(f"  Target Zone ID: {target_zone_id}")

        # Export source configuration
        print(f"\nExporting WAF configuration from {source_domain}...")
        source_config = self.export_waf_config(source_zone_id)
        print(f"  Exported {len(source_config['packages'])} packages")

        # Import to target
        print(f"\nImporting WAF configuration to {target_domain}...")
        results = self.import_waf_config(target_zone_id, source_config, skip_rules=skip_rules)

        results['source_domain'] = source_domain
        results['target_domain'] = target_domain
        results['source_zone_id'] = source_zone_id
        results['target_zone_id'] = target_zone_id

        return results


def main():
    """Main execution function"""
    parser = argparse.ArgumentParser(
        description='Clone WAF settings between Cloudflare domains',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Clone all WAF settings from production to staging
  python3 clone_waf_settings.py --source production.example.com --target staging.example.com

  # Clone only package settings (not individual rules)
  python3 clone_waf_settings.py --source production.example.com --target staging.example.com --skip-rules

  # Export WAF config to file
  python3 clone_waf_settings.py --source production.example.com --export-only --output prod-waf.json

  # Import WAF config from file
  python3 clone_waf_settings.py --target staging.example.com --import-from prod-waf.json
        """
    )

    parser.add_argument('--source', '-s', type=str,
                        help='Source domain name')
    parser.add_argument('--target', '-t', type=str,
                        help='Target domain name(s)', nargs='+')
    parser.add_argument('--skip-rules', action='store_true',
                        help='Only clone package settings, not individual rules')
    parser.add_argument('--export-only', action='store_true',
                        help='Only export source configuration to file')
    parser.add_argument('--import-from', type=str,
                        help='Import WAF configuration from file instead of cloning')
    parser.add_argument('--output', '-o', type=str,
                        help='Output file for export or clone results (JSON)')

    args = parser.parse_args()

    print("=" * 70)
    print("Cloudflare WAF Settings Clone")
    print("=" * 70)
    print()

    try:
        cloner = WAFCloner()

        # Export only mode
        if args.export_only:
            if not args.source:
                print("Error: --source is required for export", file=sys.stderr)
                sys.exit(1)

            source_zone_id = cloner.manager.get_zone_id(args.source)
            if not source_zone_id:
                print(f"Error: Domain not found: {args.source}", file=sys.stderr)
                sys.exit(1)

            print(f"Exporting WAF configuration from: {args.source}")
            config = cloner.export_waf_config(source_zone_id)

            output_file = args.output or f"{args.source.replace('.', '_')}_waf_config.json"
            with open(output_file, 'w') as f:
                json.dump(config, f, indent=2)

            print(f"\nWAF configuration exported to: {output_file}")
            return

        # Import from file mode
        if args.import_from:
            if not args.target:
                print("Error: --target is required for import", file=sys.stderr)
                sys.exit(1)

            print(f"Loading WAF configuration from: {args.import_from}")
            with open(args.import_from, 'r') as f:
                source_config = json.load(f)

            all_results = []
            for target_domain in args.target:
                print(f"\n{'=' * 70}")
                print(f"Importing to: {target_domain}")
                print(f"{'=' * 70}")

                target_zone_id = cloner.manager.get_zone_id(target_domain)
                if not target_zone_id:
                    print(f"Error: Domain not found: {target_domain}", file=sys.stderr)
                    continue

                results = cloner.import_waf_config(target_zone_id, source_config, skip_rules=args.skip_rules)
                results['target_domain'] = target_domain
                all_results.append(results)

                print(f"\n--- Import Summary for {target_domain} ---")
                print(f"Packages updated: {len(results['packages_updated'])}")
                print(f"Rules updated: {len(results['rules_updated'])}")
                if results['errors']:
                    print(f"Errors: {len(results['errors'])}")

            if args.output:
                with open(args.output, 'w') as f:
                    json.dump(all_results, f, indent=2)
                print(f"\nImport results saved to: {args.output}")

            return

        # Clone mode
        if not args.source or not args.target:
            print("Error: Both --source and --target are required for cloning", file=sys.stderr)
            parser.print_help()
            sys.exit(1)

        all_results = []
        for target_domain in args.target:
            print(f"\n{'=' * 70}")
            print(f"Cloning WAF Settings")
            print(f"{'=' * 70}\n")

            results = cloner.clone_waf_settings(
                args.source,
                target_domain,
                skip_rules=args.skip_rules
            )
            all_results.append(results)

            print(f"\n--- Clone Summary ---")
            print(f"Source: {args.source}")
            print(f"Target: {target_domain}")
            print(f"Packages updated: {len(results['packages_updated'])}")
            print(f"Rules updated: {len(results['rules_updated'])}")
            if results['errors']:
                print(f"Errors: {len(results['errors'])}")
                for error in results['errors']:
                    print(f"  - {error}")

        # Save results if output file specified
        if args.output:
            result_to_save = all_results if len(all_results) > 1 else all_results[0]
            with open(args.output, 'w') as f:
                json.dump(result_to_save, f, indent=2)
            print(f"\nClone results saved to: {args.output}")

        print("\n" + "=" * 70)
        print("Clone operation complete!")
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
