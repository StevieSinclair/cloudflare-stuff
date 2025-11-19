#!/usr/bin/env python3
"""
Apply Recommended WAF Rules Script

This script applies recommended WAF rule configurations based on best practices
from OWASP, Cloudflare, and the security community.
"""

import os
import sys
import json
import argparse
from typing import Dict, List
from configure_waf import CloudflareWAFManager


class RecommendedRulesApplicator:
    """Apply recommended WAF rules from curated configurations"""

    def __init__(self):
        """Initialize the applicator"""
        self.manager = CloudflareWAFManager()
        self.recommended_rules_dir = 'recommended-rules'

    def list_available_configurations(self) -> List[Dict]:
        """
        List all available recommended rule configurations.

        Returns:
            List of configuration metadata
        """
        if not os.path.exists(self.recommended_rules_dir):
            return []

        configs = []
        for filename in os.listdir(self.recommended_rules_dir):
            if filename.endswith('.json'):
                filepath = os.path.join(self.recommended_rules_dir, filename)
                try:
                    with open(filepath, 'r') as f:
                        config = json.load(f)
                        configs.append({
                            'filename': filename,
                            'name': config.get('name', filename),
                            'description': config.get('description', 'No description'),
                            'technology': config.get('technology_stack', 'general'),
                            'source': config.get('source', 'Unknown')
                        })
                except Exception as e:
                    print(f"Warning: Could not load {filename}: {e}", file=sys.stderr)

        return configs

    def load_recommended_config(self, config_name: str) -> Dict:
        """
        Load a recommended configuration by name.

        Args:
            config_name: Name of the configuration (e.g., 'owasp-top10', 'cms-wordpress')

        Returns:
            Configuration dictionary
        """
        # Add .json extension if not present
        if not config_name.endswith('.json'):
            config_name = f"{config_name}.json"

        config_path = os.path.join(self.recommended_rules_dir, config_name)

        if not os.path.exists(config_path):
            raise FileNotFoundError(f"Configuration not found: {config_path}")

        with open(config_path, 'r') as f:
            return json.load(f)

    def apply_configuration(self, domain: str, config_name: str, dry_run: bool = False) -> Dict:
        """
        Apply recommended configuration to a domain.

        Args:
            domain: Domain name
            config_name: Name of the configuration to apply
            dry_run: If True, show what would be done without applying

        Returns:
            Application results
        """
        print(f"\nDomain: {domain}")
        print(f"Configuration: {config_name}")

        if dry_run:
            print("\n[DRY RUN MODE] - No changes will be made\n")

        # Load configuration
        config = self.load_recommended_config(config_name)

        print(f"\nConfiguration Details:")
        print(f"  Name: {config.get('name')}")
        print(f"  Description: {config.get('description')}")
        if config.get('source'):
            print(f"  Source: {config.get('source')}")
        if config.get('technology_stack'):
            print(f"  Technology: {config.get('technology_stack')}")

        if dry_run:
            print(f"\n[DRY RUN] Would apply the following settings:")
            if config.get('waf_package'):
                print(f"  WAF Package Settings:")
                for key, value in config['waf_package'].items():
                    print(f"    {key}: {value}")
            if config.get('waf_rules'):
                print(f"  WAF Rules: {len(config['waf_rules'])} rules to configure")
            if config.get('custom_rules'):
                print(f"  Custom Rules: {len(config['custom_rules'])} custom rules")
                print(f"\n  Note: Custom rules must be created manually via Cloudflare dashboard or API")

            return {
                'dry_run': True,
                'domain': domain,
                'config': config_name
            }

        # Get zone ID
        print(f"\nLooking up zone ID for {domain}...")
        zone_id = self.manager.get_zone_id(domain)

        if not zone_id:
            raise ValueError(f"Domain not found: {domain}")

        print(f"Zone ID: {zone_id}")

        # Apply WAF configuration
        print(f"\nApplying WAF configuration...")
        results = self.manager.configure_waf_from_profile(zone_id, config)

        # Add metadata
        results['domain'] = domain
        results['config_name'] = config_name
        results['config_description'] = config.get('name')

        # Print custom rules information
        if config.get('custom_rules'):
            print(f"\n⚠️  NOTE: This configuration includes {len(config['custom_rules'])} custom rules")
            print(f"    Custom rules cannot be auto-applied and must be created manually:")
            print(f"    1. Log into Cloudflare Dashboard")
            print(f"    2. Go to Security > WAF > Custom Rules")
            print(f"    3. Create rules based on the 'custom_rules' section in {config_name}")
            print(f"\n    Or use the Cloudflare API to create custom rules programmatically.")

        # Print notes if available
        if config.get('notes'):
            print(f"\n📝 Important Notes:")
            for note in config['notes']:
                print(f"   • {note}")

        return results


def print_configurations_list(configs: List[Dict]):
    """Print formatted list of available configurations"""
    print("\n" + "=" * 80)
    print("Available Recommended WAF Configurations")
    print("=" * 80)

    for i, config in enumerate(configs, 1):
        print(f"\n[{i}] {config['filename']}")
        print(f"    Name: {config['name']}")
        print(f"    Technology: {config['technology']}")
        print(f"    Description: {config['description']}")
        print(f"    Source: {config['source']}")

    print("\n" + "=" * 80)


def main():
    """Main execution function"""
    parser = argparse.ArgumentParser(
        description='Apply recommended WAF rules based on security best practices',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Available Configurations:
  - owasp-top10        : OWASP Top 10 vulnerability protection
  - cms-wordpress      : WordPress-specific security rules
  - cms-drupal         : Drupal-specific security rules
  - cms-joomla         : Joomla-specific security rules
  - api-security       : API security (REST, GraphQL, WebSocket)
  - ecommerce          : E-commerce and payment protection

Examples:
  # List all available configurations
  python3 apply_recommended_rules.py --list

  # Apply OWASP Top 10 protection (dry run first)
  python3 apply_recommended_rules.py --domain example.com --config owasp-top10 --dry-run

  # Apply WordPress security rules
  python3 apply_recommended_rules.py --domain blog.example.com --config cms-wordpress

  # Apply to multiple domains
  python3 apply_recommended_rules.py --domain site1.com site2.com --config api-security

  # Show configuration details
  python3 apply_recommended_rules.py --show cms-wordpress
        """
    )

    parser.add_argument('--list', '-l', action='store_true',
                        help='List all available recommended configurations')
    parser.add_argument('--show', '-s', type=str,
                        help='Show details of a specific configuration')
    parser.add_argument('--domain', '-d', nargs='+',
                        help='Domain name(s) to apply configuration to')
    parser.add_argument('--config', '-c', type=str,
                        help='Name of the recommended configuration to apply')
    parser.add_argument('--dry-run', action='store_true',
                        help='Show what would be done without making changes')
    parser.add_argument('--output', '-o', type=str,
                        help='Output file for results (JSON)')

    args = parser.parse_args()

    print("=" * 80)
    print("Cloudflare WAF - Apply Recommended Rules")
    print("=" * 80)

    try:
        applicator = RecommendedRulesApplicator()

        # List configurations
        if args.list:
            configs = applicator.list_available_configurations()
            if not configs:
                print("\nNo recommended configurations found.")
                print(f"Expected location: {applicator.recommended_rules_dir}/")
                return

            print_configurations_list(configs)
            print("\nSee WAF_BEST_PRACTICES.md for detailed information about each configuration.")
            return

        # Show configuration details
        if args.show:
            try:
                config = applicator.load_recommended_config(args.show)
                print(f"\n{'=' * 80}")
                print(f"Configuration: {args.show}")
                print(f"{'=' * 80}\n")
                print(json.dumps(config, indent=2))
                return
            except FileNotFoundError as e:
                print(f"Error: {e}", file=sys.stderr)
                print("\nUse --list to see available configurations", file=sys.stderr)
                sys.exit(1)

        # Apply configuration
        if not args.domain or not args.config:
            print("Error: Both --domain and --config are required", file=sys.stderr)
            parser.print_help()
            sys.exit(1)

        all_results = []

        for domain in args.domain:
            print(f"\n{'=' * 80}")
            print(f"Processing: {domain}")
            print(f"{'=' * 80}")

            try:
                results = applicator.apply_configuration(
                    domain,
                    args.config,
                    dry_run=args.dry_run
                )
                all_results.append(results)

                if not args.dry_run:
                    print(f"\n--- Application Summary ---")
                    print(f"Domain: {domain}")
                    print(f"Configuration: {args.config}")
                    print(f"Packages updated: {len(results.get('packages_updated', []))}")
                    print(f"Rules updated: {len(results.get('rules_updated', []))}")
                    if results.get('errors'):
                        print(f"Errors: {len(results['errors'])}")
                        for error in results['errors']:
                            print(f"  - {error}")

            except Exception as e:
                print(f"Error processing {domain}: {e}", file=sys.stderr)
                all_results.append({
                    'domain': domain,
                    'status': 'error',
                    'error': str(e)
                })

        # Save results if output file specified
        if args.output and all_results:
            result_to_save = all_results if len(all_results) > 1 else all_results[0]
            with open(args.output, 'w') as f:
                json.dump(result_to_save, f, indent=2)
            print(f"\nResults saved to: {args.output}")

        print("\n" + "=" * 80)
        if args.dry_run:
            print("Dry run complete - no changes were made")
        else:
            print("Application complete!")
        print("=" * 80)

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
