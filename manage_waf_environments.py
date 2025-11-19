#!/usr/bin/env python3
"""
Cloudflare WAF Environment Manager

This script manages WAF configurations across different environments (qa, staging, production).
It uses a configuration file to map domains to environments and applies appropriate WAF profiles.
"""

import os
import sys
import json
import argparse
from typing import Dict, List
from configure_waf import CloudflareWAFManager


class WAFEnvironmentManager:
    """Manager for environment-based WAF configurations"""

    def __init__(self, config_path: str):
        """
        Initialize environment manager.

        Args:
            config_path: Path to environment configuration file
        """
        self.config = self._load_config(config_path)
        self.waf_manager = CloudflareWAFManager()

    def _load_config(self, config_path: str) -> Dict:
        """Load environment configuration from file"""
        with open(config_path, 'r') as f:
            return json.load(f)

    def _load_profile(self, profile_name: str) -> Dict:
        """
        Load WAF profile by name.

        Args:
            profile_name: Name of the profile (e.g., 'qa', 'staging', 'production')

        Returns:
            Profile configuration dictionary
        """
        profiles_dir = self.config.get('profiles_directory', 'profiles')
        profile_path = os.path.join(profiles_dir, f"{profile_name}.json")

        if not os.path.exists(profile_path):
            raise FileNotFoundError(f"Profile not found: {profile_path}")

        with open(profile_path, 'r') as f:
            return json.load(f)

    def get_domains_by_environment(self, environment: str) -> List[str]:
        """
        Get list of domains for a specific environment.

        Args:
            environment: Environment name (qa, staging, production)

        Returns:
            List of domain names
        """
        env_config = self.config.get('environments', {}).get(environment, {})
        return env_config.get('domains', [])

    def get_environment_for_domain(self, domain: str) -> str:
        """
        Get environment name for a specific domain.

        Args:
            domain: Domain name

        Returns:
            Environment name or None if not found
        """
        for env_name, env_config in self.config.get('environments', {}).items():
            if domain in env_config.get('domains', []):
                return env_name
        return None

    def apply_environment_config(self, environment: str, dry_run: bool = False) -> Dict:
        """
        Apply WAF configuration for an entire environment.

        Args:
            environment: Environment name (qa, staging, production)
            dry_run: If True, only show what would be done without making changes

        Returns:
            Configuration results
        """
        env_config = self.config.get('environments', {}).get(environment)

        if not env_config:
            raise ValueError(f"Environment '{environment}' not found in configuration")

        domains = env_config.get('domains', [])
        profile_name = env_config.get('profile', environment)

        print(f"\nEnvironment: {environment.upper()}")
        print(f"Profile: {profile_name}")
        print(f"Domains: {', '.join(domains)}")

        if dry_run:
            print("\n[DRY RUN] No changes will be made")
            return {'dry_run': True, 'environment': environment, 'domains': domains}

        # Load profile
        profile = self._load_profile(profile_name)

        # Apply to each domain
        results = {
            'environment': environment,
            'profile': profile_name,
            'domains': []
        }

        for domain in domains:
            print(f"\n{'=' * 70}")
            print(f"Configuring: {domain}")
            print(f"{'=' * 70}")

            try:
                zone_id = self.waf_manager.get_zone_id(domain)

                if not zone_id:
                    print(f"  ✗ Domain not found: {domain}", file=sys.stderr)
                    results['domains'].append({
                        'domain': domain,
                        'status': 'not_found'
                    })
                    continue

                print(f"Zone ID: {zone_id}")

                # Apply WAF configuration
                config_results = self.waf_manager.configure_waf_from_profile(zone_id, profile)
                config_results['domain'] = domain
                config_results['status'] = 'success' if not config_results.get('errors') else 'partial'

                results['domains'].append(config_results)

                print(f"\n  ✓ Configuration applied successfully")
                print(f"    Packages updated: {len(config_results['packages_updated'])}")
                print(f"    Rules updated: {len(config_results['rules_updated'])}")

                if config_results.get('errors'):
                    print(f"    Errors: {len(config_results['errors'])}")

            except Exception as e:
                print(f"  ✗ Error configuring {domain}: {e}", file=sys.stderr)
                results['domains'].append({
                    'domain': domain,
                    'status': 'error',
                    'error': str(e)
                })

        return results

    def apply_all_environments(self, dry_run: bool = False) -> List[Dict]:
        """
        Apply WAF configurations for all environments.

        Args:
            dry_run: If True, only show what would be done without making changes

        Returns:
            List of configuration results for each environment
        """
        all_results = []
        environments = self.config.get('environments', {}).keys()

        for environment in environments:
            try:
                results = self.apply_environment_config(environment, dry_run=dry_run)
                all_results.append(results)
            except Exception as e:
                print(f"\nError processing environment {environment}: {e}", file=sys.stderr)

        return all_results

    def show_configuration(self):
        """Display current environment configuration"""
        print("\n" + "=" * 70)
        print("Environment Configuration")
        print("=" * 70)

        for env_name, env_config in self.config.get('environments', {}).items():
            print(f"\n[{env_name.upper()}]")
            print(f"  Profile: {env_config.get('profile', env_name)}")
            print(f"  Domains:")
            for domain in env_config.get('domains', []):
                print(f"    - {domain}")

        print("\n" + "=" * 70)


def main():
    """Main execution function"""
    parser = argparse.ArgumentParser(
        description='Manage WAF configurations across environments',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Show current environment configuration
  python3 manage_waf_environments.py --config environments.json --show

  # Apply WAF configuration for production environment (dry run)
  python3 manage_waf_environments.py --config environments.json --environment production --dry-run

  # Apply WAF configuration for production environment
  python3 manage_waf_environments.py --config environments.json --environment production

  # Apply configurations for all environments
  python3 manage_waf_environments.py --config environments.json --all

  # Save results to file
  python3 manage_waf_environments.py --config environments.json --environment staging --output results.json
        """
    )

    parser.add_argument('--config', '-c', type=str, required=True,
                        help='Path to environment configuration file')
    parser.add_argument('--environment', '-e', type=str,
                        help='Environment to configure (qa, staging, production)')
    parser.add_argument('--all', action='store_true',
                        help='Apply configuration to all environments')
    parser.add_argument('--show', action='store_true',
                        help='Show current environment configuration')
    parser.add_argument('--dry-run', action='store_true',
                        help='Show what would be done without making changes')
    parser.add_argument('--output', '-o', type=str,
                        help='Output file for configuration results (JSON)')

    args = parser.parse_args()

    print("=" * 70)
    print("Cloudflare WAF Environment Manager")
    print("=" * 70)

    try:
        manager = WAFEnvironmentManager(args.config)

        if args.show:
            manager.show_configuration()
            return

        if not args.environment and not args.all:
            print("Error: Either --environment or --all must be specified", file=sys.stderr)
            parser.print_help()
            sys.exit(1)

        results = None

        if args.all:
            print("\nApplying configurations for all environments...")
            results = manager.apply_all_environments(dry_run=args.dry_run)
        elif args.environment:
            results = manager.apply_environment_config(args.environment, dry_run=args.dry_run)

        # Save results if output file specified
        if args.output and results:
            with open(args.output, 'w') as f:
                json.dump(results, f, indent=2)
            print(f"\nConfiguration results saved to: {args.output}")

        print("\n" + "=" * 70)
        if args.dry_run:
            print("Dry run complete - no changes were made")
        else:
            print("Configuration complete!")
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
