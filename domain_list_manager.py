#!/usr/bin/env python3
"""
Domain List Manager

Utility for managing lists of domains/subdomains for batch operations.
Supports creating, updating, and validating domain lists.
"""

import os
import sys
import json
import argparse
import requests
from typing import List, Dict, Optional


class DomainListManager:
    """Manager for domain lists"""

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

    def _make_request(self, endpoint: str, params: Optional[Dict] = None) -> Dict:
        """Make API request"""
        url = f"{self.BASE_URL}/{endpoint}"
        try:
            response = requests.get(url, headers=self._headers(), params=params)
            response.raise_for_status()
            return response.json()
        except requests.exceptions.RequestException as e:
            print(f"Error: {e}", file=sys.stderr)
            raise

    def get_all_domains(self) -> List[str]:
        """Get all domains in Cloudflare account"""
        domains = []
        page = 1
        per_page = 50

        while True:
            params = {'page': page, 'per_page': per_page}
            response = self._make_request("zones", params=params)

            zones = response.get('result', [])
            domains.extend([zone['name'] for zone in zones])

            result_info = response.get('result_info', {})
            if page >= result_info.get('total_pages', 1):
                break
            page += 1

        return sorted(domains)

    def validate_domains(self, domains: List[str]) -> Dict:
        """Validate that domains exist in Cloudflare account"""
        all_domains = self.get_all_domains()

        results = {
            'valid': [],
            'invalid': [],
            'total': len(domains)
        }

        for domain in domains:
            if domain in all_domains:
                results['valid'].append(domain)
            else:
                results['invalid'].append(domain)

        return results

    def create_domain_list(self, domains: List[str], output_file: str, name: str = "", validate: bool = True):
        """Create a domain list file"""
        if validate:
            print("Validating domains...")
            validation = self.validate_domains(domains)

            if validation['invalid']:
                print(f"\n⚠️  Warning: {len(validation['invalid'])} invalid domains found:")
                for domain in validation['invalid']:
                    print(f"  - {domain}")

                response = input("\nContinue anyway? [y/N]: ")
                if response.lower() != 'y':
                    print("Aborted.")
                    return False

            print(f"✓ {len(validation['valid'])} valid domains")
            domains = validation['valid']

        list_data = {
            'name': name or 'Domain List',
            'created': None,  # Will be set on first use
            'domains': domains,
            'count': len(domains),
            'notes': 'Created by domain_list_manager.py'
        }

        with open(output_file, 'w') as f:
            json.dump(list_data, f, indent=2)

        print(f"✓ Created domain list: {output_file}")
        print(f"  Domains: {len(domains)}")
        return True

    def load_domain_list(self, input_file: str) -> List[str]:
        """Load domains from a list file"""
        with open(input_file, 'r') as f:
            data = json.load(f)

        # Support both simple arrays and structured format
        if isinstance(data, list):
            return data
        elif isinstance(data, dict) and 'domains' in data:
            return data['domains']
        else:
            raise ValueError("Invalid domain list format")

    def merge_domain_lists(self, files: List[str], output_file: str, name: str = ""):
        """Merge multiple domain list files"""
        all_domains = set()

        for file in files:
            domains = self.load_domain_list(file)
            all_domains.update(domains)

        self.create_domain_list(
            sorted(list(all_domains)),
            output_file,
            name or "Merged Domain List",
            validate=False
        )

    def diff_domain_lists(self, file1: str, file2: str):
        """Show difference between two domain lists"""
        domains1 = set(self.load_domain_list(file1))
        domains2 = set(self.load_domain_list(file2))

        only_in_1 = domains1 - domains2
        only_in_2 = domains2 - domains1
        in_both = domains1 & domains2

        print(f"\n{'=' * 70}")
        print("Domain List Comparison")
        print(f"{'=' * 70}")
        print(f"\nFile 1: {file1} ({len(domains1)} domains)")
        print(f"File 2: {file2} ({len(domains2)} domains)")

        print(f"\nIn both: {len(in_both)}")
        print(f"Only in {file1}: {len(only_in_1)}")
        print(f"Only in {file2}: {len(only_in_2)}")

        if only_in_1:
            print(f"\n--- Only in {file1} ---")
            for domain in sorted(only_in_1):
                print(f"  {domain}")

        if only_in_2:
            print(f"\n--- Only in {file2} ---")
            for domain in sorted(only_in_2):
                print(f"  {domain}")

    def filter_domain_list(self, input_file: str, pattern: str, output_file: str = None):
        """Filter domain list by pattern"""
        domains = self.load_domain_list(input_file)

        filtered = [d for d in domains if pattern in d]

        print(f"Matched {len(filtered)} of {len(domains)} domains")

        if output_file:
            self.create_domain_list(
                filtered,
                output_file,
                f"Filtered: {pattern}",
                validate=False
            )
        else:
            for domain in filtered:
                print(f"  {domain}")

        return filtered


def main():
    """Main execution"""
    parser = argparse.ArgumentParser(
        description='Manage domain lists for batch operations',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # List all domains in your Cloudflare account
  python3 domain_list_manager.py --list-all

  # Create a domain list from command line
  python3 domain_list_manager.py --create production-domains.json \\
    --domains example.com www.example.com api.example.com

  # Create from all Cloudflare domains
  python3 domain_list_manager.py --create all-domains.json --from-cloudflare

  # Validate domains in a list
  python3 domain_list_manager.py --validate domains.json

  # Filter domains by pattern
  python3 domain_list_manager.py --filter api domains.json -o api-domains.json

  # Merge multiple lists
  python3 domain_list_manager.py --merge prod1.json prod2.json -o production.json

  # Compare two lists
  python3 domain_list_manager.py --diff before.json after.json

Domain List File Format:
  {
    "name": "Production Domains",
    "domains": [
      "example.com",
      "www.example.com",
      "api.example.com"
    ],
    "count": 3
  }

Or simple array format:
  [
    "example.com",
    "www.example.com"
  ]
        """
    )

    parser.add_argument('--list-all', '-l', action='store_true', help='List all domains in Cloudflare account')
    parser.add_argument('--create', '-c', type=str, metavar='FILE', help='Create new domain list file')
    parser.add_argument('--domains', '-d', nargs='+', help='Domain names for new list')
    parser.add_argument('--from-cloudflare', action='store_true', help='Use all domains from Cloudflare account')
    parser.add_argument('--name', '-n', type=str, help='Name for the domain list')
    parser.add_argument('--validate', '-v', type=str, metavar='FILE', help='Validate domains in list file')
    parser.add_argument('--filter', '-f', type=str, metavar='PATTERN', help='Filter pattern')
    parser.add_argument('--merge', '-m', nargs='+', metavar='FILE', help='Merge multiple domain list files')
    parser.add_argument('--diff', nargs=2, metavar=('FILE1', 'FILE2'), help='Compare two domain lists')
    parser.add_argument('--output', '-o', type=str, help='Output file')
    parser.add_argument('--no-validate', action='store_true', help='Skip validation when creating')

    args = parser.parse_args()

    try:
        manager = DomainListManager()

        # List all domains
        if args.list_all:
            print("Fetching all domains from Cloudflare...")
            domains = manager.get_all_domains()

            print(f"\n{'=' * 70}")
            print(f"All Domains ({len(domains)})")
            print(f"{'=' * 70}\n")

            for domain in domains:
                print(f"  {domain}")

            return

        # Create domain list
        if args.create:
            if args.from_cloudflare:
                print("Fetching domains from Cloudflare...")
                domains = manager.get_all_domains()
            elif args.domains:
                domains = args.domains
            else:
                parser.error("--create requires either --domains or --from-cloudflare")
                return

            manager.create_domain_list(
                domains,
                args.create,
                args.name or "",
                validate=not args.no_validate
            )
            return

        # Validate domain list
        if args.validate:
            print(f"Validating: {args.validate}")
            domains = manager.load_domain_list(args.validate)
            print(f"Loaded {len(domains)} domains")

            validation = manager.validate_domains(domains)

            print(f"\n{'=' * 70}")
            print("Validation Results")
            print(f"{'=' * 70}")
            print(f"\nTotal: {validation['total']}")
            print(f"Valid: {len(validation['valid'])}")
            print(f"Invalid: {len(validation['invalid'])}")

            if validation['invalid']:
                print("\nInvalid domains:")
                for domain in validation['invalid']:
                    print(f"  ✗ {domain}")

            if validation['valid']:
                print(f"\n✓ All {len(validation['valid'])} domains are valid")

            return

        # Filter domain list
        if args.filter:
            if not args.domains and not args.validate:
                parser.error("--filter requires a domain list file as second argument")
                return

            input_file = args.validate or args.domains[0]
            manager.filter_domain_list(input_file, args.filter, args.output)
            return

        # Merge domain lists
        if args.merge:
            if not args.output:
                parser.error("--merge requires --output")
                return

            manager.merge_domain_lists(args.merge, args.output, args.name or "")
            return

        # Diff domain lists
        if args.diff:
            manager.diff_domain_lists(args.diff[0], args.diff[1])
            return

        parser.print_help()

    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
