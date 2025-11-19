#!/usr/bin/env python3
"""
Cloudflare Domain Enumeration Script

This script enumerates all domains (zones) in your Cloudflare account.
It retrieves zone information including name, ID, status, and plan type.
"""

import os
import sys
import json
import requests
from typing import List, Dict, Optional


class CloudflareClient:
    """Client for interacting with Cloudflare API"""

    BASE_URL = "https://api.cloudflare.com/client/v4"

    def __init__(self, api_token: Optional[str] = None, api_email: Optional[str] = None, api_key: Optional[str] = None):
        """
        Initialize Cloudflare client with API credentials.

        Args:
            api_token: Cloudflare API Token (preferred method)
            api_email: Cloudflare account email (for legacy auth)
            api_key: Cloudflare API Key (for legacy auth)
        """
        self.api_token = api_token or os.getenv('CLOUDFLARE_API_TOKEN')
        self.api_email = api_email or os.getenv('CLOUDFLARE_EMAIL')
        self.api_key = api_key or os.getenv('CLOUDFLARE_API_KEY')

        if not self.api_token and not (self.api_email and self.api_key):
            raise ValueError(
                "Either CLOUDFLARE_API_TOKEN or both CLOUDFLARE_EMAIL and "
                "CLOUDFLARE_API_KEY must be provided"
            )

    def _get_headers(self) -> Dict[str, str]:
        """Get authentication headers for API requests"""
        if self.api_token:
            return {
                'Authorization': f'Bearer {self.api_token}',
                'Content-Type': 'application/json'
            }
        else:
            return {
                'X-Auth-Email': self.api_email,
                'X-Auth-Key': self.api_key,
                'Content-Type': 'application/json'
            }

    def list_zones(self) -> List[Dict]:
        """
        Retrieve all zones (domains) from Cloudflare account.

        Returns:
            List of zone dictionaries containing domain information
        """
        zones = []
        page = 1
        per_page = 50

        while True:
            url = f"{self.BASE_URL}/zones"
            params = {
                'page': page,
                'per_page': per_page,
                'order': 'name',
                'direction': 'asc'
            }

            try:
                response = requests.get(url, headers=self._get_headers(), params=params)
                response.raise_for_status()
                data = response.json()

                if not data.get('success'):
                    errors = data.get('errors', [])
                    raise Exception(f"API request failed: {errors}")

                result = data.get('result', [])
                zones.extend(result)

                # Check if there are more pages
                result_info = data.get('result_info', {})
                total_pages = result_info.get('total_pages', 1)

                if page >= total_pages:
                    break

                page += 1

            except requests.exceptions.RequestException as e:
                print(f"Error fetching zones: {e}", file=sys.stderr)
                raise

        return zones


def format_zone_info(zone: Dict) -> Dict:
    """
    Format zone information for display.

    Args:
        zone: Raw zone data from Cloudflare API

    Returns:
        Formatted zone information
    """
    return {
        'id': zone.get('id'),
        'name': zone.get('name'),
        'status': zone.get('status'),
        'plan': zone.get('plan', {}).get('name', 'Unknown'),
        'name_servers': zone.get('name_servers', []),
        'created_on': zone.get('created_on'),
        'modified_on': zone.get('modified_on'),
        'account': {
            'id': zone.get('account', {}).get('id'),
            'name': zone.get('account', {}).get('name')
        }
    }


def main():
    """Main execution function"""
    print("=" * 70)
    print("Cloudflare Domain Enumeration")
    print("=" * 70)
    print()

    try:
        # Initialize Cloudflare client
        client = CloudflareClient()

        # Fetch all zones
        print("Fetching zones from Cloudflare...")
        zones = client.list_zones()

        if not zones:
            print("No zones found in your Cloudflare account.")
            return

        print(f"Found {len(zones)} zone(s)\n")
        print("=" * 70)

        # Process and display zones
        formatted_zones = []
        for zone in zones:
            formatted = format_zone_info(zone)
            formatted_zones.append(formatted)

            print(f"\nDomain: {formatted['name']}")
            print(f"  Zone ID: {formatted['id']}")
            print(f"  Status: {formatted['status']}")
            print(f"  Plan: {formatted['plan']}")
            print(f"  Name Servers: {', '.join(formatted['name_servers'])}")
            print(f"  Created: {formatted['created_on']}")
            print(f"  Account: {formatted['account']['name']} ({formatted['account']['id']})")

        print("\n" + "=" * 70)

        # Save to JSON file
        output_file = 'cloudflare_domains.json'
        with open(output_file, 'w') as f:
            json.dump(formatted_zones, f, indent=2)

        print(f"\nDomain information saved to: {output_file}")

    except ValueError as e:
        print(f"Configuration Error: {e}", file=sys.stderr)
        print("\nPlease set one of the following:", file=sys.stderr)
        print("  - CLOUDFLARE_API_TOKEN environment variable", file=sys.stderr)
        print("  - CLOUDFLARE_EMAIL and CLOUDFLARE_API_KEY environment variables", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
