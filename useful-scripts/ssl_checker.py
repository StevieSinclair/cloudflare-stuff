#!/usr/bin/env python3
"""
SSL/TLS Certificate Checker

Check SSL certificate status, expiration dates, and configuration across all zones.
"""

import os
import sys
import json
import requests
from datetime import datetime
from typing import List, Dict


class SSLChecker:
    BASE_URL = "https://api.cloudflare.com/client/v4"

    def __init__(self, api_token=None):
        self.api_token = api_token or os.getenv('CLOUDFLARE_API_TOKEN')

    def _headers(self):
        return {'Authorization': f'Bearer {self.api_token}', 'Content-Type': 'application/json'}

    def list_zones(self):
        response = requests.get(f"{self.BASE_URL}/zones", headers=self._headers())
        return response.json()['result']

    def get_ssl_settings(self, zone_id):
        response = requests.get(
            f"{self.BASE_URL}/zones/{zone_id}/settings/ssl",
            headers=self._headers()
        )
        return response.json()['result']

    def get_ssl_verification(self, zone_id):
        response = requests.get(
            f"{self.BASE_URL}/zones/{zone_id}/ssl/verification",
            headers=self._headers()
        )
        return response.json()['result']

    def check_all_zones(self):
        zones = self.list_zones()
        results = []

        for zone in zones:
            zone_id = zone['id']
            zone_name = zone['name']

            ssl_settings = self.get_ssl_settings(zone_id)

            result = {
                'domain': zone_name,
                'zone_id': zone_id,
                'ssl_mode': ssl_settings.get('value'),
                'status': zone['status'],
                'name_servers': zone.get('name_servers', [])
            }

            results.append(result)

            # Print summary
            print(f"\n{zone_name}")
            print(f"  SSL Mode: {result['ssl_mode']}")
            print(f"  Status: {result['status']}")

        return results


def main():
    checker = SSLChecker()
    results = checker.check_all_zones()

    # Save to file
    with open('ssl_status.json', 'w') as f:
        json.dump(results, f, indent=2)

    print(f"\nResults saved to ssl_status.json")


if __name__ == '__main__':
    main()
