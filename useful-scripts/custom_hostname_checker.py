#!/usr/bin/env python3
"""
Custom Hostname Checker

Check custom hostname SSL verification status.
"""

import os
import requests
import json


class CustomHostnameChecker:
    BASE_URL = "https://api.cloudflare.com/client/v4"

    def __init__(self, api_token=None):
        self.api_token = api_token or os.getenv('CLOUDFLARE_API_TOKEN')

    def _headers(self):
        return {'Authorization': f'Bearer {self.api_token}', 'Content-Type': 'application/json'}

    def get_zone_id(self, domain):
        response = requests.get(f"{self.BASE_URL}/zones?name={domain}", headers=self._headers())
        return response.json()['result'][0]['id'] if response.json()['result'] else None

    def list_custom_hostnames(self, zone_id):
        response = requests.get(
            f"{self.BASE_URL}/zones/{zone_id}/custom_hostnames",
            headers=self._headers()
        )
        return response.json()['result']

    def check_hostnames(self, domain):
        zone_id = self.get_zone_id(domain)
        hostnames = self.list_custom_hostnames(zone_id)

        print(f"\nCustom Hostnames for {domain}")
        print("=" * 60)
        for hostname in hostnames:
            print(f"\nHostname: {hostname['hostname']}")
            print(f"Status: {hostname.get('status', 'unknown')}")
            ssl = hostname.get('ssl', {})
            print(f"SSL Status: {ssl.get('status', 'N/A')}")
            print(f"SSL Method: {ssl.get('method', 'N/A')}")

        return hostnames


if __name__ == '__main__':
    import sys
    if len(sys.argv) < 2:
        print("Usage: python custom_hostname_checker.py <domain>")
        sys.exit(1)

    checker = CustomHostnameChecker()
    checker.check_hostnames(sys.argv[1])
