#!/usr/bin/env python3
"""
IP Access Rules Manager

Manage IP whitelist/blacklist rules.
"""

import os
import requests
import json


class IPAccessRules:
    BASE_URL = "https://api.cloudflare.com/client/v4"

    def __init__(self, api_token=None):
        self.api_token = api_token or os.getenv('CLOUDFLARE_API_TOKEN')

    def _headers(self):
        return {'Authorization': f'Bearer {self.api_token}', 'Content-Type': 'application/json'}

    def get_zone_id(self, domain):
        response = requests.get(f"{self.BASE_URL}/zones?name={domain}", headers=self._headers())
        return response.json()['result'][0]['id'] if response.json()['result'] else None

    def list_ip_rules(self, zone_id):
        response = requests.get(
            f"{self.BASE_URL}/zones/{zone_id}/firewall/access_rules/rules",
            headers=self._headers()
        )
        return response.json()['result']

    def add_ip_rule(self, zone_id, ip, mode='block', notes=''):
        payload = {
            'mode': mode,  # block, challenge, whitelist
            'configuration': {
                'target': 'ip',
                'value': ip
            },
            'notes': notes
        }

        response = requests.post(
            f"{self.BASE_URL}/zones/{zone_id}/firewall/access_rules/rules",
            headers=self._headers(),
            json=payload
        )
        return response.json()

    def export_ip_rules(self, domain):
        zone_id = self.get_zone_id(domain)
        rules = self.list_ip_rules(zone_id)

        print(f"\nIP Access Rules for {domain}")
        print("=" * 60)
        for rule in rules:
            config = rule['configuration']
            print(f"\nIP: {config['value']}")
            print(f"Mode: {rule['mode']}")
            print(f"Notes: {rule.get('notes', 'N/A')}")

        filename = f'ip_rules_{domain}.json'
        with open(filename, 'w') as f:
            json.dump(rules, f, indent=2)

        return rules


if __name__ == '__main__':
    import sys
    if len(sys.argv) < 2:
        print("Usage: python ip_access_rules.py <domain>")
        sys.exit(1)

    manager = IPAccessRules()
    manager.export_ip_rules(sys.argv[1])
