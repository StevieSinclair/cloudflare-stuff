#!/usr/bin/env python3
"""
Page Rules Manager

Export and manage page rules across zones.
"""

import os
import requests
import json


class PageRulesManager:
    BASE_URL = "https://api.cloudflare.com/client/v4"

    def __init__(self, api_token=None):
        self.api_token = api_token or os.getenv('CLOUDFLARE_API_TOKEN')

    def _headers(self):
        return {'Authorization': f'Bearer {self.api_token}', 'Content-Type': 'application/json'}

    def get_zone_id(self, domain):
        response = requests.get(f"{self.BASE_URL}/zones?name={domain}", headers=self._headers())
        return response.json()['result'][0]['id'] if response.json()['result'] else None

    def list_page_rules(self, zone_id):
        response = requests.get(
            f"{self.BASE_URL}/zones/{zone_id}/pagerules",
            headers=self._headers()
        )
        return response.json()['result']

    def export_page_rules(self, domain):
        zone_id = self.get_zone_id(domain)
        rules = self.list_page_rules(zone_id)

        export_data = {
            'domain': domain,
            'zone_id': zone_id,
            'page_rules': rules
        }

        filename = f'pagerules_{domain}.json'
        with open(filename, 'w') as f:
            json.dump(export_data, f, indent=2)

        print(f"Exported {len(rules)} page rules to {filename}")
        for rule in rules:
            print(f"  - {rule['targets'][0]['constraint']['value']}")


if __name__ == '__main__':
    import sys
    if len(sys.argv) < 2:
        print("Usage: python page_rules_manager.py <domain>")
        sys.exit(1)

    manager = PageRulesManager()
    manager.export_page_rules(sys.argv[1])
