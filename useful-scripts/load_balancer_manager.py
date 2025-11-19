#!/usr/bin/env python3
"""
Load Balancer Manager

List and manage load balancers and pools.
"""

import os
import requests
import json


class LoadBalancerManager:
    BASE_URL = "https://api.cloudflare.com/client/v4"

    def __init__(self, api_token=None):
        self.api_token = api_token or os.getenv('CLOUDFLARE_API_TOKEN')

    def _headers(self):
        return {'Authorization': f'Bearer {self.api_token}', 'Content-Type': 'application/json'}

    def get_zone_id(self, domain):
        response = requests.get(f"{self.BASE_URL}/zones?name={domain}", headers=self._headers())
        return response.json()['result'][0]['id'] if response.json()['result'] else None

    def list_load_balancers(self, zone_id):
        response = requests.get(
            f"{self.BASE_URL}/zones/{zone_id}/load_balancers",
            headers=self._headers()
        )
        return response.json()['result']

    def list_pools(self):
        # Pools are account-level
        response = requests.get(
            f"{self.BASE_URL}/accounts/{self._get_account_id()}/load_balancers/pools",
            headers=self._headers()
        )
        return response.json()['result']

    def _get_account_id(self):
        # Get account ID from any zone
        response = requests.get(f"{self.BASE_URL}/zones", headers=self._headers())
        zones = response.json()['result']
        if zones:
            return zones[0]['account']['id']
        return None

    def export_load_balancers(self, domain):
        zone_id = self.get_zone_id(domain)
        lbs = self.list_load_balancers(zone_id)

        print(f"\nLoad Balancers for {domain}")
        print("=" * 60)
        for lb in lbs:
            print(f"\nName: {lb['name']}")
            print(f"Enabled: {lb.get('enabled', False)}")
            print(f"Pools: {len(lb.get('default_pools', []))}")

        return lbs


if __name__ == '__main__':
    import sys
    if len(sys.argv) < 2:
        print("Usage: python load_balancer_manager.py <domain>")
        sys.exit(1)

    manager = LoadBalancerManager()
    manager.export_load_balancers(sys.argv[1])
