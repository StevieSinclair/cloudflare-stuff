#!/usr/bin/env python3
"""
Cloudflare Workers Routes Manager

List and manage worker routes across zones.
"""

import os
import requests
import json


class WorkerRoutesManager:
    BASE_URL = "https://api.cloudflare.com/client/v4"

    def __init__(self, api_token=None):
        self.api_token = api_token or os.getenv('CLOUDFLARE_API_TOKEN')

    def _headers(self):
        return {'Authorization': f'Bearer {self.api_token}', 'Content-Type': 'application/json'}

    def get_zone_id(self, domain):
        response = requests.get(f"{self.BASE_URL}/zones?name={domain}", headers=self._headers())
        return response.json()['result'][0]['id'] if response.json()['result'] else None

    def list_worker_routes(self, zone_id):
        response = requests.get(
            f"{self.BASE_URL}/zones/{zone_id}/workers/routes",
            headers=self._headers()
        )
        return response.json()['result']

    def export_worker_routes(self, domain):
        zone_id = self.get_zone_id(domain)
        routes = self.list_worker_routes(zone_id)

        print(f"\nWorker Routes for {domain}")
        print("=" * 60)
        for route in routes:
            print(f"\nPattern: {route['pattern']}")
            print(f"Script: {route.get('script', 'N/A')}")

        filename = f'worker_routes_{domain}.json'
        with open(filename, 'w') as f:
            json.dump(routes, f, indent=2)

        return routes


if __name__ == '__main__':
    import sys
    if len(sys.argv) < 2:
        print("Usage: python worker_routes_manager.py <domain>")
        sys.exit(1)

    manager = WorkerRoutesManager()
    manager.export_worker_routes(sys.argv[1])
