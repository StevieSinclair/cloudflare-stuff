#!/usr/bin/env python3
"""
Rate Limiting Rules Manager

Create and manage rate limiting rules.
"""

import os
import requests
import json


class RateLimitManager:
    BASE_URL = "https://api.cloudflare.com/client/v4"

    def __init__(self, api_token=None):
        self.api_token = api_token or os.getenv('CLOUDFLARE_API_TOKEN')

    def _headers(self):
        return {'Authorization': f'Bearer {self.api_token}', 'Content-Type': 'application/json'}

    def get_zone_id(self, domain):
        response = requests.get(f"{self.BASE_URL}/zones?name={domain}", headers=self._headers())
        return response.json()['result'][0]['id'] if response.json()['result'] else None

    def list_rate_limits(self, zone_id):
        response = requests.get(
            f"{self.BASE_URL}/zones/{zone_id}/rate_limits",
            headers=self._headers()
        )
        return response.json()['result']

    def create_rate_limit(self, zone_id, threshold, period, action='challenge', description=''):
        payload = {
            'threshold': threshold,
            'period': period,
            'action': {'mode': action},
            'match': {
                'request': {'url': '*'}
            },
            'description': description
        }

        response = requests.post(
            f"{self.BASE_URL}/zones/{zone_id}/rate_limits",
            headers=self._headers(),
            json=payload
        )
        return response.json()

    def export_rate_limits(self, domain):
        zone_id = self.get_zone_id(domain)
        limits = self.list_rate_limits(zone_id)

        print(f"\nRate Limiting Rules for {domain}")
        print("=" * 60)
        for limit in limits:
            print(f"\nID: {limit['id']}")
            print(f"Threshold: {limit['threshold']} requests per {limit['period']}s")
            print(f"Action: {limit['action']['mode']}")
            print(f"Description: {limit.get('description', 'N/A')}")

        return limits


if __name__ == '__main__':
    import sys
    if len(sys.argv) < 2:
        print("Usage: python rate_limit_rules.py <domain>")
        sys.exit(1)

    manager = RateLimitManager()
    manager.export_rate_limits(sys.argv[1])
