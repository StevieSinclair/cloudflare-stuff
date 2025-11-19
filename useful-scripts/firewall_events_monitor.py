#!/usr/bin/env python3
"""
Firewall Events Monitor

Monitor and analyze firewall events and security threats.
"""

import os
import requests
import json
from datetime import datetime, timedelta


class FirewallEventsMonitor:
    BASE_URL = "https://api.cloudflare.com/client/v4"

    def __init__(self, api_token=None):
        self.api_token = api_token or os.getenv('CLOUDFLARE_API_TOKEN')

    def _headers(self):
        return {'Authorization': f'Bearer {self.api_token}', 'Content-Type': 'application/json'}

    def get_zone_id(self, domain):
        response = requests.get(f"{self.BASE_URL}/zones?name={domain}", headers=self._headers())
        return response.json()['result'][0]['id'] if response.json()['result'] else None

    def get_firewall_events(self, zone_id, since_minutes=60):
        # Note: Firewall Events API requires Enterprise plan
        since = (datetime.utcnow() - timedelta(minutes=since_minutes)).isoformat() + 'Z'

        params = {
            'since': since
        }

        response = requests.get(
            f"{self.BASE_URL}/zones/{zone_id}/security/events",
            headers=self._headers(),
            params=params
        )

        return response.json()

    def analyze_events(self, domain):
        zone_id = self.get_zone_id(domain)
        events_data = self.get_firewall_events(zone_id)

        if not events_data.get('success'):
            print("Error fetching events (may require Enterprise plan)")
            return

        events = events_data.get('result', [])

        # Analyze events
        actions = {}
        countries = {}
        paths = {}

        for event in events:
            action = event.get('action', 'unknown')
            actions[action] = actions.get(action, 0) + 1

            country = event.get('clientCountryName', 'unknown')
            countries[country] = countries.get(country, 0) + 1

            path = event.get('clientRequestPath', 'unknown')
            paths[path] = paths.get(path, 0) + 1

        print(f"\nFirewall Events Analysis: {domain}")
        print("=" * 60)
        print(f"\nActions:")
        for action, count in sorted(actions.items(), key=lambda x: x[1], reverse=True):
            print(f"  {action}: {count}")

        print(f"\nTop Countries:")
        for country, count in sorted(countries.items(), key=lambda x: x[1], reverse=True)[:10]:
            print(f"  {country}: {count}")


if __name__ == '__main__':
    import sys
    if len(sys.argv) < 2:
        print("Usage: python firewall_events_monitor.py <domain>")
        sys.exit(1)

    monitor = FirewallEventsMonitor()
    monitor.analyze_events(sys.argv[1])
