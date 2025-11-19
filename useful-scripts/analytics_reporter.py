#!/usr/bin/env python3
"""
Analytics Reporter

Generate analytics reports for bandwidth, requests, threats, and performance metrics.
"""

import os
import requests
import json
from datetime import datetime, timedelta


class AnalyticsReporter:
    BASE_URL = "https://api.cloudflare.com/client/v4"

    def __init__(self, api_token=None):
        self.api_token = api_token or os.getenv('CLOUDFLARE_API_TOKEN')

    def _headers(self):
        return {'Authorization': f'Bearer {self.api_token}', 'Content-Type': 'application/json'}

    def get_zone_id(self, domain):
        response = requests.get(f"{self.BASE_URL}/zones?name={domain}", headers=self._headers())
        return response.json()['result'][0]['id'] if response.json()['result'] else None

    def get_analytics_dashboard(self, zone_id, since_minutes=1440):
        # Last 24 hours by default
        since = (datetime.utcnow() - timedelta(minutes=since_minutes)).isoformat() + 'Z'

        response = requests.get(
            f"{self.BASE_URL}/zones/{zone_id}/analytics/dashboard",
            headers=self._headers(),
            params={'since': since}
        )
        return response.json()['result']

    def generate_report(self, domain):
        zone_id = self.get_zone_id(domain)
        analytics = self.get_analytics_dashboard(zone_id)

        report = {
            'domain': domain,
            'period': 'Last 24 hours',
            'totals': analytics.get('totals', {}),
            'timeseries': analytics.get('timeseries', [])
        }

        print(f"\nAnalytics Report: {domain}")
        print(f"{'=' * 60}")
        totals = report['totals']
        print(f"Requests: {totals.get('requests', {}).get('all', 0):,}")
        print(f"Bandwidth: {totals.get('bandwidth', {}).get('all', 0):,} bytes")
        print(f"Threats: {totals.get('threats', {}).get('all', 0):,}")
        print(f"Cached: {totals.get('requests', {}).get('cached', 0):,}")

        return report


if __name__ == '__main__':
    import sys
    if len(sys.argv) < 2:
        print("Usage: python analytics_reporter.py <domain>")
        sys.exit(1)

    reporter = AnalyticsReporter()
    report = reporter.generate_report(sys.argv[1])

    with open(f'analytics_{sys.argv[1]}.json', 'w') as f:
        json.dump(report, f, indent=2)
