#!/usr/bin/env python3
"""
Spectrum Application Manager

Manage Cloudflare Spectrum applications (TCP/UDP proxy).
"""

import os
import requests
import json


class SpectrumManager:
    BASE_URL = "https://api.cloudflare.com/client/v4"

    def __init__(self, api_token=None):
        self.api_token = api_token or os.getenv('CLOUDFLARE_API_TOKEN')

    def _headers(self):
        return {'Authorization': f'Bearer {self.api_token}', 'Content-Type': 'application/json'}

    def get_zone_id(self, domain):
        response = requests.get(f"{self.BASE_URL}/zones?name={domain}", headers=self._headers())
        return response.json()['result'][0]['id'] if response.json()['result'] else None

    def list_spectrum_apps(self, zone_id):
        response = requests.get(
            f"{self.BASE_URL}/zones/{zone_id}/spectrum/apps",
            headers=self._headers()
        )
        return response.json().get('result', [])

    def export_spectrum_apps(self, domain):
        zone_id = self.get_zone_id(domain)
        apps = self.list_spectrum_apps(zone_id)

        print(f"\nSpectrum Applications for {domain}")
        print("=" * 60)
        if not apps:
            print("No Spectrum applications found")
            return []

        for app in apps:
            print(f"\nApp: {app.get('dns', {}).get('name', 'N/A')}")
            print(f"Protocol: {app.get('protocol', 'N/A')}")
            print(f"Origin: {app.get('origin_direct', ['N/A'])[0]}")

        return apps


if __name__ == '__main__':
    import sys
    if len(sys.argv) < 2:
        print("Usage: python spectrum_app_manager.py <domain>")
        sys.exit(1)

    manager = SpectrumManager()
    manager.export_spectrum_apps(sys.argv[1])
