#!/usr/bin/env python3
"""
Argo Tunnel (Cloudflare Tunnel) Inspector

List and inspect Cloudflare Tunnels.
"""

import os
import requests
import json


class ArgoTunnelInspector:
    BASE_URL = "https://api.cloudflare.com/client/v4"

    def __init__(self, api_token=None):
        self.api_token = api_token or os.getenv('CLOUDFLARE_API_TOKEN')

    def _headers(self):
        return {'Authorization': f'Bearer {self.api_token}', 'Content-Type': 'application/json'}

    def _get_account_id(self):
        response = requests.get(f"{self.BASE_URL}/zones", headers=self._headers())
        zones = response.json()['result']
        return zones[0]['account']['id'] if zones else None

    def list_tunnels(self):
        account_id = self._get_account_id()
        response = requests.get(
            f"{self.BASE_URL}/accounts/{account_id}/tunnels",
            headers=self._headers()
        )
        return response.json().get('result', [])

    def inspect_tunnels(self):
        tunnels = self.list_tunnels()

        print(f"\nCloudflare Tunnels")
        print("=" * 60)
        if not tunnels:
            print("No tunnels found")
            return []

        for tunnel in tunnels:
            print(f"\nName: {tunnel.get('name', 'N/A')}")
            print(f"ID: {tunnel.get('id', 'N/A')}")
            print(f"Status: {tunnel.get('status', 'N/A')}")
            connections = tunnel.get('connections', [])
            print(f"Connections: {len(connections)}")

        return tunnels


if __name__ == '__main__':
    inspector = ArgoTunnelInspector()
    inspector.inspect_tunnels()
