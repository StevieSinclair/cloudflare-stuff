#!/usr/bin/env python3
"""
Bulk DNS Record Management

Export, import, and manage DNS records across multiple zones.
"""

import os
import sys
import json
import requests
import argparse
from typing import List, Dict


class DNSManager:
    BASE_URL = "https://api.cloudflare.com/client/v4"

    def __init__(self, api_token=None):
        self.api_token = api_token or os.getenv('CLOUDFLARE_API_TOKEN')
        if not self.api_token:
            raise ValueError("CLOUDFLARE_API_TOKEN required")

    def _headers(self):
        return {'Authorization': f'Bearer {self.api_token}', 'Content-Type': 'application/json'}

    def get_zone_id(self, domain):
        response = requests.get(f"{self.BASE_URL}/zones?name={domain}", headers=self._headers())
        data = response.json()
        if data['result']:
            return data['result'][0]['id']
        return None

    def list_dns_records(self, zone_id):
        records = []
        page = 1
        while True:
            response = requests.get(
                f"{self.BASE_URL}/zones/{zone_id}/dns_records?per_page=100&page={page}",
                headers=self._headers()
            )
            data = response.json()
            records.extend(data['result'])
            if page >= data['result_info']['total_pages']:
                break
            page += 1
        return records

    def export_dns_records(self, domain, output_file):
        zone_id = self.get_zone_id(domain)
        if not zone_id:
            raise ValueError(f"Domain not found: {domain}")

        records = self.list_dns_records(zone_id)
        export_data = {
            'domain': domain,
            'zone_id': zone_id,
            'records': records
        }

        with open(output_file, 'w') as f:
            json.dump(export_data, f, indent=2)

        print(f"Exported {len(records)} DNS records to {output_file}")

    def import_dns_records(self, domain, input_file, skip_existing=True):
        zone_id = self.get_zone_id(domain)
        if not zone_id:
            raise ValueError(f"Domain not found: {domain}")

        with open(input_file, 'r') as f:
            import_data = json.load(f)

        existing_records = self.list_dns_records(zone_id)
        existing_map = {(r['type'], r['name']): r for r in existing_records}

        created = 0
        skipped = 0

        for record in import_data['records']:
            key = (record['type'], record['name'])
            if key in existing_map and skip_existing:
                skipped += 1
                continue

            # Create new record
            payload = {
                'type': record['type'],
                'name': record['name'],
                'content': record['content'],
                'ttl': record.get('ttl', 1),
                'proxied': record.get('proxied', False)
            }

            response = requests.post(
                f"{self.BASE_URL}/zones/{zone_id}/dns_records",
                headers=self._headers(),
                json=payload
            )

            if response.json()['success']:
                created += 1

        print(f"Created: {created}, Skipped: {skipped}")


def main():
    parser = argparse.ArgumentParser(description='Manage DNS records in bulk')
    parser.add_argument('--domain', required=True)
    parser.add_argument('--export', action='store_true')
    parser.add_argument('--import', dest='import_file')
    parser.add_argument('--output', default='dns_records.json')

    args = parser.parse_args()
    manager = DNSManager()

    if args.export:
        manager.export_dns_records(args.domain, args.output)
    elif args.import_file:
        manager.import_dns_records(args.domain, args.import_file)


if __name__ == '__main__':
    main()
