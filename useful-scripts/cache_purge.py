#!/usr/bin/env python3
"""
Cache Purge Utility

Purge cache for specific URLs, files, or entire zones.
"""

import os
import sys
import requests
import argparse
from typing import List


class CachePurger:
    BASE_URL = "https://api.cloudflare.com/client/v4"

    def __init__(self, api_token=None):
        self.api_token = api_token or os.getenv('CLOUDFLARE_API_TOKEN')

    def _headers(self):
        return {'Authorization': f'Bearer {self.api_token}', 'Content-Type': 'application/json'}

    def get_zone_id(self, domain):
        response = requests.get(f"{self.BASE_URL}/zones?name={domain}", headers=self._headers())
        data = response.json()
        if data['result']:
            return data['result'][0]['id']
        return None

    def purge_everything(self, zone_id):
        response = requests.post(
            f"{self.BASE_URL}/zones/{zone_id}/purge_cache",
            headers=self._headers(),
            json={'purge_everything': True}
        )
        return response.json()

    def purge_files(self, zone_id, files: List[str]):
        response = requests.post(
            f"{self.BASE_URL}/zones/{zone_id}/purge_cache",
            headers=self._headers(),
            json={'files': files}
        )
        return response.json()

    def purge_tags(self, zone_id, tags: List[str]):
        response = requests.post(
            f"{self.BASE_URL}/zones/{zone_id}/purge_cache",
            headers=self._headers(),
            json={'tags': tags}
        )
        return response.json()


def main():
    parser = argparse.ArgumentParser(description='Purge Cloudflare cache')
    parser.add_argument('--domain', required=True, help='Domain name')
    parser.add_argument('--everything', action='store_true', help='Purge everything')
    parser.add_argument('--files', nargs='+', help='Specific files to purge')
    parser.add_argument('--tags', nargs='+', help='Cache tags to purge')

    args = parser.parse_args()
    purger = CachePurger()

    zone_id = purger.get_zone_id(args.domain)
    if not zone_id:
        print(f"Domain not found: {args.domain}")
        sys.exit(1)

    if args.everything:
        result = purger.purge_everything(zone_id)
        print("Purged all cache")
    elif args.files:
        result = purger.purge_files(zone_id, args.files)
        print(f"Purged {len(args.files)} files")
    elif args.tags:
        result = purger.purge_tags(zone_id, args.tags)
        print(f"Purged cache for tags: {', '.join(args.tags)}")

    print(f"Success: {result.get('success')}")


if __name__ == '__main__':
    main()
