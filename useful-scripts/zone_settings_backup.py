#!/usr/bin/env python3
"""
Zone Settings Backup

Backup and restore all zone settings.
"""

import os
import requests
import json


class ZoneSettingsBackup:
    BASE_URL = "https://api.cloudflare.com/client/v4"

    def __init__(self, api_token=None):
        self.api_token = api_token or os.getenv('CLOUDFLARE_API_TOKEN')

    def _headers(self):
        return {'Authorization': f'Bearer {self.api_token}', 'Content-Type': 'application/json'}

    def get_zone_id(self, domain):
        response = requests.get(f"{self.BASE_URL}/zones?name={domain}", headers=self._headers())
        return response.json()['result'][0]['id'] if response.json()['result'] else None

    def backup_settings(self, zone_id):
        response = requests.get(
            f"{self.BASE_URL}/zones/{zone_id}/settings",
            headers=self._headers()
        )
        return response.json()['result']

    def export_backup(self, domain):
        zone_id = self.get_zone_id(domain)
        settings = self.backup_settings(zone_id)

        backup_data = {
            'domain': domain,
            'zone_id': zone_id,
            'backup_date': datetime.utcnow().isoformat(),
            'settings': settings
        }

        filename = f'zone_backup_{domain}_{datetime.utcnow().strftime("%Y%m%d")}.json'
        with open(filename, 'w') as f:
            json.dump(backup_data, f, indent=2)

        print(f"Backed up {len(settings)} settings to {filename}")
        return filename

    def restore_settings(self, zone_id, backup_file):
        with open(backup_file, 'r') as f:
            backup_data = json.load(f)

        settings = backup_data['settings']
        restored = 0

        for setting in settings:
            if not setting.get('editable'):
                continue

            payload = {'value': setting['value']}
            response = requests.patch(
                f"{self.BASE_URL}/zones/{zone_id}/settings/{setting['id']}",
                headers=self._headers(),
                json=payload
            )

            if response.json()['success']:
                restored += 1

        print(f"Restored {restored} settings")


if __name__ == '__main__':
    import sys
    from datetime import datetime

    if len(sys.argv) < 2:
        print("Usage: python zone_settings_backup.py <domain>")
        sys.exit(1)

    backup = ZoneSettingsBackup()
    backup.export_backup(sys.argv[1])
