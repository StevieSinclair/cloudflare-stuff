#!/usr/bin/env python3
"""
Security Level Auditor

Audit security levels across all zones and identify weak configurations.
"""

import os
import requests
import json


class SecurityLevelAuditor:
    BASE_URL = "https://api.cloudflare.com/client/v4"

    def __init__(self, api_token=None):
        self.api_token = api_token or os.getenv('CLOUDFLARE_API_TOKEN')

    def _headers(self):
        return {'Authorization': f'Bearer {self.api_token}', 'Content-Type': 'application/json'}

    def list_zones(self):
        response = requests.get(f"{self.BASE_URL}/zones", headers=self._headers())
        return response.json()['result']

    def get_security_settings(self, zone_id):
        response = requests.get(
            f"{self.BASE_URL}/zones/{zone_id}/settings",
            headers=self._headers()
        )
        settings = response.json()['result']

        security_settings = {}
        for setting in settings:
            if setting['id'] in ['security_level', 'browser_check', 'challenge_ttl',
                                  'ssl', 'always_use_https', 'waf']:
                security_settings[setting['id']] = setting.get('value')

        return security_settings

    def audit_all_zones(self):
        zones = self.list_zones()
        audit_results = []

        print("\nSecurity Level Audit Report")
        print("=" * 80)

        for zone in zones:
            zone_id = zone['id']
            zone_name = zone['name']

            settings = self.get_security_settings(zone_id)

            issues = []
            if settings.get('security_level') in ['essentially_off', 'low']:
                issues.append(f"Low security level: {settings.get('security_level')}")
            if settings.get('ssl') in ['off', 'flexible']:
                issues.append(f"Weak SSL: {settings.get('ssl')}")
            if not settings.get('browser_check'):
                issues.append("Browser check disabled")
            if not settings.get('always_use_https'):
                issues.append("Always Use HTTPS disabled")

            result = {
                'domain': zone_name,
                'settings': settings,
                'issues': issues
            }
            audit_results.append(result)

            print(f"\n{zone_name}")
            print(f"  Security Level: {settings.get('security_level', 'N/A')}")
            print(f"  SSL: {settings.get('ssl', 'N/A')}")
            print(f"  Browser Check: {settings.get('browser_check', 'N/A')}")
            if issues:
                print(f"  ⚠️  Issues: {len(issues)}")
                for issue in issues:
                    print(f"    - {issue}")
            else:
                print(f"  ✓ No issues found")

        # Summary
        total_issues = sum(len(r['issues']) for r in audit_results)
        print(f"\n{'=' * 80}")
        print(f"Total Zones: {len(audit_results)}")
        print(f"Total Issues: {total_issues}")

        return audit_results


if __name__ == '__main__':
    auditor = SecurityLevelAuditor()
    results = auditor.audit_all_zones()

    with open('security_audit.json', 'w') as f:
        json.dump(results, f, indent=2)

    print(f"\nAudit results saved to security_audit.json")
