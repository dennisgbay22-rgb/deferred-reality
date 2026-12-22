"""drgate_license: offline licence tokens and plan gating for drgate (verifier.py), and the Pro add-on (addon.py)."""
from .verifier import (EXIT_NEEDS_LICENCE, ISSUER, NAMES, PREFIX, RANK, TIERS, License, LicenseError, ServerUnreachable,
                       activate, checkout_url, configured, current, discover, main, refresh, remove_addon_if_lapsed,
                       renew_if_due, require_tier, server_url, status, verify)

__all__ = ['EXIT_NEEDS_LICENCE', 'ISSUER', 'NAMES', 'PREFIX', 'RANK', 'TIERS', 'License', 'LicenseError',
           'ServerUnreachable', 'activate', 'checkout_url', 'configured', 'current', 'discover', 'main', 'refresh',
           'remove_addon_if_lapsed', 'renew_if_due', 'require_tier', 'server_url', 'status', 'verify']
