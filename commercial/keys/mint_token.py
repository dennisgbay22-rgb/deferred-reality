#!/usr/bin/env python3
"""Mint a dr1 licence token offline, for a sale made outside Polar and Paystack (an invoice, a bank transfer).

  python3 commercial/keys/mint_token.py --tier pro --email ops@example.com --days 365 [--seats 1]
                                        [--sub manual:INVOICE-42] [--seed-file FILE]

The customer runs: drgate license activate <token>   (checked offline; no licence server needed)."""
import argparse, os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tokens as T


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--tier', required=True, choices=['pro', 'team'])
    ap.add_argument('--email', required=True)
    ap.add_argument('--days', type=int, default=365, help='valid for this many days from now')
    ap.add_argument('--seats', type=int)
    ap.add_argument('--sub', help='the licensee id written in the token (default manual:<email>)')
    ap.add_argument('--seed-file', default=T.DEFAULT_SEED_FILE)
    a = ap.parse_args()
    seats = a.seats if a.seats is not None else (5 if a.tier == 'team' else 1)
    tok = T.mint(T.read_seed(os.path.expanduser(a.seed_file)), a.tier, a.email, a.sub or 'manual:' + a.email, seats,
                 time.time() + a.days * 86400)
    print(tok)


if __name__ == '__main__':
    main()
