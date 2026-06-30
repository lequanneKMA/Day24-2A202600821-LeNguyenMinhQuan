#!/usr/bin/env python3
"""Simulate git-secrets pattern checks for lab submission."""
import re
import sys

PATTERNS = [
    re.compile(r"CCCD[:\s]+\d{12}", re.I),
    re.compile(r"cccd[:\s]+\d{12}", re.I),
    re.compile(r'password\s*=\s*["\'][^"\']+["\']', re.I),
    re.compile(r'secret_key\s*=\s*["\'][^"\']+["\']', re.I),
    re.compile(r'AWS_SECRET_KEY\s*=\s*["\'][^"\']+["\']', re.I),
]

FAKE_CREDENTIAL = 'AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"'

blocked = [p.pattern for p in PATTERNS if p.search(FAKE_CREDENTIAL)]
if blocked:
    print("git-secrets pattern check: BLOCKED fake credential")
    print("Matched patterns:", blocked)
    sys.exit(1)

print("Unexpected: credential was not blocked")
sys.exit(0)
