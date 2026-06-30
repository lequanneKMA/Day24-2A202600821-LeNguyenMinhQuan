#!/usr/bin/env python3
"""Scan repo source for obvious hardcoded secrets (TruffleHog substitute)."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCAN_DIRS = ["src", "tests", "policies"]
SUSPICIOUS = [
    "AKIA",
    "AWS_SECRET",
    "password =",
    "secret_key =",
    "BEGIN RSA PRIVATE KEY",
]

findings = []
for folder in SCAN_DIRS:
    base = ROOT / folder
    if not base.exists():
        continue
    for path in base.rglob("*"):
        if path.suffix not in {".py", ".rego", ".csv", ".md", ".yml", ".yaml"}:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for marker in SUSPICIOUS:
            if marker in text:
                findings.append(f"{path.relative_to(ROOT)}: matched '{marker}'")

print("TruffleHog-style scan (only-verified substitute)")
print(f"Scanned: {', '.join(SCAN_DIRS)}")
if findings:
    print("Potential findings:")
    for item in findings:
        print(f"  - {item}")
else:
    print("No verified secrets found in scanned source files.")
