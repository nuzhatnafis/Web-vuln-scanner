#!/usr/bin/env python3
"""
Web Vulnerability Scanner

Run with no arguments  -> interactive prompts
Run with flags         -> classic command-line mode

Only scan sites you own or have explicit written permission to test.
"""

import argparse
import os
import sys
import warnings
from datetime import datetime

import requests
from bs4 import BeautifulSoup

import prompts
from checks import (check_open_redirect, check_security_headers,
                    check_sqli, check_xss)
from pdf_report import generate_pdf_report

warnings.filterwarnings("ignore")


def normalize_url(value):
    return value if value.startswith(("http://", "https://")) else "http://" + value


def get_forms(url):
    try:
        r = requests.get(url, timeout=10, verify=False)
        return BeautifulSoup(r.text, "html.parser").find_all("form")
    except requests.RequestException:
        return []


def run_scan(url, do_xss=True, do_sqli=True, do_redirect=True):
    findings = []
    forms = get_forms(url)
    print(f"\n  Found {len(forms)} form(s) on the page\n")

    steps = [("Checking security headers", lambda: check_security_headers(url))]
    if do_xss and forms:
        steps.append(("Testing forms for XSS", lambda: check_xss(url, forms)))
    if do_sqli and forms:
        steps.append(("Testing forms for SQL injection", lambda: check_sqli(url, forms)))
    if do_redirect:
        steps.append(("Checking for open redirects", lambda: check_open_redirect(url)))

    for label, fn in steps:
        print(f"  [*] {label}...")
        for f in fn():
            print(f"      [{f['severity']}] {f['type']}: {f['detail'][:70]}")
            findings.append(f)
    print(f"\n  Scan complete: {len(findings)} finding(s)\n")
    return findings


def save_pdf(url, findings, options, save_path):
    generate_pdf_report({
        "tool_name": "Web Vulnerability Scanner",
        "target": url,
        "scan_date": datetime.now().isoformat(),
        "extra_meta": [("Checks Run:", options)],
        "findings": findings,
    }, save_path, "Web Vulnerability Scan Report")
    print(f"  PDF saved to: {os.path.abspath(save_path)}\n")


def validate_url(value):
    return prompts.validate_url(value)


# -------------------------- INTERACTIVE MODE --------------------------
def interactive_mode():
    prompts.banner("Web Vulnerability Scanner  (interactive mode)")
    url = normalize_url(prompts.ask_text("Target URL (e.g. http://testphp.vulnweb.com)",
                                         validator=validate_url))
    if not prompts.confirm_authorization(url):
        print("\n  Scan cancelled - only test sites you are authorized to test.\n")
        return

    do_xss = prompts.ask_yes_no("Run XSS checks?", True)
    do_sqli = prompts.ask_yes_no("Run SQL injection checks?", True)
    do_redirect = prompts.ask_yes_no("Run open-redirect checks?", True)

    findings = run_scan(url, do_xss, do_sqli, do_redirect)

    if prompts.ask_yes_no("Save a PDF report?", True):
        opts = ", ".join(n for n, on in [("Headers", True), ("XSS", do_xss),
                                         ("SQLi", do_sqli), ("Redirects", do_redirect)] if on)
        name = f"webscan_{datetime.now():%Y%m%d_%H%M%S}.pdf"
        save_pdf(url, findings, opts, prompts.ask_save_path(name))


# --------------------------- COMMAND-LINE MODE ------------------------
def cli_mode(argv):
    ap = argparse.ArgumentParser(description="Web Vulnerability Scanner")
    ap.add_argument("-u", "--url", required=True)
    ap.add_argument("--no-xss", action="store_true")
    ap.add_argument("--no-sqli", action="store_true")
    ap.add_argument("--no-redirect", action="store_true")
    ap.add_argument("--pdf", metavar="PATH", help="Write PDF report to PATH")
    args = ap.parse_args(argv)

    err = validate_url(args.url)
    if err:
        ap.error(err)
    url = normalize_url(args.url)
    findings = run_scan(url, not args.no_xss, not args.no_sqli, not args.no_redirect)
    if args.pdf:
        save_pdf(url, findings, "CLI selection", args.pdf)


def main():
    if len(sys.argv) == 1:
        interactive_mode()
    else:
        cli_mode(sys.argv[1:])


if __name__ == "__main__":
    main()
