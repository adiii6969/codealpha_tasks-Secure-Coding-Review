import argparse
import sys
import unittest
from pathlib import Path

from scanner.analyzer import scan_path
from scanner.report import print_summary, run_bandit, write_all
from scanner.rules import SEVERITY_ORDER

ROOT = Path(__file__).resolve().parent


def command_scan(args):
    target = Path(args.path)
    if not target.exists():
        print(f"path not found: {target}")
        return 2
    findings = scan_path(target)
    name = args.name or (target.stem if target.is_file() else target.name)
    print_summary(findings, name)
    out = write_all(findings, args.out, name, f"Secure Code Review: {name}")
    print(f"reports written to {out}/{name}.json, .md and .html")
    if args.bandit:
        run_bandit(target, args.out, name)
    if args.fail_on:
        limit = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f.severity] <= limit for f in findings):
            return 1
    return 0


def command_demo(args):
    targets = (
        ("vulnerable", ROOT / "target_app" / "vulnerable_app.py"),
        ("secure", ROOT / "target_app" / "secure_app.py"),
    )
    print("STEP 1: static analysis of both versions of the application\n")
    for label, path in targets:
        findings = scan_path(path)
        print_summary(findings, label)
        write_all(findings, args.out, f"{label}_report", f"Secure Code Review: {label} application")
        print()
    print("STEP 2: proof of exploitation on the vulnerable code and verification of the fixes\n")
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"), top_level_dir=str(ROOT))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    print(f"\nreports saved in {args.out}/")
    return 0 if result.wasSuccessful() else 1


def build_parser():
    parser = argparse.ArgumentParser(description="Secure coding review toolkit")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a Python file or directory")
    scan.add_argument("path")
    scan.add_argument("--out", default="reports")
    scan.add_argument("--name")
    scan.add_argument("--fail-on", choices=list(SEVERITY_ORDER))
    scan.add_argument("--bandit", action="store_true")
    scan.set_defaults(func=command_scan)

    demo = sub.add_parser("demo", help="run the full end to end demonstration")
    demo.add_argument("--out", default="reports")
    demo.set_defaults(func=command_demo)
    return parser


def main():
    args = build_parser().parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
