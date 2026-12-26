"""Command-line interface.

Passwords are never accepted as command-line arguments, because those are
saved in shell history and visible to other programs. They are typed at a
hidden prompt, or piped in one per line with --stdin.
"""

import argparse
import getpass
import json
import sys

from .breach import BreachCheckError, breach_count
from .strength import analyse

BAR_COLOURS = ["\033[91m", "\033[91m", "\033[93m", "\033[92m", "\033[92m"]
RESET = "\033[0m"


def check(password, offline=False):
    result = analyse(password).to_dict()
    if offline:
        result["breach"] = {"checked": False}
    else:
        try:
            count = breach_count(password)
            result["breach"] = {"checked": True, "count": count}
        except BreachCheckError as exc:
            result["breach"] = {"checked": False, "error": str(exc)}
    if result["breach"].get("count"):
        result["score"], result["label"] = 0, "Very weak"
        result["warnings"].insert(0, "This password has appeared in data breaches. Never use it.")
    return result


def format_report(result, colour=True):
    score = result["score"]
    bar = "█" * (score + 1) + "░" * (4 - score)
    if colour:
        bar = f"{BAR_COLOURS[score]}{bar}{RESET}"
    lines = [
        "",
        f"  Strength: {bar}  {result['label']} ({score}/4)",
        f"  Length: {result['length']} characters, about {result['entropy_bits']} bits of entropy",
        "",
    ]

    breach = result["breach"]
    if breach.get("checked"):
        if breach["count"]:
            lines.append(f"  ✗ BREACHED: seen {breach['count']:,} times in data breaches.")
        else:
            lines.append("  ✓ Not found in known data breaches.")
    elif "error" in breach:
        lines.append(f"  ? Breach check failed: {breach['error']}")
    else:
        lines.append("  - Breach check skipped (--offline).")

    if result["crack_times"]:
        lines += ["", "  Estimated time to crack:"]
        for item in result["crack_times"].values():
            lines.append(f"    • {item['description']}: {item['time']}")
    if result["warnings"]:
        lines += ["", "  Problems:"] + [f"    ! {w}" for w in result["warnings"]]
    lines += ["", "  Tips:"] + [f"    → {s}" for s in result["suggestions"]] + [""]
    return "\n".join(lines)


def main(argv=None):
    # Windows uses an old code page when output is redirected; switch to UTF-8 so ✓ and █ print.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(
        prog="pwcheck",
        description="Check how strong a password is and whether it has appeared in data breaches. "
                    "Only the first 5 characters of the password's SHA-1 hash ever leave your computer.",
    )
    parser.add_argument("--offline", action="store_true", help="skip the online breach check")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    parser.add_argument("--stdin", action="store_true",
                        help="read passwords from standard input, one per line (for checking a list)")
    parser.add_argument("--no-colour", action="store_true", help="plain output without colours")
    args = parser.parse_args(argv)

    if args.stdin:
        results = []
        for number, line in enumerate(sys.stdin, 1):
            password = line.rstrip("\r\n")
            if not password:
                continue
            r = check(password, args.offline)
            results.append({"line": number, "score": r["score"], "label": r["label"],
                            "breached": r["breach"].get("count", 0)})
        if args.json:
            print(json.dumps(results, indent=2))
        else:
            print(f"{'Line':>5}  {'Strength':<12} Breach count")
            for r in results:
                print(f"{r['line']:>5}  {r['label']:<12} {r['breached']:,}")
        return 1 if any(r["score"] < 3 or r["breached"] for r in results) else 0

    try:
        if sys.stdin.isatty():
            password = getpass.getpass("Password to check (hidden as you type): ")
        else:  # piped in, e.g. from a password manager's command-line tool
            password = sys.stdin.readline().rstrip("\r\n")
    except (KeyboardInterrupt, EOFError):
        print()
        return 130
    result = check(password, args.offline)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(format_report(result, colour=not args.no_colour and sys.stdout.isatty()))
    return 0 if result["score"] >= 3 else 1
