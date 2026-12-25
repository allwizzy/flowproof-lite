"""Run with python -m flowproof."""
import argparse
import json
from pathlib import Path
import sys
from . import __version__
from .core import MAX_BYTES, audit, sanitize

def read_json(path):
    with open(path, "rb") as fh:
        raw = fh.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("Input exceeds 8 MiB.")
    def no_duplicate(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON object key.")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=no_duplicate,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Non-standard JSON constant.")))

def main(argv=None):
    p = argparse.ArgumentParser(prog="flowproof", description="Offline n8n export preflight. Never executes a workflow.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)
    a = sub.add_parser("audit", help="Report graph and possible secret issues.")
    a.add_argument("input")
    a.add_argument("--format", choices=["text", "json"], default="text")
    a.add_argument("--strict", action="store_true", help="Exit 1 on warnings, too.")
    s = sub.add_parser("sanitize", help="Write a best-effort cleaned copy; manually review it before sharing.")
    s.add_argument("input")
    s.add_argument("--output", "-o", required=True, help="New file path; existing files are never replaced.")
    args = p.parse_args(argv)
    try:
        obj = read_json(args.input)
        result = audit(obj)
        if args.command == "audit":
            if args.format == "json":
                print(json.dumps(result, indent=2))
            else:
                summary = result["summary"]
                print(f"Nodes: {summary['nodes']} | Edges: {summary['edges']} | Errors: {summary['errors']} | Warnings: {summary['warnings']}")
                for finding in result["findings"]:
                    print(f"{finding['level'].upper()} {finding['code']} {finding['location']}: {finding['detail']}")
            return int(bool(result["summary"]["errors"] or (args.strict and result["summary"]["warnings"])))
        if result["summary"]["errors"]:
            print("Fix structural errors before sanitizing.", file=sys.stderr)
            return 1
        cleaned, count = sanitize(obj)
        # Serialize before opening output; x mode protects existing files.
        output = json.dumps(cleaned, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
        with Path(args.output).open("x", encoding="utf-8") as fh:
            fh.write(output)
        print(f"Wrote inactive copy; changed/removed {count} fields or values.")
        print("Manual review required: unknown secrets, personal data and proprietary expressions may remain.")
        return 0
    except (OSError, ValueError, UnicodeError, RecursionError):
        print("Unable to process the input or create the output. Check JSON validity, file size, path and permissions.", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
