# FlowProof Lite

An offline, dependency-free Python preflight tool for people reviewing and sharing n8n workflow JSON exports. This is an independent, new community project, not affiliated with n8n.

## Why it exists

Workflow exports can contain broken node references, credential references, pinned example records, and other information a team may not want to share. Small teams and developers who use Android/Termux or modest laptops should be able to run basic preflight checks without paying for an API or sending their workflows to a server.

## Quick start

Requires Python 3.10 or later. Run from the project directory; there are no third-party runtime dependencies.

```sh
python -m flowproof audit examples/demo.json
python -m flowproof audit examples/demo.json --format json
python -m flowproof audit examples/demo.json --strict
python -m flowproof sanitize examples/demo.json --output demo.sanitized.json
```

On Android with Termux, install Python via `pkg install python`, then run the same commands from an accessible project directory. On Windows, use `py -m flowproof` if `python` is not configured. Optional local installation: `python -m pip install .` (build tooling may need installation separately).

## Capabilities

- Inspect one n8n workflow JSON object, not a bundle of workflows.
- Check duplicate names and IDs, malformed nodes, connections, destination indices and missing targets/sources.
- Flag common credential fields, embedded runtime data, and patterns that resemble access tokens, private keys and credentialed URLs.
- Identify certain node kinds that merit manual review because they might execute code or make external calls.
- Produce machine-readable reports without echoing node names, raw secret values or arbitrary field names.
- Create a separate, inactive, best-effort sanitized copy. Existing files are never overwritten.
- Operate offline. Workflow expressions are never evaluated and workflows are never executed.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Completed; audit found no structural errors (warnings allowed unless strict). |
| 1 | Structural errors, or audit warnings in strict mode. |
| 2 | Invalid input, invalid output path, or another processing error. |

The sample is intentionally seeded with a synthetic authorization header and pinned record to exercise the warnings. The .invalid endpoint is never contacted.

## Security and limitations

This is not a security certification or an exhaustive n8n validator. It cannot establish whether a workflow is safe or executable. Secret detection is heuristic; unknown keys, proprietary expressions, personal data, URLs, node names and other values can remain. Do not publish or import the sanitized output until a human has reviewed it. Sanitization can remove data required to run a workflow. Keep a private backup. Never submit real secrets or personal data in an issue or pull request.

A JSON input is limited to 8 MiB; duplicate object keys and nonstandard constants are rejected. No telemetry, network requests or remote execution are performed by the CLI.

## Tests

```sh
python -m unittest discover -s tests -v
```

## Project status

v0.1.0: initial working implementation. It has locally tested behavior, but no claimed external users, downloads, merged community contributions, security audit or adoption metrics. Compatibility with live n8n installations and all node schemas has not been established.

Want to improve it? See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and [ROADMAP.md](ROADMAP.md).

MIT licensed.
