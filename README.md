# PDX Local AI

Local document search, cited evidence, governed memory and human-approved
tasks for MCP agents. Bring your own agent/model; this service does not bundle
an inference model.

Start with [Agent onboarding](docs/AGENT_ONBOARDING.md) for connection setup,
[Task Harness operations](docs/TASK_HARNESS_OPERATIONS.md) for approval and
recovery, and [platform validation](docs/PLATFORM_VALIDATION.md) for tested
environments.

The audited preview revision is `v0.0.1-r1` (product version `0.0.1`). See
[release validation](docs/RELEASE_STATUS.md) for exact assets, checksums and
gate scope. The prior `v0.0.1` Release is retained unchanged.

## Supported scope

PDX Local AI provides a Python core for local
document indexing and search, citations, stdio MCP access, and the local task
and memory workflows described in [Agent onboarding](docs/AGENT_ONBOARDING.md).
The existing packaged delivery is a Windows x64 candidate for one local user.
That packaging boundary is distinct from Python core portability. The Python
core, installed from the wheel into an isolated Python 3.12 environment, is
supported on Windows, Ubuntu 24.04 under WSL2, and macOS 27.3 when SQLite is 3.42.0 or
newer. Linux and macOS installers are not offered. See
[platform validation](docs/PLATFORM_VALIDATION.md) for the certified hosts,
wheel hash, and remaining packaging boundary. Hosted HTTP access and
multi-tenant web hosting remain outside this delivery's scope.

Workspace-level canonical knowledge (L3), semantic retrieval escalation,
document expansion and reranking, and long-text continuation are outside this
candidate's supported feature set. Runtime modules, schemas, and policy files
may be present for compatibility or staged development.
The Farpals adapter is present in the source, but the local MCP service does
not enable it. The candidate supports the standalone workflow.

## Windows bundled runtime terms

Windows delivery keeps its runtime DLLs local to the application. Before
installing, read `WINDOWS-RUNTIME-TERMS.txt` and `THIRD-PARTY-NOTICES.txt`, then
explicitly pass `-AcceptWindowsRuntimeTerms` to `install.ps1`. Direct installer
CLI usage requires `--accept-windows-runtime-terms` as well. Portable Windows
usage requires `pdx-local terms show`, followed by `pdx-local terms accept
--accept-windows-runtime-terms --terms-sha256 <displayed SHA-256>`.
Acceptance is local and bound to the EXE and terms hashes, not transmitted.
The bundled Windows runtime terms preserve the existing product and Python
licenses. See
[Windows runtime maintenance](docs/WINDOWS_RUNTIME_MAINTENANCE.md) for update
responsibility, acceptance limitations and release-owner review requirements.

## License

PDX Local AI's original code is licensed under [Apache-2.0](LICENSE).
Kernel and Engine retain their Apache-2.0 licenses. Other dependencies and
bundled runtime components retain their own licenses; see
[THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt). Windows bundled runtime
conditions apply to the relevant Windows components and do not relicense
the Python core or Linux/macOS installations.

## Get started

### Python source quick start

Use Python 3.12 and SQLite 3.42.0 or newer. From this source checkout, create
a virtual environment and install the package (initial dependency installation
requires internet access):

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/python -c "import sqlite3; print(sqlite3.sqlite_version)"
.venv/bin/python -m pdx_local_ai.cli --help
```

On Windows, use `python -m venv .venv` and replace `.venv/bin/python` with
`.venv\Scripts\python.exe`. These are source-install instructions, not a
published wheel download or a prebuilt installer. Check the SQLite version
before initialization; an older SQLite is rejected by the product.

Run `python -m pdx_local_ai.cli init --profile-dir <new-profile-directory>`
with that virtual environment's Python, then follow the source registration,
scan and MCP setup in the onboarding guide. Choose a new profile directory;
initialization refuses to overwrite an existing profile. When instructions
below use `pdx-local`, a source installation uses
`python -m pdx_local_ai.cli` instead. The Python package does not install a
`pdx-local` console script.

### Windows build and delivery checks

Use Python 3.12.2 x64 for the development/build driver:

```powershell
python -m pip install --require-hashes --only-binary=:all: -r requirements-ci.lock
python -m pip install --no-deps --no-build-isolation -e .
python -m pytest tests/test_validation.py tests/test_public_delivery_ci.py tests/test_windows_runtime_terms.py tests/test_license_delivery.py -v
python -m PyInstaller pdx-local.spec --noconfirm
python scripts/package_distribution.py --batch candidate-example
```

The three-job workflow tests source, builds a new CI candidate, then validates
that exact ZIP by SHA-256. The delivery probe installs to an isolated directory
and calls the installed EXE, not source code. It verifies MCP search content,
citation/receipt, EOF shutdown, and uninstall retaining profile data.
Python drives the test harness; hosted Windows CI does NOT close the clean-OS
RG-1 release gate. The reviewed Windows ZIP completed a separate no-Python,
no-repository Windows Server 2025 run with actual MCP search, EOF shutdown and
uninstall. That result belongs to the tested ZIP, not every future build.
RG-2 is closed for the exact Windows release asset described in the
[release validation record](docs/RELEASE_STATUS.md). Each CI run builds a new
candidate and does not inherit that release sign-off.

The delivery gate uses the source tests above, the compiled runtime checks,
the installed-EXE probe, and the package acceptance suite against the exact
ZIP hash. Package-dependent tests require the candidate binary and its ZIP.
Historical Gate 4B-2 through 5A-2 approval, hash-lock, and activation tests
run in the private development root. They depend on historical records or
fixtures and are outside this public delivery gate. The export keeps their
review records and evidence-dependent test modules in the development root.

## Local package use

Extract a reviewed package, review the bundled terms/notices, and run
`install.ps1 -AcceptWindowsRuntimeTerms`. The default installation is
per-user; document sources and profiles remain separate. Initialize with
`pdx-local init`, add a source root, then connect an agent through
[Agent onboarding](docs/AGENT_ONBOARDING.md). New sources default to deny;
`--inherit-read` is explicit. `pdx-local agent config cursor --apply`
can write Cursor's mcp.json; `pdx-local agent config preview` prints the same
`service` entry for Claude, Codex, and Antigravity. `--apply` writes only Cursor.
Uninstall retains profile data by default. Never run purge without reviewing
its source-directory overlap checks.

## Public export

Only public-export.allowlist entries are eligible. scripts/export_public_root.py
first audits the complete list, rejects private state and reparse points, then
optionally copies to a NEW independent root and checks every file byte-for-byte.
The export contains source and documentation. Keep raw build and test logs
outside the public root and release assets.
Commit, push, freeze, and release each require explicit authority.

See [export manifest](docs/PUBLIC_EXPORT_MANIFEST.md),
[export policy](docs/PUBLIC_EXPORT_POLICY.md),
[architecture](docs/ARCHITECTURE.md), [data model](docs/DATA_MODEL.md),
and [Windows security](docs/SECURITY_WINDOWS.md).
