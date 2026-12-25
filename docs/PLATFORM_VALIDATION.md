# Platform validation

Product code is Apache-2.0 on every platform. Third-party components retain
their original licenses. Windows runtime acceptance applies to the bundled
Windows components, not to a Linux or macOS Python installation.

## Supported Python core

The Python core is supported on these certified hosts when it is installed
from the product wheel into an isolated Python 3.12 environment and SQLite is
3.42.0 or newer:

- Windows 11 x64, Python 3.12.2, SQLite 3.43.1
- Ubuntu 24.04 x86_64 under WSL2, Python 3.12.3, SQLite 3.45.1
- macOS 27.3 arm64, Python 3.12.16, SQLite 3.55.0

The packaged installer remains Windows x64 only. Linux and macOS installers
are not offered. The official `python:3.12.2-slim-bookworm` image still fails
closed because its SQLite is older than the required 3.42.0 floor. Hosted
HTTP access, multi-tenant hosting, and Linux cloud deployment remain outside
this delivery.

Source-root validation accepts a canonical absolute path for the current OS:
a Windows drive path on Windows, and a POSIX absolute path on Linux or macOS.
Windows still rejects `/`, UNC, device paths, ADS, trailing dot or space, and
DOS device names. POSIX rejects relative roots, `..`, NUL, and non-canonical
components. Stored relative paths keep the native separator. Text intake on
POSIX opens with `O_NOFOLLOW`, binds identity to the opened descriptor, and
rejects a symlink file or symlink source root.

POSIX maintenance locking uses `flock()` on a persistent lock file. Release
unlocks and closes the descriptor and does not unlink the lock file. A failed
non-blocking acquire closes the descriptor before retrying.

POSIX MCP stdio reads raw bytes from the stdin descriptor and keeps its own
line buffer. It does not mix `select()` readiness with a text-stream
prefetch buffer, so a long-lived connection delivers every already-buffered
request while stdin stays open.

## Certification evidence

The certified wheel is `pdx_local_ai-0.0.1-py3-none-any.whl`, 391030 bytes,
SHA-256 `018690519ab47679a59793ba85202fd40a04fb17f676d668e423053e9c30df4f`.
The certification script SHA-256 is
`343f544839c1e0535b6fb60f58c3a181059407ed6fce6676c95daa810ab1c0fd`.
Kernel and Engine pins remain `prodocux==0.3.0rc14` and
`pdx-artifact-engine==0.3.0a13`.

Each host hashed the wheel it installed, created a fresh virtual environment,
installed `requirements-platform-ci.txt`, installed that wheel with
`--no-deps`, and imported `pdx_local_ai` from site-packages. The
installed-wheel certification then covered nested Unicode and space paths,
traversal rejection, case behavior, symlink file and symlink-root rejection
when symlink creation was available, default-deny ACL, citation, file-change
rescan, MCP `refresh_source`, memory publication and recall after reopen,
task denial before approval, approval, completion, cancellation, shutdown
recovery to `interrupted`, cross-process maintenance locking with the same
lock object used for acquire and release, MCP long-lived pipelined requests
with stdin kept open, MCP EOF shutdown, signal stop, and restart.

Signal-stop certification waits for the MCP handshake, rejects a timeout
kill, and then checks database integrity and that the maintenance lock is
free. On POSIX, SIGTERM must complete cooperative cleanup and exit 0. On
Windows, `SIGTERM` is process termination; the run records
`windows_terminate` and still requires handshake, integrity, lock release,
and restart.

All three certification runs exited 0 and bound the same wheel and script
hashes:

- Windows: `symlink_creation` false because this host could not create
  symlinks without the missing privilege; `recovered_state` `interrupted`;
  EOF shutdown 0; long-connection replies 3; signal stop 1;
  `signal_mode` `windows_terminate`; restart 0.
- Ubuntu 24.04 under WSL2: `symlink_creation` true; case-sensitive filesystem true;
  `recovered_state` `interrupted`; EOF shutdown 0; long-connection replies 3;
  signal stop 0; `signal_mode` `posix_cooperative`; restart 0.
- macOS 27.3: `symlink_creation` true; case-sensitive filesystem false;
  `recovered_state` `interrupted`; EOF shutdown 0; long-connection replies 3;
  signal stop 0; `signal_mode` `posix_cooperative`; restart 0.

POSIX multiprocess lock handover, failed-acquire descriptor closure,
cooperative SIGTERM cleanup, and long-lived MCP pipelined replies were also
exercised on Ubuntu 24.04 under WSL2 and macOS 27.3.

The Ubuntu evidence is from a WSL2 Linux environment, not a separate native-boot
Ubuntu host. It does not establish testing of every Linux distribution or
deployment environment.

The manually dispatched `core-platform.yml` workflow is prepared to run the
source smoke tests on Windows, Linux and macOS. Preparing or describing that
workflow is not evidence that it has run. The results recorded here are local
native runs.

Windows installer success still does not establish a Linux or macOS
installer. Update this support statement only when later native evidence
changes the certified hosts, SQLite floor, or packaging offer.
