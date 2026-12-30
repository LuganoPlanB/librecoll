# Windows headless runtime

Run `recollindex.exe` and `recollq.exe` from the extracted package. Pass `-c`
with a writable Recoll profile outside the distribution. Use
`Share\filters\python\python.exe -B` for `import recoll.recoll`. The interpreter
uses a relative, isolated `python311._pth` and loads the extension from the
existing `python/recoll` package directory. An external CPython 3.11 of the
matching architecture can still import the package through `PYTHONPATH` and
specify `RECOLL_DATADIR` for a nonstandard installation.

## Staging inputs

The Windows workflow acquires native development and embeddable archives
from the [CPython publisher manifest][cpython]. The runtime stage uses
only the embeddable archive. Both use the committed SHA-256 pins for
CPython 3.11.9. Only the build environment needs network access.
`Share/filters/python` retains the standard library and native modules.
The stage replaces the package's path configuration and uses the selected
MSVC toolset's native redistributable CRT DLLs for actual imports.

`stage_runtime.py` takes the Meson output, the release vcpkg target prefix,
the selected toolset's architecture-specific `Microsoft.VC*.CRT` directory,
the pinned embeddable ZIP, and an absolute `llvm-readobj` path. It checks
normal and delay-load PE imports, follows transitive imports from those
inputs and fails on unresolved dependencies or a machine mismatch. Core
CLI DLLs are adjacent to the executables and extension DLLs are adjacent to
`_recoll*.pyd`. The stage installs the selected vcpkg libmagic port's compiled
`magic.mgc` in `Share`. Retain the actual toolchain, SDK, vcpkg status, DLL
origin and redistribution records alongside the build. The generated
`runtime-inputs.json` records the architecture, CPython pins, declared vcpkg
baseline, magic data hash and the bundled PE hashes and import tables.

`Share/examples` carries the sample configuration and its Windows overrides.
`Share/filters` includes the Python filters, resolved configuration modules,
stylesheets and the Recoll EPUB and legacy Office modules. Use a separate
profile for preferences, caches and index state.

[cpython]: https://www.python.org/ftp/python/3.11.9/windows-3.11.9.json

## Native offline replay

Repeat for `x86_64` and `arm64` in matching clean Windows machines. Use a
standard account, disconnect the VM from the network and retain the evidence
of network isolation with the run. A separate administrator provisions two
independent extracted copies of the same reviewed ZIP under paths with
spaces and non-ASCII characters. Grant the replay account Read and Execute
on each package tree, with no Delete Child right on either parent. Keep the
ZIP, profile and report outside the package directories.

Use a native CPython 3.11 for the harness. The actual tests use the executable
and extension inside each package. Run from a checkout at the candidate
source revision. Replace the sample paths and SHA-256 with the reviewed inputs.

```powershell
& 'C:\ReplayInputs\Python311\python.exe' -IB packaging/windows/runtime_probe.py `
  --arch x86_64 --zip 'C:\ReplayInputs\recoll-headless-windows-x86_64.zip' `
  --sha256 $ReviewedZipHash `
  --package 'C:\ReplayInputs\搬送 one\Recoll' `
  --package 'C:\ReplayInputs\移設 two\Recoll' `
  --report 'C:\ReplayResults\runtime-x86_64.json'
```

The report contains separate help, Python import, text indexing, CLI query
and Python API query results per protected relocation. Both Python commands
check the executable, CPython DLL, standard-library ZIP and Recoll modules
against the package. Record the ZIP hash and VM evidence for each architecture.

During a native build, `--build-check` exercises help and import in the
staged build tree. Its `build-only` report carries those three checks.
Offline acceptance requires the separate replay against both read-only
relocations with network isolation.

Run the document replay against the same ZIP, SHA-256 and protected trees.
It uses package defaults with a scratch profile, checks an explicit EPUB
configuration, and tests the missing-stylesheet diagnostic without editing
the bundle. Each successful query identifies the exact file and internal
path, including EPUB chapters and the item inside the attached ZIP.

```powershell
& 'C:\ReplayInputs\Python311\python.exe' -IB packaging/windows/document_probe.py `
  --arch x86_64 --zip 'C:\ReplayInputs\recoll-headless-windows-x86_64.zip' `
  --sha256 $ReviewedZipHash `
  --package 'C:\ReplayInputs\搬送 one\Recoll' `
  --package 'C:\ReplayInputs\移設 two\Recoll' `
  --report 'C:\ReplayResults\documents-x86_64.json'
```
