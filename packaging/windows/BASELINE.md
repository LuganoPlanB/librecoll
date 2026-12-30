# Pristine Windows headless baseline

The comparison subjects are librecoll `3636b4cdd68f2c3bb74d1d359281be20e143fe06`
and Recoll `9e09907fb6e7c8de945e5538c64de9c66997e238` (1.46.3). The
librecoll source tree is `78726e23f850feb235e73a1ac54183554d02b36d`.
The sibling repository supplies committed objects for reconstruction.

## Architecture and provenance

| Target | Archive at the package root | PE machine | MSVC and vcpkg target | Python consumer |
| --- | --- | --- | --- | --- |
| Windows x64 | `recoll-headless-windows-x86_64.zip` | `0x8664` | `x64`, `x64-windows-release` | Native CPython 3.11 x64 |
| Windows ARM64 | `recoll-headless-windows-arm64.zip` | `0xaa64` | `arm64`, `arm64-windows-release` | Native CPython 3.11 ARM64 |

Both use release-only, dynamic-library, dynamic-CRT vcpkg triplets. The
workflow pins vcpkg and its registry baseline to
`cf9b6f1a47898a888f9e86e346a9adfa68357380`. Its direct ports are
`pkgconf` (build tool), `libxml2`, `libxslt`, `zlib`, `libmagic`,
`xapian` and `libiconv`. The manifest names ports without individual
version overrides. Capture exact installed port versions, revisions and
transitive dependencies from the resolved vcpkg status on each build.
The workflow requests CPython 3.11 with `check-latest` and installs Meson
and Ninja without exact versions. MSVC and the SDK come from the runner
image. None of their exact build versions can be inferred from this source.

The SHA-256 values below identify committed source inputs. They do not
identify compiled packages.

| Path | SHA-256 at the librecoll base |
| --- | --- |
| `.github/workflows/windows-headless.yml` | `59bc304a8273c854225b296d06697f4313367efe53c0c9aeb48d67af83fb5d5b` |
| `vcpkg.json` | `c2696d1c581d8121f38d7229e31dc588444764f2abe70c612f910aaa5a874b45` |
| `src/windows/mkinstdir.sh` | `87b95076b368761963e6dc7a63cf6a2d8541cf346497d3f8852fefd021a532a5` |
| `src/windows/mimeconf` | `87d93a26c052ed126ac108e74209128c56ce388927101278d84e83c6894667d9` |
| `src/sampleconf/recoll.conf` | `c9a6ac13e4c8d2dfd95cf1ee58fabc508faeab65aa21cbc384f82a0e0185cd7b` |
| `src/sampleconf/mimeconf` | `5da465ff04b3f378f189b1c4a36b90264384913feb97b7150b49109486fe637c` |
| `src/COPYING` | `07fe7bc94a2a83266b6d89ce41d10434415f8cd30a2f619f7ca8ddb6a1183a96` |

## Package layout and format coverage

The headless workflow stages `recollindex.exe`, `recollq.exe`,
`python/recoll/_recoll*.pyd`, the Python compatibility modules,
`sampleconf/`, `docs/` and `README-windows-build.txt`. It copies available
vcpkg bin DLLs beside both sets of executables. The smoke step runs help and
imports `recoll.recoll` with the runner's interpreter and dependency
environment. It does not open an index or establish an offline DLL closure.

On Windows, `src/common/rclutil.cpp` and `src/utils/pathut.cpp` look for
`Share/examples/recoll.conf` beside the executable (or in the fixed
Windows installation directories), unless `RECOLL_DATADIR` is set.
The workflow's `sampleconf/` copy cannot satisfy that layout. The
headless package commands omit the Windows overrides, `Share/filters/`,
`Share/magic.mgc` and an interpreter for filters. `libmagic` can be linked
without its database. The normal Windows configuration defaults to suffix
identification (`usesystemfilecommand = 0`).

`src/windows/mkinstdir.sh` describes a separate developer-local installer.
It fills `Share/examples/windows`, `Share/filters` and other runtime
locations. The local script names Python 3.12.4 embed-amd64, Qt 6.8.3,
Poppler 22.04.0, unrtf 0.21.14, libxml2
2.9.4+dfsg1, libxslt 1.1.29, zlib 1.2.11, libwpd 0.10.0, librevenge
0.0.1.jfd and a CHM wheel 0.8.4.1+git. It draws other files from unversioned
local directories (Antiword, magic, libpff, image executables, Python site
packages and CRT DLLs). These paths record historical inputs for its
installer only. The headless workflow never invokes this script.

The table classifies intended bundle scope. A dispatch entry only identifies
the route in source. Standalone extraction in the pristine ZIP remains
unverified on both architectures.

| Scope | Formats | Dispatch and missing prerequisites in the pristine recipe |
| --- | --- | --- |
| Core documents | TXT, HTML, EML with attachments | Internal text, HTML and mail readers. Installed examples are missing. Nested formats also need their own handlers. |
| Core documents | DOCX, XLSX, PPTX, ODT | Internal XML/XSLT dispatch and external stylesheet files. The Windows XLSX override keeps the internal processor for large files and is absent. The sample config can invoke LibreOffice on large sheets. |
| Core documents | EPUB, XLS, PPT | Python filters and bundled modules. `recollepub.zip` and `msodump.zip` are source assets omitted by the workflow. |
| Core documents | PDF and attachments | `rclpdf.py`, Poppler executables, DLLs and encodings/fonts under the Poppler data layout, plus lxml where used. No PDF runtime or annotation/OCR claim from the workflow. |
| Core documents | DOC, RTF, ICS, Markdown | Python handlers, Antiword and its maps, unrtf configs and character maps, calendar parsing and PyYAML for Markdown metadata. Scripts and auxiliary data are omitted. |
| Core archive handling | ZIP, TAR, 7z, gzip, xz | Sample config enables the Python ZIP and 7z filters, comments out TAR and uses Unix-style decompression commands. The Windows override uses `rcluncomp.py` with 7-Zip. Filters, supported 7z backend and Windows override are missing. Qualify RAR and zstd separately. |
| Core media metadata | JPEG, PNG, MP3, MP4 | Windows image mapping uses `rclimg.exe`, and audio tags use `rclaudio.py` with Mutagen. These are missing. OCR and transcription are separate capabilities. |
| Optional specialist packs | PST/OST, DjVu, CHM, HWP, WordPerfect | Source dispatch may name libpff, DjVuLibre tools, CHM/Python libraries, HWP scripts or `wpd/wpd2html`. No closed package is staged for either target. |
| Optional or external features | OCR, LibreOffice, RAR, Apple formats, language splitters, spelling | Qualify per architecture and document exclusions. OCR requires independently pinned tools and language data. |

## Redistribution evidence to collect

Recoll source carries GPL terms (see `src/COPYING` and individual file
headers). A redistributable build needs the license text and a compliant
corresponding-source fulfillment method for included GPL components and
the matching fork/patches. The headless workflow copies `docs/` without
the `src/COPYING` copy in the separate installer. Collect notices,
versions and source pointers from the actual resolved vcpkg ports,
including Xapian and transitive native libraries. Review the matching
CPython distribution notices and actual Microsoft CRT redistribution terms
before staging those runtimes. Document data-file terms separately from
tool licenses (notably magic, Poppler data, character maps and OEM
language files). Every later helper and Python dependency needs its own
license and provenance check before shipping. The workflow lays out no
versioned notices or dependency manifest for the DLLs it copies.

## Evidence and L8 replay

On the Linux execution host, no pristine ZIP, matching Windows SDK and
vcpkg sysroot were available for either architecture. Package entries,
imports, binary versions, hashes, resources and actual indexing remain
unobserved. The source-derived layout and omissions above apply equally
to both workflow matrix entries.

Replay using the untouched librecoll base, its original workflow's
configure, compile and packaging commands, and fresh build/staging
directories. Use matching Windows x64 and ARM64 build environments for the
MSVC setup, CPython 3.11 ABI, PowerShell staging and compression when
cross-build prerequisites are unavailable. Record compiler, SDK, Python,
Meson, Ninja, vcpkg checkout and installed status per architecture, and
retain the original ZIPs by SHA-256. A local candidate ZIP must carry a
trusted record tying it to the pristine commit and build inputs.

On the host, compare each ZIP to an exported pristine source tree and record
each file SHA-256, native machine field, import table and PE resources.
Run once with each architecture and its corresponding ZIP. Supply the
absolute `llvm-readobj` path and use a report path outside the ZIP. The
source comparison covers the copied docs, sample configuration, and all
Python compatibility modules selected by the pristine workflow.

```sh
python3 packaging/windows/pristine_probe.py --arch x86_64 \
  --zip /qualified/input/recoll-headless-windows-x86_64.zip \
  --source /qualified/input/pristine-librecoll \
  --llvm-readobj /usr/bin/llvm-readobj --report pristine-x86_64-inspect.json
```

The inventory exit status checks archive shape, architecture and comparison
errors. Its `missing_runtime_resources` field records gaps in the pristine
layout separately. Host-only runs record all five native cases as skipped.

On each native Windows host, use a clean VM or dedicated testing profile
without a system Recoll installation or developer tools on PATH. A separate
administrator account provisions the pristine ZIP under a new directory and
grants the non-elevated replay account Read and Execute only, both on the
package directory and all its descendants. Place it under an administrator
controlled parent where the replay account lacks Delete Child. Use a package
path with ordinary directories and files. Windows ACLs enforce the read-only
policy. A DOS read-only attribute alone is insufficient.

Give the replay account a writable results directory and a temporary
directory outside the package. Run this command in a non-elevated PowerShell
session with the matching native CPython 3.11. Replace the paths with the
preregistered local input and output paths. Repeat with `--arch arm64`,
the ARM64 ZIP and package tree, and native ARM64 CPython 3.11.

```powershell
& 'C:\ReplayInputs\Python311\python.exe' -IBS 'C:\ReplayInputs\pristine_probe.py' `
  --arch x86_64 --zip 'C:\ReplayInputs\recoll-headless-windows-x86_64.zip' `
  --native --package 'C:\ReplayInputs\Packages\recoll-headless-x86_64' `
  --report 'C:\ReplayResults\pristine-x86_64-native.json'
```

The probe compares the entire provisioned tree to the open ZIP before using
it, including member hashes, directories, and unexpected entries. It rejects
links and reparse points, and checks for file and directory write, deletion
and permission-change access using the actual Windows process token. Keep
the native JSON beside the retained build records and check its ZIP hash
against the host inspection.

| Native test identity | Assertion |
| --- | --- |
| `pristine.recollindex.help`, `pristine.recollq.help` | Each packaged program returns its own usage and profile option. |
| `pristine.python311.import` | `recoll.recoll` and the extension resolve within the extracted ZIP under isolated CPython 3.11. |
| `pristine.text.index` | Indexing starts with the packaged executable and a fresh profile in a separate directory. |
| `pristine.text.query` | The content-only token returns exactly the generated document URL. |

All commands have a time limit. The probe uses absolute executable paths
and a minimal PATH, and keeps the working directory, profile, index,
documents and temporary files outside the read-only package. The report
captures subprocess logs and records each native result even when the
previous command failed. Preserve those failures as baseline evidence for
comparison with the final bundle matrix.
