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

### PDF inputs

`pdf_inputs.py --arch x86_64 --output INPUTS` acquires the archives in
`pdf-inputs.lock.json`. Use `--arch arm64` for the ARM64 bundle. The Windows
workflow passes the cache to staging with `--pdf-inputs INPUTS --tar TAR`.
Use a tar executable with Zstandard support, such as the Windows 11 system
tar or GNU tar with zstd on a Linux staging host. Staging rechecks every
archive SHA-256 and needs no network. Retain the verified input archives for
reproducible builds when rolling MSYS2 mirrors retire those filenames.

The Poppler programs `pdftotext`, `pdfinfo`, `pdftohtml`, `pdfdetach`, and
`pdftoppm` use a private DLL directory at `Share/filters/poppler/Library/bin`.
The sibling `share/poppler` directory carries the relocated encoding data.
The UTF-8 application manifests allow relocated data discovery on Windows
versions with UTF-8 process code page support. Input provenance, PE machine
and imports, staged resource hashes, and archive identities are recorded in
`runtime-inputs.json`. Package notices are under the Poppler `share/licenses`
directory and the lxml wheel metadata. The CPython 3.11 lxml wheel lives
in the bundled interpreter and supports configured XMP metadata extraction.

PDF attachments and outline extraction use the bundled utilities.
The bundle builds `pdfdetach` from the pinned Poppler source with the
locked LLVM-MinGW compiler and the selected Poppler package's headers and
import library. Its `-save N -o -` mode sends binary attachment data over
stdout. The runtime manifest records the build inputs and the package
includes the compiler runtime notice.
Annotation extraction is optional and requires PyGObject and the Poppler
GLib typelib. Those are outside the core PDF bundle. OCR is a separate
capability. A scanned page can produce empty text when OCR is disabled.

### Legacy documents, calendar and Markdown

`document_inputs.py --arch x86_64 --output INPUTS` acquires Antiword,
the UnRTF and PyYAML source archives, and the LLVM-MinGW compiler for the
build host. Use `--arch arm64` for the ARM64 bundle. Pass that cache to
staging with `--doc-inputs INPUTS` and keep the PDF cache available for
the matching static iconv library. Staging cross-compiles UnRTF against
that library and verifies the machine type and imports of both document
executables. The compiler stays in the build environment.

The DOC and RTF handlers use `Share/filters/document-tools/bin` and
its sibling `share/antiword` and `share/unrtf` resource directories.
If the bundle lacks a required map or output configuration, Recoll names
the affected converter and missing file in the indexing diagnostics.
Recoll's calendar parser indexes events and tasks as separate documents.
The bundled pure-Python PyYAML reads Markdown front matter. Windows keeps
regular Office XML extraction, including large XLSX files, in the internal
stylesheet handler. Office automation and LibreOffice are optional.

### Archives and compressed streams

`archive_inputs.py --arch x86_64 --output INPUTS` acquires the locked 7-Zip
source and CPython 3.11 py7zr wheel closure. Use `--arch arm64` for ARM64.
Pass the cache to staging with `--archive-inputs INPUTS` from the target
MSVC developer environment. Staging builds the standalone `Alone` target
with NMake, checks every input hash and native import, and retains the
wheel and 7-Zip notices. The build toolchain stays outside the package.
`runtime-inputs.json` records the selected wheels, matching source pins,
licenses, resources and PE hashes. Keep the corresponding source inputs
available for redistribution review.

| Input | Windows bundle handler |
| --- | --- |
| ZIP | CPython `zipfile` through the Recoll ZIP filter |
| TAR, TAR.GZ, TAR.BZ2, TAR.XZ | CPython `tarfile` through the Windows TAR dispatch |
| 7z | Pinned py7zr with bounded, single-member extraction into memory |
| gzip, xz, bzip2, LZMA | Package-relative `Share/filters/archive-tools/7za.exe`, streaming into Recoll's temporary directory |
| Standalone Zstandard streams and TAR.ZST | Outside the advertised formats. The py7zr Zstandard codec supports members inside 7z. A separate Zstandard handler and replay would be needed for standalone streams. |
| RAR | External-only. Recoll's optional `rarfile` filter needs a separately provisioned RAR backend. The standalone 7-Zip target excludes unRAR-restricted decoders. |

One indexed item shares a wall-clock deadline, an expanded-byte allowance,
and archive-entry and nesting limits. The defaults are 1,200 seconds, 512
MiB, 10,000 entries and 20 levels. Set `filtermaxseconds`,
`filtermaxexpandedkbs`, `filtermaxentries` and `filtermaxdepth` in the
profile. The individual-output limit remains `membermaxkbs`. ZIP, TAR and 7z
inventory entries before emitting content. Bytes produced by nested filters
count toward the same item allowance.

The indexer starts external workers with private working and temporary
directories. Windows uses a kill-on-close Job for each worker and its
descendants. A timeout ends the current item and frees its worker
directories before indexing continues. Archive names remain internal
paths. A returned file reference must point to a regular file created
directly inside the worker directory. PDF attachments are exported by
number over a pipe, with the original name retained as the internal path.
Recoll reads at most the remaining allowance plus one byte and stops the
converter immediately if that byte is present. Document and metadata
payloads share the same item allowance. Small protocol control fields
remain available to report completion or failure at the boundary.

### Media metadata

`media_inputs.py --arch x86_64 --output INPUTS` acquires the locked Pillow
and Mutagen wheels. Use `--arch arm64` for ARM64 and pass the cache to
staging with `--media-inputs INPUTS`. Staging verifies the input SHA-256
values, checks each Pillow extension's architecture and imports, and
keeps both wheel licenses in the isolated interpreter. See the `media`
and `pe` entries of `runtime-inputs.json` for exact provenance and hashes.

The headless Windows package dispatches JPEG and PNG to a bundled Pillow
filter. It reads JPEG EXIF, IPTC and XMP descriptions, titles, creators and
keywords, and PNG text and XMP tags. The existing Recoll audio filter uses
Mutagen for MP3 ID3 and MP4 tags, including video-only MP4 files. These
metadata paths work offline with OCR and speech transcription disabled.

### Optional OCR pack

The separate `recoll-headless-windows-ocr-ARCH.zip` contains Tesseract
5.5.6, its private DLLs and English, Italian, French and German language
models. Extract the matching architecture's ZIP into the core package root
when provisioning the package. Its files all live under
`Share/filters/ocr-tools`. The core package remains usable on its own.

`ocr_pack.py --arch ARCH --inputs INPUTS --acquire` acquires the pinned
MSYS2 inputs. To build the ZIP offline, use the same arguments with
`--output ZIP --readobj LLVM_READOBJ --tar TAR` in place of `--acquire`.
The overlay manifest records the engine input packages, PE architectures,
imports, resource hashes and language archive and payload digests.

Enable OCR in your writable profile's `recoll.conf`. Both switches default
to off. Set either switch independently.

```ini
imgocr = 1
pdfocr = 1
tesseractlang = eng
```

Select `eng`, `ita`, `fra` or `deu`, or combine languages such as
`eng+ita`. The bundle recognizes text in JPEG and PNG images. For PDFs it
uses Poppler and only rasterizes pages without an extracted text layer,
including those in mixed documents. The headless bundle preserves existing
PDF text even if a migrated profile has `pdfforceocr` enabled. If the pack
or a selected model is missing, the log names the missing resource and the
metadata and PDF text handlers continue.

The cache lives in `bundle-ocr-cache` under the profile. It keys results by
file contents, page, OCR pack, selected models and rasterizer. Language or
input changes invalidate a cached result. Reindex existing documents after
changing OCR configuration. No cache is created for disabled OCR, missing
models or born-digital PDF pages.

### Optional specialist reader packs

Each specialist ZIP is an independent overlay for one architecture. During
provisioning, extract the matching ZIP into the core package root, then protect
the complete tree. To remove an overlay, reprovision the package without its
directory. Reindex affected documents after changing the overlays.

| Pack | Directory below `Share/filters` | Windows x64 | Windows ARM64 | Qualified input |
| --- | --- | --- | --- | --- |
| `chm` | `chm-tools` | CPython 3.11 binding builds and PE closure checked | CPython 3.11 binding builds and PE closure checked | Text in a CHM HTML topic, with its member path |
| `djvu` | `djvu-tools` | DjVuLibre 3.5.30-2 PE closure checked | DjVuLibre 3.5.30-2 PE closure checked | Existing text layer and title metadata |
| `wordperfect` | `wpd` | libwpd 0.10.3-3 PE closure checked | libwpd 0.10.3-3 PE closure checked | WordPerfect 5 text converted to HTML |

Linux replay covers standalone documents and the same three readers inside
EML attachments. It also checks missing-helper reports and regular text and
mail queries with only the core. Windows runtime qualification requires the
native replay below on each architecture. DjVu image-only pages require a
separate OCR workflow. WordPerfect format revisions beyond the fixture have
converter-dependent coverage.

The bundled DjVu converter's metadata and text share the remaining expanded
byte allowance. The CHM reader checks object sizes before allocating their
contents, limits discovered topic entries, and bounds concatenated HTML when
`chmcatenate` is enabled. The native replay checks explicit document errors
under small budgets and indexes a healthy document with the same reader after
each rejection.

Run `specialist_pack.py --pack PACK --arch ARCH --inputs INPUTS --acquire` to
populate a verified build cache. Build offline with the same arguments and
`--output ZIP --readobj LLVM_READOBJ --tar TAR` in place of `--acquire`. The
CHM build uses the pinned LLVM-MinGW compiler and CPython developer ZIP while
the other packs stage the pinned MSYS2 PE closures. Each `pack-inputs.json`
records the build inputs, loader imports, resources and hashes. Retain the
matched MSYS2 source bundles and exact Recoll checkout alongside the artifacts
for redistribution review.

The following limitations apply to both x64 and ARM64.

| Feature | Installation requirement or limitation |
| --- | --- |
| Outlook PST and OST | External-only. Recoll requires its modified libpff `pffexport` with `-s` mail streaming. Stock libpff's file-tree export cannot supply Recoll's stream. No pinned build of the streaming variant with a qualified attached-message PST and OST fixture is included on either target. |
| Hanword HWP | External-only. The pyhwp 0.1b15 path needs the Python 3.11 dependencies and a Windows `hwp5html` launcher. The combined AGPL distribution terms and target runtime coverage are unresolved. Convert on a separately provisioned system or use an independently qualified pyhwp setup. |
| LibreOffice conversion | External-only. Where an upstream handler uses `soffice`, it needs a separately provisioned LibreOffice and a writable private profile. Core Office and ODF fixtures use the bundled readers. |
| RAR | External-only. The optional Recoll `rarfile` filter needs a separately provisioned backend with suitable terms. The core uses the standalone 7-Zip target for its supported archives. |
| Apple Pages, Numbers and Keynote | External-only. The upstream handler uses LibreOffice and its coverage depends on the input generation. Export to a supported core format where possible. |
| Language-specific tokenizers | External-only. Korean MeCab, Chinese Jieba and Japanese fugashi/MeCab need the matching runtime and dictionaries. The core has Recoll's generic CJK n-gram indexing. |
| Spelling suggestions | External-only for this build. The headless configuration disables Aspell. Suggestions require an Aspell-enabled build and a matching dictionary. |

### SDK capability report

Run the bundled Python interpreter with `Share/capabilities/recoll_capabilities.py`
and read its single JSON object from standard output. The schema is installed
as `Share/capabilities/capabilities.schema.json`. `runtime-inputs.json` records
the entry point and hashes of the catalog, schema, runtime code and smoke fixtures.

```powershell
& "$Bundle\Share\filters\python\python.exe" -IB `
  "$Bundle\Share\capabilities\recoll_capabilities.py" --profile $Profile
```

Omit `--profile` to use the bundle defaults. With a profile, the command reads
top-level OCR switches and language, `[index]` MIME dispatch, top-level
standalone decompressor overrides, and the `missing` report from its cache
or configuration directory. Dispatch uses the MIME type of each smoke fixture.
Related MIME names are retained when matching missing reports. It leaves the
profile untouched. Custom dispatch commands are reported as unqualified. The
capability check indexes its own small documents, then checks content queries
and exact member paths in a separate disposable profile with a restricted PATH.
It uses the configured language for enabled OCR cases and bundle defaults for
the other extraction settings. Profile edits and document-specific extraction
errors after the check can change results.

| Format state | Meaning |
| --- | --- |
| `unavailable` | The overlay is absent, the capability is external-only, or the profile selects a custom dispatch. |
| `disabled` | The installed reader is present and the selected profile disables it. |
| `working` | The verified bundle configuration returned the expected smoke query results and recorded no missing helper for the format. |
| `failed` | An installed component failed integrity checks, a required resource or setting is invalid, or the extraction query failed. |

Each format reports its ID, MIME types, pack, version, runtime presence,
enablement and verified query counts. An overlay's manifest and PE machine
are checked before its fixtures are submitted. An installed pack with an
incorrect architecture, version or hash remains visible with an `invalid`
integrity status and a resource diagnostic. A pack reports the most significant
state among its formats in the order `failed`, `working`, `disabled`,
`unavailable`. The report retains existing Recoll `missing` records under
`reported_missing`, and reports fresh records under the individual probe's
`missing` field. An earlier missing record remains visible after a successful
current probe.

Use the state, diagnostic `code` and `resource` fields for automation. A valid
report exits zero even when an individual feature is unavailable or failed.
Exit 2 with `capabilities_unavailable` means the capability command could not
inspect the bundle or prepare its probe. `--timeout` sets the per-command timeout.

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

Run the archive replay with the same two relocated packages and reviewed ZIP.
It checks exact URLs and member paths for ZIP, TAR, 7z, gzip and xz, including
non-ASCII member names, colliding basenames and a PDF inside a ZIP.

```powershell
& 'C:\ReplayInputs\Python311\python.exe' -IB packaging/windows/archive_probe.py `
  --arch x86_64 --zip 'C:\ReplayInputs\recoll-headless-windows-x86_64.zip' `
  --sha256 $ReviewedZipHash `
  --package 'C:\ReplayInputs\搬送 one\Recoll' `
  --package 'C:\ReplayInputs\移設 two\Recoll' `
  --report 'C:\ReplayResults\archives-x86_64.json'
```

Run `filter_limits_probe.py` with the same arguments and a separate report
path. It checks oversized, nested, malformed, encrypted and invalid-path
fixtures, oversized PDF attachments and compressed streams, and cumulative
metadata output at and over the byte limit. Timeout and cancellation fixtures hold a worker and descendant,
then verify cleanup. The healthy witness runs inside the same indexing
invocation as the timeout so the replay's outer job cannot mask a leak.

Run `media_probe.py` with the same two relocated packages, ZIP digest and a
separate report path. The probe checks fielded and full-text queries for
tagged JPEG, PNG, MP3 and MP4 inputs, filename queries for valid untagged
inputs, and filter diagnostics for truncated inputs. Repeat on each native
architecture. The tiny bundled test assets contain original black images,
silence and a black video frame with no audio. They need no fixture generator
or media encoder at replay time.

For native OCR replay, provision two protected relocations with the overlay
and a protected copy of the core alone. For the missing-language case, have
the provisioning administrator extract the same core and overlay to a
fourth independent location, remove only
`Share/filters/ocr-tools/tessdata/fra.traineddata`, and apply the same
read-only permissions as for the other trees. Keep its parent directory
protected against deleting the package directory. The probe verifies both ZIP
hashes, every tree's contents and access permissions before starting Recoll.

```powershell
& 'C:\ReplayInputs\Python311\python.exe' -IB packaging/windows/ocr_probe.py `
  --arch x86_64 --zip 'C:\ReplayInputs\recoll-headless-windows-x86_64.zip' `
  --sha256 $ReviewedZipHash --ocr-zip 'C:\ReplayInputs\recoll-headless-windows-ocr-x86_64.zip' `
  --ocr-sha256 $ReviewedOcrHash --package 'C:\ReplayInputs\搬送 one\Recoll' `
  --package 'C:\ReplayInputs\移設 two\Recoll' --core-only 'C:\ReplayInputs\基本 only\Recoll' `
  --missing-language 'C:\ReplayInputs\仏語 missing\Recoll' `
  --report 'C:\ReplayResults\ocr-x86_64.json'
```

During a native build, `--build-check` exercises help and import in the
staged build tree. Its `build-only` report carries those three checks.
Offline acceptance requires the separate replay against both read-only
relocations with network isolation.

Run the document replay against the same ZIP, SHA-256 and protected trees.
It uses package defaults with a scratch profile, checks an explicit EPUB
configuration, and tests the missing-stylesheet diagnostic without editing
the bundle. Each successful query identifies the exact file and internal
path, including EPUB chapters and the item inside the attached ZIP.
The replay checks binary Word 97 DOC, RTF title and character handling,
calendar events and tasks, Markdown tags and large XLSX content and title.
For the missing-maps case, have the provisioning administrator extract the
same core ZIP to a third independent location and remove only
`Share/filters/document-tools/share/antiword/UTF-8.txt` and
`Share/filters/document-tools/share/unrtf/SYMBOL.charmap`. Apply the same
read-only permissions as for the other trees, including protection against
deleting the package root from its parent. The replay verifies this tree
before checking both diagnostics and continued text indexing.

```powershell
& 'C:\ReplayInputs\Python311\python.exe' -IB packaging/windows/document_probe.py `
  --arch x86_64 --zip 'C:\ReplayInputs\recoll-headless-windows-x86_64.zip' `
  --sha256 $ReviewedZipHash `
  --package 'C:\ReplayInputs\搬送 one\Recoll' `
  --package 'C:\ReplayInputs\移設 two\Recoll' `
  --missing-maps 'C:\ReplayInputs\地図 missing\Recoll' `
  --report 'C:\ReplayResults\documents-x86_64.json'
```

Run the PDF replay on the same protected trees. It checks body text, accented
text, title, XMP, outline, and attachment content, then verifies that protected
and damaged files report extraction failures while an image-only PDF returns
empty text and still renders. The native cases also check the relocated encoding
maps and lxml import. Repeat on ARM64 with the reviewed ARM64 ZIP and record the
report, fixture hashes and ZIP SHA-256 separately for each architecture.

```powershell
& 'C:\ReplayInputs\Python311\python.exe' -IB packaging/windows/pdf_probe.py `
  --arch x86_64 --zip 'C:\ReplayInputs\recoll-headless-windows-x86_64.zip' `
  --sha256 $ReviewedZipHash `
  --package 'C:\ReplayInputs\搬送 one\Recoll' `
  --package 'C:\ReplayInputs\移設 two\Recoll' `
  --report 'C:\ReplayResults\pdf-x86_64.json'
```

The password-protected test input is an original one-page fixture stored as
base64. It was generated by writing a page bearing `pdfsecretpetrel`, then
using pypdf 6.13.3 to apply its standard RC4-128 PDF protection with the test
password `pdf-fixture-password`. The replay requires no pypdf installation.

The DOC fixture is a compressed, base64-encoded Word 97 file. It was generated
from original UTF-8 text with LibreOffice 25.2.3.2 and verified by Antiword.
The replay uses the checked-in bytes directly.

Run the specialist replay against two Unicode relocations containing the same
core and all three reviewed specialist ZIPs, plus an independent protected
core-only relocation. The replay verifies each overlay's SHA-256, file
inventory and architecture before testing the readers and missing-helper
diagnostics. Retain the core and all overlay hashes with each target report.

```powershell
& 'C:\ReplayInputs\Python311\python.exe' -IB packaging/windows/specialist_probe.py `
  --arch x86_64 --zip 'C:\ReplayInputs\recoll-headless-windows-x86_64.zip' `
  --sha256 $ReviewedZipHash `
  --package 'C:\ReplayInputs\搬送 one\Recoll' `
  --package 'C:\ReplayInputs\移設 two\Recoll' `
  --core-only 'C:\ReplayInputs\標準 core\Recoll' `
  --overlay chm 'C:\ReplayInputs\recoll-headless-windows-specialist-chm-x86_64.zip' $ChmHash `
  --overlay djvu 'C:\ReplayInputs\recoll-headless-windows-specialist-djvu-x86_64.zip' $DjvuHash `
  --overlay wordperfect 'C:\ReplayInputs\recoll-headless-windows-specialist-wordperfect-x86_64.zip' $WpdHash `
  --report 'C:\ReplayResults\specialist-x86_64.json'
```

Use `capabilities_probe.py` with the core ZIP and both fully provisioned
relocations, the core-only relocation, and two additional protected copies.
For `--corrupt`, provision all four overlays and append one ASCII `!` byte
to `Share/filters/djvu-tools/bin/djvutxt.exe` before applying protection.
For `--mixed`, install all matching overlays except CHM and install the
reviewed CHM ZIP for the other architecture. Provide that ZIP and SHA-256
with `--foreign-chm`. Keep the archive files and the report outside the packages.

```powershell
& 'C:\ReplayInputs\Python311\python.exe' -IB packaging/windows/capabilities_probe.py `
  --arch x86_64 --zip $CoreZip --sha256 $CoreHash `
  --package 'C:\ReplayInputs\搬送 one\Recoll' --package 'C:\ReplayInputs\移設 two\Recoll' `
  --core-only 'C:\ReplayInputs\標準 core\Recoll' `
  --corrupt 'C:\ReplayInputs\破損 reader\Recoll' --mixed 'C:\ReplayInputs\混合 reader\Recoll' `
  --overlay chm $ChmZip $ChmHash --overlay djvu $DjvuZip $DjvuHash `
  --overlay wordperfect $WpdZip $WpdHash --overlay ocr $OcrZip $OcrHash `
  --foreign-chm $ArmChmZip $ArmChmHash --report 'C:\ReplayResults\capabilities-x86_64.json'
```
