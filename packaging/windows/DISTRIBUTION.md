# Windows distribution audit

The [Plan B Windows x64 handoff](CONSUMPTION.md) identifies the reviewed local
ZIPs, explains how to use them and records how to recover and verify their
exact source.

The Windows headless workflow inventories every ZIP after packaging and retains
the existing core and overlay artifact names. Each package's runtime manifest
contains the Recoll commit and tree, the digest of the ordered patch series,
the dependency lock digests and the vcpkg manifest digest. The patch digest
covers a compact JSON array of patch filenames and per-patch SHA-256 values
in application order. The workflow inventory records exact ZIP and member
SHA-256 values for review.

| Target | PE machine | Core suffix | Optional ZIPs |
| --- | --- | --- | --- |
| Windows x64 | `0x8664` | `windows-x86_64.zip` | OCR, CHM, DjVu, WordPerfect |
| Windows ARM64 | `0xaa64` | `windows-arm64.zip` | OCR, CHM, DjVu, WordPerfect |

Each core includes the Recoll CLI, embedded CPython 3.11, Recoll Python API,
document and archive handlers, media metadata, capability catalog and smoke
fixtures. Optional packs overlay the core using their existing dedicated
paths. Build and verify each target independently. Check the two architectures
with matching native Windows machines before handoff.

## Local production build

Use a native Python 3.11 or newer interpreter to launch the recipe. Meson
1.7.2, Ninja 1.13.2 and CPython 3.11.9 for the build come from the verified
archives in the cache. Use `native_distribution.py inputs --arch arm64`
or `--arch x86_64` to list the exact archive filenames and hashes without
accessing system tools. Put the archives in one directory under those names.
Prepare the pinned Python development tree once in a new directory outside
the cache and source checkout. Keep its absolute path fixed for the initial
build and rebuild because MSVC can include Python header paths in the extension.
The recipe checks every file against the development archive and records the
resolved path and tree digest in the input lock.

~~~powershell
python -IB packaging/windows/native_distribution.py prepare-python --arch arm64 --cache D:/inputs/archives --output D:/inputs/python-dev-arm64
~~~

The installed vcpkg target tree must come from the commit in `vcpkg.json`
using the corresponding `.github/vcpkg-triplets/<target>-windows-release.cmake`
for both host and target. Supply its `vcpkg/status` and `vcpkg/info` metadata
alongside the triplet directory. Retain the provisioning command, actual port
sources and installed receipts. The recipe treats all provisioned inputs as
read-only and verifies the local vcpkg checkout against the pinned baseline.

Use a JSON configuration with these fields and substitute the actual local
paths and SDK version.

~~~json
{
  "schema": 1,
  "architecture": "arm64",
  "source": "D:/source/librecoll",
  "upstream": "D:/source/recoll",
  "cache": "D:/inputs/archives",
  "python_dev": "D:/inputs/python-dev-arm64",
  "vcpkg": "D:/inputs/vcpkg",
  "installed": "D:/inputs/vcpkg_installed/arm64-windows-release",
  "msvc": "D:/inputs/msvc/14.44.35207",
  "sdk": "C:/Program Files (x86)/Windows Kits/10",
  "sdk_version": "10.0.26100.0",
  "crt": "D:/inputs/CRT/arm64/Microsoft.VC143.CRT",
  "crt_terms": "D:/inputs/CRT/terms.txt",
  "crt_redist_list": "D:/inputs/CRT/redistributable-files.txt",
  "git": "C:/Program Files/Git/cmd/git.exe",
  "tar": "C:/Windows/System32/tar.exe"
}
~~~

`probe` reports missing local paths or preflight inputs before build. It
checks the clean source and immutable tool trees and writes their observed
lock. Review that lock against the supplying archives and port records.
Run `build` twice from the clean release checkout with the same reviewed
lock and separate fresh output directories.

~~~powershell
python -IB packaging/windows/native_distribution.py probe --config D:/inputs/arm64.json --output D:/evidence/arm64-build-inputs.json
python -IB packaging/windows/native_distribution.py build --config D:/inputs/arm64.json --lock D:/evidence/arm64-build-inputs.json --output D:/scratch/build-arm64-a
python -IB packaging/windows/native_distribution.py build --config D:/inputs/arm64.json --lock D:/evidence/arm64-build-inputs.json --output D:/scratch/build-arm64-b
~~~

The recipe checks upstream reconstruction before build, uses an out-of-source
Meson directory with downloads disabled, and binds packaged CRT files and
notices to the inputs. Each run produces five ZIPs, a package inventory, a
command record and a native build receipt. The recipe extracts
`tools/llvm/llvm-readobj.exe` from the pinned LLVM-MinGW archive. Retain the
full build output directory with the receipt and records. Capture the build
command's output and exit status. Run
packaged help, interpreter import and fixture replays from protected ZIP
extractions for the native consumption gate.

For a supervised pre-commit test, set `"candidate_worktree": true` in the
configuration. The observed lock then records the exact reconstructed
worktree tree behind the committed base revision. Record both identities for
review and pass `--candidate-worktree` for its provisional distribution audit.
Use the reviewed commit and default clean-source mode for release.

## Inventory and review

From the librecoll checkout, pass the directory containing all five ZIPs for
the selected architecture and the path to `llvm-readobj`.

```sh
python3 -B packaging/windows/distribution_audit.py \
  --arch x86_64 --packages "$first_build" --readobj "$llvm_readobj" \
  --output "$inventory"
```

For ARM64 use `--arch arm64`. Each inventory verifies required data, PE
architecture and imports, staged manifest hashes, overlay boundaries and the
common set of package paths. ZIP metadata and member hashes describe candidate
bytes. The credential checks detect common private-key and token signatures
and sensitive filenames, including inside the shipped ZIP resources.

Review the candidate against the actual inputs before producing the review
lock. The inventory's `review_inputs` provides file-to-component assignments
from staging, packaged notices, available publisher metadata and pinned artifact
hashes. It identifies unmapped files, missing native input receipts and open
component reviews. Publisher license labels are evidence for review.
Keep the completed review lock alongside the reviewed archives and source
fulfillment files.
The lock is JSON with `schema: 1`, `architecture`, `source` from the inventory
and full Git `revision` and reconstructed `tree` for the librecoll checkout.
Preserve the
five `review_inputs.<package>.files` maps as the lock's `files` field. Fill
unmapped file entries and add any other contributing components for binaries
that combine code from several sources.
Add a `components` map keyed by those IDs. Each component has these fields.

| Field | Contents |
| --- | --- |
| `version` | Exact resolved version or source revision |
| `licenses` | Confirmed identifiers from the audit's permitted license list |
| `review` | Specific redistribution decision and reference to the reviewed terms |
| `notices` | List of `{package, path, sha256}` references to included notice files |
| `fulfillment` | List of `{file, sha256, origin}` records for exact retained source or terms evidence |

Keep the terms evidence and corresponding sources byte-verifiable in the
fulfillment directory. Each `file` is a Windows-safe basename within that
directory. Use a credential-free HTTPS URL for a publisher artifact. Use the
exact origin `offline:side-by-side` for a local ZIP, TAR, TAR.GZ or TAR.XZ
source archive delivered beside the Windows packages. Keep its file and
SHA-256 in the review and place the archive in the supplied fulfillment
directory. The audit checks its archive contents without extracting files
or following source-tree links.
For copyleft binaries, retain the matching sources, all packaging changes and
build instructions. Include the fork tree, upstream pin and ordered patch
series for Recoll, source and patches for packaged ports, and the precise
changes for the locally built PDF, RTF, 7-Zip and CHM helpers. Record any other
obligations required by the reviewed terms and how a recipient obtains the
matching source. From the clean release checkout, create the side-by-side
fork source archive with `git archive --format=tar.gz --prefix=librecoll/ HEAD`
and record its SHA-256. Keep the vcpkg port recipe and patch snapshot in the
same delivery directory as the archive's published upstream inputs. Retain
the actual toolset's Microsoft CRT terms and the
redistributable list for those DLLs. Pass their file paths to
`stage_runtime.py --crt-terms` and `--crt-redist-list`, and pass the exact
toolset version with `--crt-version`. Staging projects the selected vcpkg
triplet's installed status and file lists into the runtime manifest, attaches
port identities to native DLLs and `magic.mgc`, and includes their installed
copyright notices. The Windows libmagic DLL also carries the dirent header
implementation, so the package includes its notice and records both owners.
Retain the original port records and matching sources.
Review bundled data and nested libraries from publishers' source packages,
wheel metadata and build recipes. Publisher package labels and a download URL
alone do not fulfill source obligations.

Core and CHM stage the exact nested notice texts recorded by the source lock.
Inventory rows give each notice's owner, matching source archive and member,
or the fork source for the CHM LZX exception. These notice records also cover
candidate linked dependencies from publisher sources. Confirm each actual
linkage and any remaining notices using the compiled package evidence.

The source lock includes the MSYS2 source bundles matched to `pkgbase` and
`pkgver` from the exact distributed binary packages. It records source bundle,
detached signature, `PKGBUILD` and `.SRCINFO` digests. The additional staged
FreeType, GIFLIB, libidn2 and Tesseract data notices come from the locked source
archives. The publisher signature authenticates the archive, and the recipe
identifies inherited sources and build changes. Review those materials against
the delivered component and its obligations.

Acquire the pinned source archives and signature files independently of the
runtime build. Use `--offline` to verify an existing copy without downloading.

~~~sh
python3 -IB packaging/windows/distribution_sources.py --output "$source_cache"
python3 -IB packaging/windows/distribution_sources.py --output "$source_cache" --offline
~~~

The source cache covers the pinned source archives in the project locks.
Retain the matching fork source, native port and toolchain sources and terms,
and any upstream sources used inside redistributor-built binaries in the
fulfillment set. The native receipts and package provenance identify where
additional input review is needed.

The released Pillow wheels carry a CycloneDX dependency graph. Match its
module entries to the native extensions in each wheel and review the source
and patches for the dependencies in that graph. CPython's pinned Windows
archives and exact `PCbuild/get_externals.bat` identify compiled or embedded
dependency candidates. Match the CPython project's external-source releases
and Windows patches before closing their fulfillment.

The pinned lxml wheels carry notice texts. Their top-level source archive
allows version overrides for libxml2, libxslt, libiconv and zlib. Obtain the
Windows wheel's precise dependency versions and corresponding build sources.
The installed `lxml.etree` module reports compiled libxml2 and libxslt
versions during native review. Preserve the publisher's link inputs as well
as version reports.

The pinned LLVM-MinGW release identifies LLVM 23.1.8. The verified MSYS2
source bundle for libc++ provides an upstream LLVM source candidate of that
version. The matching LLVM-MinGW patches, build recipe and linked runtime
sources still need review for the locally built tools. The PDF, RTF and CHM
builds keep link input digests and extracted archive member names from the
actual LLVM linker. The receipts use roles and paths relative to their
pinned inputs and omit the machine's absolute build paths. Use this evidence
to match compiler-rt, MinGW and SDK archive members to source and terms.
The standalone 7-Zip build joins the MSVC linker's searched library paths
with the library objects identified by its symbol map. The receipt records
the matching toolset or SDK relative path, SHA-256 and object names.

## Verify the release inputs

Use two independent local build runs from the same commit, pinned inputs and
toolchain. Retain the OS, compiler and SDK identities, exact commands and input
hashes with both builds. Pass their `packages` subdirectories to the audit
from the clean release source checkout.
Use a local read-only Recoll repository containing the upstream pin.

```sh
python3 -B packaging/windows/distribution_audit.py \
  --arch x86_64 --packages "$first_build" --rebuild "$second_build" \
  --readobj "$llvm_readobj" --upstream "$local_recoll" \
  --review-lock "$review_lock" --fulfillment "$source_fulfillment" \
  --output "$release_evidence"
```

The audit compares both ZIP sets by normalized path and content SHA-256,
independently of ZIP metadata. It checks every payload member against the
review lock, verifies the retained fulfillment bytes, requires two distinct
native build receipts bound to the same input lock and reconstructs the
release source from the upstream tree and fork patch series. After success it
emits the locked manifest, ZIP checksums, CycloneDX SBOM and notice index.
Keep the approved notices and source fulfillment available alongside the
delivery. Run the native ZIP consumption checks before handing artifacts to
Plan B. Keep their results keyed by architecture, source revision and ZIP
hashes. See [RUNTIME.md](RUNTIME.md) and [FIXTURES.md](FIXTURES.md) for replay
commands.

For maintenance, update the upstream and dependency locks through their
existing review workflows, including `maintenance/upstream/sync.py` for Recoll.
Rebuild both targets, regenerate the inventories and re-review affected
license terms, file ownership and source fulfillment. Obtain fresh native
evidence for the new ZIPs.
