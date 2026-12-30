# Offline bundle fixtures

`offline_fixtures.py` checks a staged Windows bundle and queries a fresh index.
Run it on matching native x64 and ARM64 Windows VMs with networking
disconnected, using native CPython 3.11 for the harness. Use the clean profile
and independently provisioned read-only package described in [the baseline
replay instructions](BASELINE.md#evidence-and-l8-replay).

Use the reviewed ZIP digest recorded by the build and host inspection. The
package argument points to the exact contents of that ZIP. The harness
verifies native architecture, required resources, file hashes, package path
types, and write permissions before starting Recoll. It uses absolute CLI
paths and a minimal PATH, with a temporary profile, documents, index, logs
and working directory outside the package. Run under a non-elevated account
without a system installation of Recoll. No optional packs are required.

Run once for each architecture. Substitute the retained build position and
its expected digest. For ARM64 use `--arch arm64`, the ARM64 ZIP and package,
and matching native CPython 3.11.

```powershell
& 'C:\ReplayInputs\Python311\python.exe' -B -s 'C:\ReplayInputs\windows\offline_fixtures.py' `
  --arch x86_64 --zip 'C:\ReplayInputs\recoll-headless-windows-x86_64.zip' `
  --package 'C:\ReplayInputs\Packages\recoll-headless-x86_64' `
  --sha256 $ReviewedZipSha256 --timeout 60 `
  --report 'C:\ReplayResults\fixture-x86_64-native.json'
```

Keep the harness and its sibling Python modules together. An optional
absolute `--llvm-readobj` path adds import tables and PE resource sections to
the report. Host inspection of the same ZIP hash can supply those details on
VMs without the tool.

| Test identity | Assertion |
| --- | --- |
| `bundle.archive` | ZIP integrity and the CLI, Python extension and native members have the selected PE machine. |
| `bundle.resources` | Installed configuration, Python filter runtime, magic database and the ZIP handler's imports are present and nonempty. |
| `bundle.read_only` | Verified ZIP entries match the provisioned tree byte for byte, and the test account cannot modify the package. |
| `fixture.index` | The packaged indexer runs against the temporary profile. |
| `fixture.text`, `fixture.html` | The distinct terms in the document bodies match exactly the expected file URLs. |
| `fixture.zip.first`, `fixture.zip.second` | Two distinct terms inside different ZIP members with the same basename each return the archive URL and the correct member path. |

The harness generates all documents and their ZIP from scratch, without a
test corpus or third-party samples. It records file digests, case IDs, command
exits, expected and actual hits, failure diagnostics and case counts in JSON.
Each query uses Recoll's named output fields and exact result count. The
reported count must match the rows returned, and a fixture requires exactly
one result with the expected URL and internal path.
Failed prerequisites leave explicit skipped cases. A zero exit requires
every case to pass. Each index/query command runs inside a Windows Job Object
with a per-command deadline and descendant cleanup. Controlled host tests
exercise package rejection, expected hits and execution ordering. Native
Windows runs establish the actual package and job behavior.

```sh
python3 -B -m unittest discover -s packaging/windows -p 'test_*.py' -v
```
