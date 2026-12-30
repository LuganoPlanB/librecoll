# Plan B Windows x64 handoff

`windows-x86_64.delivery.json` identifies the Windows x64 ZIPs, frozen source
tree, upstream commit and tree, ordered patch-series SHA-256, native build
receipts, and delivery schemas. Resolve its `workspace_artifact` path from the
workspace containing `librecoll` and `recoll`. The directory holds the five
ZIPs, `distribution-lock.json`, `sbom.cdx.json`, `NOTICES.txt`, reviewed source
fulfillment and the native replay evidence under `provenance/`.

Verify `SHA256SUMS`, `DELIVERY-SHA256SUMS` and
`PROVENANCE-SHA256SUMS` from that directory with `sha256sum -c`. On Windows,
verify the five ZIPs against the tracked pin before extracting them.

```powershell
$Pin = Get-Content -Raw 'D:\workspace\librecoll\packaging\windows\windows-x86_64.delivery.json' | ConvertFrom-Json
$Delivery = Join-Path 'D:\workspace' $Pin.workspace_artifact
foreach ($Pack in $Pin.configuration.standard_packs) {
    $Zip = $Pin.packages.$Pack
    $Actual = (Get-FileHash -Algorithm SHA256 (Join-Path $Delivery $Zip.file)).Hash
    if ($Actual -ne $Zip.sha256) { throw "SHA-256 mismatch for $($Zip.file)" }
}
```

## Standard and minimal layouts

In an empty destination directory, extract the core first. For the standard
layout, extract the OCR, CHM, DjVu and WordPerfect ZIPs into that same
directory in the order in `configuration.standard_packs`. For the minimal
layout, extract only the core into a separate empty directory. To remove the
optional packs from an existing setup, switch to a fresh core-only directory.
Keep the previous package and profile snapshot until verification succeeds.

```powershell
$Bundle = 'D:\Applications\Recoll x64'
if (Test-Path -LiteralPath $Bundle) { throw 'Choose a new package directory' }
foreach ($Pack in $Pin.configuration.standard_packs) {
    $Zip = $Pin.packages.$Pack
    Expand-Archive -LiteralPath (Join-Path $Delivery $Zip.file) -DestinationPath $Bundle
}
```

Create a writable profile outside the extracted package. In its UTF-8
`recoll.conf`, set `topdirs` to the document roots and `cachedir` to a writable
external cache. Use `dbdir = xapiandb` to keep the database inside the profile.
The cache and document root in this example are ordinary local directories.

```ini
topdirs = "D:/Documents/Research"
cachedir = D:/RecollProfiles/Research/cache
dbdir = xapiandb
```

Run the CLI by absolute path. `-i` adds or updates the given file. `-e` purges
its index entry without deleting a file from disk. Use its former absolute
path when the file has already been removed. The `-c` option selects the
same profile for indexing and querying.

```powershell
$Profile = 'D:\RecollProfiles\Research'
$File = 'D:\Documents\Research\field notes.txt'
& "$Bundle\recollindex.exe" -c $Profile
& "$Bundle\recollindex.exe" -c $Profile -i $File
& "$Bundle\recollq.exe" -c $Profile -N 'saffronsparrow'
& "$Bundle\recollindex.exe" -c $Profile -e $File
& "$Bundle\recollq.exe" -c $Profile -N 'saffronsparrow'
```

Use the bundled CPython 3.11.9 executable for the Recoll Python API. Save a
script like the one below as `query.py` outside the package.

```python
import sys
from recoll import recoll

database = recoll.connect(confdir=sys.argv[1])
query = database.query()
query.execute(sys.argv[2], stemming=0)
for document in query:
    print(document.getbinurl().decode("utf-8"))
```

```powershell
& "$Bundle\Share\filters\python\python.exe" -IBS 'D:\Scripts\query.py' $Profile 'saffronsparrow'
```

## Profile migration and rollback

1. Stop indexing, queries and applications using the Python API. Copy the closed profile, including `xapiandb`, to a snapshot. If `dbdir` points outside the profile, back up that database separately.
2. Keep the existing package and snapshot. Copy the profile into a separate writable path for the new package. Point its `cachedir` at a private cache and its `dbdir` at the copied database. Keep absolute document paths consistent with the indexed paths.
3. Use the new package to query the copied profile from both the CLI and Python. Confirm expected documents, then test `-i` and `-e` on a disposable document. If an older database format cannot be opened, create an empty profile and reindex the original documents with the new package.
4. To roll back, stop those processes and restore a fresh copy of the snapshot for the original package. Restore its database and config together, check the CLI and Python results, and resume indexing with the original package.

## Recover and check the exact source

The delivery includes a complete source archive at
`fulfillment/librecoll-f7f8622381577f6ac809ab5fb62dda60d2f840a0.tar.gz`.
It also includes `provenance/candidate.diff` for independent Git reconstruction.
Use local Git objects from the owning checkout and its sibling upstream.
Keep the reviewed artifact source and the later consumption tools in separate
checkouts when inspecting their tree identities.

```sh
workspace=/path/to/search-workspace
delivery="$workspace/artifacts/librecoll/windows-x86_64/f7f8622381577f6ac809ab5fb62dda60d2f840a0"
checkout=$(mktemp -d)
git clone --local --no-hardlinks --no-checkout "$workspace/librecoll" "$checkout"
git -C "$checkout" checkout --detach 46e5f1e44fbb50183862112cec8914aa8635a9ff
git -C "$checkout" apply "$delivery/provenance/candidate.diff"
python3 -B "$checkout/maintenance/upstream/sync.py" verify --fork "$checkout" \
  --upstream "$workspace/recoll" --worktree
git -C "$checkout" add -A
test "$(git -C "$checkout" write-tree)" = f7f8622381577f6ac809ab5fb62dda60d2f840a0
git -C "$checkout" apply --check --index "$delivery/provenance/consumption.diff"
git -C "$checkout" apply --index "$delivery/provenance/consumption.diff"
git -C "$checkout" diff --cached --name-status f7f8622381577f6ac809ab5fb62dda60d2f840a0
```

The final listing shows only the handoff documentation, pin, replay code and
its tests. All five ZIP digests still refer to the frozen source tree. Read
`provenance/README.md` for reviewed rebuild verification and native replay
commands. The optional-pack, baseline and replacement-build reports retain
their original subjects and run identities.
