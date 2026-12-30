param(
    [Parameter(Mandatory)]
    [ValidateSet('x86_64', 'arm64')]
    [string] $Arch,

    [Parameter(Mandatory)]
    [string] $Output
)

$ErrorActionPreference = 'Stop'
$lock = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'python311.lock.json') | ConvertFrom-Json
$target = $lock.targets.$Arch
$root = New-Item -ItemType Directory -Path $Output

foreach ($name in @('development', 'embedded')) {
    $pin = $target.$name
    $archive = Join-Path $root.FullName "$name.zip"
    & curl.exe --fail --silent --show-error --location --proto '=https' --proto-redir '=https' `
        --connect-timeout 20 --max-time 180 --output $archive $pin.url
    if ($LASTEXITCODE -ne 0) {
        throw "CPython $name download failed with exit code $LASTEXITCODE"
    }

    $hash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash
    if ($hash -ne $pin.sha256) {
        throw "CPython $name archive SHA-256 mismatch"
    }
}

$development = Join-Path $root.FullName 'development'
Expand-Archive -LiteralPath (Join-Path $root.FullName 'development.zip') -DestinationPath $development
foreach ($file in @('python.exe', 'include\Python.h', 'libs\python311.lib')) {
    if (-not (Test-Path -LiteralPath (Join-Path $development $file) -PathType Leaf)) {
        throw "CPython development archive is missing $file"
    }
}
Copy-Item -LiteralPath (Join-Path $development 'python.exe') -Destination (Join-Path $development 'python3.exe')
