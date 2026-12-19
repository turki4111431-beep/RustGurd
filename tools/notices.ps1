# Run from a trusted RustGuard source checkout with PowerShell 7.
param([string] $MetadataFile)
$ErrorActionPreference = 'Stop'
if ($MetadataFile) {
    $metadata = Get-Content -LiteralPath $MetadataFile -Raw -Encoding UTF8 | ConvertFrom-Json -Depth 100
} else {
    $raw = cargo metadata --locked --format-version 1
    if ($LASTEXITCODE -ne 0) { throw 'Cargo metadata failed.' }
    $metadata = ($raw -join [char]10) | ConvertFrom-Json -Depth 100
}
$notices = [ordered]@{}
$index = [System.Collections.Generic.List[string]]::new()
foreach ($package in ($metadata.packages | Sort-Object name, version)) {
    if (!$package.source) { continue }
    $id = "$($package.name) $($package.version)"
    if ($package.name -eq 'r-efi') {
        $index.Add("$id | $($package.license) | UEFI only, excluded from these builds")
        continue
    }
    $dir = Split-Path -Parent $package.manifest_path
    $files = Get-ChildItem -LiteralPath $dir -File | Where-Object Name -Match '^(COPY|LICEN|NOTICE|UNLICENSE)' | Sort-Object Name
    if (!$files) { throw "Review missing license for $id" }
    $refs = foreach ($file in $files) {
        $text = [IO.File]::ReadAllText($file.FullName).Replace([string][char]13,'').TrimEnd()
        $key = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($text)))
        if (!$notices.Contains($key)) {
            $notices[$key] = [PSCustomObject]@{ Id = $notices.Count + 1; Text = $text }
        }
        "$($file.Name) [$($notices[$key].Id)]"
    }
    $index.Add("$id | $($package.license) | $($refs -join ', ')")
}
$lines = @(
    'RustGuard dependency notices'
    ''
    'The list covers the registry packages in Cargo.lock across targets.'
    'Each package retains its own license. Identical texts are included once.'
    'Where offered, the MIT option is used, with any additional required terms.'
    'See each crate on https://crates.io for its full source and provenance.'
    ''
    $index
    foreach ($notice in $notices.Values) {
        ''
        "==================== [$($notice.Id)] ===================="
        ''
        $notice.Text
    }
    ''
)
$target = Join-Path $PSScriptRoot '../THIRD-PARTY-NOTICES.txt'
[IO.File]::WriteAllText($target, ($lines -join [char]10), [Text.UTF8Encoding]::new($false))
