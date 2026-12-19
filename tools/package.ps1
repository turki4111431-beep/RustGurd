# Package a locally built, trusted executable. Run from the source root with PowerShell 7.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $Binary,
    [Parameter(Mandatory)][ValidateSet('x86_64-pc-windows-msvc','x86_64-unknown-linux-musl','aarch64-apple-darwin','x86_64-apple-darwin')][string] $Target,
    [Parameter(Mandatory)][ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+$')][string] $Version,
    [Parameter(Mandatory)][string] $Sysroot,
    [string] $Stage = 'target/package',
    [string] $Destination = 'dist'
)
$ErrorActionPreference = 'Stop'
$name = "rustguard-$Version-$Target"
$dir = Join-Path $Stage $name
New-Item -ItemType Directory -Path $dir | Out-Null
New-Item -ItemType Directory -Path $Destination -Force | Out-Null
Copy-Item -LiteralPath $Binary -Destination $dir
if ($Target -like '*-windows-*') {
    $gui = Join-Path (Split-Path -Parent $Binary) 'rustguard-gui.exe'
    if (Test-Path -LiteralPath $gui) { Copy-Item -LiteralPath $gui -Destination $dir }
}
Copy-Item -LiteralPath 'README.md','README.ar.md','LICENSE','THIRD-PARTY-NOTICES.txt','CHANGELOG.md','SECURITY.md','CONTRIBUTING.md','ROADMAP.md' -Destination $dir
Copy-Item -LiteralPath 'docs' -Destination $dir -Recurse
Copy-Item -LiteralPath 'examples' -Destination $dir -Recurse
$standard = Join-Path $Sysroot 'share/doc/rust/COPYRIGHT-library.html'
if (Test-Path -LiteralPath $standard) {
    Copy-Item -LiteralPath $standard -Destination (Join-Path $dir 'RUST-STANDARD-LIBRARY.html')
}
if ($Target -like '*-windows-*') {
    Compress-Archive -LiteralPath $dir -DestinationPath (Join-Path $Destination "$name.zip")
} else {
    if ($Target -like '*-musl') {
        Copy-Item -LiteralPath 'licenses/MUSL-COPYRIGHT' -Destination $dir
    }
    $file = Join-Path $Destination "$name.tar.gz"
    if ($IsWindows) {
        # Windows bsdtar does not infer a Unix execute bit from an ELF binary.
        # Build a portable tarball using the host's .NET archive library.
        $stream = [IO.File]::Open([IO.Path]::GetFullPath($file),[IO.FileMode]::CreateNew)
        $gzip = [IO.Compression.GZipStream]::new($stream,[IO.Compression.CompressionLevel]::Optimal)
        $writer = [System.Formats.Tar.TarWriter]::new($gzip)
        try {
            $base = (Resolve-Path -LiteralPath $Stage).Path
            foreach ($item in Get-ChildItem $dir -Recurse -File) {
                $relative = [IO.Path]::GetRelativePath($base, $item.FullName).Replace('\','/')
                $entry = [System.Formats.Tar.PaxTarEntry]::new([System.Formats.Tar.TarEntryType]::RegularFile, $relative)
                $entry.Mode = if ($relative -eq "$name/rustguard") { 493 } else { 420 }
                $entry.DataStream = $item.OpenRead()
                try { $writer.WriteEntry($entry) } finally { $entry.DataStream.Dispose() }
            }
        } finally {
            $writer.Dispose()
            $gzip.Dispose()
            $stream.Dispose()
        }
    } else {
        chmod 755 (Join-Path $dir 'rustguard')
        if ($LASTEXITCODE -ne 0) { throw 'Failed to set executable permissions.' }
        tar -czf $file -C $Stage $name
        if ($LASTEXITCODE -ne 0) { throw 'Failed to create release archive.' }
    }
}
