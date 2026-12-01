param(
 [Parameter(Mandatory=$true)][string]$BinaryPath,
 [Parameter(Mandatory=$true)][string]$Sha256,
 [Parameter(Mandatory=$true)][string]$Prefix
)
$ErrorActionPreference = 'Stop'
if ($Sha256 -cnotmatch '^[0-9a-f]{64}$') { throw 'Invalid checksum' }
$Prefix = [IO.Path]::GetFullPath($Prefix)
$source = Get-Item -LiteralPath $BinaryPath -Force
if ($source.PSIsContainer -or ($source.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Regular source binary required' }
if ((Get-FileHash -LiteralPath $source.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Sha256) { throw 'Checksum mismatch' }
$bin = Join-Path $Prefix 'bin'
$data = Join-Path $Prefix 'share/anv'
foreach ($directory in @($Prefix,$bin,(Join-Path $Prefix 'share'),$data)) {
 if (Test-Path -LiteralPath $directory) {
  $item = Get-Item -LiteralPath $directory -Force
  if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unsafe installation directory' }
 }
}
[IO.Directory]::CreateDirectory($bin) | Out-Null
[IO.Directory]::CreateDirectory($data) | Out-Null
$binary = Join-Path $bin 'anv.exe'
$receipt = Join-Path $data 'install-receipt.json'
if ((Test-Path -LiteralPath $binary) -or (Test-Path -LiteralPath $receipt)) { throw 'Existing installation refused; uninstall it first' }
$inputStream = [IO.File]::OpenRead($source.FullName)
try {
 $outputStream = [IO.File]::Open($binary,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
 try { $inputStream.CopyTo($outputStream); $outputStream.Flush($true) } finally { $outputStream.Dispose() }
} finally { $inputStream.Dispose() }
if ((Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Sha256) { throw 'Installed checksum mismatch' }
$record = @{schema=1;sha256=$Sha256;binary=$binary} | ConvertTo-Json -Compress
$stream = [IO.File]::Open($receipt,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
try { $bytes=[Text.Encoding]::UTF8.GetBytes($record);$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true) } finally { $stream.Dispose() }
Write-Output "Installed $binary. Add $bin to PATH if desired. Vaults and originals are separate."
