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
$stage = Join-Path $Prefix ('.anv-install.'+[Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($stage) | Out-Null
$ownerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
& (Join-Path ([Environment]::SystemDirectory) 'icacls.exe') $stage '/inheritance:r' '/grant:r' "*$($ownerSid):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Private installation staging failed' }
$stagedBinary = Join-Path $stage 'payload.tmp'
$stagedReceipt = Join-Path $stage 'receipt.tmp'
try {
 $inputStream = [IO.File]::OpenRead($source.FullName)
 try {
  $outputStream = [IO.File]::Open($stagedBinary,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  try { $inputStream.CopyTo($outputStream); $outputStream.Flush($true) } finally { $outputStream.Dispose() }
 } finally { $inputStream.Dispose() }
 if ((Get-FileHash -LiteralPath $stagedBinary -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Sha256) { throw 'Copied checksum mismatch; nothing published' }
 $record = @{schema=1;sha256=$Sha256;binary=$binary} | ConvertTo-Json -Compress
 $stream = [IO.File]::Open($stagedReceipt,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
 try { $bytes=[Text.Encoding]::UTF8.GetBytes($record);$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true) } finally { $stream.Dispose() }
 # Same-volume File.Move without overwrite publishes only verified bytes.
 [IO.File]::Move($stagedBinary,$binary)
 [IO.File]::Move($stagedReceipt,$receipt)
} finally {
 foreach ($owned in @($stagedBinary,$stagedReceipt)) { if (Test-Path -LiteralPath $owned) { Remove-Item -LiteralPath $owned } }
 if ((Get-ChildItem -LiteralPath $stage -Force | Measure-Object).Count -eq 0) { Remove-Item -LiteralPath $stage }
}
Write-Output "Installed $binary. Add $bin to PATH if desired. Vaults and originals are separate."
