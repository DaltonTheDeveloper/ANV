param([Parameter(Mandatory=$true)][string]$Prefix)
$ErrorActionPreference = 'Stop'
$Prefix = [IO.Path]::GetFullPath($Prefix)
$bin = Join-Path $Prefix 'bin'
$data = Join-Path $Prefix 'share/anv'
foreach ($directory in @($Prefix,$bin,(Join-Path $Prefix 'share'),$data)) {
 $item = Get-Item -LiteralPath $directory -Force
 if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unsafe installation directory' }
}
$receipt = Join-Path $data 'install-receipt.json'
$item = Get-Item -LiteralPath $receipt -Force
if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unsafe receipt' }
$record = Get-Content -LiteralPath $receipt -Raw | ConvertFrom-Json
$binary = Join-Path $bin 'anv.exe'
if ($record.schema -ne 1 -or $record.sha256 -cnotmatch '^[0-9a-f]{64}$' -or -not [String]::Equals($record.binary,$binary,[StringComparison]::OrdinalIgnoreCase)) { throw 'Invalid receipt' }
if (Test-Path -LiteralPath $binary) {
 $item = Get-Item -LiteralPath $binary -Force
 if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unsafe installed binary' }
 if ((Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant() -cne $record.sha256) { throw 'Installed binary changed; refusing removal' }
 Remove-Item -LiteralPath $binary
}
Remove-Item -LiteralPath $receipt
Write-Output 'Removed the verified installed binary and receipt. All other files, vaults and originals were retained.'
