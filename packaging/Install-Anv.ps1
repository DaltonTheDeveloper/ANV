param(
 [Parameter(Mandatory=$true)][string]$BinaryPath,
 [Parameter(Mandatory=$true)][string]$Sha256,
 [Parameter(Mandatory=$true)][string]$Prefix
)
$ErrorActionPreference = 'Stop'
$anvInstallStage = 'validate-input'
try {
if ($Sha256 -cnotmatch '^[0-9a-f]{64}$') { throw 'Invalid checksum' }
$Prefix = [IO.Path]::GetFullPath($Prefix)
$anvInstallStage = 'verify-source'
$source = Get-Item -LiteralPath $BinaryPath -Force
if ($source.PSIsContainer -or ($source.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Regular source binary required' }
if ((Get-FileHash -LiteralPath $source.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Sha256) { throw 'Checksum mismatch' }
$bin = Join-Path $Prefix 'bin'
$data = Join-Path $Prefix 'share/anv'
$anvInstallStage = 'check-destinations'
foreach ($directory in @($Prefix,$bin,(Join-Path $Prefix 'share'),$data)) {
 if (Test-Path -LiteralPath $directory) {
  $item = Get-Item -LiteralPath $directory -Force
  if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unsafe installation directory' }
 }
}
$anvInstallStage = 'create-directories'
[IO.Directory]::CreateDirectory($bin) | Out-Null
[IO.Directory]::CreateDirectory($data) | Out-Null
$binary = Join-Path $bin 'anv.exe'
$receipt = Join-Path $data 'install-receipt.json'
if ((Test-Path -LiteralPath $binary) -or (Test-Path -LiteralPath $receipt)) { throw 'Existing installation refused; uninstall it first' }
$stage = Join-Path $Prefix ('.anv-install.'+[Guid]::NewGuid().ToString('N'))
$anvInstallStage = 'private-staging'
# The prefix and its namespace are owner-controlled prerequisites. Refuse a
# known existing staging name; never repair/adopt an existing directory ACL.
if (Test-Path -LiteralPath $stage) { throw 'Existing private installation staging refused' }
$ownerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
$stageSecurity = [Security.AccessControl.DirectorySecurity]::new()
$stageSecurity.SetOwner($ownerSid)
$stageSecurity.SetAccessRuleProtection($true,$false)
foreach ($identity in @($ownerSid,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'),[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))) {
 $rule = [Security.AccessControl.FileSystemAccessRule]::new($identity,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
 $stageSecurity.AddAccessRule($rule)
}
$sections = [Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Access
$expectedSecurity = $stageSecurity.GetSecurityDescriptorSddlForm($sections)
$stageInfo = [IO.DirectoryInfo]::new($stage)
# Both native APIs supply the protected descriptor during creation. No staging
# file is written before the owner/DACL and real-directory checks complete.
if ($PSVersionTable.PSEdition -eq 'Desktop') {
 $stageInfo.Create($stageSecurity)
 $actualSecurity = $stageInfo.GetAccessControl($sections)
} elseif ($PSVersionTable.PSEdition -eq 'Core') {
 [IO.FileSystemAclExtensions]::Create($stageInfo,$stageSecurity)
 $actualSecurity = [IO.FileSystemAclExtensions]::GetAccessControl($stageInfo,$sections)
} else { throw 'Supported native PowerShell edition required' }
$stageInfo.Refresh()
if (-not $stageInfo.Exists -or ($stageInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    -not $actualSecurity.AreAccessRulesProtected -or
    $actualSecurity.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $ownerSid.Value -or
    $actualSecurity.GetSecurityDescriptorSddlForm($sections) -cne $expectedSecurity) { throw 'Private installation staging verification failed' }
$stagedBinary = Join-Path $stage 'payload.tmp'
$stagedReceipt = Join-Path $stage 'receipt.tmp'
try {
 $anvInstallStage = 'copy-binary'
 $inputStream = [IO.File]::OpenRead($source.FullName)
 try {
  $outputStream = [IO.File]::Open($stagedBinary,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  try { $inputStream.CopyTo($outputStream); $outputStream.Flush($true) } finally { $outputStream.Dispose() }
 } finally { $inputStream.Dispose() }
 $anvInstallStage = 'verify-copy'
 if ((Get-FileHash -LiteralPath $stagedBinary -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Sha256) { throw 'Copied checksum mismatch; nothing published' }
 $anvInstallStage = 'create-receipt'
 $record = @{schema=1;sha256=$Sha256;binary=$binary} | ConvertTo-Json -Compress
 $stream = [IO.File]::Open($stagedReceipt,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
 try { $bytes=[Text.Encoding]::UTF8.GetBytes($record);$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true) } finally { $stream.Dispose() }
 # Same-volume File.Move without overwrite publishes only verified bytes.
 $anvInstallStage = 'publish-and-cleanup'
 [IO.File]::Move($stagedBinary,$binary)
 [IO.File]::Move($stagedReceipt,$receipt)
} finally {
 foreach ($owned in @($stagedBinary,$stagedReceipt)) { if (Test-Path -LiteralPath $owned) { Remove-Item -LiteralPath $owned } }
 if ((Get-ChildItem -LiteralPath $stage -Force | Measure-Object).Count -eq 0) { Remove-Item -LiteralPath $stage }
}
Write-Output "Installed $binary. Add $bin to PATH if desired. Vaults and originals are separate."
} catch {
 # Fixed diagnostic fields only. Never print ErrorRecord/message/stack/argv:
 # they can contain owner paths or other caller-controlled values. This also
 # works when module autoload failed, without depending on ConvertTo-Json.
 $failure = $_.Exception
 for ($depth = 0; $depth -lt 4 -and $null -ne $failure.InnerException; $depth++) { $failure = $failure.InnerException }
 $category = switch ($failure.GetType().FullName) {
  'System.UnauthorizedAccessException' { 'access-denied'; break }
  'System.IO.IOException' { 'io'; break }
  'System.IO.DirectoryNotFoundException' { 'io'; break }
  'System.IO.FileNotFoundException' { 'io'; break }
  'System.ArgumentException' { 'argument'; break }
  'System.ArgumentNullException' { 'argument'; break }
  'System.NotSupportedException' { 'unsupported'; break }
  'System.Security.SecurityException' { 'security'; break }
  'System.Management.Automation.PSSecurityException' { 'security'; break }
  'System.Management.Automation.CommandNotFoundException' { 'missing-command'; break }
  'System.Management.Automation.RuntimeException' { 'runtime'; break }
  default { 'other' }
 }
 $code = [int]$failure.HResult
 [Console]::Error.WriteLine('ANV_WINDOWS_INSTALL_FAILURE {"kind":"anv-windows-installer-refusal-1","stage":"'+$anvInstallStage+'","category":"'+$category+'","hresult":'+$code.ToString([Globalization.CultureInfo]::InvariantCulture)+'}')
 exit 1
}
