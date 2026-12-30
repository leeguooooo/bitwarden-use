# Run the actual replacement function on synthetic files. No download or PATH changes.
$ErrorActionPreference = 'Stop'
$script = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '../install.ps1'))
$ast = [scriptblock]::Create($script).Ast
$fn = $ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Replace-Programs'}, $true)
if (!$fn) { throw 'missing Replace-Programs' }
function Fail($message) { throw $message }
$root = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
$src = Join-Path $root src
$bin = Join-Path $root bin
$names = 'bitwarden-use-agent.exe', 'bitwarden-use.exe'
function Check($ok, $label) { if (!$ok) { throw "failed: $label" } }
try {
  [void][IO.Directory]::CreateDirectory($src)
  [void][IO.Directory]::CreateDirectory($bin)
  foreach ($name in $names) {
    [IO.File]::WriteAllText((Join-Path $src $name), 'new')
    [IO.File]::WriteAllText((Join-Path $bin $name), 'old')
  }
  $foreign = Join-Path $bin 'bitwarden-use.exe.other.old'
  [IO.File]::WriteAllText($foreign, 'foreign')
  $staged = Join-Path $bin 'bwu.exe.other.new'
  [IO.File]::WriteAllText($staged, 'other')
  . ([scriptblock]::Create($fn.Extent.Text))
  $lock = [IO.File]::Open((Join-Path $bin '.bitwarden-use.install.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
  try {
    try { Replace-Programs $bin $src $names busy; throw 'lock ignored' }
    catch { Check ($_.Exception.Message -like '*cannot lock*') 'exclusive lock' }
  } finally { $lock.Dispose() }
  # Force the last move to fail, then simulate a sharing violation on the first restore.
  $aliasPath = Join-Path $bin bwu.exe
  [void][IO.Directory]::CreateDirectory($aliasPath)
  $fault = $fn.Extent.Text.Replace('[IO.File]::Delete($target)', 'if ($target.EndsWith("agent.exe")) { throw "locked" }; [IO.File]::Delete($target)')
  if ($env:OS -eq 'Windows_NT') {
    # Hold the real replacement open without sharing delete access.
    $fault = $fn.Extent.Text.Replace('[IO.File]::Delete($target)', 'if ($target.EndsWith("agent.exe")) { $script:busyFile = [IO.File]::OpenRead($target) }; [IO.File]::Delete($target)')
  }
  . ([scriptblock]::Create($fault))
  try { Replace-Programs $bin $src $names broken; throw 'expected failure' }
  catch { Check ($_.Exception.Message -like '*rollback incomplete*') 'reports incomplete restore' }
  finally { if ($script:busyFile) { $script:busyFile.Dispose() } }
  Check ([IO.File]::ReadAllText((Join-Path $bin 'bitwarden-use-agent.exe.broken.old')) -eq 'old') 'retained backup'
  Check ([IO.File]::ReadAllText((Join-Path $bin 'bitwarden-use.exe')) -eq 'old') 'independent restore'
  [IO.Directory]::Delete($aliasPath)
  . ([scriptblock]::Create($fn.Extent.Text))
  Replace-Programs $bin $src $names good
  Check ([IO.File]::ReadAllText($aliasPath) -eq 'new') 'installed alias'
  Check ([IO.File]::ReadAllText($foreign) -eq 'foreign') 'foreign backup'
  Check ([IO.File]::Exists((Join-Path $bin 'bitwarden-use-agent.exe.broken.old'))) 'previous backup'
  Check ([IO.File]::ReadAllText($staged) -eq 'other') 'foreign staging'
  Check ([IO.Directory]::GetFiles($bin, '*.new').Count -eq 1) 'staging cleanup'
  Write-Host 'PASS: install, lock, rollback, backup and cleanup'
} finally { [IO.Directory]::Delete($root, $true) }
