# bitwarden-use installer for Windows: downloads a prebuilt binary from the latest
# GitHub Release (no npm, no token, no administrator rights). Usage:
#   irm https://raw.githubusercontent.com/leeguooooo/bitwarden-use/main/install.ps1 | iex
#
# Environment variables, all optional:
#   BITWARDEN_VERSION         pin a version, for example v0.13.0
#   BITWARDEN_INSTALL_DIR     where to install (default: %USERPROFILE%\.local\bin)
#   BITWARDEN_NO_MODIFY_PATH  leave your PATH alone
#   BITWARDEN_DOWNLOAD_BASE   download from here instead of GitHub (mirrors, tests)
#
# Works in Windows PowerShell 5.1 and PowerShell 7. Uses .NET rather than cmdlets
# such as Get-FileHash and Expand-Archive: those fail to load when 5.1 is started
# from PowerShell 7. Everything is in one function that throws, because under
# `irm | iex` an `exit` would close the window.

function Install-BitwardenUse {
  $ErrorActionPreference = 'Stop'
  $ProgressPreference = 'SilentlyContinue'
  [Net.ServicePointManager]::SecurityProtocol =
    [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

  $repo = 'leeguooooo/bitwarden-use'
  $asset = 'bitwarden-use-win32-x64.zip'
  $programs = 'bitwarden-use-agent.exe', 'bitwarden-use.exe'

  function Fail($message) { throw "install: $message" }

  # One writer per destination. Windows closes the lock if the installer exits.
  function Replace-Programs($dir, $sourceDir, $programs, $id) {
    [void][IO.Directory]::CreateDirectory($dir)
    $lockPath = Join-Path $dir '.bitwarden-use.install.lock'
    try {
      $lock = [IO.FileStream]::new($lockPath, [IO.FileMode]::OpenOrCreate,
        [IO.FileAccess]::ReadWrite, [IO.FileShare]::None, 4096, [IO.FileOptions]::DeleteOnClose)
    } catch {
      Fail "cannot lock $dir for installation: $($_.Exception.GetBaseException().Message)"
    }
    $done = @()
    $committed = $false
    try {
      foreach ($program in $programs) {
        [IO.File]::Copy((Join-Path $sourceDir $program), (Join-Path $dir "$program.$id.new"))
      }
      $alias = Join-Path $dir "bwu.exe.$id.new"
      try {
        [void](New-Item -ItemType HardLink -Path $alias -Value (Join-Path $dir "bitwarden-use.exe.$id.new"))
      } catch {
        [IO.File]::Copy((Join-Path $sourceDir 'bitwarden-use.exe'), $alias)
      }
      foreach ($program in $programs + 'bwu.exe') {
        $target = Join-Path $dir $program
        if ([IO.File]::Exists($target)) { [IO.File]::Move($target, "$target.$id.old") }
        $done += $target
        [IO.File]::Move("$target.$id.new", $target)
      }
      $committed = $true
    } catch {
      $reason = $_.Exception.GetBaseException().Message
      $failed = @()
      foreach ($target in $done) {
        try {
          [IO.File]::Delete($target)
          if ([IO.File]::Exists("$target.$id.old")) {
            [IO.File]::Move("$target.$id.old", $target)
          }
        } catch {
          $failed += "$target (check backup $target.$id.old): $($_.Exception.GetBaseException().Message)"
        }
      }
      if ($failed.Count) {
        Fail "rollback incomplete for $($failed -join ', '); retain any .$id.old backups in $dir. Original error: $reason"
      }
      Fail "could not replace the installed programs, nothing changed: $reason"
    } finally {
      foreach ($program in $programs + 'bwu.exe') {
        $target = Join-Path $dir $program
        try { [IO.File]::Delete("$target.$id.new") } catch { }
        if ($committed) {
          try { [IO.File]::Delete("$target.$id.old") } catch { }
        }
      }
      $lock.Dispose()
    }
  }

  # ARM64 Windows runs the x64 build.
  if (-not [Environment]::Is64BitOperatingSystem) { Fail 'unsupported platform: 32-bit Windows' }

  $dir = $env:BITWARDEN_INSTALL_DIR
  if (-not $dir) { $dir = Join-Path $env:USERPROFILE '.local\bin' }
  $version = $env:BITWARDEN_VERSION
  if ($env:BITWARDEN_DOWNLOAD_BASE) {
    $base = $env:BITWARDEN_DOWNLOAD_BASE.TrimEnd('/')
  } elseif (-not $version -or $version -eq 'latest') {
    $base = "https://github.com/$repo/releases/latest/download"
  } else {
    $base = "https://github.com/$repo/releases/download/$version"
  }

  $id = [guid]::NewGuid().ToString('N')
  $temp = Join-Path ([IO.Path]::GetTempPath()) "bwu-install-$id"
  [void][IO.Directory]::CreateDirectory($temp)
  try {
    $archive = Join-Path $temp $asset
    Write-Host "install: downloading $base/$asset"
    $client = New-Object Net.WebClient
    try {
      $client.DownloadFile("$base/$asset", $archive)
      # A missing checksum is a failed install, never permission to skip verification.
      $checksum = $client.DownloadString("$base/$asset.sha256").Trim()
    } catch {
      Fail "download failed ($base/$asset): $($_.Exception.GetBaseException().Message)"
    } finally {
      $client.Dispose()
    }
    if ($checksum -notmatch '^([0-9a-fA-F]{64})(?:[ \t]+\*?([^\r\n]+))?$') { Fail 'invalid checksum file' }
    $want = $Matches[1]
    if ($Matches[2] -and $Matches[2] -cne $asset) { Fail 'invalid checksum filename' }
    $sha256 = [Security.Cryptography.SHA256]::Create()
    $stream = [IO.File]::OpenRead($archive)
    try {
      $got = [BitConverter]::ToString($sha256.ComputeHash($stream)) -replace '-', ''
    } finally {
      $stream.Dispose()
      $sha256.Dispose()
    }
    if ($got -ne $want) { Fail 'checksum mismatch' }
    Write-Host 'install: checksum ok'

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $unpacked = Join-Path $temp 'unpacked'
    [IO.Compression.ZipFile]::ExtractToDirectory($archive, $unpacked)

    # Validate the entire pair before replacing either executable.
    $source = @([IO.Directory]::GetDirectories($unpacked))
    if ($source.Count -ne 1) { Fail 'unexpected archive layout' }
    foreach ($program in $programs) {
      if (-not [IO.File]::Exists((Join-Path $source[0] $program))) { Fail "$program missing from archive" }
    }
    $reported = & (Join-Path $source[0] 'bitwarden-use.exe') --version
    if ($LASTEXITCODE -ne 0) { Fail 'downloaded CLI cannot run' }

    Replace-Programs $dir $source[0] $programs $id
  } finally {
    try { [IO.Directory]::Delete($temp, $true) } catch { }
  }
  Write-Host "install: installed $reported (bitwarden-use, bitwarden-use-agent and the alias bwu) to $dir"

  $entries = @($env:Path -split ';' | ForEach-Object { $_.TrimEnd('\') })
  if ($entries -contains $dir.TrimEnd('\')) { return }
  if ($env:BITWARDEN_NO_MODIFY_PATH) {
    Write-Host "install: add $dir to your PATH"
    return
  }
  # Through the registry: [Environment]::GetEnvironmentVariable would expand the
  # variables in the existing PATH, and writing that back would freeze them.
  $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
  try {
    $path = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
    $user = @($path -split ';' | ForEach-Object {
        [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\')
      })
    if ($user -notcontains $dir.TrimEnd('\')) {
      $key.SetValue('Path', (($path.TrimEnd(';'), $dir | Where-Object { $_ }) -join ';'), 'ExpandString')
      # Setting any variable this way tells running programs to reload them.
      [Environment]::SetEnvironmentVariable("BWU_INSTALL_$id", $null, 'User')
      Write-Host "install: added $dir to your PATH; open a new terminal to use it everywhere"
    }
  } finally {
    $key.Dispose()
  }
  $env:Path = "$($env:Path.TrimEnd(';'));$dir"
}

Install-BitwardenUse
