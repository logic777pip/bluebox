#requires -Version 5.1
<#
  guest_run_tests.ps1 - runs INSIDE the Windows 10/11 VM (copied by vbox_windows.ps1).

  1. expand btagent.zip to C:\bt\blue-team-agent
  2. install Python 3.10 (silent, bundled installer) if missing, create venv, pip install pyyaml psutil
  3. run every module selftest (UTF-8 stdio env) and collect exit codes + logs
  4. run real detection probes (lowlevel scan / memscan scan) in the fresh VM
  5. write results_summary.json + per-test logs under C:\bt\results
#>
[CmdletBinding()]
param(
    [string]$Work = 'C:\bt\blue-team-agent',
    [string]$Zip = 'C:\bt\btagent.zip',
    [string]$Results = 'C:\bt\results',
    [string]$Summary = 'C:\bt\results_summary.json',
    [string]$PythonInstaller = 'C:\bt\python-3.10.11-amd64.exe',
    [string]$Venv = 'C:\bt\venv',
    [string]$Wheels = 'C:\bt\wheels'
)

$ErrorActionPreference = 'Continue'
$env:PYTHONIOENCODING = 'utf-8'
$env:PYTHONUTF8 = '1'
New-Item -ItemType Directory -Force -Path $Results | Out-Null

function Say { param([string]$m) Write-Output ("[guest] " + $m) }

function Find-Python {
    $candidates = @()
    $cmd = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($cmd) { $candidates += $cmd.Source }
    $candidates += @(
        'C:\Program Files\Python310\python.exe',
        'C:\Program Files\Python311\python.exe',
        'C:\Program Files\Python312\python.exe',
        'C:\Python310\python.exe',
        "$env:LOCALAPPDATA\Programs\Python\Python310\python.exe"
    )
    foreach ($p in $candidates) {
        if ($p -and (Test-Path $p)) {
            $v = & $p -c "import sys;print(sys.version_info[0])" 2>$null
            if ($v -eq '3') { return $p }
        }
    }
    return $null
}

# --------------------------------------------------------------------------- #
# 1) expand project
# --------------------------------------------------------------------------- #
Say "expanding $Zip"
if (Test-Path $Work) { Remove-Item -Recurse -Force $Work -ErrorAction SilentlyContinue }
if (-not (Test-Path $Zip)) { throw "zip not found: $Zip" }
Expand-Archive -Path $Zip -DestinationPath 'C:\bt' -Force
if (-not (Test-Path $Work)) { throw "project dir missing after expand: $Work" }
Say "project at $Work"

# --------------------------------------------------------------------------- #
# 2) python + venv + deps
# --------------------------------------------------------------------------- #
$py = Find-Python
if (-not $py) {
    Say "python not found; installing $PythonInstaller (per-user, no admin needed)"
    if (-not (Test-Path $PythonInstaller)) { throw "python installer missing: $PythonInstaller" }
    $p = Start-Process -FilePath $PythonInstaller -Wait -PassThru -ArgumentList @(
        '/quiet', 'PrependPath=0', 'Include_test=0', 'Include_pip=1', 'Include_launcher=0'
    )
    Say "python installer exit=$($p.ExitCode)"
    $py = Find-Python
}
if (-not $py) { throw 'python still not found after install' }
Say "python: $py"

$venvPy = Join-Path $Venv 'Scripts\python.exe'
if (-not (Test-Path $venvPy)) {
    Say 'creating venv'
    & $py -m venv $Venv 2>&1 | Out-File -Encoding utf8 (Join-Path $Results 'venv_create.log')
}
if (-not (Test-Path $venvPy)) { throw "venv python missing: $venvPy" }
Say 'pip install pyyaml psutil (offline wheels if present)'
if (Test-Path $Wheels) {
    & $venvPy -m pip install --quiet --disable-pip-version-check --no-index `
        --find-links $Wheels pyyaml psutil numpy 2>&1 | Out-File -Encoding utf8 (Join-Path $Results 'pip_install.log')
    $pipCode = $LASTEXITCODE
    if ($pipCode -ne 0) {
        & $venvPy -m pip install --quiet --disable-pip-version-check pyyaml psutil numpy 2>&1 |
            Out-File -Append -Encoding utf8 (Join-Path $Results 'pip_install.log')
        $pipCode = $LASTEXITCODE
    }
}
else {
    & $venvPy -m pip install --quiet --disable-pip-version-check pyyaml psutil numpy 2>&1 |
        Out-File -Encoding utf8 (Join-Path $Results 'pip_install.log')
    $pipCode = $LASTEXITCODE
}
Say "pip exit=$pipCode"

$pyVer = (& $venvPy -c "import sys;print(sys.version)" 2>&1 | Out-String).Trim()

# --------------------------------------------------------------------------- #
# 3) selftests
# --------------------------------------------------------------------------- #
$tests = @(
    @{ name = 'win_compat';        args = @('security\win_compat.py', '--selftest', '--json', '--out', 'logs\win_compat_selftest.json') },
    @{ name = 'enterprise_policy'; args = @('security\enterprise_policy.py', '--selftest', '--json') },
    @{ name = 'actions';           args = @('-m', 'actions.selftest') },
    @{ name = 'integration';       args = @('-m', 'integration.selftest') },
    @{ name = 'mesh';              args = @('-m', 'mesh.selftest') },
    @{ name = 'provision';         args = @('deployment\provision.py', 'selftest', '--json', '--out', 'logs\provision_selftest.json') },
    @{ name = 'llm_router';        args = @('-m', 'agent.llm_router', '--selftest') },
    @{ name = 'notify';            args = @('-m', 'notify.cli', 'selftest', '--json', '--out', 'logs\notify_selftest.json') },
    @{ name = 'lowlevel';          args = @('-m', 'lowlevel.cli', 'selftest', '--json', '--out', 'logs\lowlevel_selftest.json') },
    @{ name = 'memscan';           args = @('-m', 'memscan.cli', 'selftest', '--json', '--out', 'logs\memscan_selftest.json') },
    @{ name = 'ids';               args = @('-m', 'ids.cli', 'selftest', '--json', '--out', 'logs\ids_selftest.json'); optional = 'ids\cli.py' },
    @{ name = 'firewall';          args = @('-m', 'firewall.cli', 'selftest', '--json', '--out', 'logs\firewall_selftest.json'); optional = 'firewall\cli.py' },
    @{ name = 'p2p';               args = @('-m', 'p2p.cli', 'selftest', '--json', '--out', 'logs\p2p_selftest.json'); optional = 'p2p\cli.py' },
    @{ name = 'soceng';            args = @('-m', 'soceng.cli', 'selftest', '--json', '--out', 'logs\soceng_selftest.json'); optional = 'soceng\cli.py' },
    @{ name = 'incident';          args = @('-m', 'incident.cli', 'selftest', '--json', '--out', 'logs\incident_selftest.json'); optional = 'incident\cli.py' },
    @{ name = 'smoke_wiring';      args = @('tools\smoke_wiring.py', '--json', '--out', 'logs\smoke_wiring.json'); optional = 'tools\smoke_wiring.py' },
    @{ name = 'smoke_host_defense'; args = @('tools\smoke_host_defense.py'); optional = 'tools\smoke_host_defense.py' }
)

$testResults = @()
Set-Location $Work
foreach ($t in $tests) {
    $name = $t.name
    if ($t.optional -and -not (Test-Path (Join-Path $Work $t.optional))) {
        Say "skip $name (not present)"
        $testResults += [pscustomobject]@{ name = $name; exit = -1; skipped = $true }
        continue
    }
    Say "run $name"
    $logFile = Join-Path $Results ("test_" + $name + ".log")
    $out = & $venvPy @($t.args) 2>&1 | Out-String
    $code = $LASTEXITCODE
    $out | Out-File -Encoding utf8 $logFile
    $tail = ($out -split "`r?`n" | Where-Object { $_ -match '^\s*\[(PASS|FAIL)\]' -and $_ -match '^\s*\[FAIL\]' } | Select-Object -First 10) -join "`n"
    Say ("  => exit {0}{1}" -f $code, $(if ($tail) { "  FAILURES: $tail" } else { '' }))
    $testResults += [pscustomobject]@{ name = $name; exit = $code; skipped = $false; log = $logFile }
}

# --------------------------------------------------------------------------- #
# 4) real probes (fresh VM only; nothing here touches the host)
# --------------------------------------------------------------------------- #
$probes = @(
    @{ name = 'win_compat_info'; args = @('security\win_compat.py', '--info', '--json', '--out', 'logs\win_compat_info.json'); okCodes = @(0) },
    @{ name = 'lowlevel_scan';   args = @('-m', 'lowlevel.cli', 'scan', '--json', '--out', 'logs\lowlevel_scan.json'); okCodes = @(0, 2) },
    @{ name = 'lowlevel_scan2';  args = @('-m', 'lowlevel.cli', 'scan', '--json', '--out', 'logs\lowlevel_scan2.json'); okCodes = @(0, 2) },
    @{ name = 'memscan_tools';   args = @('-m', 'memscan.cli', 'tools', '--out', 'logs\memscan_tools.json'); okCodes = @(0) },
    @{ name = 'memscan_scan';    args = @('-m', 'memscan.cli', 'scan', '--json', '--out', 'logs\memscan_scan.json'); okCodes = @(0, 2) }
)
$probeResults = @()
foreach ($p in $probes) {
    Say "probe $($p.name)"
    $logFile = Join-Path $Results ("probe_" + $p.name + ".log")
    $out = & $venvPy @($p.args) 2>&1 | Out-String
    $code = $LASTEXITCODE
    $out | Out-File -Encoding utf8 $logFile
    Say "  => exit $code"
    $probeResults += [pscustomobject]@{ name = $p.name; exit = $code; log = $logFile }
}

# --------------------------------------------------------------------------- #
# 5) guest system facts + summary
# --------------------------------------------------------------------------- #
$guest = [ordered]@{}
try {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
    $guest = [ordered]@{
        caption = $os.Caption
        version = $os.Version
        build = $os.BuildNumber
        ubr = $cv.UBR
        display_version = $cv.DisplayVersion
        edition = $cv.EditionID
        installation_type = $cv.InstallationType
        product_name_reg = $cv.ProductName
        memory_gb = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
        cpus = $cs.NumberOfLogicalProcessors
        firmware = $env:firmware
        python = $pyVer
    }
}
catch { $guest = @{ error = "$($_.Exception.Message)" } }

$ssb = 'unknown'
try {
    $sb = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -ErrorAction Stop
    $ssb = $sb.UEFISecureBootEnabled
} catch { $ssb = 'key-absent' }
$guest['secure_boot_state'] = $ssb

$summaryObj = [ordered]@{
    finished_at = (Get-Date).ToString('o')
    hostname = $env:COMPUTERNAME
    guest = $guest
    pip_exit = $pipCode
    tests = $testResults
    probes = $probeResults
}
$summaryObj | ConvertTo-Json -Depth 6 | Out-File -Encoding utf8 $Summary
Say "summary written: $Summary"

$failed = @($testResults | Where-Object { -not $_.skipped -and $_.exit -ne 0 })
Say ("tests: {0} run, {1} failed" -f @($testResults | Where-Object { -not $_.skipped }).Count, $failed.Count)
if ($failed.Count -gt 0) { exit 1 }
exit 0
