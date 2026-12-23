# ===========================================================================
#  guest_sync.ps1 - run INSIDE the VM: unpack the pushed zip and verify the
#  new host-defense modules (ids / firewall / p2p / soceng).
#
#  usage (from host):
#    VBoxManage guestcontrol <vm> run --username bt --password <pw> ^
#      --exe=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe ^
#      --wait-stdout --timeout=900000 -- ^
#      -NoProfile -ExecutionPolicy Bypass -File C:\bt\guest_sync.ps1
#
#  ASCII-only on purpose (PowerShell 5.1 reads non-BOM UTF-8 as ANSI).
# ===========================================================================
param(
    [string]$Zip  = 'C:\bt\btagent.zip',
    [string]$Dest = 'C:\bt',
    [string]$Work = 'C:\bt\blue-team-agent',
    [string]$VenvPy = 'C:\bt\venv\Scripts\python.exe',
    [string]$Out = 'C:\bt\sync_result.json'
)

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8

function Say([string]$m) { Write-Output ('[guest-sync] ' + $m) }

Say ("zip=" + $Zip + " dest=" + $Dest)
if (-not (Test-Path $Zip)) { Say 'ERROR: zip not found'; exit 2 }

# 1) unpack (overwrite)
$t0 = Get-Date
Expand-Archive -Path $Zip -DestinationPath $Dest -Force
Say ("unpacked in {0:N1}s" -f ((Get-Date) - $t0).TotalSeconds)

if (-not (Test-Path $Work)) { Say ('ERROR: work dir missing: ' + $Work); exit 3 }
Set-Location $Work

# 2) key files present?
$keys = @('start.bat', 'VERSION', 'ids\cli.py', 'firewall\cli.py', 'p2p\cli.py', 'soceng\cli.py',
          'tools\run_selftests.py', 'docs\HOST_DEFENSE.md', 'README.md', 'LICENSE')
$missing = @()
foreach ($k in $keys) { if (-not (Test-Path (Join-Path $Work $k))) { $missing += $k } }
if ($missing.Count -gt 0) { Say ('ERROR missing: ' + ($missing -join ', ')) } else { Say 'key files OK' }

# 3) venv python
$py = if (Test-Path $VenvPy) { $VenvPy } else { 'python' }
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
$ver = (& $py -c "import sys;print(sys.version.split()[0])" 2>&1 | Out-String).Trim()
Say ("python=" + $py + " ver=" + $ver)

# 4) new module selftests
$mods = @('ids', 'firewall', 'p2p', 'soceng')
$res = @()
foreach ($m in $mods) {
    $log = Join-Path $Work ("logs\" + $m + "_selftest.json")
    New-Item -ItemType Directory -Force -Path (Join-Path $Work 'logs') | Out-Null
    if (Test-Path $log) { Remove-Item -Force $log }
    $outText = (& $py -m ($m + '.cli') selftest --json --out $log 2>&1 | Out-String)
    $code = $LASTEXITCODE
    $pass = $null; $fail = $null; $total = $null
    if (Test-Path $log) {
        try {
            $j = Get-Content $log -Raw -Encoding UTF8 | ConvertFrom-Json
            $pass = $j.passed; $fail = $j.failed; $total = $j.total
        } catch { }
    }
    Say ("{0}: exit={1} passed={2} failed={3} total={4}" -f $m, $code, $pass, $fail, $total)
    $res += [pscustomobject]@{ name = $m; exit = $code; passed = $pass; failed = $fail; total = $total }
}

# 5) smoke: two-node P2P + auto block (uses FakeBackend, no firewall touched)
$smokeOut = (& $py 'tools\smoke_host_defense.py' 2>&1 | Out-String)
$smokeCode = $LASTEXITCODE
$smokePass = $null; $smokeFail = $null
try {
    $sj = $smokeOut | ConvertFrom-Json
    $smokePass = $sj.passed; $smokeFail = $sj.failed
} catch { }
Say ("smoke_host_defense: exit={0} passed={1} failed={2}" -f $smokeCode, $smokePass, $smokeFail)

# 6) start.bat sanity (non-interactive action 7 = firewall status)
#    NOTE: pass args as separate ArgumentList entries and always guard with a timeout -
#    if %1 does not arrive the bat falls into its interactive menu and blocks on set /p.
$batOutFile = Join-Path $env:TEMP 'bt_startbat7.txt'
$batCode = -1
$batText = ''
try {
    $sp = Start-Process -FilePath 'cmd.exe' -ArgumentList '/c', 'start.bat', '7' `
        -WorkingDirectory $Work -RedirectStandardOutput $batOutFile `
        -RedirectStandardError ($batOutFile + '.err') -PassThru -WindowStyle Hidden
    if (-not $sp.WaitForExit(90000)) {
        try { $sp.Kill() } catch { }
        $batText = 'TIMEOUT: start.bat 7 did not exit in 90s (killed)'
    }
    else {
        $batCode = $sp.ExitCode
        if (Test-Path $batOutFile) { $batText = (Get-Content $batOutFile -Raw -ErrorAction SilentlyContinue) }
    }
}
catch {
    $batText = ('start.bat invocation failed: ' + $_.Exception.Message)
}
Say ("start.bat 7: exit={0}" -f $batCode)
if ($batText) { Say ("start.bat 7 output tail: " + (($batText -split "`r?`n" | Where-Object { $_ } | Select-Object -Last 2) -join ' | ')) }

$summary = [ordered]@{
    when = (Get-Date).ToString('s')
    work = $Work
    python = $py
    python_version = $ver
    key_files_missing = $missing
    modules = $res
    smoke_host_defense = [ordered]@{ exit = $smokeCode; passed = $smokePass; failed = $smokeFail }
    start_bat_7_exit = $batCode
}

# 7) 后台常驻 daemon 自检 + 一键部署检查（只检查，不装包）
$daemonOut = (& $py 'tools\daemon.py' 'selftest' 2>&1 | Out-String)
$daemonCode = $LASTEXITCODE
Say ("daemon selftest: exit={0}  {1}" -f $daemonCode, (($daemonOut -split "`r?`n" | Where-Object { $_ -match '通过' } | Select-Object -Last 1)))
$deployOut = (& $py 'tools\deploy.py' 2>&1 | Out-String)
$deployCode = $LASTEXITCODE
Say ("deploy check: exit={0}" -f $deployCode)
$summary['daemon_selftest_exit'] = $daemonCode
$summary['deploy_check_exit'] = $deployCode
$summary | ConvertTo-Json -Depth 5 | Out-File -Encoding UTF8 $Out
Say ("written " + $Out)

$bad = 0
foreach ($r in $res) { if ($r.exit -ne 0) { $bad++ } }
if ($smokeCode -ne 0) { $bad++ }
if ($missing.Count -gt 0) { $bad++ }
if ($daemonCode -ne 0) { $bad++ }
if ($deployCode -ne 0) { $bad++ }
if ($bad -eq 0) { Say 'SYNC OK' } else { Say ('SYNC FAILED items=' + $bad) }
exit $(if ($bad -eq 0) { 0 } else { 1 })
