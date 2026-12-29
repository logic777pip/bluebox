#requires -Version 5.1
<#
.SYNOPSIS
  Deploy & test blue-team-agent inside a VirtualBox Windows 10 / Windows 11 VM.

.DESCRIPTION
  Host-side driver (ASCII only to stay PS 5.1 / codepage safe). Uses VBoxManage
  unattended install (autounattend + Guest Additions) and then guestcontrol to
  push the project zip and run deployment/vbox/guest_run_tests.ps1 inside the guest.

  Actions:
    create   create VM + disk + DVD (EFI, TPM 2.0 for win11)
    install  attach ISO, unattended install (autounattend), start headless
    wait     poll guestcontrol until Guest Additions accepts commands
    push     zip project on host, copy zip + guest script + python installer into guest
    test     run guest_run_tests.ps1 inside guest, pull results back to logs\vbox\<vm>\
    deploy   create -> install -> wait -> push -> test
    status   show VM state + guestcontrol probe
    destroy  poweroff + unregister + delete

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File deployment\vbox\vbox_windows.ps1 -Os win11 -Action deploy
#>
[CmdletBinding()]
param(
    [ValidateSet('win11', 'win10')][string]$Os = 'win11',
    [ValidateSet('create', 'install', 'wait', 'push', 'test', 'deploy', 'status', 'destroy')]
    [string]$Action = 'deploy',
    [string]$VmName = '',
    [string]$Iso = '',
    [string]$VBoxManage = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe',
    [string]$AdditionsIso = 'C:\Program Files\Oracle\VirtualBox\VBoxGuestAdditions.iso',
    [string]$VmDir = 'C:\Users\user\VirtualBox VMs',
    [int]$MemoryMB = 4096,
    [int]$Cpus = 2,
    [int]$DiskMB = 40960,
    [string]$Firmware = '',
    [string]$Locale = 'en_US',
    [string]$Country = 'US',
    [string]$TimeZone = 'UTC',
    [string]$User = 'bt',
    [string]$Password = 'Btagent#2026',
    [string]$ProjectRoot = '',
    [string]$PythonInstaller = '',
    [string]$PythonInstallerUrl = 'https://www.python.org/ftp/python/3.10.11/python-3.10.11-amd64.exe',
    [int]$WaitMinutes = 60,
    [string]$GuestWork = 'C:\bt\blue-team-agent'
)

$ErrorActionPreference = 'Continue'
if (-not $ProjectRoot) {
    $ProjectRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
}
if (-not $VmName) { $VmName = "btagent-$Os" }
if (-not $Firmware) { if ($Os -eq 'win11') { $Firmware = 'efi' } else { $Firmware = 'bios' } }
$LogDir = Join-Path $ProjectRoot "logs\vbox\$VmName"
$CacheDir = Join-Path $ProjectRoot 'logs\vbox\cache'
New-Item -ItemType Directory -Force -Path $LogDir, $CacheDir | Out-Null
$Stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$LogFile = Join-Path $LogDir ("deploy-$Stamp.log")
$script:Context = $null

function Write-Log {
    param([string]$Message)
    $line = "[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $Message
    Write-Output $line
    Add-Content -Path $LogFile -Value $line -Encoding UTF8
}

function Invoke-VBox {
    param([string[]]$VBoxArgs)
    $out = & $VBoxManage @VBoxArgs 2>&1
    $code = $LASTEXITCODE
    $text = ($out | Out-String)
    if ($text.Trim()) { Add-Content -Path $LogFile -Value ($text.Trim()) -Encoding UTF8 }
    return @{ Code = $code; Out = $text }
}

function Get-VmState {
    $r = Invoke-VBox @('showvminfo', $VmName, '--machinereadable')
    if ($r.Code -ne 0) { return 'notfound' }
    if ($r.Out -match 'VMState="([^"]+)"') { return $Matches[1] }
    return 'unknown'
}

function Test-GuestReady {
    $r = Invoke-VBox @('guestcontrol', $VmName, 'run',
        "--username=$User", "--password=$Password",
        '--exe=C:\Windows\System32\cmd.exe', '--wait-stdout', '--timeout=20000',
        '--', '/c', 'echo', 'BT_READY')
    return ($r.Out -match 'BT_READY')
}

function Get-GuestControl {
    # VBox 7.2: --exe=... [options] -- <args...>
    param([string]$Exe, [string[]]$Arguments, [int]$TimeoutMs = 600000,
        [switch]$NoWait)
    $a = @('guestcontrol', $VmName, 'run', "--username=$User", "--password=$Password",
        "--exe=$Exe", "--timeout=$TimeoutMs")
    if (-not $NoWait) { $a += @('--wait-stdout', '--wait-stderr') }
    if ($Arguments -and $Arguments.Count -gt 0) { $a += '--'; $a += $Arguments }
    return Invoke-VBox $a
}

function Ensure-PythonInstaller {
    if ($PythonInstaller -and (Test-Path $PythonInstaller)) { return $PythonInstaller }
    $local = Join-Path $CacheDir 'python-3.10.11-amd64.exe'
    if ((Test-Path $local) -and ((Get-Item $local).Length -gt 20MB)) { return $local }
    # python.org is often slow/unreachable here; try it first then CN mirrors
    $urls = @(
        $PythonInstallerUrl,
        'https://mirrors.huaweicloud.com/python/3.10.11/python-3.10.11-amd64.exe',
        'https://registry.npmmirror.com/-/binary/python/3.10.11/python-3.10.11-amd64.exe'
    )
    foreach ($u in $urls) {
        Write-Log "downloading python installer: $u"
        & curl.exe -L -m 300 --retry 1 -o $local $u 2>&1 | Out-Null
        if ((Test-Path $local) -and ((Get-Item $local).Length -gt 20MB)) { return $local }
    }
    throw 'failed to download python installer from all mirrors'
}

# --------------------------------------------------------------------------- #
# create
# --------------------------------------------------------------------------- #
function Do-Create {
    $state = Get-VmState
    if ($state -ne 'notfound') {
        Write-Log "VM $VmName already exists (state=$state), skip create"
        return
    }
    $ostype = if ($Os -eq 'win11') { 'Windows11_64' } else { 'Windows10_64' }
    Write-Log "createvm $VmName ostype=$ostype"
    $r = Invoke-VBox @('createvm', '--name', $VmName, "--ostype=$ostype", '--register',
        "--basefolder=$VmDir")
    if ($r.Code -ne 0) { throw "createvm failed: $($r.Out)" }

    $mod = @('modifyvm', $VmName, '--memory', "$MemoryMB", '--cpus', "$Cpus",
        '--ioapic', 'on', '--rtcuseutc', 'on', '--audio-out', 'off', '--audio-in', 'off',
        '--nic1', 'nat', '--nictype1', '82540EM', '--graphicscontroller', 'vmsvga',
        '--vram', '128', '--paravirt-provider', 'default', '--nested-paging', 'on',
        '--firmware', $Firmware)
    if ($Os -eq 'win11') { $mod += @('--tpm-type', '2.0') }
    $r = Invoke-VBox $mod
    if ($r.Code -ne 0) { throw "modifyvm failed: $($r.Out)" }

    if ($Os -eq 'win11') {
        # Secure Boot capable NVRAM (ms keys); best effort, install works even if this fails
        Write-Log 'enroll secure boot keys (win11)'
        Invoke-VBox @('modifynvram', $VmName, 'inituefivarstore') | Out-Null
        Invoke-VBox @('modifynvram', $VmName, 'enrollmssignatures') | Out-Null
        Invoke-VBox @('modifynvram', $VmName, 'enrollorclpk') | Out-Null
    }

    Write-Log "create disk ${DiskMB}MB (dynamic)"
    $vdi = Join-Path (Join-Path $VmDir $VmName) "$VmName.vdi"
    $r = Invoke-VBox @('createmedium', 'disk', '--filename', $vdi, '--size', "$DiskMB",
        '--format', 'VDI', '--variant', 'Standard')
    if ($r.Code -ne 0) { throw "createmedium failed: $($r.Out)" }

    Invoke-VBox @('storagectl', $VmName, '--name', 'SATA', '--add', 'sata',
        '--controller', 'IntelAhci', '--portcount', '2', '--bootable', 'on') | Out-Null
    Invoke-VBox @('storageattach', $VmName, '--storagectl', 'SATA', '--port', '0',
        '--device', '0', '--type', 'hdd', '--medium', $vdi) | Out-Null
    Invoke-VBox @('storagectl', $VmName, '--name', 'IDE', '--add', 'ide') | Out-Null
    Write-Log 'VM created'
}

# --------------------------------------------------------------------------- #
# install
# --------------------------------------------------------------------------- #
function Do-Install {
    if (-not $Iso) { throw '-Iso is required for install' }
    if (-not (Test-Path $Iso)) { throw "ISO not found: $Iso" }
    if (-not (Test-Path $AdditionsIso)) { throw "Guest Additions ISO not found: $AdditionsIso" }
    Write-Log "attach ISO $Iso"
    Invoke-VBox @('storageattach', $VmName, '--storagectl', 'IDE', '--port', '0',
        '--device', '0', '--type', 'dvddrive', '--medium', $Iso) | Out-Null

    $a = @('unattended', 'install', $VmName, "--iso=$Iso",
        "--user=$User", "--user-password=$Password", "--full-user-name=BT Agent",
        "--locale=$Locale", "--country=$Country", "--time-zone=$TimeZone",
        "--hostname=$VmName.local",
        '--install-additions', "--additions-iso=$AdditionsIso",
        '--start-vm=headless')
    Write-Log 'unattended install (autounattend) + headless start'
    $r = Invoke-VBox $a
    if ($r.Code -ne 0) { throw "unattended install failed: $($r.Out)" }
    Write-Log 'unattended install started; VM is installing in background'
}

# --------------------------------------------------------------------------- #
# wait
# --------------------------------------------------------------------------- #
function Do-Wait {
    $deadline = (Get-Date).AddMinutes($WaitMinutes)
    while ((Get-Date) -lt $deadline) {
        $state = Get-VmState
        if ($state -eq 'notfound') { throw "VM $VmName not found" }
        if ($state -eq 'poweroff' -or $state -eq 'aborted') {
            throw "VM $VmName stopped unexpectedly (state=$state); see VBox.log"
        }
        if (Test-GuestReady) {
            Write-Log 'guest is ready (Guest Additions responding)'
            return $true
        }
        Write-Log "waiting for guest... state=$state"
        Start-Sleep -Seconds 30
    }
    Write-Log "timeout after $WaitMinutes minutes"
    return $false
}

# --------------------------------------------------------------------------- #
# push
# --------------------------------------------------------------------------- #
function Do-Push {
    $zip = Join-Path $LogDir 'btagent.zip'
    if (Test-Path $zip) { Remove-Item -Force $zip }
    Write-Log "zipping project -> $zip"
    $parent = Split-Path -Parent $ProjectRoot
    $leaf = Split-Path -Leaf $ProjectRoot
    $excludes = @(
        "--exclude=$leaf/outputs", "--exclude=$leaf/logs", "--exclude=$leaf/deployment/llamacpp",
        "--exclude=$leaf/unsloth_compiled_cache", "--exclude=$leaf/.venv",
        "--exclude=$leaf/__pycache__", "--exclude=*.pyc", "--exclude=$leaf/deployment/vbox",
        "--exclude=$leaf/dist", "--exclude=$leaf/.git"
    )
    $tar = Join-Path $env:SystemRoot 'System32\tar.exe'
    & $tar -a -c -f $zip -C $parent @excludes $leaf
    if (-not (Test-Path $zip)) { throw 'zip creation failed' }
    Write-Log ("zip size: {0:N1} MB" -f ((Get-Item $zip).Length / 1MB))

    Invoke-VBox @('guestcontrol', $VmName, 'run', "--username=$User", "--password=$Password",
        '--exe=C:\Windows\System32\cmd.exe', '--wait-stdout', '--timeout=20000',
        '--', '/c', 'if', 'not', 'exist', 'C:\bt', 'mkdir', 'C:\bt') | Out-Null

    Write-Log 'copy zip into guest (C:\bt)'
    $r = Invoke-VBox @('guestcontrol', $VmName, 'copyto', "--username=$User",
        "--password=$Password", $zip, 'C:\bt\btagent.zip')
    if ($r.Code -ne 0) { throw "copyto zip failed: $($r.Out)" }

    $gs = Join-Path $PSScriptRoot 'guest_run_tests.ps1'
    $r = Invoke-VBox @('guestcontrol', $VmName, 'copyto', "--username=$User",
        "--password=$Password", $gs, 'C:\bt\guest_run_tests.ps1')
    if ($r.Code -ne 0) { throw "copyto guest script failed: $($r.Out)" }

    $pyInst = Ensure-PythonInstaller
    $r = Invoke-VBox @('guestcontrol', $VmName, 'copyto', "--username=$User",
        "--password=$Password", $pyInst, 'C:\bt\python-3.10.11-amd64.exe')
    if ($r.Code -ne 0) { throw "copyto python installer failed: $($r.Out)" }

    $wheelsDir = Join-Path $CacheDir 'wheels'
    if (Test-Path $wheelsDir) {
        Invoke-VBox @('guestcontrol', $VmName, 'run', "--username=$User", "--password=$Password",
            '--exe=C:\Windows\System32\cmd.exe', '--wait-stdout', '--timeout=20000',
            '--', '/c', 'if', 'not', 'exist', 'C:\bt\wheels', 'mkdir', 'C:\bt\wheels') | Out-Null
        foreach ($w in (Get-ChildItem $wheelsDir -Filter *.whl)) {
            $rw = Invoke-VBox @('guestcontrol', $VmName, 'copyto', "--username=$User",
                "--password=$Password", $w.FullName, "C:\bt\wheels\$($w.Name)")
            if ($rw.Code -ne 0) { Write-Log "copyto wheel failed: $($w.Name)" }
        }
        Write-Log 'wheels copied (offline deps)'
    }
    Write-Log 'push done'
}

# --------------------------------------------------------------------------- #
# test
# --------------------------------------------------------------------------- #
function Do-Test {
    Write-Log 'running guest test suite (this may take several minutes)'
    $r = Get-GuestControl -Exe 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Arguments @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', 'C:\bt\guest_run_tests.ps1',
        '-Work', $GuestWork, '-Results', 'C:\bt\results', '-Summary', 'C:\bt\results_summary.json',
        '-PythonInstaller', 'C:\bt\python-3.10.11-amd64.exe'
    ) -TimeoutMs 3600000
    Write-Log "guest test run finished (guestcontrol code=$($r.Code))"
    if ($r.Out.Trim()) { Write-Log ($r.Out.Trim()) }

    Write-Log 'pulling results back'
    foreach ($src in @('C:\bt\results_summary.json')) {
        $dstFile = Join-Path $LogDir (Split-Path -Leaf $src)
        if (Test-Path $dstFile) { Remove-Item -Force $dstFile }
        Invoke-VBox @('guestcontrol', $VmName, 'copyfrom', "--username=$User",
            "--password=$Password", $src, $dstFile) | Out-Null
    }
    $resDir = Join-Path $LogDir 'guest-results'
    New-Item -ItemType Directory -Force -Path $resDir | Out-Null
    $r2 = Invoke-VBox @('guestcontrol', $VmName, 'copyfrom', '--recursive',
        "--username=$User", "--password=$Password", 'C:\bt\results', $resDir)
    # 把客机里生成的探测 JSON（logs\*.json）一并拉回，便于审计
    # ⚠ guestcontrol copyfrom 不会截断已存在的宿主文件（会留下旧内容尾巴）→ 先删再拷
    $probeDir = Join-Path $LogDir 'guest-logs'
    New-Item -ItemType Directory -Force -Path $probeDir | Out-Null
    foreach ($pj in @('win_compat_info.json', 'lowlevel_scan.json', 'lowlevel_scan2.json',
                      'memscan_scan.json', 'memscan_tools.json', 'smoke_wiring.json',
                      'win_compat_selftest.json', 'lowlevel_selftest.json',
                      'memscan_selftest.json', 'incident_selftest.json',
                      'notify_selftest.json')) {
        $dstP = Join-Path $probeDir $pj
        if (Test-Path $dstP) { Remove-Item -Force $dstP }
        Invoke-VBox @('guestcontrol', $VmName, 'copyfrom', "--username=$User",
            "--password=$Password", "C:\bt\blue-team-agent\logs\$pj", $dstP) | Out-Null
    }
    if ($r2.Code -ne 0) { Write-Log "copyfrom results dir: $($r2.Out)" }
    $summary = Join-Path $LogDir 'results_summary.json'
    if (Test-Path $summary) {
        Write-Log "summary saved: $summary"
        $s = Get-Content $summary -Raw | ConvertFrom-Json
        foreach ($t in $s.tests) {
            Write-Log ("  test {0,-20} exit={1}" -f $t.name, $t.exit)
        }
        foreach ($p in $s.probes) {
            Write-Log ("  probe {0,-19} exit={1}" -f $p.name, $p.exit)
        }
    }
    else {
        Write-Log 'WARNING: results_summary.json not found on host'
    }
}

# --------------------------------------------------------------------------- #
# status / destroy
# --------------------------------------------------------------------------- #
function Do-Status {
    $state = Get-VmState
    Write-Log "VM $VmName state=$state"
    if ($state -notin @('notfound', 'poweroff')) {
        $ready = Test-GuestReady
        Write-Log "guestcontrol ready=$ready"
    }
}

function Do-Destroy {
    $state = Get-VmState
    Write-Log "destroy $VmName (state=$state)"
    if ($state -ne 'notfound') {
        if ($state -ne 'poweroff') {
            Invoke-VBox @('controlvm', $VmName, 'poweroff') | Out-Null
            Start-Sleep -Seconds 5
        }
        $r = Invoke-VBox @('unregistervm', $VmName, '--delete')
        if ($r.Code -ne 0) { Write-Log "unregistervm: $($r.Out)" }
    }
}

# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #
Write-Log "=== vbox_windows.ps1 action=$Action os=$Os vm=$VmName ==="
Write-Log "vboxmanage=$VBoxManage project=$ProjectRoot"
if (-not (Test-Path $VBoxManage)) { throw "VBoxManage not found: $VBoxManage" }

switch ($Action) {
    'create' { Do-Create }
    'install' { Do-Install }
    'wait' { $ok = Do-Wait; if (-not $ok) { exit 1 } }
    'push' { Do-Push }
    'test' { Do-Test }
    'status' { Do-Status }
    'destroy' { Do-Destroy }
    'deploy' {
        Do-Create
        if ((Get-VmState) -eq 'notfound') { throw 'VM missing after create' }
        # only run install when the VM has never been started (fresh VM)
        Do-Install
        $ok = Do-Wait
        if (-not $ok) { Write-Log 'guest never became ready'; exit 1 }
        Do-Push
        Do-Test
    }
}
Write-Log "=== done action=$Action ==="
