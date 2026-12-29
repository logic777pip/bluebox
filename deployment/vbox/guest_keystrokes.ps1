#requires -Version 5.1
<#
  guest_keystrokes.ps1 - type text into a VirtualBox guest console (fallback path).

  VBoxManage keyboardputstring is unreliable for long strings (dropped characters /
  eaten spaces), so type ONE CHARACTER at a time with a small delay, and send SPACE
  as a scancode. Optionally press Enter and/or take a screenshot at the end.
#>
param(
    [string]$VmName = 'btagent-win11',
    [string]$VBoxManage = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe',
    [Parameter(Mandatory = $true)][string]$Text,
    [int]$DelayMs = 90,
    [switch]$Enter,
    [switch]$ClearLine,
    [string]$Shot = ''
)

function Send-Scan {
    param([string[]]$Codes)
    & $VBoxManage controlvm $VmName keyboardputscancode @Codes 2>&1 | Out-Null
}

if ($ClearLine) {
    Send-Scan -Codes @('1d', '2e', 'ae', '9d')   # Ctrl down, C, C up, Ctrl up
    Start-Sleep -Milliseconds 500
}

foreach ($ch in $Text.ToCharArray()) {
    if ($ch -eq ' ') {
        Send-Scan -Codes @('39', 'b9')
    }
    else {
        & $VBoxManage controlvm $VmName keyboardputstring $ch 2>&1 | Out-Null
    }
    Start-Sleep -Milliseconds $DelayMs
}

if ($Enter) {
    Start-Sleep -Milliseconds 250
    Send-Scan -Codes @('1c', '9c')
}

if ($Shot) {
    Start-Sleep -Seconds 2
    & $VBoxManage controlvm $VmName screenshotpng $Shot 2>&1 | Out-Null
}
