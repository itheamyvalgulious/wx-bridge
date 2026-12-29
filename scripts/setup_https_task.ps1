param(
    [string]$ProjectDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path,
    [string]$PythonW = "",
    [string]$TaskName = "wxhttps",
    [string]$User = $env:USERNAME,
    [int]$Port = 8443
)

$ErrorActionPreference = "Stop"

if (-not $PythonW) {
    $cmd = Get-Command pythonw.exe -ErrorAction SilentlyContinue
    if ($cmd) {
        $PythonW = $cmd.Source
    } else {
        throw "pythonw.exe not found in PATH; pass -PythonW C:\Path\To\pythonw.exe"
    }
}

$EntryScript = Join-Path $ProjectDir "wx_https_server.py"
if (-not (Test-Path $EntryScript)) {
    throw "Entry script not found: $EntryScript"
}

# Stop only any existing wx_https_server.py process
Get-CimInstance Win32_Process -Filter "Name = 'pythonw.exe' OR Name = 'python.exe'" |
    Where-Object { $_.CommandLine -like '*wx_https_server.py*' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

$act = New-ScheduledTaskAction `
    -Execute $PythonW `
    -Argument "`"$EntryScript`"" `
    -WorkingDirectory $ProjectDir

$trg = New-ScheduledTaskTrigger -AtLogOn -User $User

$set = New-ScheduledTaskSettingsSet `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -StartWhenAvailable `
    -RestartCount 5 `
    -RestartInterval (New-TimeSpan -Minutes 1)
$set.DisallowStartIfOnBatteries = $false
$set.StopIfGoingOnBatteries = $false
$set.Hidden = $true

Register-ScheduledTask -TaskName $TaskName -Action $act -Trigger $trg -Settings $set -Force | Out-Null

# Try opening Windows Firewall port (requires admin; non-fatal if non-elevated)
$ruleName = "wx-bridge HTTPS $Port"
try {
    $rule = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
    if (-not $rule) {
        New-NetFirewallRule -DisplayName $ruleName `
            -Direction Inbound -Protocol TCP -LocalPort $Port -Action Allow -Profile Any | Out-Null
        Write-Output "Firewall rule created for TCP $Port"
    } else {
        Write-Output "Firewall rule already exists for TCP $Port"
    }
} catch {
    Write-Output "Firewall rule skipped (need elevated PowerShell): $($_.Exception.Message)"
}

schtasks /run /tn $TaskName | Out-Null
Start-Sleep -Seconds 3

$procs = Get-CimInstance Win32_Process -Filter "Name = 'pythonw.exe'" |
    Where-Object { $_.CommandLine -like '*wx_https_server.py*' }
Write-Output ("Running wx_https_server pythonw count: " + @($procs).Count)
netstat -ano | findstr ":$Port "
