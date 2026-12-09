$ErrorActionPreference = "Stop"

$ProjectDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$PythonW = Join-Path $ProjectDir "venv\Scripts\pythonw.exe"
$PythonExe = if (Test-Path $PythonW) { $PythonW } else { Join-Path $ProjectDir "venv\Scripts\python.exe" }
$SyncScript = Join-Path $ProjectDir "sync_logs.py"

if (-not (Test-Path $PythonExe)) {
    Write-Error "Python executable not found at $PythonExe"
}

$Action = New-ScheduledTaskAction -Execute $PythonExe -Argument "`"$SyncScript`"" -WorkingDirectory $ProjectDir
$Trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Hours 6)
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable

Register-ScheduledTask -TaskName "HoneypotAutoSync" `
    -Action $Action `
    -Trigger $Trigger `
    -Settings $Settings `
    -Description "Silently syncs Cowrie honeypot logs from AWS and runs threat enrichment every 6 hours." `
    -Force | Out-Null

Write-Host "Scheduled task 'HoneypotAutoSync' registered successfully (every 6 hours)." -ForegroundColor Green
