# Runs collect.py every Sunday at 09:00, or as soon as the PC is next on.
#
#     powershell -ExecutionPolicy Bypass -File schedule.ps1 server
#
# "server" is a Host in ~/.ssh/config. The task runs only while you are logged
# on, because the Windows SSH agent holds your key. The latest run is kept in
# weeks\collect.log, which opens in Notepad if the run fails.
param(
    [Parameter(Mandatory)][ValidatePattern('^\w[\w.-]*$')][string]$Server,
    [string]$TaskName = 'Collect SSH logs'
)
$ErrorActionPreference = 'Stop'

[Console]::OutputEncoding = [Text.Encoding]::UTF8
$python = if (Get-Command python -ErrorAction SilentlyContinue) {
    & python -X utf8 -c 'import sys; print(sys.executable * (sys.version_info >= (3, 11)))'
}
if (-not $python) { throw 'Python 3.11 or newer was not found. Install it, then try again.' }
$script = Join-Path $PSScriptRoot 'collect.py'
$weeks = Join-Path $PSScriptRoot 'weeks'
$log = Join-Path $weeks 'collect.log'
New-Item -ItemType Directory -Force $weeks | Out-Null

$run = "(if not exist `"$weeks`" mkdir `"$weeks`") & `"$python`" `"$script`" $Server > `"$log`" 2>&1 || (start notepad `"$log`" & exit 1)"
$action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument "/c `"$run`""
$trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Sunday -At 09:00
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -RunOnlyIfNetworkAvailable `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 15)
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
Write-Output "Scheduled `"$TaskName`" for Sundays at 09:00. Its log is $log"
