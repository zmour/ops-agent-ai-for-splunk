# Install the Ops Agent AI server on Windows Server as a scheduled task that starts at boot.
# Run from the unpacked server package, in an elevated PowerShell:  .\deploy\windows\install.ps1
# Needs Python 3.9+ (python.org installer, "for all users"); every library ships in lib\.
$ErrorActionPreference = "Stop"
$Src  = (Resolve-Path "$PSScriptRoot\..\..").Path
$Dest = "C:\Program Files\OpsAgentAI"
$Data = "C:\ProgramData\OpsAgentAI"

$Python = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $Python) { throw "python not found: install Python 3.9 or later for all users." }
& $Python -c "import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)"
if ($LASTEXITCODE -ne 0) { throw "Python 3.9+ required." }

New-Item -ItemType Directory -Force -Path $Dest, $Data | Out-Null
Copy-Item -Recurse -Force "$Src\server", "$Src\lib" $Dest
$EnvFile = "$Data\opsagent.env"
if (-not (Test-Path $EnvFile)) {
  Copy-Item "$Src\deploy\env.example" $EnvFile
  Write-Host "Edit $EnvFile (at least OPSAGENT_SPLUNK_URL), then restart the task OpsAgentAI."
}
# The env file holds tokens: administrators and SYSTEM only.
icacls $Data /inheritance:r /grant:r "Administrators:(OI)(CI)F" "SYSTEM:(OI)(CI)F" | Out-Null

$Runner = "$Dest\run.ps1"
@"
Get-Content '$EnvFile' | Where-Object { `$_ -match '^\s*[A-Z_]+=' } | ForEach-Object {
  `$k, `$v = `$_ -split '=', 2; [Environment]::SetEnvironmentVariable(`$k.Trim(), `$v.Trim(), 'Process') }
`$env:OPSAGENT_DATA = '$Data'
& '$Python' '$Dest\server\opsagent_server.py' *>> '$Data\opsagent.log'
"@ | Set-Content -Encoding UTF8 $Runner

$Action    = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$Runner`""
$Trigger   = New-ScheduledTaskTrigger -AtStartup
$Settings  = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
$Principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -RunLevel Highest
Register-ScheduledTask -TaskName "OpsAgentAI" -Action $Action -Trigger $Trigger -Settings $Settings -Principal $Principal -Force | Out-Null
New-NetFirewallRule -DisplayName "Ops Agent AI 8080" -Direction Inbound -Protocol TCP -LocalPort 8080 -Action Allow -ErrorAction SilentlyContinue | Out-Null
Start-ScheduledTask -TaskName "OpsAgentAI"
Write-Host "Ops Agent AI: http://$env:COMPUTERNAME:8080  (log: $Data\opsagent.log)"
