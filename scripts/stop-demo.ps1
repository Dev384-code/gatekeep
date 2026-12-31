$ErrorActionPreference = 'Stop'
$taskRoot = Split-Path -Parent $PSScriptRoot
$taskRecord = Join-Path $taskRoot 'bin/demo-processes.json'
if (-not (Test-Path $taskRecord)) { Write-Output 'No recorded demo processes.'; exit }
$taskProcesses = Get-Content $taskRecord | ConvertFrom-Json
foreach ($taskEntry in @(@{ Id=$taskProcesses.gateway; Name='gatekeep'; Marker='gatekeep.exe' },@{ Id=$taskProcesses.vulnshop; Name='python'; Marker='vulnshop/app.py' })) {
    $taskProcess = Get-Process -Id $taskEntry.Id -ErrorAction SilentlyContinue
    if ($taskProcess) {
        $taskInfo = Get-CimInstance Win32_Process -Filter "ProcessId = $($taskEntry.Id)"
        if ($taskProcess.ProcessName -notlike "$($taskEntry.Name)*" -or $taskInfo.CommandLine -notlike "*$($taskEntry.Marker)*") { throw 'Recorded PID now belongs to a different process; refusing to stop it.' }
        Stop-Process -Id $taskEntry.Id
    }
}
Write-Output 'GateKeep demo stopped.'
