param([switch]$SkipBuild)
$ErrorActionPreference = 'Stop'
$taskRoot = Split-Path -Parent $PSScriptRoot
Push-Location $taskRoot
try {
    New-Item -ItemType Directory -Force bin | Out-Null
    if (-not $SkipBuild) {
        $taskGo = Join-Path $taskRoot '.tools/go/bin/go.exe'
        if (-not (Test-Path $taskGo)) { $taskGo = (Get-Command go).Source }
        $env:GOPATH = Join-Path $taskRoot '.tools/gopath'
        $env:GOCACHE = Join-Path $taskRoot '.tools/gocache'
        & $taskGo build -o bin/bulwark.exe ./cmd/bulwark
        if ($LASTEXITCODE -ne 0) { throw 'Gateway build failed' }
    }
    foreach ($taskPort in @(8443,9090,18080)) {
        if (Get-NetTCPConnection -State Listen -LocalPort $taskPort -ErrorAction SilentlyContinue) { throw "Port $taskPort is already in use. Stop the old demo first." }
    }
    $taskPython = (Get-Command python).Source
    $taskLab = Start-Process -FilePath $taskPython -ArgumentList @('vulnshop/app.py') -WorkingDirectory $taskRoot -WindowStyle Hidden -RedirectStandardOutput 'bin/vulnshop.log' -RedirectStandardError 'bin/vulnshop.error.log' -PassThru
    try {
        $taskGateway = Start-Process -FilePath (Join-Path $taskRoot 'bin/bulwark.exe') -ArgumentList @('-config','deploy/bulwark.local.yaml') -WorkingDirectory $taskRoot -WindowStyle Hidden -RedirectStandardOutput 'bin/gateway.log' -RedirectStandardError 'bin/gateway.error.log' -PassThru
        @{ gateway = $taskGateway.Id; vulnshop = $taskLab.Id } | ConvertTo-Json | Set-Content bin/demo-processes.json
        $taskReady = $false
        for ($taskAttempt=0; $taskAttempt -lt 40; $taskAttempt++) {
            if ($taskLab.HasExited -or $taskGateway.HasExited) { throw 'A service exited. Inspect bin/*.log.' }
            try {
                $taskResponse = Invoke-WebRequest 'http://127.0.0.1:9090/readyz' -UseBasicParsing -TimeoutSec 2
                if ($taskResponse.StatusCode -eq 200) { $taskReady = $true; break }
            } catch { }
            Start-Sleep -Milliseconds 250
        }
        if (-not $taskReady) { throw 'Gateway readiness timed out' }
        Write-Output 'Bulwark is running: http://127.0.0.1:9090'
        Write-Output 'Products: http://127.0.0.1:8443/api/products'
        Write-Output 'Stop: powershell -ExecutionPolicy Bypass -File scripts/stop-demo.ps1'
    } catch {
        if ($taskGateway -and -not $taskGateway.HasExited) { Stop-Process -Id $taskGateway.Id }
        if (-not $taskLab.HasExited) { Stop-Process -Id $taskLab.Id }
        throw
    }
} finally { Pop-Location }
