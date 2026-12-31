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
        & $taskGo build -o bin/gatekeep.exe ./cmd/gatekeep
        if ($LASTEXITCODE -ne 0) { throw 'Gateway build failed' }
    }
    foreach ($taskPort in @(8443,9090,18080)) {
        if (Get-NetTCPConnection -State Listen -LocalPort $taskPort -ErrorAction SilentlyContinue) { throw "Port $taskPort is already in use. Stop the old demo first." }
    }
    # Credentials are generated once and kept only in the ignored bin directory.
    # Delete bin/demo.yaml to generate new ones.
    if (-not ((Test-Path bin/demo.yaml) -and (Test-Path bin/demo-credentials.txt))) {
    $taskExe = Join-Path $taskRoot 'bin/gatekeep.exe'
    $taskBytes = New-Object byte[] 12
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($taskBytes)
    $taskPassword = -join ($taskBytes | ForEach-Object { $_.ToString('x2') })
    $taskHash = $taskPassword | & $taskExe -hash-password
    if ($LASTEXITCODE -ne 0) { throw 'Password hashing failed' }
    $taskKeyLines = & $taskExe -generate-api-key
    if ($LASTEXITCODE -ne 0) { throw 'API key generation failed' }
    $taskKey = ($taskKeyLines[0] -split ': ')[-1]
    $taskKeyHash = ($taskKeyLines[1] -split ': ')[-1]
    $taskConfig = @"
listen: "127.0.0.1:8443"
admin_listen: "127.0.0.1:9090"
data_dir: "bin/demo-data"
admin:
  signup: true
  users:
    - {name: admin, role: admin, password_hash: '$taskHash'}
auth:
  api_keys:
    - {id: demo, sha256: $taskKeyHash, scopes: [orders:read]}
routes:
  - name: shop
    path_prefix: /api/
    upstream: http://127.0.0.1:18080
    login: {path: /api/login}
  - name: orders
    path_prefix: /api/orders
    upstream: http://127.0.0.1:18080
    auth: required
    scopes: {GET: [orders:read]}
"@
    [IO.File]::WriteAllText((Join-Path $taskRoot 'bin/demo.yaml'), $taskConfig)
    [IO.File]::WriteAllText((Join-Path $taskRoot 'bin/demo-credentials.txt'), "Dashboard: http://127.0.0.1:9090`r`nUsername: admin`r`nPassword: $taskPassword`r`nAPI key for /api/orders: $taskKey`r`n")
    }
    $taskPython = (Get-Command python).Source
    $taskLab = Start-Process -FilePath $taskPython -ArgumentList @('vulnshop/app.py') -WorkingDirectory $taskRoot -WindowStyle Hidden -RedirectStandardOutput 'bin/vulnshop.log' -RedirectStandardError 'bin/vulnshop.error.log' -PassThru
    try {
        $taskGateway = Start-Process -FilePath (Join-Path $taskRoot 'bin/gatekeep.exe') -ArgumentList @('-config','bin/demo.yaml') -WorkingDirectory $taskRoot -WindowStyle Hidden -RedirectStandardOutput 'bin/gateway.log' -RedirectStandardError 'bin/gateway.error.log' -PassThru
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
        Write-Output 'GateKeep is running.'
        Get-Content bin/demo-credentials.txt
        Write-Output 'Products: http://127.0.0.1:8443/api/products'
        Write-Output 'Stop: powershell -ExecutionPolicy Bypass -File scripts/stop-demo.ps1'
    } catch {
        if ($taskGateway -and -not $taskGateway.HasExited) { Stop-Process -Id $taskGateway.Id }
        if (-not $taskLab.HasExited) { Stop-Process -Id $taskLab.Id }
        throw
    }
} finally { Pop-Location }
