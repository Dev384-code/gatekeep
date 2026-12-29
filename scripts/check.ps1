$ErrorActionPreference = 'Stop'
$taskRoot = Split-Path -Parent $PSScriptRoot
Push-Location $taskRoot
try {
    $goCommand = Get-Command go -ErrorAction SilentlyContinue
    if ($goCommand) { $taskGo = $goCommand.Source }
    elseif (Test-Path '.tools/go/bin/go.exe') {
        $taskGo = Join-Path $taskRoot '.tools/go/bin/go.exe'
        $env:GOPATH = Join-Path $taskRoot '.tools/gopath'
        $env:GOCACHE = Join-Path $taskRoot '.tools/gocache'
    } else { throw 'Go is required. Install Go 1.24 or later.' }
    & $taskGo vet ./...
    if ($LASTEXITCODE -ne 0) { throw 'Go vet failed' }
    & $taskGo test -cover ./...
    if ($LASTEXITCODE -ne 0) { throw 'Go tests failed' }
    python -m unittest discover -s vulnshop -p 'test_*.py'
    if ($LASTEXITCODE -ne 0) { throw 'Python tests failed' }
} finally { Pop-Location }
