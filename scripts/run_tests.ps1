$ErrorActionPreference = "Stop"

$projectRoot = Split-Path -Parent $PSScriptRoot
$pythonExe = Join-Path $projectRoot ".venv\Scripts\python.exe"

if (-not (Test-Path -LiteralPath $pythonExe)) {
    Write-Error "Missing .venv\\Scripts\\python.exe. Create and install the .venv environment first."
}

Set-Location $projectRoot

Write-Host "=== 1/3 compileall ==="
& $pythonExe -m compileall alarm core capture app.py tests
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "=== 2/3 unittest ==="
& $pythonExe -m unittest tests.test_prototype
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "=== 3/3 performance test ==="
& $pythonExe -m tests.performance_test
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "=== All checks passed ==="
