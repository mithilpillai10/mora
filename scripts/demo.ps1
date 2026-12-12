<#
.SYNOPSIS
    Interactive demo for the Mora MCP security gateway.
.DESCRIPTION
    Supports both an interactive color-coded console menu and direct CLI jumps:
      .\scripts\demo.ps1 -Action 2
      .\scripts\demo.ps1 -Action 3 -Mode R
      .\scripts\demo.ps1 -Action 4
      .\scripts\demo.ps1 -Action 5 -Mode F
#>

param(
    [Parameter(Position = 0)]
    [ValidateSet("", "0", "1", "2", "3", "4", "5")]
    [string]$Action = "",

    [Parameter()]
    [ValidateSet("", "R", "L", "F", "A")]
    [string]$Mode = ""
)

$ErrorActionPreference = "Continue"
$PSNativeCommandUseErrorActionPreference = $false

$RepoRoot = Split-Path -Parent $PSScriptRoot
$PythonExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$script:LastStepExitCode = 0

function Read-DemoPrompt {
    param([string]$PromptText)
    if ([Console]::IsInputRedirected) {
        Write-Host -NoNewline ("$PromptText`: ")
        $line = [Console]::In.ReadLine()
        Write-Host ""
        return $line
    }
    return (Read-Host $PromptText)
}

function Clear-DemoScreen {
    try {
        if ($Host.UI -and $Host.UI.RawUI -and -not [Console]::IsOutputRedirected) {
            Clear-Host
        }
    }
    catch {
        # Ignore when running in non-interactive or redirected hosts.
    }
}

function Write-Header {
    param([string]$Title)
    Write-Host ""
    Write-Host ("=" * 76) -ForegroundColor Cyan
    Write-Host ("  " + $Title) -ForegroundColor Cyan
    Write-Host ("=" * 76) -ForegroundColor Cyan
}

function Write-CommandBanner {
    param([string]$CommandText)
    Write-Host ""
    Write-Host "[CMD] $CommandText" -ForegroundColor DarkCyan
    Write-Host ("-" * 76) -ForegroundColor DarkGray
}

function Test-WorkbenchBuild {
    if (Test-Path -LiteralPath (Join-Path $RepoRoot "ui/dist/index.html") -PathType Leaf) {
        return $true
    }
    Write-Host "[FAIL] ui/dist/index.html is missing. Install Node.js 22, then run these commands from the checkout:" -ForegroundColor Red
    Write-Host "  npm --prefix frontend ci"
    Write-Host "  npm --prefix frontend run build"
    $script:LastStepExitCode = 1
    return $false
}

function Invoke-LaunchConsole {
    Write-Header "Option [1] Launch the Mora Workbench"
    if (-not (Test-WorkbenchBuild)) { return }

    $port = 8000
    $url = "http://127.0.0.1:$port"
    $inUse = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners() |
        Where-Object { $_.Port -eq $port }

    if ($inUse) {
        Write-Host "[WARN] Port $port is already listening. Opening the existing service..." -ForegroundColor Yellow
        Start-Process $url
        Write-Host "[OK] Opened $url in default browser." -ForegroundColor Green
        $script:LastStepExitCode = 0
        return
    }

    Write-CommandBanner ".venv\Scripts\python.exe -m uvicorn api.main:app --host 127.0.0.1 --port 8000"

    $proc = Start-Process -FilePath $PythonExe `
        -ArgumentList @("-m", "uvicorn", "api.main:app", "--host", "127.0.0.1", "--port", "8000") `
        -WorkingDirectory $RepoRoot `
        -WindowStyle Hidden `
        -PassThru

    Write-Host "Starting uvicorn server (PID $($proc.Id)) and waiting for $url ..." -ForegroundColor Gray

    $ready = $false
    for ($i = 0; $i -lt 30; $i++) {
        if ($proc.HasExited) {
            break
        }
        $client = New-Object System.Net.Sockets.TcpClient
        try {
            $async = $client.BeginConnect("127.0.0.1", $port, $null, $null)
            if ($async.AsyncWaitHandle.WaitOne(300, $false) -and $client.Connected) {
                $client.EndConnect($async)
                $ready = $true
                break
            }
        }
        catch {
            # Port not ready yet.
        }
        finally {
            $client.Close()
        }
        Start-Sleep -Milliseconds 300
    }

    if (-not $ready) {
        Write-Host "[FAIL] Workbench failed to bind on port $port. Run the Uvicorn command above to see startup diagnostics." -ForegroundColor Red
        $script:LastStepExitCode = 1
        return
    }

    Start-Process $url
    Write-Host "[OK] Workbench live at $url (PID $($proc.Id))." -ForegroundColor Green
    $script:LastStepExitCode = 0
}

function Invoke-WithDemoTemp {
    param([scriptblock]$Step)

    $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
    $directory = Join-Path $tempRoot ("mora-demo-" + [guid]::NewGuid().ToString("N"))
    $created = New-Item -ItemType Directory -Path $directory -ErrorAction Stop
    try {
        & $Step $created.FullName
    }
    finally {
        # Resolve and check the exact directory created by this invocation.
        $cleanupPath = [IO.Path]::GetFullPath($created.FullName)
        if ($cleanupPath -eq $directory) {
            Remove-Item -LiteralPath $cleanupPath -Recurse -Force -ErrorAction Stop
        }
    }
}

function Invoke-TrifectaAudit {
    Clear-DemoScreen
    Write-Header "Option [2] Audit a Synthetic Tool Catalog (MCP03 + Profile Synthesis)"
    Invoke-WithDemoTemp {
        param($Directory)

        & $PythonExe -m scripts.demo_audit manifest $Directory
        $script:LastStepExitCode = $LASTEXITCODE
        if ($script:LastStepExitCode -ne 0) { return }

        $manifest = Join-Path $Directory "manifest.json"
        Write-CommandBanner ".venv\Scripts\python.exe -m tripwire audit-tools '$manifest'"
        & $PythonExe -m tripwire audit-tools $manifest
        $script:LastStepExitCode = $LASTEXITCODE
    }
}

function Invoke-OfflineReplay {
    Invoke-WithDemoTemp {
        param($Directory)

        Write-Host "Replaying synthetic decisions from a local demo ledger." -ForegroundColor Gray
        & $PythonExe -m scripts.demo_audit ledger $Directory
        $script:LastStepExitCode = $LASTEXITCODE
        if ($script:LastStepExitCode -ne 0) { return }

        Write-CommandBanner ".venv\Scripts\python.exe -m eval.field_audit_runner --replay-fallback --artifacts-dir '$Directory'"
        & $PythonExe -m eval.field_audit_runner --replay-fallback --artifacts-dir $Directory
        $script:LastStepExitCode = $LASTEXITCODE
    }
}

function Invoke-CloudAuthEnforcement {
    param([string]$RequestedMode = "")

    Write-Header "Option [3] Offline Replay or Live GitHub Audit"

    $choice = $RequestedMode.Trim().ToUpperInvariant()
    if ([string]::IsNullOrWhiteSpace($choice)) {
        Write-Host "  [R] Offline replay of a synthetic ledger (default)" -ForegroundColor Green
        Write-Host "  [L] Live GitHub audit (Docker and PAT required)" -ForegroundColor Yellow
        $raw = Read-DemoPrompt "Select mode [R/L] (default: R)"
        $choice = if ([string]::IsNullOrWhiteSpace($raw)) { "R" } else { $raw.Trim().ToUpperInvariant() }
    }

    if ($choice -ne "L") {
        if ($choice -ne "R") {
            Write-Host "[WARN] Unrecognized mode. Using offline replay." -ForegroundColor Yellow
        }
        Invoke-OfflineReplay
        return
    }

    if ([string]::IsNullOrWhiteSpace($env:GITHUB_PERSONAL_ACCESS_TOKEN)) {
        Write-Host "[WARN] Set GITHUB_PERSONAL_ACCESS_TOKEN for live GitHub access. Using offline replay." -ForegroundColor Yellow
        Invoke-OfflineReplay
        return
    }

    if (-not (Get-Command docker.exe -CommandType Application -ErrorAction SilentlyContinue)) {
        Write-Host "[WARN] Install Docker Desktop and add docker.exe to PATH. Using offline replay." -ForegroundColor Yellow
        Invoke-OfflineReplay
        return
    }

    $dockerOS = & docker.exe info --format '{{.OSType}}' 2>$null
    if ($LASTEXITCODE -ne 0 -or $dockerOS -ne "linux") {
        Write-Host "[WARN] Start Docker Desktop with Linux containers. Using offline replay." -ForegroundColor Yellow
        Invoke-OfflineReplay
        return
    }

    $previousPassthrough = $env:TRIPWIRE_PASSTHROUGH_ENV
    try {
        $env:TRIPWIRE_PASSTHROUGH_ENV = "GITHUB_PERSONAL_ACCESS_TOKEN"
        Invoke-WithDemoTemp {
            param($Directory)

            Write-CommandBanner ".venv\Scripts\python.exe -m scripts.demo_audit github '$Directory'"
            & $PythonExe -m scripts.demo_audit github $Directory
            $script:LastStepExitCode = $LASTEXITCODE
            if ($script:LastStepExitCode -eq 0) {
                Write-Host "[OK] Live GitHub responses and the audit chain verified." -ForegroundColor Green
            }
            else {
                Write-Host "[FAIL] Live audit failed. Check PAT permissions and access to ghcr.io, or run -Action 3 -Mode R." -ForegroundColor Red
            }
        }
    }
    finally {
        if ($null -eq $previousPassthrough) {
            Remove-Item Env:TRIPWIRE_PASSTHROUGH_ENV -ErrorAction SilentlyContinue
        }
        else {
            $env:TRIPWIRE_PASSTHROUGH_ENV = $previousPassthrough
        }
    }
}

function Invoke-TamperDemo {
    Write-Header "Option [4] MCP08 Audit-Log Tamper Detection"
    Invoke-WithDemoTemp {
        param($Directory)

        & $PythonExe -m scripts.demo_audit ledger $Directory
        $script:LastStepExitCode = $LASTEXITCODE
        if ($script:LastStepExitCode -ne 0) { return }

        $events = Join-Path $Directory "events.jsonl"
        Write-CommandBanner ".venv\Scripts\python.exe -m tripwire verify-audit '$events' (original fixture)"
        & $PythonExe -m tripwire verify-audit $events
        $script:LastStepExitCode = $LASTEXITCODE
        if ($script:LastStepExitCode -ne 0) { return }

        Write-Host '[STEP] Changing one synthetic verdict from "block" to "allow".' -ForegroundColor Yellow
        $utf8NoBom = New-Object System.Text.UTF8Encoding $false
        $rawContent = [IO.File]::ReadAllText($events, $utf8NoBom)
        $pattern = [regex]'"action"\s*:\s*"block"'
        if (-not $pattern.IsMatch($rawContent)) {
            Write-Host '[FAIL] No "block" verdict found in the fixture.' -ForegroundColor Red
            $script:LastStepExitCode = 1
            return
        }
        [IO.File]::WriteAllText($events, $pattern.Replace($rawContent, '"action": "allow"', 1), $utf8NoBom)

        Write-CommandBanner ".venv\Scripts\python.exe -m tripwire verify-audit '$events' (modified fixture)"
        $output = & $PythonExe -m tripwire verify-audit $events
        $tamperExit = $LASTEXITCODE
        $output | Write-Host
        $result = $output | Out-String | ConvertFrom-Json
        if ($tamperExit -eq 1 -and $result.reason -like "event hash mismatch at sequence *") {
            Write-Host "[OK] Verifier detected the modified verdict." -ForegroundColor Green
            $script:LastStepExitCode = 0
            return
        }

        Write-Host "[FAIL] Expected an event hash mismatch from verify-audit." -ForegroundColor Red
        $script:LastStepExitCode = 1
    }
}

function Invoke-RegressionProof {
    param([string]$RequestedMode = "")

    Write-Header "Option [5] Automated Regression Proof (pytest)"

    & $PythonExe -c "import pytest, pytest_timeout" 2>$null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[FAIL] Install pytest and its plugins with the demo environment:" -ForegroundColor Red
        Write-Host "  .\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt"
        $script:LastStepExitCode = 1
        return
    }

    $choice = $RequestedMode.Trim().ToUpperInvariant()
    if ([string]::IsNullOrWhiteSpace($choice)) {
        Write-Host "  [F] Fast security suite (supply chain and field audit) [default]" -ForegroundColor Green
        Write-Host "  [A] Full pytest regression suite" -ForegroundColor Yellow
        $raw = Read-DemoPrompt "Select suite [F/A] (default: F)"
        $choice = if ([string]::IsNullOrWhiteSpace($raw)) { "F" } else { $raw.Trim().ToUpperInvariant() }
    }

    if ($choice -notin @("F", "A")) {
        Write-Host "[WARN] Unrecognized selection '$choice'; defaulting to [F] Fast Security Suite." -ForegroundColor Yellow
        $choice = "F"
    }

    if ($choice -eq "A") {
        if (-not (Test-WorkbenchBuild)) { return }
        Write-CommandBanner ".venv\Scripts\python.exe -m pytest tests -q --timeout=120"
        & $PythonExe -m pytest tests -q --timeout=120
    }
    else {
        Write-CommandBanner ".venv\Scripts\python.exe -m pytest tests/test_supply_chain_and_audit.py tests/test_field_audit.py -q"
        & $PythonExe -m pytest tests/test_supply_chain_and_audit.py tests/test_field_audit.py -q
    }

    $pytestExit = $LASTEXITCODE
    if ($pytestExit -eq 0) {
        Write-Host "[OK] Regression suite passed (exit code 0)." -ForegroundColor Green
    }
    else {
        Write-Host "[FAIL] pytest exited with code $pytestExit." -ForegroundColor Red
    }
    $script:LastStepExitCode = $pytestExit
}

function Invoke-MenuOption {
    param(
        [string]$SelectedAction,
        [string]$SelectedMode = ""
    )

    switch ($SelectedAction) {
        "1" { Invoke-LaunchConsole }
        "2" { Invoke-TrifectaAudit }
        "3" { Invoke-CloudAuthEnforcement -RequestedMode $SelectedMode }
        "4" { Invoke-TamperDemo }
        "5" { Invoke-RegressionProof -RequestedMode $SelectedMode }
        "0" { $script:LastStepExitCode = 0 }
        default {
            Write-Host "[WARN] Invalid option '$SelectedAction'. Choose 0-5." -ForegroundColor Yellow
            $script:LastStepExitCode = 2
        }
    }
}

function Show-MainMenu {
    Write-Header "Mora MCP Security Gateway - Demo"
    Write-Host "  [1] Launch the Workbench (http://127.0.0.1:8000)" -ForegroundColor White
    Write-Host "  [2] Trifecta audit of a synthetic tool catalog" -ForegroundColor White
    Write-Host "  [3] Offline ledger replay or live GitHub audit" -ForegroundColor White
    Write-Host "  [4] Audit-log tamper detection" -ForegroundColor White
    Write-Host "  [5] Automated Regression Proof (pytest)" -ForegroundColor White
    Write-Host "  [0] Exit" -ForegroundColor DarkGray
    Write-Host ""
}

Push-Location $RepoRoot
try {
    if ($Action -eq "0") { exit 0 }
    if (-not (Test-Path -LiteralPath $PythonExe -PathType Leaf)) {
        Write-Host "[FAIL] Virtual environment Python not found at: $PythonExe" -ForegroundColor Red
        Write-Host "Run these commands from the checkout using Python 3.12:"
        Write-Host "  py -3.12 -m venv .venv"
        Write-Host "  .\.venv\Scripts\python.exe -m pip install -e ."
        Write-Host "  .\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt  # Option 5"
        exit 1
    }

    if (-not [string]::IsNullOrWhiteSpace($Action)) {
        Invoke-MenuOption -SelectedAction $Action -SelectedMode $Mode
        exit $script:LastStepExitCode
    }

    while ($true) {
        Show-MainMenu
        $pick = Read-DemoPrompt "Enter choice [0-5]"
        if ($null -eq $pick) {
            break
        }
        $trimmed = $pick.Trim()
        if ($trimmed -eq "0") {
            Write-Host "Exiting Demo Console." -ForegroundColor Cyan
            break
        }
        Invoke-MenuOption -SelectedAction $trimmed -SelectedMode $Mode
        Write-Host ""
        $null = Read-DemoPrompt "Press Enter to return to the menu"
        Clear-DemoScreen
    }
    exit 0
}
finally {
    Pop-Location
}
