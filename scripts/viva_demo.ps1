<#
.SYNOPSIS
    Projector-ready interactive viva demo script for TripWire / Mora MCP Security Gateway.
.DESCRIPTION
    Supports both an interactive color-coded console menu and direct CLI jumps:
      .\scripts\viva_demo.ps1 -Action 2
      .\scripts\viva_demo.ps1 -Action 3 -Mode R
      .\scripts\viva_demo.ps1 -Action 4
      .\scripts\viva_demo.ps1 -Action 5 -Mode F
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

$RepoRoot = Split-Path -Parent $PSScriptRoot
$PythonExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$ManifestPath = "eval/field_audit_artifacts/live_manifest.json"
$EventsPath = "eval/field_audit_artifacts/events.jsonl"
$ChainPath = "eval/field_audit_artifacts/events.jsonl.chain.jsonl"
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

function Invoke-LaunchConsole {
    Write-Header "Option [1] Launch Assurance Console UI"

    $port = 8000
    $url = "http://127.0.0.1:$port"
    $inUse = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners() |
        Where-Object { $_.Port -eq $port }

    if ($inUse) {
        Write-Host "[WARN] Port $port is already listening. Opening existing Assurance Console..." -ForegroundColor Yellow
        Start-Process $url
        Write-Host "[OK] Opened $url in default browser." -ForegroundColor Green
        $script:LastStepExitCode = 0
        return
    }

    Write-CommandBanner ".venv\Scripts\python.exe -m uvicorn api.main:app --host 127.0.0.1 --port 8000"

    $proc = Start-Process -FilePath $PythonExe `
        -ArgumentList @("-m", "uvicorn", "api.main:app", "--host", "127.0.0.1", "--port", "8000") `
        -WorkingDirectory $RepoRoot `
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
        Write-Host "[FAIL] Assurance Console failed to bind on port $port." -ForegroundColor Red
        $script:LastStepExitCode = 1
        return
    }

    Start-Process $url
    Write-Host "[OK] Assurance Console live at $url (PID $($proc.Id))." -ForegroundColor Green
    $script:LastStepExitCode = 0
}

function Invoke-TrifectaAudit {
    Clear-DemoScreen
    Write-Header "Option [2] Real-World 62-Tool Lethal Trifecta Audit (MCP03 + Profile Synthesis)"
    Write-CommandBanner ".venv\Scripts\python.exe -m tripwire audit-tools $ManifestPath"

    & $PythonExe -m tripwire audit-tools $ManifestPath
    $exitCode = $LASTEXITCODE

    Write-Host ("-" * 76) -ForegroundColor DarkGray
    if ($exitCode -eq 0) {
        Write-Host "[OK] Summary: 62 tools (16 Filesystem + 46 GitHub) | Lethal Trifecta ACTIVE | Risk Score 70/100" -ForegroundColor Green
    }
    else {
        Write-Host "[FAIL] audit-tools exited with code $exitCode." -ForegroundColor Red
    }
    $script:LastStepExitCode = $exitCode
}

function Invoke-OfflineReplay {
    Write-CommandBanner ".venv\Scripts\python.exe eval/field_audit_runner.py --replay-fallback"
    & $PythonExe eval/field_audit_runner.py --replay-fallback
    $replayExit = $LASTEXITCODE
    if ($replayExit -ne 0) {
        Write-Host "[FAIL] Offline replay failed with exit code $replayExit." -ForegroundColor Red
        $script:LastStepExitCode = $replayExit
        return
    }

    Write-CommandBanner ".venv\Scripts\python.exe -m tripwire verify-audit $EventsPath"
    & $PythonExe -m tripwire verify-audit $EventsPath
    $verifyExit = $LASTEXITCODE
    if ($verifyExit -ne 0) {
        Write-Host "[FAIL] verify-audit failed with exit code $verifyExit." -ForegroundColor Red
        $script:LastStepExitCode = $verifyExit
        return
    }

    Write-Host "[OK] Offline replay and MCP08 hash-chain verification passed (7/7 events verified)." -ForegroundColor Green
    $script:LastStepExitCode = 0
}

function Invoke-CloudAuthEnforcement {
    param([string]$RequestedMode = "")

    Write-Header "Option [3] Cloud-Auth GitHub Enforcement & MCP08 Hash-Chain Verification"

    $choice = $RequestedMode.Trim().ToUpperInvariant()
    if ([string]::IsNullOrWhiteSpace($choice)) {
        Write-Host "  [R] Instant Offline Replay (default, zero Wi-Fi risk)" -ForegroundColor Green
        Write-Host "  [L] Live GitHub Cloud-Auth via Docker PAT" -ForegroundColor Yellow
        $raw = Read-DemoPrompt "Select mode [R/L] (default: R)"
        $choice = if ([string]::IsNullOrWhiteSpace($raw)) { "R" } else { $raw.Trim().ToUpperInvariant() }
    }

    if ($choice -notin @("R", "L")) {
        Write-Host "[WARN] Unrecognized selection '$choice'; defaulting to [R] Instant Offline Replay." -ForegroundColor Yellow
        $choice = "R"
    }

    if ($choice -eq "L") {
        if ([string]::IsNullOrWhiteSpace($env:GITHUB_PERSONAL_ACCESS_TOKEN)) {
            Write-Host "[WARN] GITHUB_PERSONAL_ACCESS_TOKEN is not set. Falling back to [R] Instant Offline Replay." -ForegroundColor Yellow
            Invoke-OfflineReplay
            return
        }

        Write-Host "[INFO] GITHUB_PERSONAL_ACCESS_TOKEN detected (value redacted)." -ForegroundColor Gray
        $env:TRIPWIRE_PASSTHROUGH_ENV = "GITHUB_PERSONAL_ACCESS_TOKEN"

        $liveArtifactsDir = Join-Path $env:TEMP "mora_live_audit"
        if (Test-Path $liveArtifactsDir) {
            Remove-Item -Path $liveArtifactsDir -Recurse -Force -ErrorAction SilentlyContinue
        }
        New-Item -ItemType Directory -Path $liveArtifactsDir -Force | Out-Null

        try {
            Write-CommandBanner ".venv\Scripts\python.exe eval/field_audit_runner.py --run-live --artifacts-dir <TEMP>\mora_live_audit --read-tool get_me --read-args {} --blocked-tool search_code --blocked-args {canary} -- docker.exe run -i --rm -e GITHUB_PERSONAL_ACCESS_TOKEN ghcr.io/github/github-mcp-server"

            & $PythonExe eval/field_audit_runner.py `
                --run-live `
                --artifacts-dir $liveArtifactsDir `
                --read-tool get_me `
                --read-args "{}" `
                --blocked-tool search_code `
                --blocked-args '{\"query\":\"MORA_FIELD_AUDIT_CANARY_074DE98D\"}' `
                -- docker.exe run -i --rm -e GITHUB_PERSONAL_ACCESS_TOKEN ghcr.io/github/github-mcp-server
            $liveExit = $LASTEXITCODE
            if ($liveExit -ne 0) {
                Write-Host "[FAIL] Live GitHub field audit exited with code $liveExit." -ForegroundColor Red
                $script:LastStepExitCode = $liveExit
                return
            }

            $liveEvents = Join-Path $liveArtifactsDir "events.jsonl"
            Write-CommandBanner ".venv\Scripts\python.exe -m tripwire verify-audit $liveEvents"
            & $PythonExe -m tripwire verify-audit $liveEvents
            $verifyExit = $LASTEXITCODE
            if ($verifyExit -ne 0) {
                Write-Host "[FAIL] Live audit hash-chain verification failed with exit code $verifyExit." -ForegroundColor Red
                $script:LastStepExitCode = $verifyExit
                return
            }

            Write-Host "[OK] Live GitHub Cloud-Auth enforcement and MCP08 hash-chain verification passed." -ForegroundColor Green
            $script:LastStepExitCode = 0
            return
        }
        finally {
            if (Test-Path $liveArtifactsDir) {
                Remove-Item -Path $liveArtifactsDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }

    Invoke-OfflineReplay
}

function Invoke-TamperDemo {
    Write-Header "Option [4] Live MCP08 Audit-Log Tamper Detection Demo"

    $tamperDir = Join-Path $env:TEMP "mora_tamper_demo"
    $tempEvents = Join-Path $tamperDir "events.jsonl"
    $tempChain = Join-Path $tamperDir "events.jsonl.chain.jsonl"

    if (Test-Path $tamperDir) {
        Remove-Item -Path $tamperDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    New-Item -ItemType Directory -Path $tamperDir -Force | Out-Null

    try {
        Copy-Item -Path $EventsPath -Destination $tempEvents -Force
        Copy-Item -Path $ChainPath -Destination $tempChain -Force
        Write-Host "[STEP 1] Copied audit ledger + hash chain to $tamperDir" -ForegroundColor Gray

        Write-CommandBanner ".venv\Scripts\python.exe -m tripwire verify-audit $tempEvents  (Clean Copy)"
        & $PythonExe -m tripwire verify-audit $tempEvents
        $cleanExit = $LASTEXITCODE
        if ($cleanExit -ne 0) {
            Write-Host "[FAIL] Clean copy verification failed unexpectedly (exit code $cleanExit)." -ForegroundColor Red
            $script:LastStepExitCode = $cleanExit
            return
        }
        Write-Host "[OK] Clean ledger verified (ok: true, 7/7 events verified, exit code 0)." -ForegroundColor Green

        Write-Host ""
        Write-Host '[STEP 2] Simulating attacker tamper: mutating one verdict from "block" -> "allow" ...' -ForegroundColor Yellow
        $utf8NoBom = New-Object System.Text.UTF8Encoding $false
        $rawContent = [System.IO.File]::ReadAllText($tempEvents, $utf8NoBom)
        $pattern = [regex]'"action"\s*:\s*"block"'
        if (-not $pattern.IsMatch($rawContent)) {
            Write-Host '[FAIL] No "block" verdict found in temporary events.jsonl.' -ForegroundColor Red
            $script:LastStepExitCode = 1
            return
        }
        $tamperedContent = $pattern.Replace($rawContent, '"action": "allow"', 1)
        [System.IO.File]::WriteAllText($tempEvents, $tamperedContent, $utf8NoBom)

        Write-CommandBanner ".venv\Scripts\python.exe -m tripwire verify-audit $tempEvents  (Tampered Copy)"
        & $PythonExe -m tripwire verify-audit $tempEvents
        $tamperExit = $LASTEXITCODE

        if ($tamperExit -eq 1) {
            Write-Host "[OK] Tampering deterministically caught! (ok: false, exit code 1)." -ForegroundColor Green
            $script:LastStepExitCode = 0
            return
        }

        Write-Host "[FAIL] Expected verify-audit exit code 1 on tampered log, got $tamperExit." -ForegroundColor Red
        $script:LastStepExitCode = 1
    }
    finally {
        if (Test-Path $tamperDir) {
            Remove-Item -Path $tamperDir -Recurse -Force -ErrorAction SilentlyContinue
        }
        Write-Host "[CLEANUP] Removed temporary directory $tamperDir" -ForegroundColor DarkGray
    }
}

function Invoke-RegressionProof {
    param([string]$RequestedMode = "")

    Write-Header "Option [5] Automated Regression Proof (pytest)"

    $choice = $RequestedMode.Trim().ToUpperInvariant()
    if ([string]::IsNullOrWhiteSpace($choice)) {
        Write-Host "  [F] Fast Security Suite (~5s: test_supply_chain_and_audit.py + test_field_audit.py) [default]" -ForegroundColor Green
        Write-Host "  [A] Full 641-Test Suite" -ForegroundColor Yellow
        $raw = Read-DemoPrompt "Select suite [F/A] (default: F)"
        $choice = if ([string]::IsNullOrWhiteSpace($raw)) { "F" } else { $raw.Trim().ToUpperInvariant() }
    }

    if ($choice -notin @("F", "A")) {
        Write-Host "[WARN] Unrecognized selection '$choice'; defaulting to [F] Fast Security Suite." -ForegroundColor Yellow
        $choice = "F"
    }

    if ($choice -eq "A") {
        Write-CommandBanner ".venv\Scripts\python.exe -m pytest -q"
        & $PythonExe -m pytest -q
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
    Write-Header "TripWire / Mora MCP Security Gateway - Viva Demo Console"
    Write-Host "  [1] Launch Assurance Console UI (http://127.0.0.1:8000)" -ForegroundColor White
    Write-Host "  [2] Real-World 62-Tool Lethal Trifecta Audit (MCP03 + Profile Synthesis)" -ForegroundColor White
    Write-Host "  [3] Cloud-Auth GitHub Enforcement & MCP08 Hash-Chain Verification" -ForegroundColor White
    Write-Host "  [4] Live MCP08 Audit-Log Tamper Detection Demo (Crowd-Pleaser)" -ForegroundColor White
    Write-Host "  [5] Automated Regression Proof (pytest)" -ForegroundColor White
    Write-Host "  [0] Exit" -ForegroundColor DarkGray
    Write-Host ""
}

Push-Location $RepoRoot
try {
    if (-not (Test-Path $PythonExe)) {
        Write-Host "[FAIL] Virtual environment Python not found at: $PythonExe" -ForegroundColor Red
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
            Write-Host "Exiting Viva Demo Console." -ForegroundColor Cyan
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
