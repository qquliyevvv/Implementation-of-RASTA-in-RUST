[CmdletBinding()]
param(
    [int]$BasePort = 46100,
    [int]$ProcessTimeoutSeconds = 20
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss-fffffff'
$runId = '{0}-{1}-{2}' -f $timestamp, $PID, ([Guid]::NewGuid().ToString('N').Substring(0, 8))
$runLogRoot = Join-Path $repoRoot "test-logs\$runId"
New-Item -ItemType Directory -Path $runLogRoot | Out-Null

function Invoke-CheckedCommand {
    param(
        [Parameter(Mandatory)] [string]$Name,
        [Parameter(Mandatory)] [scriptblock]$Command
    )

    Write-Host "[RUN] $Name"
    & $Command
    if ($LASTEXITCODE -ne 0) {
        throw "$Name failed with exit code $LASTEXITCODE"
    }
    Write-Host "[PASS] $Name"
}

function Assert-LogContains {
    param(
        [Parameter(Mandatory)] [string]$Path,
        [Parameter(Mandatory)] [string]$Expected
    )

    if (-not (Select-String -LiteralPath $Path -SimpleMatch $Expected -Quiet)) {
        throw "Expected '$Expected' was absent from $Path"
    }
}

function Assert-LogMatches {
    param(
        [Parameter(Mandatory)] [string]$Path,
        [Parameter(Mandatory)] [string]$Pattern
    )

    if (-not (Select-String -LiteralPath $Path -Pattern $Pattern -Quiet)) {
        throw "Pattern '$Pattern' was absent from $Path"
    }
}

function Start-LoggedProcess {
    param(
        [Parameter(Mandatory)] [string]$FilePath,
        [Parameter(Mandatory)] [string[]]$Arguments,
        [Parameter(Mandatory)] [string]$StdoutPath,
        [Parameter(Mandatory)] [string]$StderrPath
    )

    $quotedArguments = foreach ($argument in $Arguments) {
        if ($argument -match '[\s"]') {
            '"' + $argument.Replace('"', '\"') + '"'
        }
        else {
            $argument
        }
    }
    $startInfo = [System.Diagnostics.ProcessStartInfo]::new()
    $startInfo.FileName = $FilePath
    $startInfo.Arguments = $quotedArguments -join ' '
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true

    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $startInfo
    if (-not $process.Start()) {
        throw "Failed to start $FilePath"
    }
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    [PSCustomObject]@{
        Process = $process
        StdoutTask = $stdoutTask
        StderrTask = $stderrTask
        StdoutPath = $StdoutPath
        StderrPath = $StderrPath
        LogsSaved = $false
    }
}

function Save-ProcessLogs {
    param([AllowNull()] [object]$LoggedProcess)

    if ($null -eq $LoggedProcess -or $LoggedProcess.LogsSaved -or -not $LoggedProcess.Process.HasExited) {
        return
    }
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllText(
        $LoggedProcess.StdoutPath,
        $LoggedProcess.StdoutTask.Result,
        $utf8NoBom
    )
    [System.IO.File]::WriteAllText(
        $LoggedProcess.StderrPath,
        $LoggedProcess.StderrTask.Result,
        $utf8NoBom
    )
    $LoggedProcess.LogsSaved = $true
}

function Stop-TestProcess {
    param([AllowNull()] [object]$LoggedProcess)

    if ($null -ne $LoggedProcess -and -not $LoggedProcess.Process.HasExited) {
        Stop-Process -Id $LoggedProcess.Process.Id -Force
        $LoggedProcess.Process.WaitForExit()
    }
    Save-ProcessLogs $LoggedProcess
}

function Test-UdpEndpointOwnedByProcess {
    param(
        [Parameter(Mandatory)] [string]$LocalAddress,
        [Parameter(Mandatory)] [int]$LocalPort,
        [Parameter(Mandatory)] [int]$ProcessId
    )

    $endpoint = [Regex]::Escape("${LocalAddress}:$LocalPort")
    $pattern = "^\s*UDP\s+$endpoint\s+\S+\s+$ProcessId\s*$"
    $null -ne (netstat -ano -p udp | Select-String -Pattern $pattern)
}

function Invoke-RustPair {
    param(
        [Parameter(Mandatory)] [string]$SafetyCode,
        [Parameter(Mandatory)] [int]$ClientPort,
        [Parameter(Mandatory)] [int]$ServerPort
    )

    $caseDir = Join-Path $runLogRoot "rust-pair-$SafetyCode"
    New-Item -ItemType Directory -Path $caseDir | Out-Null
    $clientOut = Join-Path $caseDir 'client.stdout.log'
    $clientErr = Join-Path $caseDir 'client.stderr.log'
    $serverOut = Join-Path $caseDir 'server.stdout.log'
    $serverErr = Join-Path $caseDir 'server.stderr.log'
    $clientExitFile = Join-Path $caseDir 'client.exit-code.txt'
    $serverExitFile = Join-Path $caseDir 'server.exit-code.txt'
    $executable = Join-Path $repoRoot 'target\debug\rasta_node.exe'

    $common = @(
        '--safety-code', $SafetyCode,
        '--redundancy', 'none',
        '--t-max', '5000',
        '--heartbeat', '300',
        '--t-seq', '100',
        '--n-diagnose', '20',
        '--n-send-max', '10',
        '--message-count', '3',
        '--disconnect-delay-ms', '500',
        '--run-timeout-ms', '12000'
    )
    $serverArgs = @(
        '--role', 'server',
        '--local', "127.0.0.1:$ServerPort",
        '--remote', "127.0.0.1:$ClientPort",
        '--sender-id', '0x5678',
        '--remote-id', '0x1234',
        '--initial-seq', '500',
        '--exit-code-file', $serverExitFile
    ) + $common
    $clientArgs = @(
        '--role', 'client',
        '--local', "127.0.0.1:$ClientPort",
        '--remote', "127.0.0.1:$ServerPort",
        '--sender-id', '0x1234',
        '--remote-id', '0x5678',
        '--initial-seq', '100',
        '--exit-code-file', $clientExitFile
    ) + $common

    $server = $null
    $client = $null
    try {
        Write-Host "[RUN] Rust UDP pair ($SafetyCode)"
        $server = Start-LoggedProcess -FilePath $executable -Arguments $serverArgs `
            -StdoutPath $serverOut -StderrPath $serverErr

        $startupDeadline = [DateTime]::UtcNow.AddSeconds(5)
        $serverReady = $false
        while ([DateTime]::UtcNow -lt $startupDeadline) {
            if ($server.Process.HasExited) {
                $server.Process.WaitForExit()
                Save-ProcessLogs $server
                throw "Rust server exited during startup with OS code $($server.Process.ExitCode)"
            }
            if (Test-UdpEndpointOwnedByProcess -LocalAddress '127.0.0.1' `
                    -LocalPort $ServerPort -ProcessId $server.Process.Id) {
                $serverReady = $true
                break
            }
            # Wait on the real process handle between readiness probes.  The
            # return value is deliberately ignored here because this loop
            # checks both HasExited and UDP ownership on every iteration; a
            # timeout is never interpreted as test success.
            $null = $server.Process.WaitForExit(25)
        }
        if (-not $serverReady) {
            throw "Rust server did not bind UDP port $ServerPort within 5 seconds"
        }

        $client = Start-LoggedProcess -FilePath $executable -Arguments $clientArgs `
            -StdoutPath $clientOut -StderrPath $clientErr

        if (-not $client.Process.WaitForExit($ProcessTimeoutSeconds * 1000)) {
            throw "Rust client exceeded the explicit $ProcessTimeoutSeconds-second process timeout"
        }
        $client.Process.WaitForExit()
        if (-not $server.Process.WaitForExit($ProcessTimeoutSeconds * 1000)) {
            throw "Rust server exceeded the explicit $ProcessTimeoutSeconds-second process timeout"
        }
        $server.Process.WaitForExit()
        Save-ProcessLogs $client
        Save-ProcessLogs $server

        if ($client.Process.ExitCode -ne 0) {
            throw "Rust client process failed with OS exit code $($client.Process.ExitCode); see $clientErr"
        }
        if ($server.Process.ExitCode -ne 0) {
            throw "Rust server process failed with OS exit code $($server.Process.ExitCode); see $serverErr"
        }

        if (-not (Test-Path -LiteralPath $clientExitFile)) {
            throw "Rust client did not record an exit code; see $clientErr"
        }
        if (-not (Test-Path -LiteralPath $serverExitFile)) {
            throw "Rust server did not record an exit code; see $serverErr"
        }
        $clientExitCode = Get-Content -Raw -LiteralPath $clientExitFile
        $serverExitCode = Get-Content -Raw -LiteralPath $serverExitFile
        if ($clientExitCode -cne '0') {
            throw "Rust client exit-code file was not exactly '0'; see $clientExitFile"
        }
        if ($serverExitCode -cne '0') {
            throw "Rust server exit-code file was not exactly '0'; see $serverExitFile"
        }
        if ((Get-Item -LiteralPath $clientErr).Length -ne 0) {
            throw "Rust client wrote unexpected stderr output; see $clientErr"
        }
        if ((Get-Item -LiteralPath $serverErr).Length -ne 0) {
            throw "Rust server wrote unexpected stderr output; see $serverErr"
        }

        Assert-LogContains $clientOut '[LOG] State Changed: Opening -> Up'
        Assert-LogContains $serverOut '[LOG] State Changed: Opening -> Up'
        foreach ($index in 1..3) {
            Assert-LogContains $clientOut "Client sent payload ${index}: 'Hello from A ${index}/3'"
            Assert-LogContains $serverOut "Server received payload ${index}: 'Hello from A ${index}/3'"
            Assert-LogContains $serverOut "Server sent payload ${index}: 'Hello from B ${index}/3'"
            Assert-LogContains $clientOut "Client received payload ${index}: 'Hello from B ${index}/3'"
        }
        $heartbeatPattern = '\[LOG\] Heartbeats observed: sent=[1-9][0-9]*, received=[1-9][0-9]*'
        Assert-LogMatches $clientOut $heartbeatPattern
        Assert-LogMatches $serverOut $heartbeatPattern
        Assert-LogContains $clientOut '[LOG] Graceful disconnect sent with reason 0'
        Assert-LogContains $serverOut '[LOG] Graceful disconnect received with reason 0'
        Assert-LogContains $clientOut '[RESULT] PASS: client completed bidirectional exchange'
        Assert-LogContains $serverOut '[RESULT] PASS: server completed bidirectional exchange'
        Write-Host "[PASS] Rust UDP pair ($SafetyCode)"
    }
    finally {
        Stop-TestProcess $client
        Stop-TestProcess $server
    }
}

function Report-LibrastaAvailability {
    Write-Host '[NOT RUN] Task 4 / Rust<->Librasta interoperability: explicitly outside this Task 3 run.'
    Write-Host '[NOT RUN] Task 4 / physical railway simulator: explicitly outside this Task 3 run.'
}

Push-Location $repoRoot
try {
    Invoke-CheckedCommand 'cargo fmt' { cargo fmt --all -- --check }
    Invoke-CheckedCommand 'cargo check' { cargo check --workspace --all-targets --all-features }
    Invoke-CheckedCommand 'cargo test (debug)' { cargo test --workspace --all-targets --all-features }
    Invoke-CheckedCommand 'cargo clippy' { cargo clippy --workspace --all-targets --all-features -- -D warnings }
    Invoke-CheckedCommand 'cargo test (release)' { cargo test --workspace --all-targets --all-features --release }
    Invoke-CheckedCommand 'cargo check rasta-core no_std' { cargo check -p rasta-core --no-default-features }
    Invoke-CheckedCommand 'cargo check rasta-platform no_std' { cargo check -p rasta-platform --no-default-features }
    Invoke-CheckedCommand 'build rasta_node' { cargo build -p rasta-node --bin rasta_node }

    Invoke-RustPair -SafetyCode 'none' -ClientPort $BasePort -ServerPort ($BasePort + 1)
    Invoke-RustPair -SafetyCode 'md4low8' -ClientPort ($BasePort + 2) -ServerPort ($BasePort + 3)
    Report-LibrastaAvailability

    Write-Host "[PASS] All executable local checks completed. Logs: $runLogRoot"
}
finally {
    Pop-Location
}
