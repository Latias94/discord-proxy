param(
    [Parameter(Mandatory = $true)]
    [string]$DistDirectory
)

$ErrorActionPreference = 'Stop'

function Remove-VerifiedTempDirectory {
    param(
        [Parameter(Mandatory = $true)]
        [string]$CandidatePath,
        [Parameter(Mandatory = $true)]
        [string]$ExpectedTempRoot,
        [Parameter(Mandatory = $true)]
        [string]$RepositoryRoot
    )

    if (-not (Test-Path -LiteralPath $CandidatePath)) {
        return
    }
    $resolvedCandidate = [System.IO.Path]::GetFullPath($CandidatePath).TrimEnd('\', '/')
    $resolvedTempRoot = [System.IO.Path]::GetFullPath($ExpectedTempRoot).TrimEnd('\', '/')
    $resolvedRepository = [System.IO.Path]::GetFullPath($RepositoryRoot).TrimEnd('\', '/')
    $userDirectory = [Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile).TrimEnd('\', '/')
    $systemDirectory = [Environment]::SystemDirectory.TrimEnd('\', '/')
    $driveRoot = [System.IO.Path]::GetPathRoot($resolvedCandidate).TrimEnd('\', '/')
    $tempPrefix = $resolvedTempRoot + [System.IO.Path]::DirectorySeparatorChar

    if ([string]::IsNullOrWhiteSpace($resolvedCandidate) -or
        -not $resolvedCandidate.StartsWith($tempPrefix, [System.StringComparison]::OrdinalIgnoreCase) -or
        $resolvedCandidate -ieq $resolvedTempRoot -or
        $resolvedCandidate -ieq $resolvedRepository -or
        $resolvedCandidate -ieq $userDirectory -or
        $resolvedCandidate -ieq $systemDirectory -or
        $resolvedCandidate -ieq $driveRoot) {
        throw "Refusing to remove unverified temporary path: $resolvedCandidate"
    }

    Remove-Item -LiteralPath $resolvedCandidate -Recurse -Force
}

function Invoke-BoundedProcess {
    param(
        [Parameter(Mandatory = $true)]
        [System.Diagnostics.ProcessStartInfo]$StartInfo,
        [Parameter(Mandatory = $true)]
        [int]$TimeoutMilliseconds,
        [Parameter(Mandatory = $true)]
        [string]$Description
    )

    $boundedProcess = $null
    try {
        $boundedProcess = [System.Diagnostics.Process]::Start($StartInfo)
        if ($null -eq $boundedProcess) {
            throw "Failed to start $Description"
        }
        $standardOutputTask = $boundedProcess.StandardOutput.ReadToEndAsync()
        $standardErrorTask = $boundedProcess.StandardError.ReadToEndAsync()

        if (-not $boundedProcess.WaitForExit($TimeoutMilliseconds)) {
            $terminationDiagnostics = [System.Collections.Generic.List[string]]::new()
            try {
                $boundedProcess.Kill($true)
            } catch {
                $terminationDiagnostics.Add("kill failed: $($_.Exception.Message)")
            }
            if (-not $boundedProcess.WaitForExit(5000)) {
                $terminationDiagnostics.Add('process did not exit within 5 seconds after termination')
            }

            $capturedOutput = if ($boundedProcess.HasExited) {
                $standardOutputTask.GetAwaiter().GetResult()
            } else {
                '<stdout unavailable because the process did not exit>'
            }
            $capturedDiagnostics = if ($boundedProcess.HasExited) {
                $standardErrorTask.GetAwaiter().GetResult()
            } else {
                '<stderr unavailable because the process did not exit>'
            }
            $terminationDetail = if ($terminationDiagnostics.Count -gt 0) {
                "`n" + ($terminationDiagnostics -join '; ')
            } else {
                ''
            }
            throw "$Description timed out after $TimeoutMilliseconds ms$terminationDetail`n$capturedOutput`n$capturedDiagnostics"
        }

        $boundedProcess.WaitForExit()
        [pscustomobject]@{
            ExitCode = $boundedProcess.ExitCode
            StandardOutput = $standardOutputTask.GetAwaiter().GetResult()
            StandardError = $standardErrorTask.GetAwaiter().GetResult()
        }
    } finally {
        if ($null -ne $boundedProcess) {
            if (-not $boundedProcess.HasExited) {
                try {
                    $boundedProcess.Kill($true)
                    $boundedProcess.WaitForExit(5000) | Out-Null
                } catch {
                    Write-Warning "Failed to clean up $Description process: $($_.Exception.Message)"
                }
            }
            $boundedProcess.Dispose()
        }
    }
}

function Invoke-HelpSmokeTest {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ExecutablePath,
        [Parameter(Mandatory = $true)]
        [string]$Description
    )

    $helpStart = [System.Diagnostics.ProcessStartInfo]::new()
    $helpStart.FileName = $ExecutablePath
    $helpStart.UseShellExecute = $false
    $helpStart.CreateNoWindow = $true
    $helpStart.RedirectStandardOutput = $true
    $helpStart.RedirectStandardError = $true
    $helpStart.ArgumentList.Add('--help')
    $result = Invoke-BoundedProcess -StartInfo $helpStart -TimeoutMilliseconds 30000 -Description $Description
    if ($result.ExitCode -ne 0) {
        throw "$Description failed with exit code $($result.ExitCode):`n$($result.StandardOutput)`n$($result.StandardError)"
    }
}

$repositoryRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$distRoot = (Resolve-Path -LiteralPath $DistDirectory).Path
$archivePath = Join-Path $distRoot 'discord-proxy-x86_64-pc-windows-msvc.zip'
$installerPath = Join-Path $distRoot 'discord-proxy-installer.ps1'
foreach ($requiredPath in @($archivePath, $installerPath)) {
    if (-not (Test-Path -LiteralPath $requiredPath -PathType Leaf)) {
        throw "Required cargo-dist artifact is missing: $requiredPath"
    }
}

$systemTempRoot = [System.IO.Path]::GetFullPath([System.IO.Path]::GetTempPath())
$smokeRoot = Join-Path $systemTempRoot ("discord-proxy-installer-smoke-" + [guid]::NewGuid().ToString('N'))
$archiveExtractRoot = Join-Path $smokeRoot 'archive'
$installRoot = Join-Path $smokeRoot 'installed'
$serverProcess = $null

try {
    New-Item -ItemType Directory -Path $archiveExtractRoot -Force | Out-Null
    Expand-Archive -LiteralPath $archivePath -DestinationPath $archiveExtractRoot
    $archiveExecutable = Join-Path $archiveExtractRoot 'discord-proxy.exe'
    $archiveLibrary = Join-Path $archiveExtractRoot 'discord_proxy_hook.dll'
    foreach ($archiveAsset in @($archiveExecutable, $archiveLibrary)) {
        if (-not (Test-Path -LiteralPath $archiveAsset -PathType Leaf)) {
            throw "Release archive is missing $archiveAsset"
        }
    }
    Invoke-HelpSmokeTest -ExecutablePath $archiveExecutable -Description 'archived discord-proxy.exe --help'
    & (Join-Path $PSScriptRoot 'verify-hook-dll.ps1') $archiveLibrary

    $portProbe = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $portProbe.Start()
    $serverPort = ([System.Net.IPEndPoint]$portProbe.LocalEndpoint).Port
    $portProbe.Stop()

    $pythonPath = (Get-Command python -ErrorAction Stop).Source
    $serverStart = [System.Diagnostics.ProcessStartInfo]::new()
    $serverStart.FileName = $pythonPath
    $serverStart.UseShellExecute = $false
    $serverStart.CreateNoWindow = $true
    $serverStart.RedirectStandardOutput = $true
    $serverStart.RedirectStandardError = $true
    foreach ($serverArgument in @('-m', 'http.server', "$serverPort", '--bind', '127.0.0.1', '--directory', $distRoot)) {
        $serverStart.ArgumentList.Add($serverArgument)
    }
    $serverProcess = [System.Diagnostics.Process]::Start($serverStart)
    $downloadBaseUrl = "http://127.0.0.1:$serverPort"
    $serverReady = $false
    $lastProbeError = $null
    for ($probeIndex = 0; $probeIndex -lt 30; $probeIndex++) {
        try {
            Invoke-WebRequest -Uri "$downloadBaseUrl/discord-proxy-x86_64-pc-windows-msvc.zip.sha256" -TimeoutSec 2 -UseBasicParsing | Out-Null
            $serverReady = $true
            break
        } catch {
            $lastProbeError = $_.Exception.Message
            if ($serverProcess.HasExited) {
                $serverOutput = $serverProcess.StandardOutput.ReadToEnd()
                $serverDiagnostics = $serverProcess.StandardError.ReadToEnd()
                throw "The local cargo-dist artifact server exited with code $($serverProcess.ExitCode):`n$serverOutput`n$serverDiagnostics"
            }
            Start-Sleep -Milliseconds 100
        }
    }
    if (-not $serverReady) {
        throw "The local cargo-dist artifact server did not become ready. Last probe error: $lastProbeError"
    }

    $shellPath = (Get-Command pwsh -ErrorAction Stop).Source
    $installerStart = [System.Diagnostics.ProcessStartInfo]::new()
    $installerStart.FileName = $shellPath
    $installerStart.UseShellExecute = $false
    $installerStart.CreateNoWindow = $true
    $installerStart.RedirectStandardOutput = $true
    $installerStart.RedirectStandardError = $true
    foreach ($installerArgument in @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $installerPath)) {
        $installerStart.ArgumentList.Add($installerArgument)
    }
    $installerStart.Environment['DISCORD_PROXY_DOWNLOAD_URL'] = $downloadBaseUrl
    $installerStart.Environment['DISCORD_PROXY_INSTALL_DIR'] = $installRoot
    $installerStart.Environment['DISCORD_PROXY_NO_MODIFY_PATH'] = '1'
    $installerResult = Invoke-BoundedProcess -StartInfo $installerStart -TimeoutMilliseconds 60000 -Description 'cargo-dist PowerShell installer'
    if ($installerResult.ExitCode -ne 0) {
        throw "Installer failed with exit code $($installerResult.ExitCode):`n$($installerResult.StandardOutput)`n$($installerResult.StandardError)"
    }

    $installedExecutable = Join-Path $installRoot 'discord-proxy.exe'
    $installedLibrary = Join-Path $installRoot 'discord_proxy_hook.dll'
    foreach ($installedAsset in @($installedExecutable, $installedLibrary)) {
        if (-not (Test-Path -LiteralPath $installedAsset -PathType Leaf)) {
            throw "Installer did not install $installedAsset"
        }
    }
    Invoke-HelpSmokeTest -ExecutablePath $installedExecutable -Description 'installed discord-proxy.exe --help'
    & (Join-Path $PSScriptRoot 'verify-hook-dll.ps1') $installedLibrary

    Write-Host "Verified release archive and installer in $installRoot"
} finally {
    if ($null -ne $serverProcess -and -not $serverProcess.HasExited) {
        $serverProcess.Kill($true)
        if (-not $serverProcess.WaitForExit(5000)) {
            Write-Warning 'The local cargo-dist artifact server did not exit within 5 seconds'
        }
    }
    if ($null -ne $serverProcess) {
        $serverProcess.Dispose()
    }
    Remove-VerifiedTempDirectory -CandidatePath $smokeRoot -ExpectedTempRoot $systemTempRoot -RepositoryRoot $repositoryRoot
}
