param(
    [Parameter(Mandatory = $true)]
    [string]$DistExecutable
)

$ErrorActionPreference = 'Stop'

$planJson = & $DistExecutable plan --output-format=json
if ($LASTEXITCODE -ne 0) {
    throw 'cargo-dist plan failed'
}
$planData = ($planJson -join "`n") | ConvertFrom-Json
$archiveArtifacts = @(
    $planData.artifacts.PSObject.Properties.Value |
        Where-Object { $_.kind -eq 'executable-zip' }
)
if ($archiveArtifacts.Count -ne 1) {
    throw "Expected exactly one executable ZIP, found $($archiveArtifacts.Count)"
}

$libraryAssets = @(
    $archiveArtifacts[0].assets |
        Where-Object { $_.kind -eq 'c_dynamic_library' }
)
if ($libraryAssets.Count -ne 1 -or
    $libraryAssets[0].path -cne 'discord_proxy_hook.dll') {
    throw 'The release archive must contain exactly one discord_proxy_hook.dll cdylib asset'
}

$executableAssets = @(
    $archiveArtifacts[0].assets |
        Where-Object { $_.kind -eq 'executable' }
)
if ($executableAssets.Count -ne 1 -or
    $executableAssets[0].path -cne 'discord-proxy.exe') {
    throw 'The release archive must contain exactly one discord-proxy.exe asset'
}

Write-Host 'Verified cargo-dist plan contains discord-proxy.exe and discord_proxy_hook.dll'
