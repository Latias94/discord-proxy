param(
    [Parameter(Mandatory = $true)]
    [string]$DllPath
)

$ErrorActionPreference = 'Stop'

$resolvedDll = (Resolve-Path -LiteralPath $DllPath).Path
if ([System.IO.Path]::GetFileName($resolvedDll) -cne 'discord_proxy_hook.dll') {
    throw "Expected product-specific DLL name discord_proxy_hook.dll, got $resolvedDll"
}

$vswherePath = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path -LiteralPath $vswherePath -PathType Leaf)) {
    throw "vswhere.exe was not found at $vswherePath"
}
$dumpbinPath = & $vswherePath -latest -products * -find 'VC\Tools\MSVC\**\bin\Hostx64\x64\dumpbin.exe' |
    Select-Object -First 1
if (-not $dumpbinPath) {
    throw 'A 64-bit MSVC dumpbin.exe installation was not found'
}

$headerOutput = & $dumpbinPath /nologo /headers $resolvedDll 2>&1
if ($LASTEXITCODE -ne 0) {
    throw "dumpbin /headers failed for $resolvedDll"
}
$headerText = $headerOutput -join "`n"
if ($headerText -notmatch '(?im)^\s*8664 machine \(x64\)\s*$' -or
    $headerText -notmatch '(?im)^\s*File Type: DLL\s*$') {
    throw "$resolvedDll is not an x64 PE DLL"
}

$expectedExports = @(
    'GetFileVersionInfoA',
    'GetFileVersionInfoByHandle',
    'GetFileVersionInfoExA',
    'GetFileVersionInfoExW',
    'GetFileVersionInfoSizeA',
    'GetFileVersionInfoSizeExA',
    'GetFileVersionInfoSizeExW',
    'GetFileVersionInfoSizeW',
    'GetFileVersionInfoW',
    'VerFindFileA',
    'VerFindFileW',
    'VerInstallFileA',
    'VerInstallFileW',
    'VerLanguageNameA',
    'VerLanguageNameW',
    'VerQueryValueA',
    'VerQueryValueW'
)
$exportOutput = & $dumpbinPath /nologo /exports $resolvedDll 2>&1
if ($LASTEXITCODE -ne 0) {
    throw "dumpbin /exports failed for $resolvedDll"
}
$exportRows = foreach ($exportLine in $exportOutput) {
    if ($exportLine -match '^\s+(\d+)\s+[0-9A-F]+\s+[0-9A-F]+\s+([A-Za-z0-9_]+)(?:\s|$)') {
        [PSCustomObject]@{
            Ordinal = [int]$Matches[1]
            Name = $Matches[2]
        }
    }
}
if ($exportRows.Count -ne $expectedExports.Count) {
    throw "Expected $($expectedExports.Count) exports, found $($exportRows.Count)"
}
for ($exportIndex = 0; $exportIndex -lt $expectedExports.Count; $exportIndex++) {
    $expectedOrdinal = $exportIndex + 1
    $actualExport = $exportRows[$exportIndex]
    if ($actualExport.Ordinal -ne $expectedOrdinal -or
        $actualExport.Name -cne $expectedExports[$exportIndex]) {
        throw "Export $exportIndex expected ordinal $expectedOrdinal / $($expectedExports[$exportIndex]), got ordinal $($actualExport.Ordinal) / $($actualExport.Name)"
    }
}

$dependentOutput = & $dumpbinPath /nologo /dependents $resolvedDll 2>&1
if ($LASTEXITCODE -ne 0) {
    throw "dumpbin /dependents failed for $resolvedDll"
}
$dependencies = foreach ($dependentLine in $dependentOutput) {
    if ($dependentLine -match '^\s+([A-Za-z0-9_.-]+\.dll)\s*$') {
        $Matches[1]
    }
}
$debugDependencies = $dependencies | Where-Object {
    $_ -match '(?i)(?:d\.dll$|ucrtbased\.dll$|vcruntime\d*d\.dll$)'
}
if ($debugDependencies) {
    throw "Debug runtime dependencies are not allowed: $($debugDependencies -join ', ')"
}
$knownSystemDependencies = @(
    'advapi32.dll',
    'bcrypt.dll',
    'kernel32.dll',
    'ntdll.dll',
    'ole32.dll',
    'shell32.dll',
    'ucrtbase.dll',
    'userenv.dll',
    'vcruntime140.dll',
    'vcruntime140_1.dll',
    'ws2_32.dll'
)
$unexpectedDependencies = $dependencies | Where-Object {
    $dependencyName = $_.ToLowerInvariant()
    -not $dependencyName.StartsWith('api-ms-win-') -and
    -not $knownSystemDependencies.Contains($dependencyName)
}
if ($unexpectedDependencies) {
    throw "Unexpected non-system DLL dependencies: $($unexpectedDependencies -join ', ')"
}

$binaryText = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($resolvedDll))
if (-not $binaryText.Contains('discord-proxy-hook:binary:v1')) {
    throw 'The stable hook ownership marker is missing from the DLL'
}

Write-Host "Verified x64 hook DLL with 17 ordered exports: $resolvedDll"
