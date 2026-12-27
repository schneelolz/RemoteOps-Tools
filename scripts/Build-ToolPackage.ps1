#requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('db-query', 'host-diag', 'fast-transfer')][string]$ToolName,
    [string]$SignThumbprint,
    [string]$OutputDirectory
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$binaryName = switch ($ToolName) {
    'db-query' { 'remoteops-db-tool.exe' }
    'host-diag' { 'remoteops-host-tool.exe' }
    'fast-transfer' { 'remoteops-transfer-tool.exe' }
}

Push-Location $repoRoot
try {
    & cargo test --locked --manifest-path Cargo.toml
    if ($LASTEXITCODE -ne 0) { throw '单元测试失败。' }

    $targetTriple = 'x86_64-pc-windows-msvc'
    & cargo build --release --locked --target $targetTriple -p $binaryName.Replace('.exe', '')
    if ($LASTEXITCODE -ne 0) { throw 'Release 构建失败。' }

    $metadata = ((& cargo metadata --locked --no-deps --format-version 1 | Out-String) | ConvertFrom-Json)
    $pkg = @($metadata.packages | Where-Object name -EQ $binaryName.Replace('.exe', ''))[0]
    $version = [string]$pkg.version

    $exePath = Join-Path $repoRoot "target\$targetTriple\release\$binaryName"
    if (-not (Test-Path -LiteralPath $exePath -PathType Leaf)) {
        throw "构建产物不存在：$exePath"
    }

    if (-not $OutputDirectory) {
        $OutputDirectory = Join-Path $repoRoot "dist\$ToolName-$version-windows-x86_64"
    }
    if (Test-Path -LiteralPath $OutputDirectory) {
        Remove-Item -LiteralPath $OutputDirectory -Recurse -Force
    }
    $stageDir = Join-Path $OutputDirectory 'package'
    $binDir = Join-Path $stageDir 'bin'
    New-Item -ItemType Directory -Path $binDir -Force | Out-Null

    $stagedExe = Join-Path $binDir $binaryName
    Copy-Item -LiteralPath $exePath -Destination $stagedExe
    Copy-Item -LiteralPath (Join-Path $repoRoot 'LICENSE') -Destination (Join-Path $stageDir 'LICENSE')

    if ($SignThumbprint) {
        $signTool = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe' -ErrorAction SilentlyContinue |
            Sort-Object FullName -Descending |
            Select-Object -First 1 -ExpandProperty FullName
        if (-not $signTool) { throw '未找到 signtool.exe。' }
        $signed = $false
        foreach ($tsUrl in @('http://timestamp.digicert.com', 'http://timestamp.sectigo.com')) {
            & $signTool sign /sha1 $SignThumbprint /fd SHA256 /tr $tsUrl /td SHA256 $stagedExe
            if ($LASTEXITCODE -eq 0) {
                $signed = $true
                break
            }
        }
        if (-not $signed) { throw "签名失败：$stagedExe" }
        $sig = Get-AuthenticodeSignature -LiteralPath $stagedExe
        if ($sig.Status -ne 'Valid' -or -not $sig.TimeStamperCertificate) {
            throw "签名验证失败：$stagedExe"
        }
    }

    $zipPath = Join-Path $OutputDirectory "$ToolName-$version-windows-x86_64.zip"
    Compress-Archive -Path (Join-Path $stageDir '*') -DestinationPath $zipPath -CompressionLevel Optimal

    $zipInfo = Get-Item -LiteralPath $zipPath
    $zipSha = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $exeSha = (Get-FileHash -LiteralPath $stagedExe -Algorithm SHA256).Hash.ToLowerInvariant()

    $manifest = [ordered]@{
        tool_id = $ToolName
        version = $version
        os = 'windows'
        arch = 'x86_64'
        interface = 'stdio_mcp'
        executable = "bin/$binaryName"
        zip_file = $zipInfo.Name
        zip_size = $zipInfo.Length
        zip_sha256 = $zipSha
        exe_size = (Get-Item -LiteralPath $stagedExe).Length
        exe_sha256 = $exeSha
        signed = [bool]$SignThumbprint
    }
    [IO.File]::WriteAllText(
        (Join-Path $OutputDirectory 'package-manifest.json'),
        ($manifest | ConvertTo-Json -Depth 5) + "`r`n",
        [Text.UTF8Encoding]::new($false)
    )
    Write-Output ($manifest | ConvertTo-Json -Depth 5)
} finally {
    Pop-Location
}
