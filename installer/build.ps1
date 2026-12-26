# Publishes the app and builds dist\VTWatcher-Setup.exe.
# Needs the .NET 9 SDK and Inno Setup 6 (winget install JRSoftware.InnoSetup).
# For a new release, raise <Version> in VTWatcherApp.csproj first.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent

$dotnet = @((Get-Command dotnet -ErrorAction SilentlyContinue).Source, "$env:USERPROFILE\.dotnet\dotnet.exe") |
    Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
$iscc = @("$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe", "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe") |
    Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $dotnet) { throw '.NET 9 SDK not found.' }
& "$PSScriptRoot\get-yara.ps1"
if (-not $iscc) { throw 'Inno Setup 6 not found: winget install JRSoftware.InnoSetup' }

& $dotnet publish "$root\VTWatcherApp.csproj" -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true `
    -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -o "$root\publish" -v q -nologo
if ($LASTEXITCODE) { throw 'Publish failed (is VTWatcher.exe running from the publish folder?)' }
& $iscc /Qp "$PSScriptRoot\VTWatcher.iss"
if ($LASTEXITCODE) { throw 'Installer build failed.' }

# update.json lets installed copies verify this installer. The main key lives in the Windows key store of
# the account that publishes releases and cannot be exported. On another PC: cd installer/signing-key; dotnet run -- restore <backup file>.
# Without a key, users have to download the installer by hand.
$setup = "$root\dist\VTWatcher-Setup.exe"
$manifest = "$root\dist\update.json"
Remove-Item $manifest -ErrorAction SilentlyContinue
$restored = if ($env:VTW_KEY_STORE) { $env:VTW_KEY_STORE } else { "$env:LOCALAPPDATA\VTWatcherSigning\key.bin" }
$key = $null
if (Test-Path $restored) {   # backup key, put here by installer/signing-key restore
    Add-Type -AssemblyName System.Security
    $blob = [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($restored), $null, 'CurrentUser')
    $key = [Security.Cryptography.CngKey]::Import($blob, [Security.Cryptography.CngKeyBlobFormat]::EccPrivateBlob)
} elseif ([Security.Cryptography.CngKey]::Exists('VTWatcherUpdate')) { $key = [Security.Cryptography.CngKey]::Open('VTWatcherUpdate') }
if ($key) {
    $version = ([xml](Get-Content "$root\VTWatcherApp.csproj")).Project.PropertyGroup.Version | Where-Object { $_ } | Select-Object -First 1
    $sha = (Get-FileHash $setup -Algorithm SHA256).Hash.ToLower()
    $ec = New-Object Security.Cryptography.ECDsaCng $key
    $ec.HashAlgorithm = [Security.Cryptography.CngAlgorithm]::Sha256
    $signature = [Convert]::ToBase64String($ec.SignData([Text.Encoding]::UTF8.GetBytes("vt-watcher|$version|$sha")))
    [IO.File]::WriteAllText($manifest, (@{ version = $version; sha256 = $sha; signature = $signature } | ConvertTo-Json))
} else { Write-Warning 'No signing key on this account: update.json was not made, so the app cannot install this release by itself.' }
Get-Item "$root\dist\VTWatcher-Setup.exe" | Select-Object FullName, Length
