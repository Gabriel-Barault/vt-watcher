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
if (-not $iscc) { throw 'Inno Setup 6 not found: winget install JRSoftware.InnoSetup' }

& $dotnet publish "$root\VTWatcherApp.csproj" -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true `
    -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -o "$root\publish" -v q -nologo
if ($LASTEXITCODE) { throw 'Publish failed (is VTWatcher.exe running from the publish folder?)' }
& $iscc /Qp "$PSScriptRoot\VTWatcher.iss"
if ($LASTEXITCODE) { throw 'Installer build failed.' }
Get-Item "$root\dist\VTWatcher-Setup.exe" | Select-Object FullName, Length
