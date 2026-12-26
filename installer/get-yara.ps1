# Fetches the official YARA-X library (yara_x_capi.dll) into native\. The build runs this by itself when it is missing.
# To move to another version, change the version and both checksums.
$ErrorActionPreference = 'Stop'
$version = 'v1.25.0'
$zipSha = '62a4072ffea85875f3df15a7c7dca1a115b4bc4db0fd54896e11bd8efa6881c1'
$dllSha = '0af2b63697279e8cc49cd79541d8fb2709affcb07304f6097021d5392bdbf6b3'
$native = Join-Path (Split-Path $PSScriptRoot -Parent) 'native'
$dll = Join-Path $native 'yara_x_capi.dll'
if ((Test-Path $dll) -and (Get-FileHash $dll).Hash -eq $dllSha) { return }

New-Item -ItemType Directory -Force $native | Out-Null
$zip = Join-Path $native 'yara-x.zip'
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'
$ProgressPreference = 'SilentlyContinue'
Invoke-WebRequest -UseBasicParsing "https://github.com/VirusTotal/yara-x/releases/download/$version/yara-x-capi-$version-x86_64-pc-windows-msvc.zip" -OutFile $zip
if ((Get-FileHash $zip).Hash -ne $zipSha) { Remove-Item $zip; throw 'YARA-X: wrong checksum.' }
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive = [IO.Compression.ZipFile]::OpenRead($zip)
try { [IO.Compression.ZipFileExtensions]::ExtractToFile($archive.GetEntry('yara_x_capi.dll'), $dll, $true) } finally { $archive.Dispose() }
Remove-Item $zip
if ((Get-FileHash $dll).Hash -ne $dllSha) { Remove-Item $dll; throw 'YARA-X: wrong checksum.' }
