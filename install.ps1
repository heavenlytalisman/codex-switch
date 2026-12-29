$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$repo = 'heavenlytalisman/codex-switch'
$installDir = Join-Path $env:LOCALAPPDATA 'Programs\codex-switch'
$exePath = Join-Path $installDir 'codex-switch.exe'

New-Item -ItemType Directory -Force -Path $installDir | Out-Null

$release = Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/releases/latest" -Headers @{ 'User-Agent' = 'codex-switch-installer' }
$asset = $release.assets | Where-Object { $_.name -eq 'codex-switch.exe' } | Select-Object -First 1
if (-not $asset) {
    throw "codex-switch.exe asset not found in latest release of $repo"
}
if ($asset.browser_download_url -notlike "https://github.com/$repo/releases/download/*") {
    throw "Refusing unexpected download URL: $($asset.browser_download_url)"
}

Write-Host "Downloading $($asset.name) ($($release.tag_name))..."
Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $exePath -UseBasicParsing

$startMenu = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Codex Switch.lnk'
$oldMenu = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\codex-switch.lnk'
Remove-Item $oldMenu -ErrorAction SilentlyContinue
$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($startMenu)
$shortcut.TargetPath = $exePath
$shortcut.WorkingDirectory = $installDir
$shortcut.IconLocation = "$exePath,0"
$shortcut.Save()

Write-Host "Installed Codex Switch to $exePath"
Write-Host "Start Menu shortcut created at $startMenu"
