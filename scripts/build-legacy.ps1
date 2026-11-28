param(
    [ValidateSet('x64', 'x86')]
    [string]$Arch = 'x64'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$bin = Join-Path $root 'bin'
$singbox = Join-Path $bin 'sing-box'
$legacy = Join-Path $bin ("sing-box-legacy-" + $(if ($Arch -eq 'x86') { '386' } else { 'amd64' }))
$backup = Join-Path $bin 'sing-box.__backup'
$hidden = @('wireguard.exe', 'wg.exe', 'wintun.dll', 'tunnel.dll', 'openvpn', 'winsw')
$moved = @()

if (-not (Test-Path $legacy)) {
    throw "Missing $legacy. Prepare legacy sing-box binaries first."
}

if (Test-Path $backup) {
    Remove-Item -Recurse -Force $backup
}

try {
    Move-Item $singbox $backup
    Copy-Item $legacy $singbox -Recurse

    if ($Arch -eq 'x86') {
        foreach ($name in $hidden) {
            $path = Join-Path $bin $name
            if (Test-Path $path) {
                $disabled = "$path.x64-disabled"
                Move-Item $path $disabled
                $moved += @($path, $disabled)
            }
        }
    }

    & npm.cmd run "build:win:$Arch"
    if ($LASTEXITCODE -ne 0) {
        throw "electron-builder failed with exit code $LASTEXITCODE."
    }
}
finally {
    if (Test-Path $backup) {
        if (Test-Path $singbox) {
            Remove-Item -Recurse -Force $singbox
        }
        Move-Item $backup $singbox
    }
    for ($i = 0; $i -lt $moved.Count; $i += 2) {
        if (Test-Path $moved[$i + 1]) {
            Move-Item $moved[$i + 1] $moved[$i]
        }
    }
}
