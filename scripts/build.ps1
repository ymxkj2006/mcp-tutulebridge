# Cross-build tutulebridge and write SHA256SUMS.
# windows/amd64 is the Wails GUI build (double-click window, no console);
# other targets are CLI builds (panel in browser) until GUI is verified there.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root 'dist'
Push-Location $root
New-Item -ItemType Directory -Force $dist | Out-Null
$env:GOPROXY = 'off'; $env:GOSUMDB = 'off'
node cmd\tutulebridge\frontend\sync.js
if ($LASTEXITCODE -ne 0) { throw 'frontend sync failed' }
$targets = @(
  @{os='windows'; arch='amd64'; ext='.exe'; gui=$true},
  @{os='windows'; arch='arm64'; ext='.exe'; gui=$false},
  @{os='linux';   arch='amd64'; ext='';     gui=$false},
  @{os='linux';   arch='arm64'; ext='';     gui=$false},
  @{os='darwin';  arch='amd64'; ext='';     gui=$false},
  @{os='darwin';  arch='arm64'; ext='';     gui=$false}
)
$sums = @('# tutulebridge-windows-amd64.exe = Wails GUI build; other targets = CLI build')
foreach ($t in $targets) {
  $name = "tutulebridge-$($t.os)-$($t.arch)$($t.ext)"
  $out = Join-Path $dist $name
  $env:GOOS = $t.os; $env:GOARCH = $t.arch; $env:CGO_ENABLED = '0'
  if ($t.os -eq 'windows') {
    # Embed rabbit logo as exe icon via rsrc (multi-size ico).
    rsrc -arch $t.arch -ico assets\icon.ico -o cmd\tutulebridge\rsrc.syso
    if ($LASTEXITCODE -ne 0) { throw 'rsrc icon embed failed' }
  }
  if ($t.gui) {
    go build -trimpath -tags 'gui desktop production' -ldflags '-H windowsgui -s -w' -o $out ./cmd/tutulebridge
  } else {
    go build -trimpath -ldflags '-s -w' -o $out ./cmd/tutulebridge
  }
  Remove-Item cmd\tutulebridge\rsrc.syso -Force -ErrorAction SilentlyContinue
  if ($LASTEXITCODE -ne 0) { throw "build failed: $name" }
  $hash = (Get-FileHash $out -Algorithm SHA256).Hash.ToLower()
  $sums += "$hash  $name"
  Write-Output "$name $hash"
}
Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue
$sums | Out-File (Join-Path $dist 'SHA256SUMS.txt') -Encoding ascii
Pop-Location
Write-Output "dist: $dist"
