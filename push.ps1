# 一键上传到 GitHub
# 用法: powershell -ExecutionPolicy Bypass -File push.ps1 "commit message"
param(
    [string]$Message = "update site"
)

$ErrorActionPreference = "Stop"
$repo = "D:\yuan1145408.github.io-main"

Write-Host "[1/5] check network" -ForegroundColor Cyan
$online = $false
try {
    Invoke-WebRequest -Uri "https://api.github.com" -UseBasicParsing -TimeoutSec 10 | Out-Null
    $online = $true
} catch {
    $err = $_.Exception.Message
    Write-Host ('      cannot reach github.com - ' + $err) -ForegroundColor Red
    Write-Host "      check network or enable proxy, then retry" -ForegroundColor Yellow
    exit 1
}
if ($online) { Write-Host "      network ok" -ForegroundColor Green }

Write-Host "[2/5] check auth" -ForegroundColor Cyan
gh auth status 2>&1 | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Host "      not logged in, run: gh auth login" -ForegroundColor Red
    exit 1
}
Write-Host "      auth ok" -ForegroundColor Green

Write-Host "[3/5] set remote" -ForegroundColor Cyan
$token = (gh auth token).Trim()
$url = "https://x-access-token:" + $token + "@github.com/Yuan1145408/yuan1145408.github.io.git"
git -C $repo remote set-url origin $url 2>&1 | Out-Null

Write-Host "[4/5] commit" -ForegroundColor Cyan
git -C $repo add -A
$changed = (git -C $repo status --porcelain | Measure-Object).Count
if ($changed -eq 0) {
    Write-Host "      nothing to commit" -ForegroundColor Yellow
} else {
    git -C $repo -c user.name="Yuan1145408" -c user.email="yuan1145408@users.noreply.github.com" commit -m $Message
    Write-Host ('      committed ' + $changed + ' file(s)') -ForegroundColor Green
}

Write-Host "[5/5] push" -ForegroundColor Cyan
git -C $repo branch -M main
git -C $repo push origin main
if ($LASTEXITCODE -ne 0) {
    Write-Host "      push failed" -ForegroundColor Red
    exit 1
}
Write-Host "      pushed" -ForegroundColor Green
Write-Host ""
Write-Host "done - Pages rebuilds in 1-2 minutes" -ForegroundColor Green
Write-Host "https://github.com/Yuan1145408/yuan1145408.github.io" -ForegroundColor Cyan
