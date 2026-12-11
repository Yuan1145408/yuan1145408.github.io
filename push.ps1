# 一键上传到 GitHub
# 用法: powershell -ExecutionPolicy Bypass -File push.ps1 "commit message"
param(
    [string]$Message = "update site"
)

$ErrorActionPreference = "Stop"
$repo = "D:\yuan1145408.github.io-main"

# openssl 后端：schannel 在本机 TLS 握手上会失败
$GITOPTS = @("-c", "http.sslBackend=openssl", "-c", "credential.helper=")

Write-Host "[1/5] check network" -ForegroundColor Cyan
try {
    Invoke-WebRequest -Uri "https://api.github.com" -UseBasicParsing -TimeoutSec 10 | Out-Null
    Write-Host "      network ok" -ForegroundColor Green
} catch {
    Write-Host "      cannot reach github.com" -ForegroundColor Red
    Write-Host "      check network or enable proxy, then retry" -ForegroundColor Yellow
    exit 1
}

Write-Host "[2/5] set remote" -ForegroundColor Cyan
$token = (gh auth token).Trim()
$url = "https://x-access-token:" + $token + "@github.com/Yuan1145408/yuan1145408.github.io.git"
git -C $repo remote set-url origin $url 2>&1 | Out-Null

Write-Host "[3/5] commit" -ForegroundColor Cyan
git -C $repo add -A
$changed = (git -C $repo status --porcelain | Measure-Object).Count
if ($changed -eq 0) {
    Write-Host "      nothing to commit" -ForegroundColor Yellow
} else {
    git -C $repo -c user.name="Yuan1145408" -c user.email="yuan1145408@users.noreply.github.com" commit -m $Message
    Write-Host ('      committed ' + $changed + ' file(s)') -ForegroundColor Green
}

Write-Host "[4/5] push" -ForegroundColor Cyan
$ok = $false
for ($i = 1; $i -le 3; $i++) {
    git -C $repo @GITOPTS push origin main 2>&1 | Out-Null
    if ($LASTEXITCODE -eq 0) { $ok = $true; break }
    Write-Host ('      attempt ' + $i + ' failed, retrying') -ForegroundColor Yellow
    Start-Sleep -Seconds 4
}
if (-not $ok) {
    Write-Host "      push failed after 3 attempts" -ForegroundColor Red
    exit 1
}

Write-Host "[5/5] verify" -ForegroundColor Cyan
$local = (git -C $repo rev-parse HEAD).Trim()
$remote = ((git -C $repo @GITOPTS ls-remote origin main) -split '\s+')[0]
if ($local -eq $remote) {
    Write-Host "      sync ok" -ForegroundColor Green
    Write-Host ('      ' + $local) -ForegroundColor DarkGray
} else {
    Write-Host "      mismatch" -ForegroundColor Red
    exit 1
}

Write-Host ""
Write-Host "done - Pages rebuilds in 1-2 minutes" -ForegroundColor Green
Write-Host "https://github.com/Yuan1145408/yuan1145408.github.io" -ForegroundColor Cyan
