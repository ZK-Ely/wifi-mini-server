# deploy.ps1 —— Windows 一键部署到已开启 ADB 的随身 WiFi（ARMv7）
# 用法: powershell -ExecutionPolicy Bypass -File scripts\deploy.ps1 -DeviceToken <DEVICE_TOKEN> [-Adb path\adb.exe] [-NoStart]
param(
  [Parameter(Mandatory=$true)][string]$DeviceToken,
  [string]$Adb = "",
  [switch]$NoStart
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Dist = Join-Path $Root "dist"
if (-not $Adb) {
  $c = @("adb.exe", (Get-Command adb -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source), (Join-Path $Root "..\zxw-firmware-toolbox\adb.exe")) | Where-Object { $_ -and (Test-Path $_) }
  if (-not $c) { throw "未找到 adb.exe，请用 -Adb 指定" }
  $Adb = $c[0]
}
function Run-Adb([string[]]$a) { & $Adb @a }
$uname = (Run-Adb @("shell","uname -a") | Out-String).Trim()
Write-Host "Device: $uname"
if ($uname -notmatch "armv7l") { throw "ADB 设备不是 ARMv7 随身 WiFi，已中止" }
$remote = "/mnt/userdata/msrv"
Run-Adb @("shell","mkdir -p $remote") | Out-Null
foreach ($f in @("msvd","wss_client","global.sh")) {
  $p = Join-Path $Dist $f
  if (-not (Test-Path $p)) { throw "缺少构建产物 $p，请先运行 scripts/build.sh" }
  Run-Adb @("push", $p, "$remote/$f") | Out-Null
}
$conf = @(
  "host=wakeonlan.elysia.living",
  "port=443",
  "path=/device",
  "token=$DeviceToken",
  "ifaces=br0,wlan0-vxd",
  "allow_macs=",
  "ping_interval=30"
) -join "`n"
$tmp = Join-Path $env:TEMP "wss.conf"
Set-Content -LiteralPath $tmp -Value $conf -Encoding ascii -NoNewline
Run-Adb @("push", $tmp, "$remote/wss.conf") | Out-Null
Run-Adb @("shell","chmod 755 $remote/msvd $remote/wss_client $remote/global.sh; chmod 600 $remote/wss.conf") | Out-Null
Run-Adb @("shell","nv set path_sh=$remote; nv set twcloud_enable=0; nv set tw_fota_dm=0; nv set dial_mode=manual_dial; nv save; sync") | Out-Null
Write-Host "已部署到 $remote。"
if (-not $NoStart) {
  Write-Host "重启设备以生效..."
  Run-Adb @("shell","/sbin/reboot") | Out-Null
}
