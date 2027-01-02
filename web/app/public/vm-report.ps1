# Sends this server's Windows version and installed updates to Berite, and nothing else.
# C:\ProgramData\Berite\vm.json, for Administrators and SYSTEM only, has the address and the token Berite showed when the
# VM was added: {"url": "https://berite.example.org", "token": "brt_..."}
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = 'Tls12' # Windows Server 2016 starts with an older one
$conf = Get-Content "$env:ProgramData\Berite\vm.json" | ConvertFrom-Json
$win = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$name = (Get-CimInstance Win32_OperatingSystem).Caption.Trim()
$lines = @("windows`t$name`t$($win.CurrentBuildNumber)`t$($win.UBR)`t$($win.InstallationType)`t$env:PROCESSOR_ARCHITECTURE")
$lines += Get-HotFix | Where-Object HotFixID -Match '^KB\d+$' | ForEach-Object { "kb`t$($_.HotFixID)" }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $lines += 'reboot' }
$body = [Text.Encoding]::UTF8.GetBytes(($lines -join "`n") + "`n")
Invoke-RestMethod -Method Post -Uri "$($conf.url.TrimEnd('/'))/v1/vms/report" -Headers @{ Authorization = "Bearer $($conf.token)" } -ContentType 'text/plain' -Body $body
