# Wazuh active response for Windows: stops a clearly malicious program and leaves unclear cases running.
$j = [Console]::In.ReadLine() | ConvertFrom-Json
if ($j.command -ne 'add') { exit }
$a = $j.parameters.alert; $rule = $a.rule.id; $n = $a.data.win_net; $e = $a.data.win.eventdata
if ($n) { $id = [int]$n.pid; $exe = $n.exe; $ip = $n.remote_ip; $text = '' }
elseif ($e) { $id = [Convert]::ToInt32($e.newProcessId, 16); $exe = $e.newProcessName; $ip = ''; $text = $e.commandLine } else { exit }
$private = '^(0\.|10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|::1?$|fe80:|f[cd][0-9a-f]{2}:|::ffff:)'
$why = ''
if ($rule -eq '119994') { $why = "known malicious address $ip" }
elseif ($rule -eq '119993' -and $ip -and $ip -notmatch $private) { $why = 'shell connected straight to the internet' }
elseif ($rule -eq '119992' -and $text -match '\.ssh[\\/]id_|client\.keys|\.aws[\\/]credentials|\.kdbx|\.pem\b|\.p12\b|\.pfx\b|[\\/]\.env\b|Login Data|NTUSER\.DAT|ntds\.dit') { $why = 'key or password file uploaded' }
$word = 'REVIEW'; $result = 'no clear sign of malice, left running'
if ($why) {
  $word = 'LATE'; $result = 'already finished'
  $p = Get-Process -Id $id -ErrorAction SilentlyContinue
  if ($p -and $p.Path -eq $exe) { & taskkill.exe /PID $id /T /F | Out-Null; if ($LASTEXITCODE -eq 0) { $word = 'STOPPED'; $result = 'program stopped' } else { $result = 'could not be stopped' } }
}
$line = "$((Get-Date).ToString('MMM dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)) $env:COMPUTERNAME exfil-stop: $word rule=$rule pid=$id program=$exe address=$ip reason=$why result=$result"
Add-Content -Path (Join-Path $PSScriptRoot '..\active-responses.log') -Value $line -Encoding ASCII
