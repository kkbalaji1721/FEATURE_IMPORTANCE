# This simulates MITRE ATT&CK techniques
Write-Host "Simulating malicious activities..." -ForegroundColor Red

# [cite_start]T1059.003: Command and Scripting Interpreter: Windows Command Shell [cite: 497, 523]
cmd.exe /c "whoami && ipconfig && net user"
# [cite_start]T1082: System Information Discovery [cite: 498, 499, 528]
systeminfo
wmic computersystem get domain
# [cite_start]T1083: File and Directory Discovery [cite: 500, 533]
dir C:\Users /s /b
# [cite_start]T1016: System Network Configuration Discovery [cite: 501, 502, 538]
nslookup google.com
netstat -ano
# [cite_start]T1033: System Owner/User Discovery [cite: 504, 545]
query user
# [cite_start]T1046: Network Service Scanning (simulated) [cite: 506]
Test-NetConnection -ComputerName "127.0.0.1" -Port 445

# Export malicious events (captured after simulation)
$outputPath = "C:\CTI_Pipeline\logs\malicious_events.csv"
# Get latest events after simulation
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 1000 -ErrorAction SilentlyContinue |
Select-Object -First 500 TimeCreated, Id, Message, @{Name='XML'; Expression={\$_.ToXml()}} | # FIX APPLIED HERE
Export-Csv -Path \ -NoTypeInformation -Encoding UTF8 -Force

Write-Host "Collected simulated malicious events to: \" -ForegroundColor Green
