#Set output path
$outputPath = "C:\CTI_Pipeline\logs\sysmon_events.csv"

# Ensure directory exists
New-Item -ItemType Directory -Force -Path "C:\CTI_Pipeline\logs"

#Export all Sysmon events
Write-Host "Exporting Sysmon events..." -ForegroundColor Yellow
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 50000 -ErrorAction SilentlyContinue |
# FIX: Escaped the inner $ with a backtick (\$) to prevent parsing error
Select-Object TimeCreated, Id, Message, @{Name='XML'; Expression={\$_.ToXml()}} |
# Added -Force parameter for robustness against existing files
Export-Csv -Path \ -NoTypeInformation -Encoding UTF8 -Force

Write-Host "Exported to: \" -ForegroundColor Green

# FIX: Isolated the Import-Csv count logic to a separate variable to prevent the access/scope error
$eventCount = (Import-Csv -Path \ -ErrorAction SilentlyContinue).Count
Write-Host "Total events exported: $eventCount" -ForegroundColor Cyan
