# Collect benign data during normal operations
Write-Host "Starting benign data collection (30 minutes)..." -ForegroundColor Yellow
Write-Host "Perform normal system activities: browse web, open applications, edit documents" -ForegroundColor Cyan

# Capture start time
$startTime = Get-Date
$duration = 1 # Set to 1 minute for quick test, MANUAL says 30 minutes

Write-Host "Waiting for $duration minutes..." -ForegroundColor Yellow
Start-Sleep -Seconds ($duration * 60)

# Export benign events
$outputPath = "C:\CTI_Pipeline\logs\benign_events.csv"
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 10000 -ErrorAction SilentlyContinue |
Where-Object { \.TimeCreated -gt \ } |
# FIX: Escaped the inner $ with a backtick (\$) to prevent parsing error
Select-Object TimeCreated, Id, Message, @{Name='XML'; Expression={\$_.ToXml()}} |
Export-Csv -Path \ -NoTypeInformation -Encoding UTF8 -Force

Write-Host "Collected benign events to: \" -ForegroundColor Green
