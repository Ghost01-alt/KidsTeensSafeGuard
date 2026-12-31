<#
  Kids/Teens SafeGuard 4.0.1 repair script
  Run in Windows PowerShell as Administrator.

  Usage (right-click Start > Terminal (Admin) / Windows PowerShell (Admin)):
    powershell -ExecutionPolicy Bypass -File .\fix-safeguard.ps1 -ExePath "C:\Users\<you>\Downloads\KidsTeensSafeGuard-4.0.1.exe"

  What it does:
    1. Checks it is running as Administrator.
    2. Stops any running SafeGuard and the old scheduled tasks.
    3. Copies the 4.0.1 program to C:\Program Files\KidsTeensSafeGuard\KidsTeensSafeGuard.exe
       (keeps C:\ProgramData\KidsTeensSafeGuard, which holds the pairing).
    4. Runs KidsTeensSafeGuard.exe --repair, which re-creates the SYSTEM start task
       (at boot, at sign-in, and every 5 minutes) and starts it.
       If the SYSTEM task is still missing, this script registers it with PowerShell itself.
    5. Prints the task status, last result, running processes, and the end of the log.
  It downloads nothing.
#>
param(
    [string]$ExePath = ""
)

$ErrorActionPreference = "Continue"
$InstallDir = Join-Path $env:ProgramFiles "KidsTeensSafeGuard"
$InstallExe = Join-Path $InstallDir "KidsTeensSafeGuard.exe"
$DataDir    = Join-Path $env:ProgramData "KidsTeensSafeGuard"
$LogFile    = Join-Path $DataDir "safeguard.log"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "This script must be run as Administrator." -ForegroundColor Red
    Write-Host "Close this window, right-click the Start button, choose 'Terminal (Admin)' or 'Windows PowerShell (Admin)', click Yes, and run it again."
    exit 1
}

if (-not $ExePath) {
    $candidates = @(
        (Join-Path $PSScriptRoot "KidsTeensSafeGuard-4.0.1.exe"),
        (Join-Path $PSScriptRoot "KidsTeensSafeGuard.exe"),
        $InstallExe
    )
    foreach ($c in $candidates) { if ($c -and (Test-Path $c)) { $ExePath = $c; break } }
}
if (-not $ExePath -or -not (Test-Path $ExePath)) {
    Write-Host "Could not find the SafeGuard 4.0.1 program file." -ForegroundColor Red
    Write-Host "Download it from the website (the Download for Windows button), then run:"
    Write-Host '  powershell -ExecutionPolicy Bypass -File .\fix-safeguard.ps1 -ExePath "C:\Users\<you>\Downloads\KidsTeensSafeGuard.exe"'
    exit 1
}
$ExePath = (Resolve-Path $ExePath).Path
Write-Host "Using program file: $ExePath"

Write-Host "`n[1/5] Stopping old SafeGuard tasks and processes..."
foreach ($tn in @("KidsTeensSafeGuard", "KidsTeensSafeGuardTray")) {
    schtasks /End /TN $tn 2>$null | Out-Null
}
Get-Process -Name "KidsTeensSafeGuard*" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2

Write-Host "[2/5] Copying program to $InstallExe ..."
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
if ($ExePath -ne $InstallExe) {
    $copied = $false
    for ($i = 0; $i -lt 10; $i++) {
        try { Copy-Item -Path $ExePath -Destination $InstallExe -Force -ErrorAction Stop; $copied = $true; break }
        catch { Start-Sleep -Seconds 1 }
    }
    if (-not $copied) {
        Write-Host "Could not copy the program file. Restart the computer and run this script again." -ForegroundColor Red
        exit 1
    }
}

if (-not (Test-Path (Join-Path $DataDir "device.json"))) {
    Write-Host "Note: no saved pairing (device.json) was found in $DataDir." -ForegroundColor Yellow
    Write-Host "If this computer was never activated, run the downloaded KidsTeensSafeGuard.exe as administrator instead; it asks for the activation key from your parent account." -ForegroundColor Yellow
}

Write-Host "[3/5] Running --repair (re-creates the start task and starts it)..."
$p = Start-Process -FilePath $InstallExe -ArgumentList "--repair" -PassThru
$null = $p.Handle
$p.WaitForExit()
Write-Host "--repair exit code: $($p.ExitCode)"

$task = Get-ScheduledTask -TaskName "KidsTeensSafeGuard" -ErrorAction SilentlyContinue
$isSystem = $task -and ($task.Principal.UserId -in @("SYSTEM", "NT AUTHORITY\SYSTEM", "S-1-5-18")) -and ($task.Principal.RunLevel -eq "Highest")
if (-not $isSystem) {
    Write-Host "SYSTEM task is missing or incorrect. Registering it with PowerShell..." -ForegroundColor Yellow
    & {
    $ErrorActionPreference = 'Stop'
    try {
        Import-Module ScheduledTasks -ErrorAction Stop
        $exe = $InstallExe
        $work = $InstallDir
        $action = New-ScheduledTaskAction -Execute $exe -Argument '--service' -WorkingDirectory $work
        $boot = New-ScheduledTaskTrigger -AtStartup
        $logon = New-ScheduledTaskTrigger -AtLogOn
        $watch = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5)
        $watch.Repetition.Interval = 'PT5M'
            $watch.Repetition.StopAtDurationEnd = $false
        $principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -RestartCount 255 -RestartInterval (New-TimeSpan -Minutes 1)
        $settings.RunOnlyIfNetworkAvailable = $false
        $settings.RunOnlyIfIdle = $false
        $settings.Hidden = $false
        Register-ScheduledTask -TaskName 'KidsTeensSafeGuard' -Action $action -Trigger @($boot, $logon, $watch) -Principal $principal -Settings $settings -Description 'Kids/Teens SafeGuard parental control service (runs as SYSTEM). Starts at boot and sign-in, and is checked every 5 minutes.' -Force -ErrorAction Stop | Out-Null
        Write-Output 'PowerShell registered Kids/Teens SafeGuard SYSTEM task.'
    
    } catch {
        Write-Output ('PowerShell task registration failed: ' + $_.Exception.Message)
        Write-Host 'Could not register the SYSTEM task.' -ForegroundColor Red
    }
    
    }
}


# If SafeGuard's proxy setting is still present but nothing is listening, disable it
# so that browsing works while the service is being repaired.
function Clear-DeadSafeGuardProxy {
    $client = New-Object System.Net.Sockets.TcpClient
    $listening = $false
    try {
        $async = $client.BeginConnect("127.0.0.1", 8080, $null, $null)
        if ($async.AsyncWaitHandle.WaitOne(1000)) {
            $client.EndConnect($async)
            $listening = $true
        }
    } catch {} finally { $client.Close() }
    if ($listening) { return }
    $keys = @("Registry::HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings")
    Get-ChildItem "Registry::HKEY_USERS" -ErrorAction SilentlyContinue | Where-Object {
        $_.PSChildName -match '^S-1-(5-21|12-1)-' -and $_.PSChildName -notlike '*_Classes'
    } | ForEach-Object {
        $keys += "Registry::HKEY_USERS\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    }
    foreach ($key in $keys) {
        try {
            $settings = Get-ItemProperty -LiteralPath $key -ErrorAction Stop
            if ($settings.ProxyEnable -eq 1 -and [string]$settings.ProxyServer -match '(127\.0\.0\.1|localhost):8080') {
                Set-ItemProperty -LiteralPath $key -Name ProxyEnable -Value 0 -Type DWord -ErrorAction Stop
            }
            $conn = "$key\Connections"
            $data = Get-ItemProperty -LiteralPath $conn -Name DefaultConnectionSettings -ErrorAction SilentlyContinue
            if ($data -and $data.DefaultConnectionSettings -is [byte[]]) {
                [byte[]]$bytes = $data.DefaultConnectionSettings
                if ($bytes.Length -ge 16) {
                    $len = [BitConverter]::ToInt32($bytes, 12)
                    if ($len -gt 0 -and (16 + $len) -le $bytes.Length) {
                        $server = [Text.Encoding]::ASCII.GetString($bytes, 16, $len)
                        if ($server -match '(127\.0\.0\.1|localhost):8080') {
                            $bytes[8] = [byte]($bytes[8] -band 0xFD)
                            Set-ItemProperty -LiteralPath $conn -Name DefaultConnectionSettings -Value $bytes -Type Binary -ErrorAction Stop
                        }
                    }
                }
            }
        } catch {}
    }
    Write-Host "Disabled leftover SafeGuard proxy settings while the local proxy was stopped."
}

Clear-DeadSafeGuardProxy

Write-Host "[4/5] Making sure the task is started..."
schtasks /Run /TN "KidsTeensSafeGuard" | Out-Null
Start-Sleep -Seconds 8

Write-Host "`n[5/5] Results"
Write-Host "--- Scheduled task KidsTeensSafeGuard ---"
schtasks /Query /TN "KidsTeensSafeGuard" /V /FO LIST | Select-String -Pattern "TaskName|Status|Last Run Time|Last Result|Task To Run|Run As User|Scheduled Task State|Next Run Time"
Write-Host "--- Scheduled task KidsTeensSafeGuardTray ---"
schtasks /Query /TN "KidsTeensSafeGuardTray" /FO LIST | Select-String -Pattern "TaskName|Status"
Write-Host "--- Task triggers / account (XML) ---"

$task = Get-ScheduledTask -TaskName "KidsTeensSafeGuard" -ErrorAction SilentlyContinue
if ($task) {
    Write-Host "Run as: $($task.Principal.UserId) | Run level: $($task.Principal.RunLevel) | State: $($task.State)"
    $task.Triggers | ForEach-Object { Write-Host "Trigger: $($_.CimClass.CimClassName) | Repetition: $($_.Repetition.Interval)" }
}
$xml = schtasks /Query /TN "KidsTeensSafeGuard" /XML 2>$null
if ($xml) { ($xml | Select-String -Pattern "BootTrigger|LogonTrigger|<Interval>|UserId|MultipleInstancesPolicy|ExecutionTimeLimit") | ForEach-Object { $_.Line.Trim() } } else { Write-Host "TASK NOT FOUND" -ForegroundColor Red }
Write-Host "--- Running SafeGuard processes ---"
Get-Process -Name "KidsTeensSafeGuard*" -ErrorAction SilentlyContinue | Select-Object Id, ProcessName, StartTime | Format-Table -AutoSize
Write-Host "--- User proxy settings ---"
Get-ChildItem "Registry::HKEY_USERS" -ErrorAction SilentlyContinue | Where-Object {
    $_.PSChildName -match '^S-1-(5-21|12-1)-' -and $_.PSChildName -notlike '*_Classes'
} | ForEach-Object {
    $proxy = Get-ItemProperty -LiteralPath "Registry::HKEY_USERS\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue
    if ($proxy) { Write-Host "$($_.PSChildName): ProxyEnable=$($proxy.ProxyEnable) ProxyServer=$($proxy.ProxyServer)" }
}
Write-Host "--- Last 30 lines of $LogFile ---"
if (Test-Path $LogFile) { Get-Content $LogFile -Tail 30 } else { Write-Host "Log file not found yet." }
if (-not $task) {
    Write-Host "`nREPAIR FAILED: the KidsTeensSafeGuard scheduled task does not exist." -ForegroundColor Red
    exit 1
} elseif ($task.Principal.UserId -notin @("SYSTEM", "NT AUTHORITY\SYSTEM", "S-1-5-18")) {
    Write-Host "`nREPAIR FAILED: the scheduled task does not run as SYSTEM." -ForegroundColor Red
    exit 1
}
# Ensure Start Menu shortcut "SafeGuard Menu" exists
try {
    $lnk = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\SafeGuard Menu.lnk"
    $ws = New-Object -ComObject WScript.Shell
    $sc = $ws.CreateShortcut($lnk)
    $sc.TargetPath = $InstallExe
    $sc.Arguments = "--menu"
    $sc.WorkingDirectory = $InstallDir
    $sc.Description = "Open Kids/Teens SafeGuard Menu"
    $sc.Save()
    Write-Host "Start Menu shortcut ready: $lnk"
} catch {
    Write-Host "Warning: could not create Start Menu shortcut: $($_.Exception.Message)" -ForegroundColor Yellow
}
Write-Host "`nDone. On the website, the computer should show Online within about a minute."
Write-Host "You can open the SafeGuard menu anytime from Start Menu -> SafeGuard Menu, or right-click the tray icon -> Open menu."
