#Requires -Version 5.1
#Requires -PSEdition Desktop
<#
.SYNOPSIS
    Installs the backup helper: a scheduled task that runs approved disk backups as SYSTEM.

.DESCRIPTION
    Run it in an elevated Windows PowerShell on the computer to back up. It is off until you do. It copies
    backup-helper.ps1 to "C:\Program Files\ContextBridge Backup Helper", which only administrators can change,
    writes the disks and repositories you name to policy.json there, and registers a task without a schedule.
    The agent's user may start that task, and nothing else about it.

    Run it again with other values to change them; the policy is replaced, not added to. Take the disk IDs from
    the list_disks tool. Each repository's drive must be connected, because its disk is recorded too: another
    drive that later gets the same letter is refused.

.EXAMPLE
    .\scripts\install-backup-helper.ps1 -Source disk_0123456789abcdef01234567 -Repository 'D:\WindowsImageBackup'
.EXAMPLE
    .\scripts\install-backup-helper.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [string[]]$Source = @(),
    [string[]]$Repository = @(),
    [long]$MinFreeBytes = 10GB,
    # The account the agent runs as. Default: the one running this script.
    [string]$AgentUser = '',
    [switch]$Uninstall,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$taskName = 'ContextBridge Backup Helper'
if (-not [Environment]::Is64BitProcess) { throw 'Use the 64-bit Windows PowerShell.' }
# Not $env:ProgramFiles, which the user's own environment can change.
$folder = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'ContextBridge Backup Helper'
$state = Join-Path $folder 'state'

. (Join-Path $PSScriptRoot 'backup-helper.ps1')
$ErrorActionPreference = 'Stop'

if (-not $DryRun -and -not (Test-Administrator)) {
    throw 'This needs an elevated PowerShell (Run as administrator).'
}

function Assert-Idle {
    $task = Get-ScheduledTask -TaskPath '\' -TaskName $taskName -ErrorAction SilentlyContinue
    if ($task -and $task.State -eq 'Running') { throw 'A backup is running. Wait until it ends, or cancel it first.' }
    $task
}

if ($Uninstall) {
    if ($DryRun) { Write-Output "Would remove the task '$taskName' and $folder. Backups are kept."; return }
    if (Assert-Idle) { Unregister-ScheduledTask -TaskPath '\' -TaskName $taskName -Confirm:$false }
    if (Test-Path -LiteralPath $folder) { Remove-Item -LiteralPath $folder -Recurse -Force }
    Write-Output "Removed the task '$taskName' and $folder. Backups were not touched."
    return
}

if ($Source.Count -eq 0 -or $Repository.Count -eq 0) { throw 'Name at least one -Source and one -Repository.' }
if ($MinFreeBytes -lt 0) { throw '-MinFreeBytes cannot be negative.' }
$account = if ($AgentUser) { New-Object System.Security.Principal.NTAccount($AgentUser) } else {
    [System.Security.Principal.WindowsIdentity]::GetCurrent().User }
$sid = $account.Translate([System.Security.Principal.SecurityIdentifier]).Value
if ($sid -notmatch '^S-1-5-21-|^S-1-12-1-') { throw "-AgentUser must be one user account, not a group or a system account ($sid)." }

$disks = @(Get-Disks)
foreach ($id in $Source) {
    if (@($disks | Where-Object { $_.Id -ceq $id }).Count -ne 1) { throw "No connected disk has the ID $id. See list_disks." }
}
$approved = @(foreach ($path in $Repository) {
    $path = $path.TrimEnd('\')
    if ($path -notmatch "^[A-Za-z]:\\$ImageFolder\z") { throw "$path must be $ImageFolder at the top of a drive, such as D:\$ImageFolder." }
    $letter = $path.Substring(0, 1).ToUpperInvariant()
    $holding = @($disks | Where-Object { @($_.Partitions | Where-Object { $_.Letter -ceq $letter }).Count -gt 0 })
    if ($holding.Count -ne 1) { throw "Drive ${letter}: is not connected." }
    if (-not $holding[0].Id) { throw "The disk of drive ${letter}: has no unique hardware ID, so it could be mistaken for another." }
    if ($Source -ccontains $holding[0].Id) { throw "Drive ${letter}: is on a disk that would be backed up. One failure would lose both." }
    [ordered]@{ path = "${letter}:\$ImageFolder"; disk_id = $holding[0].Id }
})
$policy = [ordered]@{
    version = 1; sources = @($Source); repositories = $approved; min_free_bytes = $MinFreeBytes
} | ConvertTo-Json -Depth 4

$powershell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
$arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + (Join-Path $folder 'backup-helper.ps1') + '" $(Arg0)'
# SYSTEM and administrators: everything. The agent's user: read the task and run it.
$taskRights = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;$sid)"

if ($DryRun) {
    [pscustomobject]@{
        TaskName = $taskName; Execute = $powershell; Arguments = $arguments; RunsAs = 'SYSTEM'
        StartedBy = $sid; Folder = $folder; Policy = $policy
    } | Format-List
    return
}

[void](Assert-Idle)
# Without inherited rights, and owned by administrators. The agent's user may read, to report on a job.
function Set-Rights([string]$Path, [string]$Inherit) {
    $acl = if ($Inherit) { New-Object System.Security.AccessControl.DirectorySecurity } else {
        New-Object System.Security.AccessControl.FileSecurity }
    $acl.SetSecurityDescriptorSddlForm("O:BAG:BAD:P(A;$Inherit;FA;;;SY)(A;$Inherit;FA;;;BA)(A;$Inherit;0x1200a9;;;$sid)")
    Set-Acl -LiteralPath $Path -AclObject $acl
}
foreach ($path in $folder, $state) {
    [void][System.IO.Directory]::CreateDirectory($path)
    Set-Rights $path 'OICI'
}
$script = Join-Path $folder 'backup-helper.ps1'
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'backup-helper.ps1') -Destination $script -Force
[System.IO.File]::WriteAllText((Join-Path $folder 'policy.json'), $policy)
foreach ($path in $script, (Join-Path $folder 'policy.json')) { Set-Rights $path '' }
[void](Read-Policy (Join-Path $folder 'policy.json'))
foreach ($path in $folder, $state, $script, (Join-Path $folder 'policy.json')) {
    if (-not (Test-Trusted $path)) { throw "$path can be changed by others than administrators; the helper would refuse to run." }
}

$task = New-ScheduledTask -Action (New-ScheduledTaskAction -Execute $powershell -Argument $arguments) `
    -Principal (New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest) `
    -Settings (New-ScheduledTaskSettingsSet -MultipleInstances Parallel -ExecutionTimeLimit ([TimeSpan]::Zero) `
        -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries) `
    -Description 'Runs disk backups approved in policy.json for the ContextBridge agent. It has no schedule.'
[void](Register-ScheduledTask -TaskPath '\' -TaskName $taskName -InputObject $task -Force)
$service = New-Object -ComObject Schedule.Service
$service.Connect()
$service.GetFolder('\').GetTask($taskName).SetSecurityDescriptor($taskRights, 0)

Write-Output "Installed the task '$taskName' and $folder."
Write-Output "Helper SHA-256: $((Get-FileHash -LiteralPath $script -Algorithm SHA256).Hash)"
Write-Output 'It runs only when the agent asks for a backup, which needs backup.create: true in the agent config.'
