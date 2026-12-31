<#
.SYNOPSIS
    Runs one approved disk backup as SYSTEM, for a ContextBridge agent that has no administrator rights.

.DESCRIPTION
    Installed by install-backup-helper.ps1 and started by its scheduled task; see docs/disk-backup-design.md (D8).
    Do not run it from a checkout.

    It trusts nothing the agent says. A request is one short word that names a job, a disk and a drive letter:

        start.<job>.<disk_id>.<letter>      back that disk up to <letter>:\WindowsImageBackup
        verify.<job>.<letter>               read the newest image there again and compare it with what was made
        cancel.<job>                        stop that job

    Which disks and which drives are allowed comes only from policy.json beside this script, and everything is
    checked again here. It runs one program, wbadmin.exe, with arguments it builds itself. It never deletes
    anything in a repository: Windows manages the images it writes.

    After a backup it reads the image back and keeps a SHA-256 of each file in state\manifest-<letter>.json, out
    of reach of whoever could change the image's drive. Verifying compares the image with that.

    The outcome of each job is in state\<job>.json. Exit codes: 0 done, 1 failed, 2 the request was not
    understood or does not apply, 3 the installation is not safe to run.
#>
param([string]$Request = '')

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$HelperVersion = 1
$ImageFolder = 'WindowsImageBackup'
$Marker = '.contextbridge-repository'
$KeepRecords = 50
$HeartbeatSeconds = 5
$StopWaitSeconds = 300
$StopRetrySeconds = 10
$MaxHours = 24
$TrustedSids = @(
    'S-1-5-18',                                                          # SYSTEM
    'S-1-5-32-544',                                                      # Administrators
    'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')    # TrustedInstaller

function Deny-Job([string]$Code, [string]$Message) {
    # Ends the job with a reason the agent can pass on.
    $problem = New-Object System.InvalidOperationException($Message)
    $problem.Data['code'] = $Code
    throw $problem
}

# ------------------------------------------------------------------------------------------ installation

function Test-Trusted([string]$Path) {
    # True when only administrators and Windows itself can change $Path.
    $acl = Get-Acl -LiteralPath $Path
    if ($TrustedSids -notcontains $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value) { return $false }
    # Write, append, attributes, delete, permissions, ownership, and the generic forms of write and all.
    $change = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor
        0x10000000 -bor 0x40000000
    foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        $sid = $rule.IdentityReference.Value
        if ($rule.AccessControlType -ne 'Allow' -or $TrustedSids -contains $sid -or $sid -eq 'S-1-3-0') { continue }
        if (([int]$rule.FileSystemRights -band $change) -ne 0) { return $false }
    }
    $true
}

function Test-Administrator {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    ([System.Security.Principal.WindowsPrincipal]$identity).IsInRole(
        [System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Read-Policy([string]$Path) {
    # Every field is checked: a policy that is not exactly right allows nothing.
    $policy = [System.IO.File]::ReadAllText($Path) | ConvertFrom-Json
    $names = @($policy.PSObject.Properties | ForEach-Object { $_.Name } | Sort-Object) -join ','
    if ($names -cne 'min_free_bytes,repositories,sources,version' -or $policy.version -ne 1) {
        throw 'policy.json is not a version 1 policy'
    }
    $sources = @($policy.sources)
    $repositories = @($policy.repositories)
    if ($sources.Count -eq 0 -or $repositories.Count -eq 0) { throw 'policy.json allows no disk or no repository' }
    foreach ($id in $sources) {
        if ($id -cnotmatch '^disk_[0-9a-f]{24}\z') { throw 'policy.json has a source that is not a disk_id' }
    }
    foreach ($repository in $repositories) {
        if ($repository.path -cnotmatch "^[A-Z]:\\$ImageFolder\z" -or
            $repository.disk_id -cnotmatch '^disk_[0-9a-f]{24}\z') { throw 'policy.json has a wrong repository' }
    }
    if (-not ($policy.min_free_bytes -is [int] -or $policy.min_free_bytes -is [long]) -or $policy.min_free_bytes -lt 0) {
        throw 'policy.json has a wrong min_free_bytes'
    }
    $policy
}

# ----------------------------------------------------------------------------------------------- records

function Get-Now { [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ') }

function Write-State([string]$Name, $Value, [int]$Tries) {
    # Written in place: a reader that keeps the file open would block replacing it. A reader that sees half a
    # record reads it again. Returns whether it was written.
    $bytes = [System.Text.Encoding]::UTF8.GetBytes(($Value | ConvertTo-Json -Compress -Depth 5))
    $path = Join-Path $script:State $Name
    for ($try = 1; $try -le $Tries; $try++) {
        try {
            $file = [System.IO.File]::Open($path, 'OpenOrCreate', 'Write', 'ReadWrite')
            try { $file.SetLength(0); $file.Write($bytes, 0, $bytes.Length) } finally { $file.Dispose() }
            return $true
        } catch [System.IO.IOException] {
            # Progress can wait for the next write; the last one is tried for longer.
            if ($try -lt $Tries) { Start-Sleep -Milliseconds 500 }
        }
    }
    $false
}

function Write-Record($Record, [int]$Tries = 1) {
    $Record['updated_at'] = Get-Now
    [void](Write-State ($Record['job_id'] + '.json') $Record $Tries)
}

function Read-Record([string]$Path) {
    # Write-State empties the file before it writes: what is empty or cut short is read again, for up to a second.
    $found = $null
    for ($try = 1; $null -eq $found; $try++) {
        $file = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
        try { $text = (New-Object System.IO.StreamReader($file)).ReadToEnd() } finally { $file.Dispose() }
        try { $found = $text | ConvertFrom-Json } catch { if ($try -ge 10) { throw } }
        if ($null -eq $found) {
            if ($try -ge 10) { throw "$Path is empty" }
            Start-Sleep -Milliseconds 100
        }
    }
    $record = [ordered]@{}
    foreach ($property in $found.PSObject.Properties) {
        $value = $property.Value
        # PowerShell 7 turns these into dates.
        if ($value -is [DateTime]) { $value = $value.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
        $record[$property.Name] = $value
    }
    $record
}

function Get-RecordFiles {
    @(Get-ChildItem -LiteralPath $script:State -File | Where-Object { $_.Name -cmatch '^[0-9a-f]{32}\.json\z' })
}

function Repair-Records {
    # Called only while holding the lock, so a job still called running was cut off: the computer went down or
    # the task was stopped. wbadmin can outlive the helper, so its own process is stopped the way Windows wants.
    foreach ($file in Get-RecordFiles) {
        try { $record = Read-Record $file.FullName } catch { continue }
        if ($record['state'] -cne 'running') { continue }
        $orphan = $null
        if ($record['process_id']) {
            $orphan = Get-Process -Id $record['process_id'] -ErrorAction SilentlyContinue
            if ($orphan -and ($orphan.ProcessName -ne 'wbadmin' -or
                    $orphan.StartTime.ToUniversalTime().Ticks -ne $record['process_started'])) { $orphan = $null }
        }
        if ($orphan) { Stop-Wbadmin $orphan }
        $record['state'] = 'failed'
        $record['error_code'] = 'interrupted'
        $record['error'] = 'The job was cut off before it finished.'
        $record['finished_at'] = Get-Now
        Write-Record $record 20
    }
    Get-RecordFiles | Sort-Object LastWriteTimeUtc -Descending | Select-Object -Skip $KeepRecords |
        ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force }
    Get-ChildItem -LiteralPath $script:State -File | Where-Object { $_.Name -cmatch '^cancel-[0-9a-f]{32}\z' } |
        ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force }
}

function Open-Lock {
    # One backup at a time. The lock ends with the process that holds it, however it ends.
    try { [System.IO.File]::Open((Join-Path $script:State 'lock'), 'OpenOrCreate', 'ReadWrite', 'None') }
    catch [System.IO.IOException] { $null }
}

# ------------------------------------------------------------------------------------------------- disks

function Get-UsableSerial([string]$Value) {
    # As _usable_serial in hardware.py: disk IDs have to come out the same.
    $text = $Value.ToLowerInvariant() -creplace '[^0-9a-z]', ''
    if ($text.Length -lt 4 -or $text.Trim($text[0]).Length -eq 0) { return $null }
    foreach ($known in '0123456789abcdefghij', '1234567890abcdefghij', '12345678901234567890') {
        if ($known.StartsWith($text, [StringComparison]::Ordinal)) { return $null }
    }
    $text
}

function Get-MachineKey {
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    try {
        $key = $base.OpenSubKey('SOFTWARE\Microsoft\Cryptography')
        ([string]$key.GetValue('MachineGuid')).Trim().Trim('{', '}').Replace('-', '').ToLowerInvariant()
    } finally { $base.Dispose() }
}

function Get-DiskId([string]$Key, [string]$HardwareId) {
    if ($Key -cnotmatch '^[0-9a-f]{32}\z' -or $Key.Trim('0') -eq '') { return $null }
    $hmac = New-Object System.Security.Cryptography.HMACSHA256(, [System.Text.Encoding]::UTF8.GetBytes($Key))
    try {
        $digest = $hmac.ComputeHash([System.Text.Encoding]::UTF8.GetBytes("contextbridge disk v1`0$HardwareId"))
    } finally { $hmac.Dispose() }
    'disk_' + ([BitConverter]::ToString($digest) -replace '-', '').ToLowerInvariant().Substring(0, 24)
}

function Get-SkippedBytes([string]$Root) {
    # What a volume holds that Windows leaves out of an image: its paging and hibernation files.
    # Listed, not opened: Windows keeps them locked. The agent's plan counts the same way (backup.py).
    $total = [long]0
    foreach ($name in 'pagefile.sys', 'hiberfil.sys') {
        foreach ($file in @(Get-ChildItem -LiteralPath $Root -Filter $name -Force -File -ErrorAction SilentlyContinue)) {
            if (-not ($file.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) { $total += [long]$file.Length }
        }
    }
    $total
}

function Get-UsedBytes($Volume, [string]$Letter) {
    $used = [long]$Volume.Size - [long]$Volume.SizeRemaining
    if ($Letter) { $used -= [long](Get-SkippedBytes "${Letter}:\") }
    [Math]::Max([long]0, [long]$used)
}

function Get-Disks {
    # Every disk with its disk_id, or null when it cannot be told apart from another. Raw identifiers stay here.
    $key = Get-MachineKey
    $partitions = @(Get-Partition -ErrorAction SilentlyContinue)
    $volumes = @{}
    foreach ($volume in @(Get-Volume)) { $volumes[[string]$volume.Path] = $volume }
    $disks = @(foreach ($d in @(Get-Disk)) {
        $hardware = Get-UsableSerial ([string]$d.SerialNumber)
        if (-not $hardware -and @('eui64', 'fcph name', '2', '3') -contains ([string]$d.UniqueIdFormat).ToLowerInvariant()) {
            $hardware = Get-UsableSerial ([string]$d.UniqueId)
        }
        $own = @(foreach ($p in @($partitions | Where-Object { $_.DiskNumber -eq $d.Number })) {
            $path = @($p.AccessPaths) | Where-Object { $_ -and $volumes.ContainsKey([string]$_) } | Select-Object -First 1
            $volume = if ($path) { $volumes[[string]$path] } else { $null }
            $letter = if ([string]$p.DriveLetter -match '^[A-Za-z]$') { ([string]$p.DriveLetter).ToUpperInvariant() } else { '' }
            [pscustomobject]@{
                Type = [string]$p.Type; Size = [long]$p.Size; Path = "$path"  # '' without a volume
                Letter = $letter
                FileSystem = $(if ($volume) { [string]$volume.FileSystemType } else { '' })
                Used = $(if ($volume -and $volume.Size) { Get-UsedBytes $volume $letter } else { [long]$p.Size })
                Free = $(if ($volume) { [long]$volume.SizeRemaining } else { [long]0 })
            }
        })
        [pscustomobject]@{
            Id = $null; Hardware = $hardware; Number = [int]$d.Number; Bus = [string]$d.BusType
            Offline = [bool]$d.IsOffline; ReadOnly = [bool]$d.IsReadOnly
            Boot = [bool]$d.IsBoot; System = [bool]$d.IsSystem; Partitions = $own
        }
    })
    foreach ($disk in $disks) {
        if ($disk.Hardware -and @($disks | Where-Object { $_.Hardware -ceq $disk.Hardware }).Count -eq 1) {
            $disk.Id = Get-DiskId $key $disk.Hardware
        }
    }
    $disks
}

# ------------------------------------------------------------------------------------- the checks of a job

function Get-Source($Disks, [string]$Id) {
    # The disk to back up, with what wbadmin has to include. Only this disk: anything else ends the job.
    $disk = @($Disks | Where-Object { $_.Id -ceq $Id })
    if ($disk.Count -ne 1) { Deny-Job 'source_missing' 'No connected disk has this ID.' }
    $disk = $disk[0]
    if ($disk.Offline) { Deny-Job 'source_offline' 'The disk to back up is offline.' }
    if ($disk.Boot -ne $disk.System) {
        Deny-Job 'split_system' 'Windows starts from one disk and runs from another, so neither can be backed up alone.'
    }
    $include = @()
    foreach ($p in $disk.Partitions) {
        if (@('System', 'Reserved', 'Recovery') -contains $p.Type) { continue }
        if (@('NTFS', 'ReFS') -notcontains $p.FileSystem -or -not $p.Path) {
            Deny-Job 'unsupported_partition' 'The disk has a partition that Windows cannot read or freeze in a snapshot. It may be locked.'
        }
        $include += $(if ($p.Letter) { $p.Letter + ':' } else { $p.Path.TrimEnd('\') })
    }
    if ($include.Count -eq 0) { Deny-Job 'source_empty' 'The disk has nothing to back up.' }
    $needed = [long]0
    foreach ($p in $disk.Partitions) { $needed += $p.Used }
    $needed = [long]($needed + [Math]::Floor([double]$needed / 20))  # an image is a little larger than its files
    [pscustomobject]@{ Disk = $disk; Include = $include; Needed = $needed; Critical = $disk.System }
}

function Get-RepositoryDisk($Disks, $Repository) {
    # The disk the repository is on. It must be the one the owner approved, not whatever has the letter now.
    $letter = $Repository.path.Substring(0, 1)
    $disk = @($Disks | Where-Object { @($_.Partitions | Where-Object { $_.Letter -ceq $letter }).Count -gt 0 })
    if ($disk.Count -ne 1) { Deny-Job 'repository_missing' "Drive ${letter}: is not connected." }
    $disk = $disk[0]
    if ($disk.Id -cne $Repository.disk_id) {
        Deny-Job 'repository_changed' "Drive ${letter}: is not on the disk that was approved for backups."
    }
    $disk
}

function Get-Target($Disks, $Repository, $Source, [long]$MinFree) {
    # The volume the repository is on, once a backup of the source can go there.
    $letter = $Repository.path.Substring(0, 1)
    $disk = Get-RepositoryDisk $Disks $Repository
    if ($disk.Number -eq $Source.Disk.Number) { Deny-Job 'same_disk' 'The repository is on the disk being backed up.' }
    if (@('file backed virtual', 'virtual', 'spaces', 'storage spaces') -contains $disk.Bus.ToLowerInvariant()) {
        Deny-Job 'repository_disk_unknown' 'The repository is on a virtual disk, which might be stored on the source.'
    }
    if ($disk.ReadOnly -or $disk.Offline) { Deny-Job 'repository_read_only' "Drive ${letter}: cannot be written to." }
    $volume = @($disk.Partitions | Where-Object { $_.Letter -ceq $letter })[0]
    if (@('NTFS', 'ReFS') -notcontains $volume.FileSystem) {
        Deny-Job 'repository_filesystem' 'Windows writes images only to an NTFS or ReFS drive.'
    }
    if ($volume.Free - $Source.Needed -lt $MinFree) {
        Deny-Job 'not_enough_space' "Up to $($Source.Needed) bytes are needed and $MinFree must stay free, but drive ${letter}: has $($volume.Free) free."
    }
    $volume
}

function Test-PrivateFolder([string]$Path) {
    # True when only administrators, Windows and Backup Operators have any access, as wbadmin leaves the folder.
    $acl = Get-Acl -LiteralPath $Path
    if ($TrustedSids -notcontains $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value) { return $false }
    foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        $sid = $rule.IdentityReference.Value
        if ($rule.AccessControlType -eq 'Allow' -and $TrustedSids -notcontains $sid -and
            @('S-1-3-0', 'S-1-5-32-551') -notcontains $sid) { return $false }
    }
    $true
}

function New-PrivateFolder([string]$Path) {
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;BO)')
    [void][System.IO.Directory]::CreateDirectory($Path, $acl)
}

function Set-Marker([string]$Folder) {
    # Hides the folder from every agent's file tools (D7). Returns whether it had to be added.
    try {
        [System.IO.File]::Open((Join-Path $Folder $Marker), 'CreateNew', 'Write', 'None').Dispose()
        $true
    } catch [System.IO.IOException] {
        if (-not (Test-Path -LiteralPath (Join-Path $Folder $Marker))) { throw }
        $false
    }
}

function Assert-Repository([string]$Path) {
    # An image holds every file of the disk, so nobody but administrators may be able to open the folder. An
    # ordinary user can make a folder at the top of a drive, and would own it.
    if (-not (Test-Path -LiteralPath $Path)) { Deny-Job 'repository_missing' 'The repository folder does not exist.' }
    $item = Get-Item -LiteralPath $Path -Force
    if (-not $item.PSIsContainer -or ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        Deny-Job 'repository_redirected' 'The repository is a link or a file, not a folder.'
    }
    if (-not (Test-PrivateFolder $Path)) {
        Deny-Job 'repository_open' 'Other users than administrators can open the repository, and an image holds every file of the disk.'
    }
}

function Initialize-Repository([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { New-PrivateFolder $Path }
    Assert-Repository $Path
    [void](Set-Marker $Path)
}

# --------------------------------------------------------------------------------------------- the backup

function Get-Wbadmin { Join-Path ([Environment]::SystemDirectory) 'wbadmin.exe' }

function Start-Wbadmin([string]$Arguments) {
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = Get-Wbadmin
    $info.Arguments = $Arguments
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $process = [System.Diagnostics.Process]::Start($info)
    $process.StandardInput.Close()
    $process
}

function Request-Stop {
    # Windows' own way, so it can remove its snapshot and settle the image. It answers once the backup has ended.
    try {
        $stop = Start-Wbadmin 'stop job -quiet'
        [void]$stop.StandardOutput.ReadToEndAsync()
        [void]$stop.StandardError.ReadToEndAsync()
        [void]$stop.WaitForExit(60000)
    } catch { Write-Verbose "stop job: $_" }
}

function Stop-Wbadmin($Process) {
    # Windows ignores a request until it has begun the backup, which can be half a minute after wbadmin starts,
    # so it is repeated. Killing wbadmin is the last resort, and does not end the backup: a service makes it.
    $until = [DateTime]::UtcNow.AddSeconds($StopWaitSeconds)
    do {
        Request-Stop
        if ($Process.WaitForExit($StopRetrySeconds * 1000)) { return }
    } while ([DateTime]::UtcNow -lt $until)
    $Process.Kill()
    [void]$Process.WaitForExit(30000)
    Request-Stop
}

function Find-ForeignVolume([string]$Line, $Source) {
    # The first volume a line of wbadmin's output names, as (X:) or \\?\Volume{...}, that is not on the source.
    $letters = @($Source.Disk.Partitions | Where-Object { $_.Letter } | ForEach-Object { $_.Letter })
    $paths = @($Source.Disk.Partitions | Where-Object { $_.Path } | ForEach-Object { $_.Path.ToLowerInvariant() }) -join '|'
    foreach ($match in [regex]::Matches($Line, '\(([A-Za-z]):\)|Volume(\{[0-9A-Fa-f-]{36}\})')) {
        if ($match.Groups[1].Success) {
            if ($letters -notcontains $match.Groups[1].Value) { return $match.Value }
        } elseif (-not $paths.Contains($match.Groups[2].Value.ToLowerInvariant())) { return $match.Value }
    }
    $null
}

function Test-NamesAll([string]$Line, $Source) {
    # Whether a line names every volume that was asked for, as the list wbadmin prints before copying does.
    foreach ($volume in $Source.Include) {
        $name = if ($volume.Length -eq 2) { "($volume)" } else { [regex]::Match($volume, '\{[^}]*\}').Value }
        if ($Line.IndexOf($name, [StringComparison]::OrdinalIgnoreCase) -lt 0) { return $false }
    }
    $true
}

function Get-FreeBytes([string]$Letter) { (New-Object System.IO.DriveInfo("${Letter}:\")).AvailableFreeSpace }

function Invoke-Backup($Record, $Source, $Repository, [long]$MinFree) {
    # Only wbadmin's drive letters, volume IDs and percentages are read: its words depend on the language.
    $letter = $Repository.path.Substring(0, 1)
    $arguments = "start backup -backupTarget:${letter}: -include:$($Source.Include -join ',')"
    if ($Source.Critical) { $arguments += ' -allCritical' }
    $process = Start-Wbadmin ($arguments + ' -vssCopy -quiet')
    $cancel = Join-Path $script:State ('cancel-' + $Record['job_id'])
    $deadline = [DateTime]::UtcNow.AddHours($MaxHours)
    $nextBeat = [DateTime]::MinValue
    $listed = $false
    $problem = $null
    try {
        $Record['process_id'] = $process.Id
        # Unknown when wbadmin has already ended, and then there is nothing left to recognize it by.
        $Record['process_started'] = try { $process.StartTime.ToUniversalTime().Ticks } catch { $null }
        $Record['phase'] = 'preparing'
        [void]$process.StandardError.ReadToEndAsync()
        $reading = $process.StandardOutput.ReadLineAsync()
        while (-not $problem) {
            if ($reading.Wait(500)) {
                $line = $reading.Result
                if ($null -eq $line) { break }
                $foreign = Find-ForeignVolume $line $Source
                if ($foreign) {
                    $problem = 'unapproved_volume', "Windows wanted to include $foreign, which is not on the approved disk."
                    break
                }
                $percent = [regex]::Match($line, '\((\d{1,3})\s?%\)')
                # A progress line names one volume, which can be the only one asked for: it is not the list.
                if (-not $listed -and -not $percent.Success) { $listed = Test-NamesAll $line $Source }
                if ($percent.Success) {
                    if (-not $listed) {
                        $problem = 'unknown_output', 'Windows did not say which volumes it was backing up.'
                        break
                    }
                    $Record['phase'] = 'copying'
                    $Record['volume_percent'] = [Math]::Min(100, [int]$percent.Groups[1].Value)
                }
                $reading = $process.StandardOutput.ReadLineAsync()
            }
            if ([DateTime]::UtcNow -lt $nextBeat) { continue }
            $nextBeat = [DateTime]::UtcNow.AddSeconds($HeartbeatSeconds)
            Write-Record $Record
            $free = try { Get-FreeBytes $letter } catch { $null }
            if (Test-Path -LiteralPath $cancel) { $problem = 'cancelled', 'The backup was cancelled.' }
            elseif ($null -eq $free) { $problem = 'repository_lost', "Drive ${letter}: went away during the backup." }
            elseif ($free -lt $MinFree) {
                $problem = 'low_space', "Less than $MinFree bytes were left free on drive ${letter}:."
            } elseif ([DateTime]::UtcNow -gt $deadline) {
                $problem = 'too_slow', "The backup took more than $MaxHours hours."
            } else {
                # wbadmin may put its own folder in place of the one with the marker. It is checked again at the end.
                try { if (Set-Marker $Repository.path) { $Record['marker_restored'] = $true } } catch { Write-Verbose "marker: $_" }
            }
        }
    } catch {
        Stop-Wbadmin $process
        throw
    }
    if ($problem) {
        Stop-Wbadmin $process
        Deny-Job $problem[0] $problem[1]
    }
    $process.WaitForExit()
    $Record['exit_code'] = $process.ExitCode
    if (Set-Marker $Repository.path) { $Record['marker_restored'] = $true }
    if ($process.ExitCode -ne 0) { Deny-Job 'backup_failed' "wbadmin ended with code $($process.ExitCode). Its log is in Windows\Logs\WindowsBackup." }
    if (-not $listed) { Deny-Job 'unknown_output' 'Windows did not say which volumes it backed up.' }
    $Record['process_id'] = $null
    if (-not (Test-PrivateFolder $Repository.path)) {
        Deny-Job 'repository_open' 'The backup was made, but others than administrators can open its folder.'
    }
}

# --------------------------------------------------------------------------------------- the image's files

function Get-RepositoryFolder($Repository) { $Repository.path }

function Get-ComputerFolder { [Environment]::MachineName }

function Get-NewestImage([string]$Repository) {
    # The newest image of this computer, as wbadmin names it: <computer>\Backup <date> <time>.
    $computer = Join-Path $Repository (Get-ComputerFolder)
    if (Test-Path -LiteralPath $computer) {
        Get-ChildItem -LiteralPath $computer -Directory |
            Where-Object { $_.Name -cmatch '^Backup \d{4}-\d{2}-\d{2} \d{6}\z' -and
                -not ($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) } |
            Sort-Object Name | Select-Object -Last 1
    }
}

function Get-Percent([long]$Done, [long]$Total) {
    # Every number is typed: given an int and a long, Windows PowerShell can pick the int version of a method,
    # which fails on anything over 2 GB.
    if ($Total -le 0) { return 100 }
    [int][Math]::Min([double]100, [Math]::Floor([double]100 * $Done / $Total))
}

function Read-ImageFiles($Record, [string]$Folder, $Files) {
    # The SHA-256 of each file, reading it all. A file that is gone or cannot be read has none.
    $total = [long]0
    foreach ($file in $Files) { $total += $file.size }
    $done = [long]0
    $buffer = New-Object byte[] (4MB)
    $cancel = Join-Path $script:State ('cancel-' + $Record['job_id'])
    $deadline = [DateTime]::UtcNow.AddHours($MaxHours)
    $nextBeat = [DateTime]::MinValue
    foreach ($file in $Files) {
        $digest = $null
        # Windows' own implementation: the one [SHA256]::Create() gives in Windows PowerShell is far slower.
        $sha = New-Object System.Security.Cryptography.SHA256CryptoServiceProvider
        try {
            $stream = New-Object System.IO.FileStream((Join-Path $Folder $file.name), 'Open', 'Read', 'Read', 4096, 'SequentialScan')
            try {
                while (($count = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                    [void]$sha.TransformBlock($buffer, 0, $count, $null, 0)
                    $done += $count
                    if ([DateTime]::UtcNow -lt $nextBeat) { continue }
                    $nextBeat = [DateTime]::UtcNow.AddSeconds($HeartbeatSeconds)
                    $Record['percent'] = Get-Percent $done $total
                    Write-Record $Record
                    if (Test-Path -LiteralPath $cancel) { Deny-Job 'cancelled' 'The job was cancelled.' }
                    if ([DateTime]::UtcNow -gt $deadline) { Deny-Job 'too_slow' "Reading the image took more than $MaxHours hours." }
                }
                [void]$sha.TransformFinalBlock($buffer, 0, 0)
                $digest = [BitConverter]::ToString($sha.Hash).Replace('-', '').ToLowerInvariant()
            } finally { $stream.Dispose() }
        } catch {
            $cause = $_.Exception
            while ($cause.InnerException) { $cause = $cause.InnerException }
            if ($cause -isnot [System.IO.IOException]) { throw }
        } finally { $sha.Dispose() }
        [pscustomobject]@{ name = $file.name; size = $file.size; sha256 = $digest }
    }
    $Record['percent'] = 100
}

function Save-Manifest($Record, [string]$Repository, [string]$Letter) {
    # What the image is now that Windows has finished it, for a later check that it did not change.
    $image = Get-NewestImage $Repository
    if (-not $image) { Deny-Job 'image_missing' 'Windows reported success, but the image is not in the repository.' }
    $Record['computer'] = Get-ComputerFolder
    $Record['folder'] = $image.Name
    $Record['phase'] = 'reading_back'
    $files = @(Get-ChildItem -LiteralPath $image.FullName -File -Force | Sort-Object Name |
        ForEach-Object { [pscustomobject]@{ name = $_.Name; size = [long]$_.Length } })
    $read = @(Read-ImageFiles $Record $image.FullName $files)
    foreach ($file in $read) {
        if (-not $file.sha256) { Deny-Job 'image_unreadable' "The image was written, but $($file.name) cannot be read back." }
    }
    $manifest = [ordered]@{
        version = 1; job_id = $Record['job_id']; source = $Record['source']; repository = $Record['repository']
        computer = $Record['computer']; folder = $image.Name; files = $read; last_verified = $null; problem = $null
    }
    if (-not (Write-State "manifest-$Letter.json" $manifest 20)) {
        Deny-Job 'helper_error' 'The image was made, but what it holds could not be recorded.'
    }
}

function Test-Image($Record, [string]$Repository, [string]$Letter) {
    $path = Join-Path $script:State "manifest-$Letter.json"
    if (-not (Test-Path -LiteralPath $path)) {
        Deny-Job 'no_manifest' 'There is no record of what the image held when it was made, so it cannot be verified.'
    }
    $manifest = Read-Record $path
    $Record['source'] = $manifest['source']
    $Record['computer'] = $manifest['computer']
    $Record['folder'] = $manifest['folder']
    $Record['phase'] = 'verifying'
    $folder = Join-Path (Join-Path $Repository $manifest['computer']) $manifest['folder']
    $problem = $null
    if (-not (Test-Path -LiteralPath $folder)) {
        $problem = 'image_missing', 'The image is not there any more. A newer backup made without this helper replaces it.'
    } else {
        $files = @($manifest['files'])
        $read = @(Read-ImageFiles $Record $folder $files)
        for ($n = 0; $n -lt $files.Count; $n++) {
            if ($read[$n].sha256 -cne $files[$n].sha256) {
                $problem = 'image_changed', "$($files[$n].name) is not what it was when the backup was made, or cannot be read."
                break
            }
        }
    }
    $manifest['problem'] = $(if ($problem) { $problem[0] } else { $null })
    $manifest['last_verified'] = $(if ($problem) { $null } else { Get-Now })
    if (-not (Write-State "manifest-$Letter.json" $manifest 20)) { Deny-Job 'helper_error' 'The result could not be recorded.' }
    if ($problem) { Deny-Job $problem[0] $problem[1] }
}

# -------------------------------------------------------------------------------------------- one request

function Invoke-Job([string]$Kind, [string]$Job, $DiskId, [string]$Letter, $Policy, [scriptblock]$Work) {
    # Runs $Work, given the record and the approved repository, alone and with its outcome on record.
    if (Test-Path -LiteralPath (Join-Path $script:State "$Job.json")) { return 2 }  # each job runs once
    $record = [ordered]@{
        version = $HelperVersion; job_id = $Job; kind = $Kind; state = 'running'; phase = 'checking'
        volume_percent = $null; percent = $null; source = $DiskId; repository = "${Letter}:\$ImageFolder"
        computer = $null; folder = $null; started_at = Get-Now; updated_at = $null; finished_at = $null
        error_code = $null; error = $null; exit_code = $null; marker_restored = $false
        process_id = $null; process_started = $null
    }
    $lock = Open-Lock
    try {
        if (-not $lock) { Deny-Job 'busy' 'Another backup or verification is running on this computer.' }
        Repair-Records
        Write-Record $record 20
        $repository = @($Policy.repositories | Where-Object { $_.path -ceq $record['repository'] })
        if ($repository.Count -ne 1) {
            Deny-Job 'repository_not_approved' "This repository is not in the backup helper's policy."
        }
        [void](& $Work $record $repository[0])
        $record['state'] = 'succeeded'
        $record['phase'] = $null
    } catch {
        $code = $_.Exception.Data['code']
        $record['state'] = $(if ($code -ceq 'cancelled') { 'cancelled' } else { 'failed' })
        $record['error_code'] = $(if ($code) { $code } else { 'helper_error' })
        $record['error'] = $(if ($code) { $_.Exception.Message } else { "Line $($_.InvocationInfo.ScriptLineNumber): $($_.Exception.Message)" })
    } finally {
        $record['finished_at'] = Get-Now
        Write-Record $record 20
        Remove-Item -LiteralPath (Join-Path $script:State "cancel-$Job") -Force -ErrorAction SilentlyContinue
        if ($lock) { $lock.Dispose() }
    }
    if ($record['state'] -ceq 'succeeded') { 0 } else { 1 }
}

function Invoke-Start([string]$Job, [string]$DiskId, [string]$Letter, $Policy) {
    Invoke-Job 'backup' $Job $DiskId $Letter $Policy {
        param($Record, $Repository)
        if (@($Policy.sources) -cnotcontains $DiskId) {
            Deny-Job 'source_not_approved' "This disk is not in the backup helper's policy."
        }
        $minFree = [long]$Policy.min_free_bytes
        $disks = @(Get-Disks)
        $source = Get-Source $disks $DiskId
        [void](Get-Target $disks $Repository $source $minFree)
        Initialize-Repository $Repository.path
        # Windows updates the image in place, so what is known of the previous one ends here.
        Remove-Item -LiteralPath (Join-Path $script:State "manifest-$Letter.json") -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath (Join-Path $script:State "manifest-$Letter.json")) {
            Deny-Job 'helper_error' 'The record of the previous image could not be removed.'
        }
        Invoke-Backup $Record $source $Repository $minFree
        Save-Manifest $Record (Get-RepositoryFolder $Repository) $Letter
    }
}

function Invoke-Verify([string]$Job, [string]$Letter, $Policy) {
    Invoke-Job 'verify' $Job $null $Letter $Policy {
        param($Record, $Repository)
        [void](Get-RepositoryDisk @(Get-Disks) $Repository)
        Assert-Repository $Repository.path
        Test-Image $Record (Get-RepositoryFolder $Repository) $Letter
    }
}

function Invoke-Cancel([string]$Job) {
    $path = Join-Path $script:State "$Job.json"
    if (-not (Test-Path -LiteralPath $path)) { return 2 }
    $lock = Open-Lock
    if ($lock) {
        # Nothing is running, so a record that says so was left by a helper that was cut off.
        try { Repair-Records } finally { $lock.Dispose() }
        return 0
    }
    $record = Read-Record $path
    if ($record['state'] -cne 'running') { return 0 }
    [System.IO.File]::Open((Join-Path $script:State "cancel-$Job"), 'OpenOrCreate', 'Write', 'ReadWrite').Dispose()
    0
}

function Invoke-Helper([string]$Text, [string]$Root) {
    $script:State = Join-Path $Root 'state'
    if (-not (Test-Administrator)) { return 3 }
    foreach ($path in $Root, (Join-Path $Root 'backup-helper.ps1'), (Join-Path $Root 'policy.json'), $script:State) {
        if (-not (Test-Trusted $path)) { return 3 }
    }
    $policy = Read-Policy (Join-Path $Root 'policy.json')
    if ($Text -cmatch '^start\.([0-9a-f]{32})\.(disk_[0-9a-f]{24})\.([A-Z])\z') {
        return Invoke-Start $Matches[1] $Matches[2] $Matches[3] $policy
    }
    if ($Text -cmatch '^verify\.([0-9a-f]{32})\.([A-Z])\z') { return Invoke-Verify $Matches[1] $Matches[2] $policy }
    if ($Text -cmatch '^cancel\.([0-9a-f]{32})\z') { return Invoke-Cancel $Matches[1] }
    2
}

if ($MyInvocation.InvocationName -ne '.') {
    if ($args.Count -gt 0) { exit 2 }
    # Commands come only from Windows' own modules, wherever else this computer is set to look for them.
    $env:PSModulePath = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\Modules'
    try { exit [int]@(Invoke-Helper $Request $PSScriptRoot)[-1] } catch { exit 3 }
}
