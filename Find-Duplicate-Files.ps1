<#
.SYNOPSIS
    Finds duplicate files across Windows and Ubuntu/Linux using PowerShell.

.DESCRIPTION
    This script works in PowerShell 7+ on Windows, Ubuntu, and WSL.

    When running under WSL Ubuntu, -ScanBoth will scan:
    - Ubuntu/Linux filesystem: /
    - Windows mounted drives: /mnt/c, /mnt/d, etc.

    The script detects exact duplicates by using:

        File size + file hash

    Why both?

    File size is the quick bouncer at the door.
    Hash is the fingerprint guy in the back room.

    Same size alone does NOT mean duplicate.
    Same name alone definitely does NOT mean duplicate.
    Same modified date means almost nothing. Cute, but no.

    Same size + same SHA256 hash means the files are effectively identical.

    This script does NOT delete, move, rename, judge, shame, or otherwise
    touch your files. It only logs duplicates so you can review them later
    like a responsible adult. Allegedly.

.OUTPUT
    Main TSV duplicate log fields:

    duplicate group
    filename
    location
    full path
    file size bytes
    file size MB
    date created
    date modified
    hash algorithm
    hash

.EXAMPLES
    pwsh ./Find-DuplicateFiles.ps1 -ScanBoth

    pwsh ./Find-DuplicateFiles.ps1 -ScanUbuntu

    pwsh ./Find-DuplicateFiles.ps1 -ScanWindows

    pwsh ./Find-DuplicateFiles.ps1 -ScanPath "/home/teo", "/mnt/c/Users/Teo"

    pwsh ./Find-DuplicateFiles.ps1 -ScanBoth -IncludeSystemFolders

.NOTES
    Author: Teo Espero
    Script Name: Find-DuplicateFiles.ps1
    Version: 1.6
    Created: 2026-06-14

.REVISION HISTORY
    1.0 - Initial version. Logged duplicate files to CSV.
    1.1 - Changed duplicate log to tab-delimited TSV.
    1.2 - Added whole-drive scanning.
    1.3 - Added cross-platform Windows + Ubuntu/WSL scanning.
    1.4 - Added screen progress showing the current path being scanned.
    1.5 - Expanded TSV fields, added duplicate group number, and improved code comments.
    1.6 - Made comments funny and snarky because dry documentation is where joy goes to die.
#>

param(
    # Scan specific paths manually.
    # Use this when you know exactly where your mess lives.
    # Example:
    # -ScanPath "/home/teo", "/mnt/c/Users/Teo"
    [string[]]$ScanPath,

    # Scan the Ubuntu/Linux filesystem.
    # Under WSL, this scans "/" but excludes "/mnt" by default.
    # Why? Because /mnt is where Windows drives live, and double-scanning
    # the same files is how we waste time and pretend it is productivity.
    [switch]$ScanUbuntu,

    # Scan Windows drives.
    # On Windows, this scans fixed local drives such as C:\.
    # Under WSL, this scans mounted Windows drives such as /mnt/c and /mnt/d.
    [switch]$ScanWindows,

    # Convenience switch.
    # Under WSL, this scans both Ubuntu/Linux and Windows mounted drives.
    # One switch to find them all, one TSV to shame them.
    [switch]$ScanBoth,

    # Folder where the output logs are saved.
    # Logs are good. Guessing is bad. Deleting blindly is how horror stories start.
    [string]$LogFolder = (Join-Path $HOME "DuplicateFileLogs"),

    # SHA256 is the default because it is strong and commonly used.
    # MD5 is faster but older. SHA1 is also old. SHA256 is the adult in the room.
    [ValidateSet("SHA256", "SHA1", "MD5")]
    [string]$HashAlgorithm = "SHA256",

    # By default, system folders are skipped.
    # Scanning system folders is possible, but unless you enjoy permission errors
    # and existential dread, leave this alone.
    [switch]$IncludeSystemFolders,

    # By default, zero-byte files are skipped.
    # A thousand empty files may technically be duplicates, but come on.
    [switch]$IncludeZeroByteFiles
)

$StartTime = Get-Date
$TimeStamp = Get-Date -Format "yyyyMMdd-HHmmss"

$DuplicateLog = Join-Path $LogFolder "DuplicateFiles-$TimeStamp.tsv"
$ErrorLog     = Join-Path $LogFolder "DuplicateFiles-Errors-$TimeStamp.tsv"
$SummaryTxt   = Join-Path $LogFolder "DuplicateFiles-Summary-$TimeStamp.txt"

if (-not (Test-Path -LiteralPath $LogFolder)) {
    New-Item -ItemType Directory -Path $LogFolder -Force | Out-Null
}

function Format-ForTsv {
    <#
        Cleans a value before writing it to a tab-delimited file.

        Tabs and line breaks are replaced with spaces.

        Why?
        Because a tab inside a TSV file is chaos wearing a tiny hat.
        Excel will open it, panic quietly, and put things in the wrong columns.
    #>

    param(
        [AllowNull()]
        [object]$Value
    )

    if ($null -eq $Value) {
        return ""
    }

    return ([string]$Value).Replace("`t", " ").Replace("`r", " ").Replace("`n", " ")
}

function Format-DateForTsv {
    <#
        Formats dates consistently for the TSV log.

        This makes sorting easier in Excel.

        yyyy-MM-dd HH:mm:ss is used because it sorts properly.
        Unlike some date formats that look like they were designed during a lunch break.
    #>

    param(
        [AllowNull()]
        [object]$DateValue
    )

    if ($null -eq $DateValue) {
        return ""
    }

    try {
        return ([datetime]$DateValue).ToString("yyyy-MM-dd HH:mm:ss")
    }
    catch {
        return ""
    }
}

function Test-IsWsl {
    <#
        Detects whether the script is running inside WSL.

        This matters because Windows drives show up as Linux paths under:
            /mnt/c
            /mnt/d

        Because apparently one operating system was not enough.
    #>

    if (-not $IsLinux) {
        return $false
    }

    if ($env:WSL_DISTRO_NAME) {
        return $true
    }

    try {
        $ProcVersion = Get-Content -Path "/proc/version" -TotalCount 1 -ErrorAction Stop
        return ($ProcVersion -match "Microsoft|WSL")
    }
    catch {
        return $false
    }
}

function Test-IsExcludedPath {
    <#
        Checks whether a file or folder is inside an excluded path.

        Used to skip places where duplicate scanning is usually a bad idea,
        such as:
        - /proc
        - /sys
        - /mnt
        - C:\Windows
        - C:\Program Files

        Translation:
        Stay out of the engine room unless specifically told otherwise.
    #>

    param(
        [string]$FilePath,
        [string[]]$ExcludedPaths
    )

    foreach ($ExcludedPath in $ExcludedPaths) {
        if ([string]::IsNullOrWhiteSpace($ExcludedPath)) {
            continue
        }

        try {
            $NormalizedFilePath = [System.IO.Path]::GetFullPath($FilePath).TrimEnd('\', '/')
            $NormalizedExcludedPath = [System.IO.Path]::GetFullPath($ExcludedPath).TrimEnd('\', '/')

            if (
                $NormalizedFilePath.Equals($NormalizedExcludedPath, [System.StringComparison]::OrdinalIgnoreCase) -or
                $NormalizedFilePath.StartsWith($NormalizedExcludedPath + "\", [System.StringComparison]::OrdinalIgnoreCase) -or
                $NormalizedFilePath.StartsWith($NormalizedExcludedPath + "/", [System.StringComparison]::OrdinalIgnoreCase)
            ) {
                return $true
            }
        }
        catch {
            continue
        }
    }

    return $false
}

function Get-WindowsDriveTargets {
    <#
        Gets Windows drive targets.

        On Windows:
            Returns fixed local drives such as C:\ and D:\.

        On WSL:
            Returns mounted Windows drives such as /mnt/c and /mnt/d.

        This is where the script tries to figure out where Windows is hiding.
        Usually it is hiding in plain sight, like a raccoon in a server room.
    #>

    $Targets = New-Object System.Collections.Generic.List[string]

    if ($IsWindows) {
        try {
            [System.IO.DriveInfo]::GetDrives() |
                Where-Object {
                    $_.IsReady -eq $true -and
                    $_.DriveType -eq [System.IO.DriveType]::Fixed
                } |
                ForEach-Object {
                    $Targets.Add($_.RootDirectory.FullName)
                }
        }
        catch {
            Get-PSDrive -PSProvider FileSystem |
                Where-Object { Test-Path -LiteralPath $_.Root } |
                ForEach-Object {
                    $Targets.Add($_.Root)
                }
        }
    }
    elseif (Test-IsWsl) {
        if (Test-Path -LiteralPath "/mnt") {
            Get-ChildItem -LiteralPath "/mnt" -Directory -Force -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -match "^[a-zA-Z]$" } |
                ForEach-Object {
                    $Targets.Add($_.FullName)
                }
        }
    }

    return $Targets
}

function Get-TargetKind {
    <#
        Labels a scan target as either Windows or Ubuntu.

        This controls which system folders are excluded.

        Because /mnt/c/Windows and /proc are different flavors of
        "do you really want to scan this?"
    #>

    param(
        [string]$Path
    )

    if ($IsWindows -and $Path -match "^[a-zA-Z]:\\") {
        return "Windows"
    }

    if ($Path -match "^/mnt/[a-zA-Z](/|$)") {
        return "Windows"
    }

    return "Ubuntu"
}

function Get-WindowsRootFromPath {
    <#
        Gets the Windows root path.

        Examples:
            C:\Users\Teo     -> C:\
            /mnt/c/Users/Teo -> /mnt/c

        Same idea, different costume.
    #>

    param(
        [string]$Path
    )

    if ($IsWindows -and $Path -match "^[a-zA-Z]:\\") {
        return [System.IO.Path]::GetPathRoot($Path)
    }

    if ($Path -match "^(/mnt/[a-zA-Z])(/|$)") {
        return $Matches[1]
    }

    return $Path
}

function Get-ExclusionsForTarget {
    <#
        Builds the exclusion list for each scan target.

        This prevents the script from wasting time in system folders
        unless -IncludeSystemFolders is used.

        Could we scan those folders?
        Sure.

        Should we?
        Usually no.

        That is the difference between capability and judgment.
    #>

    param(
        [string]$TargetPath,
        [string]$Kind
    )

    if ($IncludeSystemFolders) {
        return @()
    }

    if ($Kind -eq "Windows") {
        $WindowsRoot = Get-WindowsRootFromPath -Path $TargetPath

        return @(
            (Join-Path $WindowsRoot "Windows"),
            (Join-Path $WindowsRoot "Program Files"),
            (Join-Path $WindowsRoot "Program Files (x86)"),
            (Join-Path $WindowsRoot "ProgramData"),
            (Join-Path $WindowsRoot "`$Recycle.Bin"),
            (Join-Path $WindowsRoot "System Volume Information")
        )
    }

    return @(
        "/proc",
        "/sys",
        "/dev",
        "/run",
        "/tmp",
        "/var/tmp",
        "/snap",
        "/lost+found",
        "/mnt"
    )
}

function Get-FilesRecursiveSafe {
    <#
        Recursively scans files without following reparse points/symlinks.

        Why this matters:
        - Reparse points and symlinks can cause loops.
        - Some folders deny access.
        - Some Linux virtual folders behave like cursed mirrors.
        - Full-drive scans already take long enough. No need to summon demons.

        Access errors are logged instead of stopping the script.
        Because the script is here to help, not fall over dramatically.
    #>

    param(
        [string]$RootPath,
        [string[]]$ExcludedPaths
    )

    $Stack = New-Object System.Collections.Generic.Stack[string]
    $Stack.Push($RootPath)

    $FolderCount = 0
    $FileCount = 0

    while ($Stack.Count -gt 0) {
        $CurrentPath = $Stack.Pop()
        $FolderCount++

        Write-Progress `
            -Activity "Scanning for duplicate files" `
            -Status "Current path: $CurrentPath" `
            -CurrentOperation "Folders scanned: $FolderCount | Files found: $FileCount"

        if (Test-IsExcludedPath -FilePath $CurrentPath -ExcludedPaths $ExcludedPaths) {
            continue
        }

        try {
            $Items = Get-ChildItem -LiteralPath $CurrentPath -Force -ErrorAction Stop
        }
        catch {
            $script:ScanErrors.Add([PSCustomObject]@{
                Stage   = "Scan"
                Path    = $CurrentPath
                Message = $_.Exception.Message
            }) | Out-Null

            continue
        }

        foreach ($Item in $Items) {
            if ($Item.PSIsContainer) {
                if ($Item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                    continue
                }

                if (-not (Test-IsExcludedPath -FilePath $Item.FullName -ExcludedPaths $ExcludedPaths)) {
                    $Stack.Push($Item.FullName)
                }
            }
            else {
                $FileCount++
                $Item
            }
        }
    }

    Write-Progress `
        -Activity "Scanning for duplicate files" `
        -Completed
}

# ------------------------------------------------------------
# Build scan targets
# ------------------------------------------------------------
# This section decides what the script is going to scan.
# No targets? It falls back to $HOME.
# Because scanning nothing and calling it automation would be embarrassing.
# ------------------------------------------------------------

$ScanTargets = New-Object System.Collections.Generic.List[object]

if ($ScanBoth) {
    $ScanUbuntu = $true
    $ScanWindows = $true
}

if ($ScanPath) {
    foreach ($Path in $ScanPath) {
        $ResolvedPath = Resolve-Path -LiteralPath $Path -ErrorAction SilentlyContinue

        if ($ResolvedPath) {
            foreach ($Resolved in $ResolvedPath) {
                $ScanTargets.Add([PSCustomObject]@{
                    Path = $Resolved.Path
                    Kind = Get-TargetKind -Path $Resolved.Path
                })
            }
        }
        else {
            $ScanTargets.Add([PSCustomObject]@{
                Path = $Path
                Kind = Get-TargetKind -Path $Path
            })
        }
    }
}

if ($ScanUbuntu) {
    if ($IsLinux) {
        $ScanTargets.Add([PSCustomObject]@{
            Path = "/"
            Kind = "Ubuntu"
        })
    }
    elseif ($IsWindows) {
        Write-Host "ScanUbuntu was selected, but Ubuntu root '/' is not available while running directly on Windows."
    }
}

if ($ScanWindows) {
    $WindowsTargets = Get-WindowsDriveTargets

    foreach ($Target in $WindowsTargets) {
        $ScanTargets.Add([PSCustomObject]@{
            Path = $Target
            Kind = "Windows"
        })
    }
}

if ($ScanTargets.Count -eq 0) {
    $ScanTargets.Add([PSCustomObject]@{
        Path = $HOME
        Kind = Get-TargetKind -Path $HOME
    })
}

$ScanTargets = $ScanTargets | Sort-Object Path -Unique

Write-Host ""
Write-Host "Duplicate File Scanner"
Write-Host "----------------------"
Write-Host "Log folder:  $LogFolder"
Write-Host "Hash method: $HashAlgorithm"
Write-Host ""

Write-Host "Scan target(s):"
foreach ($Target in $ScanTargets) {
    Write-Host " - $($Target.Path) [$($Target.Kind)]"
}

Write-Host ""

$script:ScanErrors = New-Object System.Collections.Generic.List[object]
$HashErrors = New-Object System.Collections.Generic.List[object]
$ManualErrors = New-Object System.Collections.Generic.List[object]

# ------------------------------------------------------------
# Step 1: Collect files
# ------------------------------------------------------------
# This walks through the selected folders and builds the file list.
# It skips excluded folders unless you ask it not to.
# Because yes, boundaries are healthy, even for scripts.
# ------------------------------------------------------------

Write-Host "Collecting file list..."

$AllFiles = foreach ($Target in $ScanTargets) {
    if (Test-Path -LiteralPath $Target.Path) {
        Write-Host "Scanning target: $($Target.Path) [$($Target.Kind)]"

        $Exclusions = Get-ExclusionsForTarget -TargetPath $Target.Path -Kind $Target.Kind
        Get-FilesRecursiveSafe -RootPath $Target.Path -ExcludedPaths $Exclusions
    }
    else {
        $ManualErrors.Add([PSCustomObject]@{
            Stage   = "Scan"
            Path    = $Target.Path
            Message = "Path does not exist or cannot be accessed."
        }) | Out-Null
    }
}

if ($null -eq $AllFiles) {
    $AllFiles = @()
}

# ------------------------------------------------------------
# Step 2: Filter files
# ------------------------------------------------------------
# Zero-byte files are skipped by default.
# Empty files being identical is not exactly breaking news.
# ------------------------------------------------------------

Write-Host ""
Write-Host "Filtering files..."

$FilesToCheck = $AllFiles | Where-Object {
    if (-not $IncludeZeroByteFiles -and $_.Length -eq 0) {
        return $false
    }

    return $true
}

Write-Host "Total files found:        $($AllFiles.Count)"
Write-Host "Files after filtering:    $($FilesToCheck.Count)"
Write-Host ""

# ------------------------------------------------------------
# Step 3: Group by file size first
# ------------------------------------------------------------
# Important:
# File size is used as the fast first pass.
#
# Files with unique sizes cannot be exact duplicates.
# No same size? No need to hash.
#
# This saves time because hashing every single file first is how laptops
# learn resentment.
# ------------------------------------------------------------

Write-Host "Finding files with matching sizes..."

$CandidateSizeGroups = $FilesToCheck |
    Group-Object -Property Length |
    Where-Object { $_.Count -gt 1 }

$CandidateFiles = foreach ($Group in $CandidateSizeGroups) {
    $Group.Group
}

if ($null -eq $CandidateFiles) {
    $CandidateFiles = @()
}

Write-Host "Files that need hashing:  $($CandidateFiles.Count)"
Write-Host ""

# ------------------------------------------------------------
# Step 4: Hash candidate files
# ------------------------------------------------------------
# Important:
# Hashing reads the file content and creates a digital fingerprint.
#
# Same filename? Meaningless.
# Same folder? Cute.
# Same modified date? Nice try.
# Same size and same hash? Now we are talking.
# ------------------------------------------------------------

Write-Host "Calculating file hashes. This can take a while on full drives..."

$HashedFiles = New-Object System.Collections.Generic.List[object]
$HashIndex = 0
$HashTotal = $CandidateFiles.Count

foreach ($File in $CandidateFiles) {
    $HashIndex++

    if ($HashTotal -gt 0) {
        $PercentComplete = [Math]::Round(($HashIndex / $HashTotal) * 100, 0)
    }
    else {
        $PercentComplete = 100
    }

    Write-Progress `
        -Activity "Calculating file hashes" `
        -Status "Current file: $($File.FullName)" `
        -CurrentOperation "$HashIndex of $HashTotal files" `
        -PercentComplete $PercentComplete

    try {
        $Hash = Get-FileHash -LiteralPath $File.FullName -Algorithm $HashAlgorithm -ErrorAction Stop

        $HashedFiles.Add([PSCustomObject]@{
            FileName      = $File.Name
            Location      = $File.DirectoryName
            FullPath      = $File.FullName
            SizeBytes     = $File.Length
            SizeMB        = [Math]::Round(($File.Length / 1MB), 2)
            HashAlgorithm = $HashAlgorithm
            Hash          = $Hash.Hash
            CreationTime  = $File.CreationTime
            LastWriteTime = $File.LastWriteTime
        }) | Out-Null
    }
    catch {
        $HashErrors.Add([PSCustomObject]@{
            Stage   = "Hash"
            Path    = $File.FullName
            Message = $_.Exception.Message
        }) | Out-Null
    }
}

Write-Progress `
    -Activity "Calculating file hashes" `
    -Completed

# ------------------------------------------------------------
# Step 5: Group by size and hash
# ------------------------------------------------------------
# Important:
# This is the actual duplicate detection logic.
#
# A duplicate group is created only when more than one file has:
# - the same file size
# - the same hash
#
# Translation:
# These files are not just dressed alike. They are the same clown.
# ------------------------------------------------------------

Write-Host ""
Write-Host "Grouping duplicate files..."

$DuplicateGroups = $HashedFiles |
    Group-Object -Property SizeBytes, Hash |
    Where-Object { $_.Count -gt 1 } |
    Sort-Object Count -Descending

# ------------------------------------------------------------
# Step 6: Build duplicate result rows with duplicate group number
# ------------------------------------------------------------
# Important:
# The duplicate group number makes the TSV much easier to review.
#
# Every file with the same duplicate group number is a match.
#
# Without a group number, the log is technically correct but annoying.
# And we already have enough annoying things.
# ------------------------------------------------------------

$DuplicateResults = New-Object System.Collections.Generic.List[object]
$DuplicateGroupNumber = 1

foreach ($Group in $DuplicateGroups) {
    $FilesInGroup = $Group.Group | Sort-Object Location, FileName

    foreach ($File in $FilesInGroup) {
        $DuplicateResults.Add([PSCustomObject]@{
            DuplicateGroup = $DuplicateGroupNumber
            FileName       = $File.FileName
            Location       = $File.Location
            FullPath       = $File.FullPath
            SizeBytes      = $File.SizeBytes
            SizeMB         = $File.SizeMB
            CreationTime   = $File.CreationTime
            LastWriteTime  = $File.LastWriteTime
            HashAlgorithm  = $File.HashAlgorithm
            Hash           = $File.Hash
        }) | Out-Null
    }

    $DuplicateGroupNumber++
}

# ------------------------------------------------------------
# Step 7: Write duplicate TSV log
# ------------------------------------------------------------
# This is the file you actually review.
#
# It is tab-delimited, which opens nicely in Excel.
# The hash is included so you can see exactly why files were grouped.
#
# No deleting happens here.
# This is a report, not a chainsaw.
# ------------------------------------------------------------

$DuplicateLines = New-Object System.Collections.Generic.List[string]

$DuplicateLines.Add(
    "duplicate group`tfilename`tlocation`tfull path`tfile size bytes`tfile size MB`tdate created`tdate modified`thash algorithm`thash"
)

foreach ($File in $DuplicateResults) {
    $DuplicateLines.Add(
        "$(Format-ForTsv $File.DuplicateGroup)`t" +
        "$(Format-ForTsv $File.FileName)`t" +
        "$(Format-ForTsv $File.Location)`t" +
        "$(Format-ForTsv $File.FullPath)`t" +
        "$(Format-ForTsv $File.SizeBytes)`t" +
        "$(Format-ForTsv $File.SizeMB)`t" +
        "$(Format-DateForTsv $File.CreationTime)`t" +
        "$(Format-DateForTsv $File.LastWriteTime)`t" +
        "$(Format-ForTsv $File.HashAlgorithm)`t" +
        "$(Format-ForTsv $File.Hash)"
    )
}

$DuplicateLines | Out-File -FilePath $DuplicateLog -Encoding UTF8

# ------------------------------------------------------------
# Step 8: Write error TSV log
# ------------------------------------------------------------
# Some folders will deny access.
# Some files will be locked.
# Some parts of the filesystem act like they pay rent and deserve privacy.
#
# Fine. We log those errors and move on.
# ------------------------------------------------------------

$ErrorLines = New-Object System.Collections.Generic.List[string]
$ErrorLines.Add("stage`tpath`tmessage")

foreach ($ErrorItem in $ManualErrors) {
    $ErrorLines.Add(
        "$(Format-ForTsv $ErrorItem.Stage)`t$(Format-ForTsv $ErrorItem.Path)`t$(Format-ForTsv $ErrorItem.Message)"
    )
}

foreach ($ErrorItem in $script:ScanErrors) {
    $ErrorLines.Add(
        "$(Format-ForTsv $ErrorItem.Stage)`t$(Format-ForTsv $ErrorItem.Path)`t$(Format-ForTsv $ErrorItem.Message)"
    )
}

foreach ($ErrorItem in $HashErrors) {
    $ErrorLines.Add(
        "$(Format-ForTsv $ErrorItem.Stage)`t$(Format-ForTsv $ErrorItem.Path)`t$(Format-ForTsv $ErrorItem.Message)"
    )
}

$ErrorLines | Out-File -FilePath $ErrorLog -Encoding UTF8

# ------------------------------------------------------------
# Step 9: Write summary
# ------------------------------------------------------------
# The summary gives you the boring but useful numbers:
# files found, files hashed, duplicate groups, and log locations.
#
# Basically the receipt for this little filesystem expedition.
# ------------------------------------------------------------

$EndTime = Get-Date

$Summary = @"
Duplicate File Scan Summary
===========================

Started:  $StartTime
Finished: $EndTime

Scan Target(s):
$($ScanTargets.Path -join "`r`n")

Hash Algorithm:
$HashAlgorithm

Include System Folders:
$IncludeSystemFolders

Include Zero Byte Files:
$IncludeZeroByteFiles

Total Files Found:
$($AllFiles.Count)

Files Checked After Filtering:
$($FilesToCheck.Count)

Files Hashed:
$($HashedFiles.Count)

Duplicate Groups Found:
$($DuplicateGroups.Count)

Duplicate Files Listed:
$($DuplicateResults.Count)

Duplicate TSV Log:
$DuplicateLog

Error TSV Log:
$ErrorLog

Notes:
- This script does not delete files.
- Files are considered duplicates only when file size and hash match.
- The duplicate log is tab-delimited.
- Every file with the same duplicate group number is a duplicate match.
- Some protected folders may be skipped unless running with higher permissions.
- If you ran -IncludeSystemFolders and regretted it, congratulations, you have learned.
"@

$Summary | Out-File -FilePath $SummaryTxt -Encoding UTF8

Write-Host ""
Write-Host "Done."
Write-Host "Duplicate groups found: $($DuplicateGroups.Count)"
Write-Host "Duplicate files listed: $($DuplicateResults.Count)"
Write-Host "Duplicate log:          $DuplicateLog"
Write-Host "Error log:              $ErrorLog"
Write-Host "Summary:                $SummaryTxt"
Write-Host ""

# ------------------------------------------------------------
# Closing comments
# ------------------------------------------------------------
# Congratulations. You now have a duplicate file report.
#
# This script did not delete anything.
# That part is on purpose.
#
# Review the TSV file.
# Sort by duplicate group.
# Decide what to keep.
# Delete manually if you are sure.
#
# And by "sure," we mean actually sure.
# Not "I clicked fast and hoped for the best" sure.
#
# The script found the duplicates.
# The judgment call is still yours.
# Terrible, I know. Responsibility ruins everything.
# ------------------------------------------------------------