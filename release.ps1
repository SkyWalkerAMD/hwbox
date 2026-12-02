#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Version,

    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Fail([string]$Message) {
    Write-Error ("ERROR: " + $Message)
    exit 1
}

function Invoke-Checked {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,

        [Parameter(Mandatory = $false)]
        [string[]]$Arguments = @()
    )
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $FilePath @Arguments
        $code = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEap
    }
    if ($code -ne 0) {
        $argText = ($Arguments -join " ")
        Fail ("Command failed with exit code " + $code + ": " + $FilePath + " " + $argText)
    }
}

function Invoke-GitCapture {
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Arguments
    )
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $lines = @(& git @Arguments)
        $code = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEap
    }
    if ($code -ne 0) {
        Fail ("git " + ($Arguments -join " ") + " failed with exit code " + $code)
    }
    return $lines
}

function Resolve-WorkingPython {
    foreach ($candidate in @("python", "python3")) {
        $cmd = Get-Command $candidate -ErrorAction SilentlyContinue
        if ($null -eq $cmd) {
            continue
        }
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            & $cmd.Source --version 2>$null | Out-Null
            $code = $LASTEXITCODE
        }
        catch {
            $code = 1
        }
        finally {
            $ErrorActionPreference = $prevEap
        }
        if ($code -eq 0) {
            return $cmd.Source
        }
    }
    return $null
}

if ($Version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+$') {
    Fail ("Version must match SemVer X.Y.Z, got: " + $Version)
}

$RepoRoot = (Resolve-Path -LiteralPath $PSScriptRoot).Path
$Stamp = [DateTime]::UtcNow.AddHours(9).ToString("yyyyMMddHHmmss")
$TempName = "_tmp-release-hwbox-" + $Stamp
$TempRoot = Join-Path $RepoRoot $TempName
$MaxFileBytes = 10485760

Push-Location -LiteralPath $RepoRoot
try {
    Write-Host ("[hwbox release] Version=" + $Version + " DryRun=" + [bool]$DryRun)
    Write-Host ("[hwbox release] RepoRoot=" + $RepoRoot)

    # 1. Create isolated temporary staging directory.
    if (Test-Path -LiteralPath $TempRoot) {
        Fail ("Temporary staging directory already exists: " + $TempRoot)
    }
    $null = New-Item -ItemType Directory -Path $TempRoot -Force

    # 2. Enforce pure-LF Git checkout setting locally.
    Invoke-Checked -FilePath "git" -Arguments @("config", "--local", "core.autocrlf", "false")

    # 3. Verify version consistency across manifests, changelog, RPM spec, and Debian changelog.
    $CargoTomlPath = Join-Path $RepoRoot "Cargo.toml"
    $ChangelogPath = Join-Path $RepoRoot "CHANGELOG.md"
    $SpecPath = Join-Path (Join-Path (Join-Path $RepoRoot "deploy") "packaging") "hwbox.spec"
    $DebChangelogPath = Join-Path (Join-Path (Join-Path (Join-Path $RepoRoot "deploy") "packaging") "debian") "changelog"

    foreach ($reqFile in @($CargoTomlPath, $ChangelogPath, $SpecPath, $DebChangelogPath)) {
        if (-not (Test-Path -LiteralPath $reqFile)) {
            Fail ("Required release metadata file is missing: " + $reqFile)
        }
    }

    $CargoText = [System.IO.File]::ReadAllText($CargoTomlPath, [System.Text.Encoding]::UTF8)
    $EscVer = [regex]::Escape($Version)
    if ($CargoText -notmatch ('(?m)^version\s*=\s*"' + $EscVer + '"')) {
        Fail ("Cargo.toml workspace version does not match " + $Version)
    }

    $ChangelogText = [System.IO.File]::ReadAllText($ChangelogPath, [System.Text.Encoding]::UTF8)
    if ($ChangelogText -notmatch ('(?m)^##\s+\[' + $EscVer + '\]')) {
        Fail ("CHANGELOG.md does not contain a heading for [" + $Version + "]")
    }

    $SpecText = [System.IO.File]::ReadAllText($SpecPath, [System.Text.Encoding]::UTF8)
    if ($SpecText -notmatch ('(?m)^Version:\s+' + $EscVer + '\s*$')) {
        Fail ("deploy/packaging/hwbox.spec Version does not match " + $Version)
    }

    $DebText = [System.IO.File]::ReadAllText($DebChangelogPath, [System.Text.Encoding]::UTF8)
    if ($DebText -notmatch ('\Ahwbox\s+\(' + $EscVer + '-[0-9A-Za-z.+~]+\)')) {
        Fail ("deploy/packaging/debian/changelog top entry does not match " + $Version)
    }
    Write-Host "[hwbox release] Version consistency verified across Cargo.toml, CHANGELOG.md, hwbox.spec, and debian/changelog."

    # 4. Reject tracked or untracked target/ directories.
    $TrackedTarget = @(Invoke-GitCapture -Arguments @("ls-files", "--", "target", "target/*"))
    if ($TrackedTarget.Count -gt 0) {
        Fail ("Tracked files found under target/ (count=" + $TrackedTarget.Count + "). Remove them before releasing.")
    }

    $TargetDirPath = Join-Path $RepoRoot "target"
    if (Test-Path -LiteralPath $TargetDirPath) {
        Fail ("Working tree contains a target/ directory (" + $TargetDirPath + "). Clean or remove target/ before releasing.")
    }

    # Check for nested target/ directories anywhere outside .git and temp dir.
    $AllDirs = @(Get-ChildItem -LiteralPath $RepoRoot -Directory -Recurse -Force -ErrorAction Stop)
    foreach ($dir in $AllDirs) {
        $relDir = $dir.FullName.Substring($RepoRoot.Length).TrimStart('\', '/')
        if ($relDir -like ".git*" -or $relDir -like ($TempName + "*")) {
            continue
        }
        if ($dir.Name -eq "target") {
            Fail ("Found forbidden target/ directory at: " + $relDir)
        }
    }

    # 5. Reject oversized files (> 10 MB) anywhere outside .git and temp dir.
    $AllFiles = @(Get-ChildItem -LiteralPath $RepoRoot -File -Recurse -Force -ErrorAction Stop)
    foreach ($f in $AllFiles) {
        $relFile = $f.FullName.Substring($RepoRoot.Length).TrimStart('\', '/')
        if ($relFile -like ".git*" -or $relFile -like ($TempName + "*")) {
            continue
        }
        if ($f.Length -gt $MaxFileBytes) {
            Fail ("Oversized file (> 10 MB) rejected: " + $relFile + " (" + $f.Length + " bytes)")
        }
    }
    Write-Host "[hwbox release] Workspace cleanliness verified (no target/ dir, no files > 10 MB)."

    # 6. Run clean-room audit if a working python executable is available.
    $AuditScript = Join-Path (Join-Path $RepoRoot "tests") "audit_cleanroom.py"
    if (Test-Path -LiteralPath $AuditScript) {
        $PyExe = Resolve-WorkingPython
        if ($null -ne $PyExe) {
            Invoke-Checked -FilePath $PyExe -Arguments @($AuditScript)
        } else {
            Write-Warning "Working Python interpreter not found in PATH; skipping tests/audit_cleanroom.py pre-flight."
        }
    }

    # 7. Stage a clean archive snapshot in the isolated temp directory to verify archive export.
    $ArchivePath = Join-Path $TempRoot ("hwbox-" + $Version + "-stage.tar")
    $HasHead = $false
    $prevEapHead = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & git rev-parse --verify HEAD 2>$null | Out-Null
        $headExit = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEapHead
    }
    if ($headExit -eq 0) {
        $HasHead = $true
        Invoke-Checked -FilePath "git" -Arguments @("archive", "--format=tar", ("--prefix=hwbox-" + $Version + "/"), "-o", $ArchivePath, "HEAD")
        if (-not (Test-Path -LiteralPath $ArchivePath)) {
            Fail ("Expected staged archive was not created: " + $ArchivePath)
        }
        $ArchiveItem = Get-Item -LiteralPath $ArchivePath
        Write-Host ("[hwbox release] Verified git archive staging (" + $ArchiveItem.Length + " bytes).")
    } else {
        Write-Host "[hwbox release] No HEAD commit yet; skipped git archive staging check."
    }

    # 8. Inspect remote origin tags using @(...) wrapping for PowerShell 5.1 compatibility.
    $TagName = "v" + $Version
    $Remotes = @(Invoke-GitCapture -Arguments @("remote"))
    $HasOrigin = $false
    foreach ($r in $Remotes) {
        if ($r.Trim() -eq "origin") {
            $HasOrigin = $true
            break
        }
    }

    if ($HasOrigin) {
        $prevEapRemote = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $RemoteHeads = @(git ls-remote --heads origin)
            $headsExit = $LASTEXITCODE
            $RemoteTags = @(git ls-remote --tags origin ("refs/tags/" + $TagName))
            $tagsExit = $LASTEXITCODE
        }
        finally {
            $ErrorActionPreference = $prevEapRemote
        }
        if ($headsExit -ne 0) {
            Fail ("git ls-remote --heads origin failed with exit code " + $headsExit)
        }
        Write-Host ("[hwbox release] Remote origin reachable (heads=" + $RemoteHeads.Count + ").")

        if ($tagsExit -ne 0) {
            Fail ("git ls-remote --tags origin failed with exit code " + $tagsExit)
        }
        if ($RemoteTags.Count -gt 0) {
            Fail ("Remote tag already exists on origin: " + $TagName)
        }
    } else {
        if (-not $DryRun) {
            Fail "Git remote 'origin' is not configured."
        }
        Write-Host "[hwbox release] DryRun: remote 'origin' not configured; skipped remote tag check."
    }

    if ($DryRun) {
        Write-Host ("[hwbox release] DryRun succeeded for " + $TagName + ". No tags created and nothing pushed.")
        exit 0
    }

    if (-not $HasHead) {
        Fail "Cannot create a release tag before an initial commit exists on HEAD."
    }

    # 9. Ensure working tree is completely clean before tagging and pushing.
    $Porcelain = @(Invoke-GitCapture -Arguments @("status", "--porcelain"))
    if ($Porcelain.Count -gt 0) {
        Fail ("Working tree has uncommitted changes (" + $Porcelain.Count + " entries). Commit or clean before releasing.")
    }

    $LocalTag = @(Invoke-GitCapture -Arguments @("tag", "--list", $TagName))
    if ($LocalTag.Count -eq 0) {
        Invoke-Checked -FilePath "git" -Arguments @("tag", "-a", $TagName, "-m", ("Release hwbox " + $Version))
    }

    Invoke-Checked -FilePath "git" -Arguments @("push", "origin", "HEAD")
    Invoke-Checked -FilePath "git" -Arguments @("push", "origin", ("refs/tags/" + $TagName))

    $prevEapVerify = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $VerifyRemoteTags = @(git ls-remote --tags origin ("refs/tags/" + $TagName))
        $verifyExit = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEapVerify
    }
    if ($verifyExit -ne 0) {
        Fail ("Post-push git ls-remote verification failed with exit code " + $verifyExit)
    }
    if ($VerifyRemoteTags.Count -lt 1) {
        Fail ("Post-push verification did not find tag on origin: " + $TagName)
    }

    Write-Host ("[hwbox release] Successfully published tag " + $TagName + " to origin.")
}
finally {
    Pop-Location
    if ($TempName.StartsWith("_tmp-release-") -and (Test-Path -LiteralPath $TempRoot)) {
        Remove-Item -LiteralPath $TempRoot -Recurse -Force
    }
}
