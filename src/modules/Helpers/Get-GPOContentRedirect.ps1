<#
    The content of the GPOs whose gPCFileSysPath names a folder other than their own in
    SYSVOL, as their clients read it.

    A client reads gpt.ini and every setting, script and task of a policy from the folder
    gPCFileSysPath names (MS-GPOL, GPO Search), not from the policy's folder in SYSVOL. The
    GPO checks read the policies through the SYSVOL listing (Get-CachedSYSVOLFiles), which
    for a redirected policy holds a folder its clients do not read. Here:

      Get-GPOContentPathKind     where the clients of a policy read it from
      Get-GPOContentRedirect     reads the folder of every redirected policy once per
                                 session, where adPEAS may connect, into memory
      Set-GPOContentOPSEC        whether that is the domain controllers only
      Get-GPOContentRedirectFiles  the files Get-CachedSYSVOLFiles adds to its listing
      Read-GPOContentBytes, -Text, -Xml, Test-GPOContentFile
                                 read a policy file - what was read into memory from
                                 there, any other from its path

    Get-GPOFileGUID (Get-GPORelativePath.ps1) tells a check which policy a listed file
    belongs to. The readers serve a redirected folder's files from memory, so a check reads
    them inside its own SYSVOL block without a mount of the other share. They sit here, not
    beside the SYSVOL cache in Invoke-SMBAccess.ps1, because the parsers call them, and a
    suite loads a parser without the functions that reach the network.
#>

# Built by Get-GPOContentRedirect, discarded by Reset-GPOContentRedirect.
if (-not $Script:GPOContentRedirect) {
    $Script:GPOContentRedirect = $null
}
# Set-GPOContentOPSEC: read a redirected policy only from the domain controllers.
if (-not $Script:GPOContentOPSEC) {
    $Script:GPOContentOPSEC = $false
}
# The largest policy file read. A policy file is far smaller; whoever may write to the folder
# decides how large it is, and the parsers hold it in memory. A larger one is a gap the check
# reports (Register-SYSVOLFileGap).
$Script:GPOContentMaxBytes = 10MB

<#
.SYNOPSIS
    Says where the clients of a GPO read its content from.

.DESCRIPTION
    A client reads gpt.ini and the policy content from the folder gPCFileSysPath names
    (MS-GPOL, GPO Search), not from the folder in SYSVOL the GUID of the policy names.
    Measured on a member server: with the attribute pointing to a share on another host,
    the client applied a registry setting its folder in SYSVOL did not hold, and the Group
    Policy log named the share as the path it read gpt.ini from.

    Kind and Location:
      SYSVOL           - \\<domain>\SYSVOL\<domain>\Policies\<GUID> under the domain's DNS or
                         NetBIOS name, case aside. Also no path at all: not a redirect.
      DomainController - the same folder on the SYSVOL share of one domain controller named
                         by its own host name. The same replicated content, read from that
                         one server only.
      Elsewhere        - any other path: another folder in the domain's SYSVOL, a folder
                         outside it, or no network path at all.

.PARAMETER Path
    gPCFileSysPath as read from the directory.

.PARAMETER GUID
    The GUID of the policy in braces, as its cn holds it.

.OUTPUTS
    [PSCustomObject] with Kind, and Location - the words the content path card shows,
    $null for SYSVOL.
#>
function Get-GPOContentPathKind {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowEmptyString()]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [string]$GUID
    )

    $trimmedPath = ([string]$Path).Trim().TrimEnd([char]0x5C)
    if (-not $trimmedPath) {
        return [PSCustomObject]@{ Kind = 'SYSVOL'; Location = $null }
    }
    if ($trimmedPath -notmatch '^\\\\([^\\]+)\\([^\\]+)(?:\\(.*))?$') {
        return [PSCustomObject]@{ Kind = 'Elsewhere'; Location = 'Not a network path' }
    }
    $pathHost = $Matches[1]
    $pathShare = $Matches[2]
    $pathRest = [string]$Matches[3]

    $domainFQDN = [string]$Script:LDAPContext.Domain
    $domainNetBIOS = [string]$Script:LDAPContext.DomainNetBIOS
    $onDomainName = ($pathHost -ieq $domainFQDN) -or ($domainNetBIOS -and $pathHost -ieq $domainNetBIOS)
    $onSysvolShare = ($pathShare -ieq 'SYSVOL')

    # One LDAP lookup per host name, cached by Get-UNCConnectHost - and only for a path on
    # a SYSVOL share under another name than the domain's.
    $onDomainController = $false
    if ($onSysvolShare -and -not $onDomainName) {
        $hostAnswer = Get-UNCConnectHost -HostName $pathHost
        $onDomainController = [bool]($hostAnswer.PSObject.Properties['IsDomainController'] -and $hostAnswer.IsDomainController)
    }

    if ($onSysvolShare -and $pathRest -ieq "$domainFQDN\Policies\$GUID") {
        if ($onDomainName) {
            return [PSCustomObject]@{ Kind = 'SYSVOL'; Location = $null }
        }
        if ($onDomainController) {
            return [PSCustomObject]@{ Kind = 'DomainController'; Location = 'The SYSVOL share of one domain controller' }
        }
    }
    if ($onSysvolShare -and ($onDomainName -or $onDomainController)) {
        return [PSCustomObject]@{ Kind = 'Elsewhere'; Location = "Another folder in the domain's SYSVOL" }
    }
    return [PSCustomObject]@{ Kind = 'Elsewhere'; Location = "Outside the domain's SYSVOL" }
}

<#
.SYNOPSIS
    Sets whether the content of a redirected policy is read from the domain controllers only.

.DESCRIPTION
    The content is read once per session and shared by every GPO check, and by the loopback
    and comment rows of every GPO card, so the choice holds for the session rather than for
    one check. Invoke-adPEAS sets it from -OPSEC for its scan; Get-GPOPermissions and
    Get-GPOScriptPaths set it for their run when called with -OPSEC. A check called on its
    own otherwise reads the folder. A change discards what was read in the other mode and
    what was derived from it.

.PARAMETER Enabled
    $true: SYSVOL and NETLOGON on the domain controllers only.

.OUTPUTS
    [bool] the previous setting, for the caller to restore.
#>
function Set-GPOContentOPSEC {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [bool]$Enabled
    )

    $previous = [bool]$Script:GPOContentOPSEC
    if ($previous -ne $Enabled) {
        $Script:GPOContentOPSEC = $Enabled
        Reset-GPOContentRedirect
    }
    return $previous
}

<#
.SYNOPSIS
    Discards the redirected policy content read so far, and what was derived from it.

.DESCRIPTION
    The loopback mode and the comment of a policy are read from its files once per session
    (Get-GPOLoopbackMode, Get-GPOComment), from a redirected folder like any other.
#>
function Reset-GPOContentRedirect {
    [CmdletBinding()]
    param()

    $Script:GPOContentRedirect = $null
    $Script:GPOLoopbackMap = $null
    $Script:GPOCommentMap = $null
}

<#
.SYNOPSIS
    Reads the folder the clients of every redirected GPO read, once per session.

.DESCRIPTION
    A redirected policy is one Get-GPOContentPathKind calls Elsewhere. Its folder in SYSVOL
    is not what its clients apply - Get-GPOFileGUID names no policy for it - and the folder
    they do read is listed in its place, each file tagged with the policy's GUID in
    _adPEASPolicyGUID:

      another folder in the domain's SYSVOL - taken from the SYSVOL listing, no connection
      a share - read where Resolve-UNCReadRoot lets adPEAS connect, as for the permissions
        the content path card shows: the domain's own name and its enabled computers, under
        -OPSEC SYSVOL and NETLOGON on the domain controllers only. Listed and read into
        memory in one connection
      no network path - not read: only the computers applying the policy see that folder

    A policy whose path names its own folder on one domain controller is no redirect: the
    SYSVOL listing holds that replicated folder.

    Called by Get-CachedSYSVOLFiles after the SYSVOL listing is built, inside the SMB block
    of the check that asks first.

.OUTPUTS
    [hashtable] OPSEC (the mode it was read in), Policies (GUID -> $true for each redirected
    policy, case aside), Entries (per policy: GUID, DisplayName, Path, Root, Files, Reason -
    $null where the folder was read in full), Roots (listed folder -> GUID) and Bytes (file
    path -> content), both keyed as the listing names them, case aside.
#>
function Get-GPOContentRedirect {
    [CmdletBinding()]
    param()

    $mode = [bool]$Script:GPOContentOPSEC
    if ($null -ne $Script:GPOContentRedirect -and $Script:GPOContentRedirect.OPSEC -eq $mode) {
        return $Script:GPOContentRedirect
    }

    $store = @{ OPSEC = $mode; Policies = @{}; Entries = @(); Roots = @{}; Bytes = @{} }
    # Kept before the first read: a failure leaves what is known, not a retry per listing.
    $Script:GPOContentRedirect = $store

    $redirectGPOs = @()
    try {
        $redirectGPOs = @(Get-DomainGPO)
    } catch {
        Write-Log "[Get-GPOContentRedirect] Could not read the GPOs: $_"
        return $store
    }

    # Get-UNCConnectHost keeps its answers in the cache of the check that runs; one set up
    # here for the lookups is not left behind.
    $uncCacheBefore = $Script:_uncWriteAccess
    try {
        $entries = @()
        foreach ($redirectGPO in $redirectGPOs) {
            $policyGUID = [string]$redirectGPO.Name
            if (-not $policyGUID) { continue }
            $policyPath = [string]$redirectGPO.gPCFileSysPath
            $pathKind = Get-GPOContentPathKind -Path $policyPath -GUID $policyGUID
            if ($pathKind.Kind -ne 'Elsewhere') { continue }

            $store.Policies[$policyGUID] = $true
            $entry = [PSCustomObject]@{
                GUID        = $policyGUID
                DisplayName = [string]$redirectGPO.displayName
                Path        = $policyPath
                Root        = $null
                Files       = @()
                Reason      = $null
            }
            try {
                if ($pathKind.Location -eq "Another folder in the domain's SYSVOL") {
                    Add-GPOContentFromSYSVOL -Entry $entry -Store $store
                } elseif ($pathKind.Location -eq 'Not a network path') {
                    $entry.Reason = "$policyPath is no network path, which only the computers applying the policy read"
                } else {
                    Add-GPOContentFromShare -Entry $entry -Store $store
                }
            } catch {
                Write-Log "[Get-GPOContentRedirect] Could not read $policyPath : $_"
                $entry.Reason = "$policyPath could not be read"
            }
            Write-Log "[Get-GPOContentRedirect] $policyGUID read from $policyPath : $(@($entry.Files).Count) file(s)$(if ($entry.Reason) { " - $($entry.Reason)" })"
            $entries += $entry
        }
        $store.Entries = @($entries)
    } finally {
        if ($null -eq $uncCacheBefore) { $Script:_uncWriteAccess = $null }
    }

    return $store
}

<#
.SYNOPSIS
    Lists a redirected policy's folder that lies in the domain's SYSVOL, from the SYSVOL
    listing.

.DESCRIPTION
    Each file is listed a second time, as a FileInfo of its own carrying the policy's GUID:
    the listing's own object stays the file of the folder it is in.
#>
function Add-GPOContentFromSYSVOL {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Entry,

        [Parameter(Mandatory = $true)]
        [hashtable]$Store
    )

    # \\<host>\SYSVOL\<rest>, compared below the share: the listing reached SYSVOL through
    # the session's domain controller, the path may name the domain or another one.
    $sysvolRest = ''
    if (([string]$Entry.Path).Trim().TrimEnd([char]0x5C) -match '^\\\\[^\\]+\\[^\\]+\\(.+)$') { $sysvolRest = $Matches[1] }
    $sysvolPrefix = if ($sysvolRest) { $sysvolRest + [char]0x5C } else { '' }

    $files = @()
    foreach ($listed in @($Script:SYSVOLFileCache)) {
        if ($null -eq $listed) { continue }
        $listedPath = [string]$listed.FullName
        if ($listedPath -notmatch '^(\\\\[^\\]+\\[^\\]+)\\(.+)$') { continue }
        $listedRoot = $Matches[1]
        $listedRest = $Matches[2]
        if (-not $listedRest.StartsWith($sysvolPrefix, [System.StringComparison]::OrdinalIgnoreCase)) { continue }
        $folderRoot = if ($sysvolRest) { $listedRoot + [char]0x5C + $sysvolRest } else { $listedRoot }
        # A policy folder below the one named belongs to that policy. The clients read a file
        # at a fixed place in the folder named, and a file in another policy's folder is at
        # none of them.
        if ($listedPath -match '(?i)^(.*?\\Policies\\\{[^}]*\})\\' -and $Matches[1].Length -gt $folderRoot.Length) { continue }

        if (-not $Entry.Root) {
            $Entry.Root = $folderRoot
            $Store.Roots[$Entry.Root] = $Entry.GUID
        }
        $copy = New-Object System.IO.FileInfo -ArgumentList $listedPath
        $files += (Add-Member -InputObject $copy -NotePropertyName '_adPEASPolicyGUID' -NotePropertyValue $Entry.GUID -Force -PassThru)
    }

    $Entry.Files = @($files)
    if ($files.Count -eq 0) {
        $Entry.Reason = "$($Entry.Path) holds no file adPEAS could list in SYSVOL"
    }
}

<#
.SYNOPSIS
    Lists a redirected policy's folder on a share and reads its files into memory.

.DESCRIPTION
    One connection per policy, through Invoke-SMBAccess with the session's credentials. The
    files are read while that share is mounted: a check opens them later inside its own
    SYSVOL block, where a credential session would reach the other share without them.
#>
function Add-GPOContentFromShare {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Entry,

        [Parameter(Mandatory = $true)]
        [hashtable]$Store
    )

    $readRoot = Resolve-UNCReadRoot -Path ([string]$Entry.Path).Trim() -OPSEC:$Store.OPSEC -Runner 'the policy'
    if ($readRoot.Reason) {
        $Entry.Reason = [string]$readRoot.Reason
        return
    }

    # Read by the scriptblock through the dynamic scope, hence the distinctive names.
    $redirectShareRoot = [string]$readRoot.Root
    $redirectShareRest = [string]$readRoot.Rest

    # The scriptblock gets the root Invoke-SMBAccess mounted, which is not always the one it
    # was given: a SimpleBind session with its own DNS server swaps the host name for an
    # address the local resolver does not know.
    $read = @(Invoke-SMBAccess -UNCPath $redirectShareRoot -Description "Reading the policy content at $($Entry.Path)" -ScriptBlock {
        $redirectMountedRoot = $redirectShareRoot
        if ($args.Count -gt 0 -and $args[0]) { $redirectMountedRoot = [string]$args[0] }
        $redirectFolder = $redirectMountedRoot + $redirectShareRest

        if (Test-Path -LiteralPath $redirectFolder -PathType Container) {
            $redirectErrors = @()
            $redirectFiles = @(Get-ChildItem -Force -LiteralPath $redirectFolder -Recurse -File -ErrorAction SilentlyContinue -ErrorVariable +redirectErrors)
            $redirectBytes = @{}
            foreach ($redirectFile in $redirectFiles) {
                if ($redirectFile.Length -gt $Script:GPOContentMaxBytes) { continue }
                try {
                    $redirectBytes[$redirectFile.FullName] = [System.IO.File]::ReadAllBytes($redirectFile.FullName)
                } catch {
                    Register-SYSVOLFileGap -Path $redirectFile.FullName -ErrorRecord $_
                }
            }
            [PSCustomObject]@{
                Folder     = $redirectFolder
                Files      = $redirectFiles
                Bytes      = $redirectBytes
                Unreadable = @(Select-SYSVOLCoverageGaps -ErrorRecords $redirectErrors)
            }
        }
    } | Where-Object { $_ -and $_.PSObject.Properties['Folder'] })

    if ($read.Count -eq 0) {
        $Entry.Reason = "$($Entry.Path) could not be read"
        return
    }
    $read = $read[0]

    $Entry.Root = [string]$read.Folder
    $Store.Roots[$Entry.Root] = $Entry.GUID
    foreach ($bytesKey in @($read.Bytes.Keys)) {
        $Store.Bytes[$bytesKey] = $read.Bytes[$bytesKey]
    }
    $Entry.Files = @(foreach ($redirectFile in @($read.Files)) {
        Add-Member -InputObject $redirectFile -NotePropertyName '_adPEASPolicyGUID' -NotePropertyValue $Entry.GUID -Force -PassThru
    })
    if (@($read.Unreadable).Count -gt 0) {
        $Entry.Reason = "$(@($read.Unreadable) -join ', ') could not be read"
    }
}

<#
.SYNOPSIS
    The files of the redirected policies' folders whose name matches a filter.

.PARAMETER Filter
    File name patterns, wildcards allowed - as Get-CachedSYSVOLFiles takes them.

.OUTPUTS
    FileInfo objects, each tagged with its policy's GUID in _adPEASPolicyGUID.
#>
function Get-GPOContentRedirectFiles {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Filter
    )

    $patterns = @($Filter)
    $store = Get-GPOContentRedirect
    foreach ($entry in @($store.Entries)) {
        foreach ($file in @($entry.Files)) {
            foreach ($pattern in $patterns) {
                if ($file.Name -like $pattern) { $file; break }
            }
        }
    }
}

<#
.SYNOPSIS
    Tells whether a policy file is there: read into memory from a redirected policy's
    folder, or found at its path.

.PARAMETER Path
    The file.

.OUTPUTS
    [bool]
#>
function Test-GPOContentFile {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if ($null -ne $Script:GPOContentRedirect -and $Script:GPOContentRedirect.Bytes.ContainsKey($Path)) {
        return $true
    }
    return (Test-Path -LiteralPath $Path)
}

<#
.SYNOPSIS
    Reads the bytes of a policy file: from memory where it came from a redirected policy's
    folder, else from its path.

.DESCRIPTION
    Get-GPOContentRedirect reads the folder a redirected policy's clients read in one
    connection to that share. The checks open the files later, inside their own SYSVOL
    block, where a session with credentials would reach the other share without them.

    A path PowerShell resolves - a relative one - is read as PowerShell resolves it, not
    against the process's working directory.

.PARAMETER Path
    The file.

.OUTPUTS
    [byte[]]. Throws as [System.IO.File]::ReadAllBytes does, and an InvalidDataException where
    the file is larger than $Script:GPOContentMaxBytes.
#>
function Read-GPOContentBytes {
    [CmdletBinding()]
    [OutputType([byte[]])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if ($null -ne $Script:GPOContentRedirect) {
        if ($Script:GPOContentRedirect.Bytes.ContainsKey($Path)) {
            return ,([byte[]]$Script:GPOContentRedirect.Bytes[$Path])
        }
    }
    $providerPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    if ((New-Object System.IO.FileInfo -ArgumentList $providerPath).Length -gt $Script:GPOContentMaxBytes) {
        throw (New-Object System.IO.InvalidDataException -ArgumentList "$Path is larger than $([int]($Script:GPOContentMaxBytes / 1MB)) MB and was not read")
    }
    return ,([System.IO.File]::ReadAllBytes($providerPath))
}

<#
.SYNOPSIS
    Reads a policy text file, decoded as ConvertFrom-SYSVOLFileBytes decodes it.

.PARAMETER Path
    The file.

.OUTPUTS
    [string]. Throws where the file cannot be read.
#>
function Read-GPOContentText {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    return (ConvertFrom-SYSVOLFileBytes -Bytes (Read-GPOContentBytes -Path $Path))
}

<#
.SYNOPSIS
    Loads a policy XML file.

.DESCRIPTION
    XmlDocument.Load honours the byte order mark and the encoding declaration; Get-Content
    on Windows PowerShell 5.1 reads a file without a mark as ANSI, which splits a non-ASCII
    character of UTF-8 into two. XmlResolver is cleared: the file comes from a share these
    checks read because someone may be able to write it.

.PARAMETER Path
    The file.

.OUTPUTS
    [System.Xml.XmlDocument]. Throws where the file cannot be read or is no XML.
#>
function Read-GPOContentXml {
    [CmdletBinding()]
    [OutputType([xml])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $xmlBytes = Read-GPOContentBytes -Path $Path
    $document = New-Object System.Xml.XmlDocument
    $document.XmlResolver = $null
    $xmlStream = New-Object System.IO.MemoryStream -ArgumentList (, $xmlBytes)
    try {
        $document.Load($xmlStream)
    } finally {
        $xmlStream.Dispose()
    }
    return $document
}

<#
.SYNOPSIS
    Decodes the bytes of a SYSVOL text file.
.DESCRIPTION
    GptTmpl.inf and scripts.ini are UTF-16LE with a byte order mark, policy XML is UTF-8,
    often without one, and a hand-edited file may be ANSI. A mark decides. Without one,
    bytes that are valid UTF-8 are UTF-8 - plain ASCII is too - and anything else is the
    ANSI code page. Get-Content on Windows PowerShell 5.1 reads every file without a mark
    as ANSI, UTF-8 included, which turns a non-ASCII group name into two wrong characters.
.PARAMETER Bytes
    The file content.
.OUTPUTS
    [string]
#>
function ConvertFrom-SYSVOLFileBytes {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory=$true)]
        [AllowEmptyCollection()]
        [byte[]]$Bytes
    )

    $length = $Bytes.Length
    if ($length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) {
        return [System.Text.Encoding]::UTF8.GetString($Bytes, 3, $length - 3)
    }
    if ($length -ge 2 -and $Bytes[0] -eq 0xFF -and $Bytes[1] -eq 0xFE) {
        return [System.Text.Encoding]::Unicode.GetString($Bytes, 2, $length - 2)
    }
    if ($length -ge 2 -and $Bytes[0] -eq 0xFE -and $Bytes[1] -eq 0xFF) {
        return [System.Text.Encoding]::BigEndianUnicode.GetString($Bytes, 2, $length - 2)
    }

    try {
        # throwOnInvalidBytes: a byte sequence UTF-8 does not allow ends the attempt
        return (New-Object System.Text.UTF8Encoding($false, $true)).GetString($Bytes)
    } catch {
        return [System.Text.Encoding]::Default.GetString($Bytes)
    }
}
