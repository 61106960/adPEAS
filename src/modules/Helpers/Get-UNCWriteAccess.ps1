<#
.SYNOPSIS
    Reads who may write the UNC paths a check names - the script a policy or an account
    runs - where adPEAS may connect.

.DESCRIPTION
    Whoever can write a program or script that something runs from a share controls what
    runs in that account on every computer that starts it. The NTFS permissions of that file
    and of the folder it is in can be read by any account that can read the file - but
    reading them takes an SMB connection, with the tester's credentials, to a host the
    directory names. Get-UNCConnectHost decides whether that connection is made at all.

    The share permissions are not read: NetShareGetInfo returns a share's security
    descriptor to administrators of the file server only. Over the network they apply on
    top of NTFS, so they can narrow what is reported here and never widen it.

    One read per path, cached in $Script:_uncWriteAccess - the same deployment share tends
    to sit in a dozen policies. A check sets the cache up when it starts and clears it when
    it ends, so permissions read in an earlier run are not reused.

    Asked by Get-GPOScriptPaths and Get-LogonScriptPermissions, and by Get-GPOPermissions for
    the folder a policy's gPCFileSysPath points to outside SYSVOL. Not by
    Get-GPOScheduledTasks (user decision): a task's command line names shares as copy
    sources, wildcards and arguments, and the read breaks on too many of them.

.PARAMETER Path
    The UNC paths to read, each naming at least \\host\share.

.PARAMETER OPSEC
    Connect to no host but the domain controllers: SYSVOL and NETLOGON are read under the
    domain's own name and on a domain controller a path names by its own name, every other
    path is reported as not checked.

.PARAMETER Caller
    The check name the log lines carry.

.PARAMETER Runner
    What runs the path, for the reason given when the path holds an environment variable:
    "the script", "the logon script".

.PARAMETER Container
    The paths name folders whose content is what runs - the folder of a policy. Rules that
    reach only what such a folder holds count as well: an inherit-only Modify on it reaches
    every file below it.

.OUTPUTS
    [PSCustomObject] with
      Rows      - "<path>: Identity (Rights)" per trustee that can write, across all paths
      Writers   - the distinct identities behind those rows
      Unchecked - per path that could not be read in full, a clause that completes "Who
                  may write there was not checked, because ..."
#>
function Get-UNCWriteAccess {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [string[]]$Path,

        [Parameter(Mandatory = $false)]
        [switch]$OPSEC,

        [Parameter(Mandatory = $false)]
        [string]$Caller = 'Get-UNCWriteAccess',

        [Parameter(Mandatory = $false)]
        [string]$Runner = 'the script',

        [Parameter(Mandatory = $false)]
        [switch]$Container
    )

    if ($null -eq $Script:_uncWriteAccess) {
        $Script:_uncWriteAccess = @{ Hosts = @{}; Paths = @{} }
    }

    $rows = @()
    $writers = @()
    $unchecked = @()

    foreach ($uncPath in @($Path)) {
        if (-not $uncPath) { continue }

        $pathKey = $uncPath.ToLowerInvariant()
        if ($Container) { $pathKey = "$pathKey|container" }
        if (-not $Script:_uncWriteAccess.Paths.ContainsKey($pathKey)) {
            $Script:_uncWriteAccess.Paths[$pathKey] = Read-UNCPathAccess -Path $uncPath -OPSEC:$OPSEC -Caller $Caller -Runner $Runner -Container:$Container
        }
        $entry = $Script:_uncWriteAccess.Paths[$pathKey]

        foreach ($writer in @($entry.Findings)) {
            $rows += "$($writer.Object): $($writer.Row)"
            if ($writers -notcontains $writer.Identity) { $writers += $writer.Identity }
        }
        if ($entry.Reason) { $unchecked += [string]$entry.Reason }
    }

    [PSCustomObject]@{
        Rows      = @($rows)
        Writers   = @($writers)
        Unchecked = @($unchecked)
    }
}

<#
.SYNOPSIS
    Reads the NTFS permissions of one UNC path and the folder it is in. The uncached half
    of Get-UNCWriteAccess.

.DESCRIPTION
    Three shapes of path, told apart by what can be read rather than by a Test-Path probe:

      a file     - the file and the folder it is in. Writing the file replaces the
                   program; creating files in the folder plants a DLL beside it, or the
                   program itself once it is deleted.
      a folder   - the folder. A share root, or a folder handed to a program such as
                   robocopy.
      neither    - the folder it would be in. A program that is missing runs from the
                   moment someone creates it, which makes that folder the whole question.

    Inherit-only rules on a folder are skipped: they reach the files below it, and the
    file is read on its own. Under -Container a path that names a folder is read for what
    it holds, and they count.

.OUTPUTS
    [PSCustomObject] with Findings (Object, Identity, Row per trustee) and Reason ($null, or
    the clause Get-UNCWriteAccess reports for a path it could not read in full).
#>
function Read-UNCPathAccess {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $false)]
        [switch]$OPSEC,

        [Parameter(Mandatory = $false)]
        [string]$Caller = 'Get-UNCWriteAccess',

        [Parameter(Mandatory = $false)]
        [string]$Runner = 'the script',

        [Parameter(Mandatory = $false)]
        [switch]$Container
    )

    $findings = @()

    try {
        $readRoot = Resolve-UNCReadRoot -Path $Path -OPSEC:$OPSEC -Runner $Runner
        if ($readRoot.Reason) {
            return [PSCustomObject]@{ Findings = @(); Reason = [string]$readRoot.Reason }
        }
        # Read by the scriptblock below through the dynamic scope.
        $uncShareRoot = [string]$readRoot.Root
        $uncRest = [string]$readRoot.Rest

        # The folder a file is in, as a path below the share. Empty for the share root.
        $uncParentRest = ''
        if ($uncRest) { $uncParentRest = $uncRest.Substring(0, $uncRest.LastIndexOf([char]0x5C)) }

        # The scriptblock gets the root Invoke-SMBAccess mounted, which is not always the
        # one it was given: a SimpleBind session with its own DNS server swaps the host
        # name for an address the local resolver does not know.
        $read = @(Invoke-SMBAccess -UNCPath $uncShareRoot -RetryCount 0 -Description "Reading the NTFS permissions of $Path" -ScriptBlock {
            $uncMountedRoot = $uncShareRoot
            if ($args.Count -gt 0 -and $args[0]) { $uncMountedRoot = [string]$args[0] }

            $fileRules = $null
            if ($uncRest) { $fileRules = Get-FileAccessRules -Path ($uncMountedRoot + $uncRest) }

            if ($null -ne $fileRules) {
                [PSCustomObject]@{
                    Kind        = 'File'
                    FileRules   = $fileRules
                    FolderRules = (Get-DirectoryAccessRules -Path ($uncMountedRoot + $uncParentRest))
                }
            } else {
                $folderRules = Get-DirectoryAccessRules -Path ($uncMountedRoot + $uncRest)
                if ($null -ne $folderRules) {
                    [PSCustomObject]@{ Kind = 'Folder'; FileRules = $null; FolderRules = $folderRules }
                } elseif ($uncRest) {
                    [PSCustomObject]@{
                        Kind        = 'Missing'
                        FileRules   = $null
                        FolderRules = (Get-DirectoryAccessRules -Path ($uncMountedRoot + $uncParentRest))
                    }
                }
            }
        } | Where-Object { $_ -and $_.PSObject.Properties['Kind'] })

        if ($read.Count -eq 0) {
            return [PSCustomObject]@{ Findings = @(); Reason = "$Path could not be read" }
        }
        $read = $read[0]

        # Rows name the path as the policy does, not by the host name the connection used.
        $originalRoot = [string]$readRoot.OriginalRoot
        $folderObject = $originalRoot + $uncParentRest
        if ($read.Kind -eq 'Folder') { $folderObject = $originalRoot + $uncRest }

        if ($read.Kind -eq 'File') {
            foreach ($writer in @(Select-NTFSWriteAccess -Rules @($read.FileRules) -Target $Path -Caller $Caller)) {
                $findings += [PSCustomObject]@{ Object = $Path; Identity = $writer.Identity; Row = $writer.Row }
            }
        }

        $reason = $null
        if ($null -ne $read.FolderRules) {
            $readsContent = ($Container -and $read.Kind -eq 'Folder')
            foreach ($writer in @(Select-NTFSWriteAccess -Rules @($read.FolderRules) -Target $folderObject -Caller $Caller -SkipInheritOnly:(-not $readsContent))) {
                $findings += [PSCustomObject]@{ Object = $folderObject; Identity = $writer.Identity; Row = $writer.Row }
            }
        } elseif ($read.Kind -eq 'Missing') {
            $reason = "$Path could not be read"
        } else {
            $reason = "the folder $folderObject could not be read"
        }

        return [PSCustomObject]@{ Findings = @($findings); Reason = $reason }
    } catch {
        Write-Log "[$Caller] Could not read the permissions of $Path : $_"
        return [PSCustomObject]@{ Findings = @($findings); Reason = "$Path could not be read" }
    }
}

<#
.SYNOPSIS
    Decides whether adPEAS reads a UNC path, and on which share root.

.DESCRIPTION
    The rules Read-UNCPathAccess and Get-GPOContentRedirect share. A path with an
    environment variable is resolved on the computer that runs it, and nowhere else. The
    host must be one Get-UNCConnectHost connects to.

    SYSVOL and NETLOGON under the domain's own name are read on the domain controller the
    session uses. \\<domain>\SYSVOL asks for a ticket to cifs/<domain>, which no account
    carries: a domain member's DFS client turns the name into a domain controller first,
    while adPEAS - often on a computer outside the domain, and with a ticket rather than a
    password - would fall back to NTLM or read nothing. Both shares are on every domain
    controller, and DFS Replication carries the NTFS permissions with the files. Any other
    share under the domain's name is a namespace whose servers need not be domain
    controllers, and is left as it is - and under -OPSEC not read.

    -OPSEC connects to the domain controllers for SYSVOL and NETLOGON only: under the
    domain's name on the session's one, or on a domain controller the path names by its own
    name, read there.

.PARAMETER Path
    The UNC path, naming at least \\host\share.

.PARAMETER OPSEC
    SYSVOL and NETLOGON on the domain controllers only.

.PARAMETER Runner
    What runs the path, for the reason given when it holds an environment variable.

.OUTPUTS
    [PSCustomObject] with Root (\\<host to connect to>\<share>), Rest (the path below the
    share, no trailing backslash), OriginalRoot (\\<host>\<share> as the path names it) and
    Reason - $null where the path is read, else a clause that completes "... not checked,
    because".
#>
function Resolve-UNCReadRoot {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $false)]
        [switch]$OPSEC,

        [Parameter(Mandatory = $false)]
        [string]$Runner = 'the script'
    )

    if ($Path -match '%') {
        return [PSCustomObject]@{ Root = $null; Rest = $null; OriginalRoot = $null; Reason = "$Path contains an environment variable, which only the computer running $Runner resolves" }
    }
    if ($Path -notmatch '^\\\\([^\\]+)\\([^\\]+)(.*)$') {
        return [PSCustomObject]@{ Root = $null; Rest = $null; OriginalRoot = $null; Reason = "$Path could not be read" }
    }
    $uncHost = $Matches[1]
    $share = $Matches[2]
    $uncRest = ([string]$Matches[3]).TrimEnd([char]0x5C)

    $target = Get-UNCConnectHost -HostName $uncHost
    if (-not $target.Host) {
        return [PSCustomObject]@{ Root = $null; Rest = $null; OriginalRoot = $null; Reason = [string]$target.Reason }
    }

    $dcShare = $share -match '^(SYSVOL|NETLOGON)$'
    $onSessionDC = [bool]($target.PSObject.Properties['IsDomain'] -and $target.IsDomain -and
        $dcShare -and $Script:LDAPContext.Server)
    $onNamedDC = [bool]($target.PSObject.Properties['IsDomainController'] -and $target.IsDomainController -and $dcShare)
    if ($OPSEC -and -not ($onSessionDC -or $onNamedDC)) {
        return [PSCustomObject]@{ Root = $null; Rest = $null; OriginalRoot = $null; Reason = "-OPSEC reads only SYSVOL and NETLOGON on the domain controllers" }
    }
    $connectHost = [string]$target.Host
    if ($onSessionDC) {
        $connectHost = [string]$Script:LDAPContext.Server
    }

    return [PSCustomObject]@{
        Root         = "\\$connectHost\$share"
        Rest         = $uncRest
        OriginalRoot = "\\$uncHost\$share"
        Reason       = $null
    }
}

<#
.SYNOPSIS
    Decides whether adPEAS connects to the host a UNC path names, and by which name.

.DESCRIPTION
    The connection carries the tester's credentials. A host name that is stale, or that
    something else on the network answers for, would receive that authentication - which
    is exactly the risk the finding describes for the computers running the program. So
    only a host the directory vouches for is connected to:

      the domain's own name, DNS or NetBIOS - a domain controller, and the namespace a
        domain-based DFS share and NETLOGON live in. IsDomain marks it: SYSVOL and NETLOGON
        there are read on the domain controller the session uses (Read-UNCPathAccess)
      an enabled computer of the domain - looked up by dNSHostName for a dotted name and
        by sAMAccountName for a short one, and connected to by the dNSHostName the
        directory records, so that a short name is never left to LLMNR or NetBIOS
        broadcast resolution. IsDomainController marks a domain controller among them:
        -OPSEC reads SYSVOL and NETLOGON there (Read-UNCPathAccess)

    An address, a name the domain does not know, a disabled computer and a computer
    without a DNS name are not connected to.

.OUTPUTS
    [PSCustomObject] with Host (the name to connect to, or $null) and Reason (why not).
#>
function Get-UNCConnectHost {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$HostName
    )

    if ($null -eq $Script:_uncWriteAccess) {
        $Script:_uncWriteAccess = @{ Hosts = @{}; Paths = @{} }
    }
    $hostKey = $HostName.ToLowerInvariant()
    if ($Script:_uncWriteAccess.Hosts.ContainsKey($hostKey)) {
        return $Script:_uncWriteAccess.Hosts[$hostKey]
    }

    $notADomainComputer = "$HostName is not an enabled computer of this domain, and adPEAS connects to no other host"
    $answer = [PSCustomObject]@{ Host = $null; Reason = $notADomainComputer }

    $domainFQDN = [string]$Script:LDAPContext.Domain
    $domainNetBIOS = [string]$Script:LDAPContext.DomainNetBIOS
    $address = $null

    if ($domainFQDN -and ($HostName -ieq $domainFQDN -or ($domainNetBIOS -and $HostName -ieq $domainNetBIOS))) {
        # IsDomain: Read-UNCPathAccess reads SYSVOL and NETLOGON here on a domain controller.
        $answer = [PSCustomObject]@{ Host = $domainFQDN; Reason = $null; IsDomain = $true }
    } elseif ([System.Net.IPAddress]::TryParse($HostName, [ref]$address)) {
        $answer = [PSCustomObject]@{ Host = $null; Reason = "$HostName is an address rather than a computer of this domain, and adPEAS connects to no other host" }
    } elseif ($HostName -match '^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*$') {
        # The pattern is also what keeps the name safe inside the filter below.
        $filter = "(sAMAccountName=$HostName`$)"
        if ($HostName.Contains('.')) { $filter = "(dNSHostName=$HostName)" }

        try {
            $computer = @(Get-DomainComputer -LDAPFilter $filter -Enabled -Properties 'dNSHostName')[0]
            if ($computer) {
                $dnsName = [string]$computer.dNSHostName
                if ($dnsName) {
                    # Whether it is a domain controller, by Get-DomainComputer's own definition:
                    # -OPSEC reads SYSVOL and NETLOGON on one (Read-UNCPathAccess).
                    $isDomainController = $false
                    try {
                        $isDomainController = [bool]@(Get-DomainComputer -LDAPFilter $filter -Enabled -DomainController -Properties 'dNSHostName')[0]
                    } catch {
                        Write-Log "[Get-UNCConnectHost] Could not tell whether $HostName is a domain controller: $_"
                    }
                    $answer = [PSCustomObject]@{ Host = $dnsName; Reason = $null; IsDomainController = $isDomainController }
                } else {
                    $answer = [PSCustomObject]@{ Host = $null; Reason = "the computer $HostName has no DNS host name in the directory, and adPEAS connects by no other name" }
                }
            }
        } catch {
            Write-Log "[Get-UNCConnectHost] Could not look up the computer $HostName : $_"
            $answer = [PSCustomObject]@{ Host = $null; Reason = "the computer $HostName could not be looked up in the directory" }
        }
    }

    $Script:_uncWriteAccess.Hosts[$hostKey] = $answer
    return $answer
}
