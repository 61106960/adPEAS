function Get-GPOLogonRestrictions {
    <#
    .SYNOPSIS
    Reports which logons Group Policy denies, to whom and on which machines - and what no
    policy denies.

    .DESCRIPTION
    The five deny rights of [Privilege Rights] in GptTmpl.inf - Deny access to this computer
    from the network, Deny log on locally, Deny log on through Remote Desktop Services,
    Deny log on as a batch job, Deny log on as a service - take one kind of logon away from
    the principals they name, and win over every right that would allow it (Microsoft,
    Deny access to this computer from the network). They grant nothing, so the question
    Get-GPOUserRightsAssignment asks - a holder beyond the Windows default - does not fit
    them. Their presence is the hardening, and their absence the gap.

    Per policy that sets one, the principals denied each logon on the machines the policy
    reaches, read three ways:

    - Tier-0 accounts denied a logon on member computers: their credentials stay off those
      machines (Microsoft, Best Practices for Securing Active Directory, Appendix F). Tier 0
      as Get-Tier0Account reads it - the members of Domain Admins, Enterprise Admins, Schema
      Admins and the domain's Administrators, and the built-in Administrator - counted per
      account: a deny entry keeps an account off when it names the account or a group the
      account is a member of. A domain that builds Tier 0 on its own group inside
      Administrators, rather than on Domain Admins, denies that group.
    - Local administrator accounts denied on member computers - Local account and member of
      Administrators group (S-1-5-114), Local account (S-1-5-113), or the local
      Administrator account written by its name, which is how Appendix H enters it: a local
      administrator's credentials stop working from one machine to the next. BUILTIN\
      Administrators (S-1-5-32-544) counts as well: on a member computer it is that
      machine's own group, every local administrator in it, domain accounts included.
    - A broad group denied - Everyone, Authenticated Users, Users, Domain Users, Domain
      Computers, NETWORK, INTERACTIVE - locks out every account in it, administrators
      included; and tier-0 accounts denied a logon on domain controllers are locked out of
      the domain's own servers - there the BUILTIN groups are the domain's, and denying
      Administrators locks out every tier-0 account in it. Both are reported as a Hint.

    Across the policies that apply: which tier-0 accounts no policy denies the local or
    Remote Desktop logon on member computers, and whether any denies local administrator
    accounts the network logon there. Neither is the Windows default, which denies the
    Guest account alone. Over SYSVOL folders the account could not read, an absence is not
    claimed.

    Not evaluated: which of several policies that set the same right wins on a machine, and
    settings made in a machine's own local policy.

    Requires SMB access to SYSVOL.

    .PARAMETER Domain
    Target domain (optional, uses current domain if not specified)

    .PARAMETER Server
    Domain Controller to query (optional, uses auto-discovery if not specified)

    .PARAMETER Credential
    PSCredential object for authentication (optional, uses current user if not specified)

    .PARAMETER IncludeInactive
    Also list the policies that are not linked or whose computer configuration is disabled.

    .EXAMPLE
    Get-GPOLogonRestrictions

    .NOTES
    Category: Rights
    Author: Alexander Sturz (@_61106960_)
    Reference: https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-f--securing-domain-admins-groups-in-active-directory
    #>

    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$false)]
        [string]$Domain,

        [Parameter(Mandatory=$false)]
        [string]$Server,

        [Parameter(Mandatory=$false)]
        [System.Management.Automation.PSCredential]$Credential,

        [Parameter(Mandatory=$false)]
        [switch]$IncludeInactive
    )

    begin {
        Write-Log "[Get-GPOLogonRestrictions] Starting check"
    }

    process {
        try {
            $CredParams = @{}
            if ($Domain) { $CredParams['Domain'] = $Domain }
            if ($Server) { $CredParams['Server'] = $Server }
            if ($Credential) { $CredParams['Credential'] = $Credential }

            if (-not (Ensure-LDAPConnection @CredParams)) {
                return
            }

            Show-SubHeader "Checking which logons Group Policy denies..." -ObjectType "GPOLogonRestriction"

            # The verdict on the domain is a card of its own, after the policies it is drawn
            # from - above their headline it was the fine print of the list.
            $showTieringHeader = { Show-SubHeader "Checking whether tier-0 accounts and local administrators are kept off member computers..." -ObjectType "GPOLogonTiering" }

            $gpos = @(Get-DomainGPO @CredParams)
            if ($gpos.Count -eq 0) {
                Show-Line "No GPOs found" -Class "Note"
                & $showTieringHeader
                Show-Line "Not evaluated - no GPO was found" -Class Note
                return
            }

            $gpoLinkage = Get-GPOLinkage
            $gpoStatusMap = Get-GPOStatusMap -GPO $gpos
            $domainFQDN = $Script:LDAPContext.Domain
            $dcServer = $Script:LDAPContext.Server
            $domainDN = $Script:LDAPContext.DomainDN
            $domainSID = [string]$Script:LDAPContext.DomainSID

            # Closure-visible state: Invoke-SMBAccess resolves the block's variables from here.
            $linkage = $gpoLinkage
            $statusMap = $gpoStatusMap
            $dcOU = if ($domainDN) { "OU=Domain Controllers,$domainDN" } else { $null }

            # The tier-0 accounts a deny right can keep off, each with the SIDs its token
            # carries. $null when they could not be read: then nothing is claimed about them.
            $tier0Subjects = $null
            $tier0Unread = @()
            try {
                $tier0 = Get-Tier0Account -ConnectionParams $CredParams
                $tier0Subjects = @(Get-GPOTier0Subject -Account $tier0.Accounts -DomainSID $domainSID)
                $tier0Unread = @($tier0.Unread)
            } catch {
                Write-Log "[Get-GPOLogonRestrictions] Tier-0 accounts not read: $_" -Level Warning
                $tier0Subjects = $null
            }

            $Script:gpoLogonRestrictions = @()
            # Whether the Policies path was read at all - without it a scan that never ran
            # would read as a domain that denies nothing.
            $Script:gpoLogonRestrictionsScanned = $false

            Invoke-SMBAccess -Description "Scanning GPO logon restrictions" -ScriptBlock {
                $sysvolPath = "\\$dcServer\SYSVOL\$domainFQDN\Policies"
                if (-not (Test-Path $sysvolPath)) {
                    Write-Log "[Get-GPOLogonRestrictions] SYSVOL path not accessible: $sysvolPath"
                    return
                }
                $Script:gpoLogonRestrictionsScanned = $true

                $gpoByGuid = @{}
                foreach ($g in $gpos) {
                    if ($g.Name) { $gpoByGuid[([string]$g.Name).ToUpper()] = $g }
                }

                foreach ($file in @(Get-CachedSYSVOLFiles -Filter "GptTmpl.inf")) {
                    $gpoGUIDKey = Get-GPOFileGUID -File $file
                    if (-not $gpoGUIDKey) { continue }
                    $gpoGUIDKey = $gpoGUIDKey.ToUpper()
                    $gpo = $gpoByGuid[$gpoGUIDKey]
                    if (-not $gpo) { continue }
                    # [Privilege Rights] is a Computer Configuration section; a GptTmpl.inf
                    # under USER has no meaning for it.
                    if ((Get-GPORelativePath -Path $file.FullName) -notmatch '(?i)^MACHINE\\') { continue }

                    $content = Get-CachedSYSVOLContent -Path $file.FullName
                    if (-not $content) { continue }
                    $section = Get-GptTmplSection -Content $content -Name 'Privilege Rights'
                    if (-not $section) { continue }

                    # Each deny right the section sets, and whom it names. An emptied right is
                    # a statement as well: it removes the Guest account the default denies.
                    $denials = [ordered]@{}
                    foreach ($right in $Script:LogonDenyRights.Keys) {
                        $m = [regex]::Match($section, '(?im)^[ \t]*' + [regex]::Escape($right) + '[ \t]*=[ \t]*([^\r\n]*)')
                        if ($m.Success) { $denials[$right] = @(ConvertFrom-GPOLogonDenyValue -Value $m.Groups[1].Value) }
                    }
                    if ($denials.Count -eq 0) { continue }

                    # Where the policy applies. $null only when the linkage was never
                    # resolved; a GUID absent from a resolved map has no links, @().
                    $links = $null
                    if ($linkage) {
                        $links = @()
                        if ($linkage.ContainsKey($gpoGUIDKey)) { $links = @($linkage[$gpoGUIDKey]) }
                    }
                    $activeLinks = @()
                    if ($links) { $activeLinks = @($links | Where-Object { $_.LinkStatus -ne 'Disabled' }) }
                    $reach = Get-GPOMachineScope -GPOGUID $gpoGUIDKey -ActiveLink $activeLinks -DomainControllersOU $dcOU

                    $verdict = Get-GPOLogonDenialVerdict -Denial $denials -Reach $reach -Tier0Subject @($tier0Subjects)

                    $restriction = [ordered]@{
                        GPOName    = $gpo.displayName
                        GPOGUID    = $gpo.Name
                        GPOPath    = $gpo.gPCFileSysPath
                        SourceFile = Get-GPORelativePath -Path $file.FullName
                        AppliesTo  = $reach.Text
                    }
                    foreach ($right in $Script:LogonDenyRights.Keys) {
                        if (-not $denials.Contains($right)) { continue }
                        $names = @($denials[$right] | ForEach-Object { $_.Name })
                        $restriction[$Script:LogonDenyRights[$right].Property] = $(if ($names.Count -gt 0) { $names } else { '(nobody)' })
                    }
                    if (@($verdict.Text).Count -gt 0) { $restriction['LogonVerdict'] = @($verdict.Text) }
                    $object = [PSCustomObject]$restriction

                    $object | Add-Member -NotePropertyName 'LinkedOUs' -NotePropertyValue $(if ($null -eq $links) { 'Unknown - linkage could not be resolved' } else { $links }) -Force
                    Add-GPODomainControllerReach -Object $object -Reach (Get-GPODomainControllerReachDetail -Link $links -GPOGUID $gpo.Name)
                    Add-GPOConditionRow -Object $object -GPOGUID $gpo.Name

                    $gpoStatus = Get-GPOEffectiveStatus -StatusEntry $statusMap[$gpoGUIDKey] `
                        -Scope 'Machine' -Link $(if ($null -eq $linkage) { $null } else { $links })
                    if ($gpoStatus) { $object | Add-Member -NotePropertyName 'GPOStatus' -NotePropertyValue $gpoStatus -Force }

                    # Off the display - the type is strict - and read by the conclusions below.
                    $object | Add-Member -NotePropertyName '_severity' -NotePropertyValue $verdict.Severity -Force
                    $object | Add-Member -NotePropertyName '_tier0Logons' -NotePropertyValue @($verdict.Tier0Logons) -Force
                    $object | Add-Member -NotePropertyName '_tier0Denied' -NotePropertyValue $verdict.Tier0Denied -Force
                    $object | Add-Member -NotePropertyName '_localAdminLogons' -NotePropertyValue @($verdict.LocalAdminLogons) -Force

                    $Script:gpoLogonRestrictions += $object
                }
            }

            $restrictions = @($Script:gpoLogonRestrictions)
            $scanned = [bool]$Script:gpoLogonRestrictionsScanned
            $Script:gpoLogonRestrictions = $null
            $Script:gpoLogonRestrictionsScanned = $null

            if (-not $scanned) {
                if ((Test-SysvolAccessible) -eq $false) {
                    $blindLine = @{ Text = "SYSVOL is not accessible - GPO logon restrictions could not be evaluated"; Class = 'Hint' }
                } else {
                    $blindLine = @{ Text = "SYSVOL access failed - GPO logon restrictions could not be evaluated - SMB access failed (authentication/network issue)"; Class = 'Finding' }
                }
                Show-Line $blindLine.Text -Class $blindLine.Class
                # A note: the failure is counted once, on the card above.
                & $showTieringHeader
                Show-Line "Not evaluated - the policies in SYSVOL could not be read" -Class Note
                return
            }

            # A policy that reaches no machine denies nothing today: it is named in the
            # dampening line and does not count towards the conclusions.
            $split = Split-GPOFindingByReach -Finding $restrictions -GPOStatusMap $gpoStatusMap `
                -GPOLinkage $gpoLinkage -Scope 'Machine'
            $active = @($split.Active)
            Show-GPOInactiveSummary -Unlinked $split.Unlinked -Disabled $split.Disabled `
                -Dormant $split.Dormant -Listed:$IncludeInactive

            # What was read decides what may be claimed: an absence over folders the account
            # could not read is not an absence.
            $partial = [bool](Show-SYSVOLCoverageNote -FileFilter @('GptTmpl.inf'))

            $shown = if ($IncludeInactive) { @($restrictions) } else { $active }
            if (@($shown).Count -gt 0) {
                $ordered = @($shown | Sort-Object @{ Expression = {
                    switch ($_._severity) { 'Hint' { 0 } 'Secure' { 1 } default { 2 } }
                } }, GPOName)
                $restrictionEntries = @(foreach ($restriction in $ordered) {
                    $restriction | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'GPOLogonRestriction' -Force
                    # One that reaches no machine is printed as a note whatever it denies, and
                    # does not lift the headline.
                    $isInactive = @($split.Inactive) -contains $restriction
                    $class = if ($isInactive) { 'Note' } else { $restriction._severity }
                    [PSCustomObject]@{ Object = $restriction; Class = $class; Damped = $isInactive }
                })
                Show-Line "Found $(@($shown).Count) policy(s) that deny a logon:" -Class (Get-ObjectListClass -Entry $restrictionEntries -Default 'Note')
                foreach ($restrictionEntry in $restrictionEntries) {
                    Show-Object $restrictionEntry.Object -Class $restrictionEntry.Class
                }
                Show-GPOInactiveGroups -Dormant $split.Dormant -Listed:$IncludeInactive
            } elseif (@($restrictions).Count -gt 0) {
                Show-Line "No logon is denied by a policy that is linked and enabled" -Class Note
            } elseif ($partial) {
                Show-Line "No readable policy denies a logon" -Class Note
            } else {
                Show-Line "No policy denies a logon" -Class Note
            }

            & $showTieringHeader

            # "On member computers" holds where the policies reach every one of them: a
            # policy on one OU leaves the others as they were (user decision). Enabled
            # computers that are no domain controller, writable or read-only.
            $memberComputers = $null
            $blockingOUs = @()
            if (@($active | Where-Object { @($_._tier0Logons).Count -gt 0 -or @($_._localAdminLogons).Count -gt 0 }).Count -gt 0) {
                try {
                    $memberComputers = @(Get-DomainComputer -Enabled @CredParams -Properties distinguishedName `
                        -LDAPFilter '(&(!(userAccountControl:1.2.840.113556.1.4.803:=8192))(!(userAccountControl:1.2.840.113556.1.4.803:=67108864)))' |
                        ForEach-Object { [string]$_.distinguishedName } | Where-Object { $_ })
                    $blockingOUs = @(Get-DomainObject @CredParams -Properties distinguishedName `
                        -LDAPFilter '(&(objectClass=organizationalUnit)(gPOptions:1.2.840.113556.1.4.803:=1))' |
                        ForEach-Object { [string]$_.distinguishedName } | Where-Object { $_ })
                } catch {
                    Write-Log "[Get-GPOLogonRestrictions] Member computers not counted: $_" -Level Warning
                    $memberComputers = $null
                }
            }

            # One conclusion per protection: Secure where every member computer is reached,
            # a hint with the count where some are not, a note where they could not be
            # counted.
            $showCoverage = {
                param([string]$Subject, [string]$Logons, [object[]]$Policies)
                $count = @($Policies).Count
                if ($null -eq $memberComputers -or $null -eq $gpoLinkage) {
                    Show-Line "$Subject are denied the $Logons logon by $count policy(s) - the member computers they reach could not be counted" -Class Note
                    return
                }
                $coverage = Get-GPOMemberCoverage -Policy $Policies -GPOLinkage $gpoLinkage -Computer $memberComputers -BlockingOU $blockingOUs
                if ($coverage.Covered -ge $coverage.Total) {
                    Show-Line "$Subject are denied the $Logons logon on member computers by $count policy(s)" -Class Secure
                    return
                }
                Show-Line "$Subject are denied the $Logons logon on $($coverage.Covered) of $($coverage.Total) member computers by $count policy(s)" -Class Hint
                $outside = $coverage.Total - $coverage.Covered
                if ($coverage.SiteLinked) {
                    Show-Line "$outside member computer(s) sit outside the OUs the policies are linked to - a link on a site is not counted" -Class Note
                } else {
                    Show-Line "$outside member computer(s) sit outside the OUs the policies are linked to, or below an OU that blocks inheritance" -Class Note
                }
            }

            # Tier-0 accounts on member computers - the logons that leave credentials behind.
            if ($null -eq $tier0Subjects) {
                Show-Line "Not evaluated for tier-0 accounts - their accounts could not be read" -Class Note
            } elseif (@($tier0Subjects).Count -eq 0) {
                Show-Line "No enabled tier-0 account was found" -Class Note
            } else {
                $tier0ConclusionArgs = @{
                    Subject        = @($tier0Subjects)
                    Policy         = $active
                    Partial        = $partial
                    MemberComputer = $memberComputers
                    GPOLinkage     = $gpoLinkage
                    BlockingOU     = $blockingOUs
                }
                Show-GPOTier0LogonConclusion @tier0ConclusionArgs
            }
            if (@($tier0Unread).Count -gt 0) {
                Show-Line "$(@($tier0Unread).Count) tier-0 member(s) could not be read - not counted: $(@($tier0Unread) -join ', ')" -Class Note
            }

            # Local administrator accounts and the network logon - the reuse of one machine's
            # local administrator on the next.
            $localPolicies = @($active | Where-Object { @($_._localAdminLogons) -contains 'network' })
            if ($localPolicies.Count -gt 0) {
                & $showCoverage 'Local administrator accounts' 'network' $localPolicies
            } elseif ($partial) {
                Show-Line "No readable policy denies local administrator accounts the network logon on member computers" -Class Note
            } else {
                Show-Line "No policy denies local administrator accounts the network logon on member computers" -Class Hint -FindingId 'GPO_LOCAL_ADMIN_NETWORK_NOT_DENIED'
            }

        } catch {
            Write-Log "[Get-GPOLogonRestrictions] Error: $_" -Level Error
            Show-Line "Error during check - the logon restrictions of the GPOs could not be evaluated: $(Format-adPEASError $_)" -Class "Finding"
        } finally {
            $Script:gpoLogonRestrictions = $null
            $Script:gpoLogonRestrictionsScanned = $null
        }
    }

    end {
        Write-Log "[Get-GPOLogonRestrictions] Check completed"
    }
}

<#
.SYNOPSIS
    Counts the member computers a set of policies reaches through its links.

.DESCRIPTION
    A computer below an enabled link of one of the policies is reached - a link on the
    domain reaches all of them - unless an OU between the link and the computer blocks
    inheritance and the link is not enforced. A link on a site is not counted: which site a
    computer sits in is not in the directory. Security filtering and WMI filters are not
    read here.

.PARAMETER Policy
    The policies, each with its GPOGUID.

.PARAMETER GPOLinkage
    The linkage, as Get-GPOLinkage returns it.

.PARAMETER Computer
    The distinguished names of the member computers.

.PARAMETER BlockingOU
    The distinguished names of the OUs that block inheritance.

.OUTPUTS
    PSCustomObject: Covered, Total, SiteLinked.

.NOTES
    Internal helper function
#>
function Get-GPOMemberCoverage {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory=$false)]
        [AllowNull()]
        [object[]]$Policy,

        [Parameter(Mandatory=$true)]
        [hashtable]$GPOLinkage,

        [Parameter(Mandatory=$false)]
        [AllowEmptyCollection()]
        [string[]]$Computer = @(),

        [Parameter(Mandatory=$false)]
        [AllowEmptyCollection()]
        [string[]]$BlockingOU = @()
    )

    $links = @(foreach ($p in @($Policy | Where-Object { $_ })) {
        $key = ([string]$p.GPOGUID).ToUpper()
        if ($GPOLinkage.ContainsKey($key)) {
            @($GPOLinkage[$key]) | Where-Object { $_ -and [string]$_.LinkStatus -ne 'Disabled' }
        }
    })
    $siteLinked = @($links | Where-Object { [string]$_.Scope -eq 'Site' }).Count -gt 0
    $containerLinks = @($links | Where-Object { [string]$_.Scope -in @('Domain', 'OU') })

    $covered = 0
    foreach ($dn in @($Computer)) {
        foreach ($link in $containerLinks) {
            $linkDN = [string]$link.DistinguishedName
            if (-not $dn.EndsWith(",$linkDN", [StringComparison]::OrdinalIgnoreCase)) { continue }
            if (-not $link.IsEnforced) {
                $blocked = @($BlockingOU | Where-Object {
                    $dn.EndsWith(",$_", [StringComparison]::OrdinalIgnoreCase) -and
                    ([string]$_).EndsWith(",$linkDN", [StringComparison]::OrdinalIgnoreCase)
                }).Count -gt 0
                if ($blocked) { continue }
            }
            $covered++
            break
        }
    }

    [PSCustomObject]@{ Covered = $covered; Total = @($Computer).Count; SiteLinked = $siteLinked }
}

<#
.SYNOPSIS
    The principals one deny right of a GptTmpl.inf names, each with its SID where it has one.

.DESCRIPTION
    GptTmpl.inf writes a principal as *SID. A name with a domain - CONTOSO\Helpdesk - is a
    directory principal and resolved to its SID. A bare name is an account of each machine
    the policy reaches: that is how Microsoft's Appendix H enters the local Administrator
    account, and resolving it in the domain would turn it into the domain's Administrator.
    It keeps no SID and is marked Local.

.OUTPUTS
    PSCustomObject per principal: SID ('' where there is none), Name, RawName, Local.

.NOTES
    Internal helper function
#>
function ConvertFrom-GPOLogonDenyValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$false)]
        [AllowEmptyString()]
        [string]$Value
    )

    foreach ($token in ($Value -split ',')) {
        $raw = $token.Trim()
        $isSidForm = $raw.StartsWith('*')
        $raw = $raw.TrimStart('*').Trim()
        if (-not $raw) { continue }

        if ($raw -match '^S-1-') {
            $name = $null
            try { $name = ConvertFrom-SID -SID $raw } catch { }
            [PSCustomObject]@{ SID = $raw; Name = $(if ($name) { [string]$name } else { $raw }); RawName = $raw; Local = $false }
            continue
        }

        # A domain-qualified name - the separator built from its code point, so that no
        # literal can lose it on the way into the file.
        if ($isSidForm -or $raw.IndexOf([char]92) -ge 0) {
            $resolved = $null
            try { $resolved = ConvertTo-SID -Identity $raw } catch { }
            [PSCustomObject]@{ SID = $(if ($resolved) { [string]$resolved } else { '' }); Name = $raw; RawName = $raw; Local = $false }
            continue
        }

        [PSCustomObject]@{ SID = ''; Name = "$raw (local account)"; RawName = $raw; Local = $true }
    }
}

<#
.SYNOPSIS
    Whether a SID denies a logon to so many accounts that it locks out the ones that need it.

.DESCRIPTION
    Everyone, Authenticated Users, Users, NETWORK and INTERACTIVE, and the domain-relative
    Domain Users and Domain Computers. Guests and Anonymous Logon are not among them - those
    are what a deny right is for.

.NOTES
    Internal helper function
#>
function Test-GPOLogonLockoutSID {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory=$false)]
        [AllowEmptyString()]
        [string]$SID
    )

    if (-not $SID) { return $false }
    if (@('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-2', 'S-1-5-4') -contains $SID) { return $true }
    return ($SID -match '^S-1-5-21-\d+-\d+-\d+-(513|515)$')
}

<#
.SYNOPSIS
    The tier-0 accounts a deny right can keep off a member computer, each with the
    directory SIDs its logon token carries.

.DESCRIPTION
    Enabled accounts only, and not krbtgt, a computer account or a gMSA - none of them signs
    in to a member computer (the exclusions of Test-IsExcludedFromProtectedUsers).

    A deny right holds for every account whose token carries a SID it names: the account's
    own, every group the account is a member of, nested, and its primary group with the
    groups that one is a member of. BUILTIN groups are left out of TokenSID: on a member
    computer S-1-5-32-544 is that machine's own Administrators group, and the domain's
    Administrators, which makes the account Tier 0, is not in its token there. On a domain
    controller the BUILTIN groups are the domain's own, so DCTokenSID carries them.

.PARAMETER Account
    The Accounts table of Get-Tier0Account: SID -> directory object.

.PARAMETER DomainSID
    The domain SID, for the primary group.

.OUTPUTS
    PSCustomObject per account, by name: SID, Name, TokenSID (hashtable of SIDs, the token
    on a member computer), DCTokenSID (the token on a domain controller).

.NOTES
    Internal helper function
#>
function Get-GPOTier0Subject {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$false)]
        [hashtable]$Account = @{},

        [Parameter(Mandatory=$false)]
        [AllowEmptyString()]
        [string]$DomainSID
    )

    $subjects = foreach ($sid in @($Account.Keys)) {
        $object = $Account[$sid]
        if ((Test-IsExcludedFromProtectedUsers -Account $object).IsExcluded) { continue }
        if (@($object.userAccountControl) -contains 'ACCOUNTDISABLE') { continue }

        $groupSIDs = @(Get-RecursiveGroupMembership -IdentitySID ([string]$sid) -IdentityDN ([string]$object.distinguishedName))
        $primaryRID = [string]$object.primaryGroupID
        if ($DomainSID -and $primaryRID -match '^\d+$') {
            $primarySID = "$DomainSID-$primaryRID"
            $groupSIDs += $primarySID
            $groupSIDs += @(Get-RecursiveGroupMembership -IdentitySID $primarySID)
        }

        $token = @{ ([string]$sid) = $true }
        $dcToken = @{ ([string]$sid) = $true }
        foreach ($groupSID in $groupSIDs) {
            $groupText = [string]$groupSID
            if (-not $groupText) { continue }
            $dcToken[$groupText] = $true
            if (-not $groupText.StartsWith('S-1-5-32-')) { $token[$groupText] = $true }
        }

        $name = [string]$object.sAMAccountName
        if (-not $name) { $name = [string]$sid }
        [PSCustomObject]@{ SID = [string]$sid; Name = $name; TokenSID = $token; DCTokenSID = $dcToken }
    }

    return @($subjects | Sort-Object Name)
}

<#
.SYNOPSIS
    One verdict string about the tier-0 accounts a policy denies, per logon.

.DESCRIPTION
    "<Lead> 2 of 7 tier-0 account(s) <Where>: local, remote desktop" where every logon denies
    the same accounts; where they differ, the count follows each group of logons:
    "<Lead> tier-0 account(s) <Where>: local (2 of 7); network (7 of 7)".

.PARAMETER Lead
    The first words, which the finding triggers match: 'Keeps' or 'Locks out'.

.PARAMETER Where
    'off member computers' or 'on domain controllers'.

.PARAMETER ByLogon
    Ordered: logon -> the SIDs of the tier-0 accounts it denies.

.PARAMETER Total
    The number of tier-0 accounts.

.NOTES
    Internal helper function
#>
function Format-GPOTier0LogonText {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory=$true)] [string]$Lead,
        [Parameter(Mandatory=$true)] [string]$Where,
        [Parameter(Mandatory=$true)] [System.Collections.IDictionary]$ByLogon,
        [Parameter(Mandatory=$true)] [int]$Total
    )

    $sets = [ordered]@{}
    foreach ($logon in @($ByLogon.Keys)) {
        $accountSIDs = @($ByLogon[$logon] | Select-Object -Unique | Sort-Object)
        $key = $accountSIDs -join ','
        if (-not $sets.Contains($key)) { $sets[$key] = @{ Count = $accountSIDs.Count; Logons = @() } }
        $sets[$key].Logons += [string]$logon
    }

    if ($sets.Count -eq 1) {
        $only = @($sets.Values)[0]
        return "$Lead $($only.Count) of $Total tier-0 account(s) ${Where}: $($only.Logons -join ', ')"
    }
    $parts = @(foreach ($set in $sets.Values) { "$($set.Logons -join ', ') ($($set.Count) of $Total)" })
    return "$Lead tier-0 account(s) ${Where}: $($parts -join '; ')"
}

<#
.SYNOPSIS
    What one policy's deny rights amount to on the machines it reaches.

.DESCRIPTION
    Closed verdict strings, one per statement, each starting with its own words so that
    no two finding triggers can match the same one:

    - "Locks out every account of ..." - a broad group denied a logon
    - "Locks out ... tier-0 account(s) on domain controllers ..." - the policy reaches a
      domain controller and denies tier-0 accounts a logon there
    - "Keeps ... tier-0 account(s) off member computers ..." - denied on member computers
    - "Keeps local administrators off member computers ..." - S-1-5-114, S-1-5-113, the
      local Administrator account by name, or BUILTIN\Administrators, denied on member
      computers; a logon denied through BUILTIN\Administrators says that domain accounts in
      the group are kept off too

    A lockout is a Hint, the other two Secure; a policy that only denies anyone else -
    Guests, a service account - carries no verdict. A broad group keeps no tier-0 account
    off in the count, though every tier-0 token carries Domain Users: it is a lockout, and
    reported as one.

.PARAMETER Tier0Subject
    The tier-0 accounts, as Get-GPOTier0Subject returns them.

.OUTPUTS
    PSCustomObject: Text (verdict strings), Severity, Tier0Logons, Tier0Denied (hashtable:
    account SID -> the logons denied it on member computers), LocalAdminLogons.

.NOTES
    Internal helper function
#>
function Get-GPOLogonDenialVerdict {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)] $Denial,
        [Parameter(Mandatory=$true)] $Reach,
        [Parameter(Mandatory=$false)] [AllowEmptyCollection()] [object[]]$Tier0Subject = @()
    )

    $lockouts = @()
    $tier0OnMembers = [ordered]@{}
    $tier0OnDCs = [ordered]@{}
    $localAdmin = @()
    $wholeAdminGroup = @()
    $subjects = @($Tier0Subject | Where-Object { $_ })

    foreach ($right in $Denial.Keys) {
        $logon = [string]$Script:LogonDenyRights[$right].Logon
        foreach ($entry in @($Denial[$right])) {
            $sid = [string]$entry.SID
            if (Test-GPOLogonLockoutSID -SID $sid) {
                $lockouts += "$($entry.Name) ($logon)"
            } elseif ($sid) {
                foreach ($subject in $subjects) {
                    if ($Reach.ReachesMember -and $subject.TokenSID.ContainsKey($sid)) {
                        if (-not $tier0OnMembers.Contains($logon)) { $tier0OnMembers[$logon] = @() }
                        $tier0OnMembers[$logon] += [string]$subject.SID
                    }
                    $dcToken = $subject.TokenSID
                    if ($subject.PSObject.Properties['DCTokenSID'] -and $subject.DCTokenSID) { $dcToken = $subject.DCTokenSID }
                    if ($Reach.ReachesDC -and $dcToken.ContainsKey($sid)) {
                        if (-not $tier0OnDCs.Contains($logon)) { $tier0OnDCs[$logon] = @() }
                        $tier0OnDCs[$logon] += [string]$subject.SID
                    }
                }
            }
            # BUILTIN\Administrators on a member computer is that machine's own group: every
            # local administrator, and every domain account the group holds (user decision).
            $isLocalAdmin = ($sid -eq 'S-1-5-114') -or ($sid -eq 'S-1-5-113') -or ($sid -eq 'S-1-5-32-544') -or ($entry.Local -and [string]$entry.RawName -eq 'Administrator')
            if ($isLocalAdmin -and $Reach.ReachesMember) {
                $localAdmin += $logon
                if ($sid -eq 'S-1-5-32-544') { $wholeAdminGroup += $logon }
            }
        }
    }

    $localAdmin = @($localAdmin | Select-Object -Unique)

    $tier0Denied = @{}
    foreach ($logon in @($tier0OnMembers.Keys)) {
        foreach ($accountSID in @($tier0OnMembers[$logon] | Select-Object -Unique)) {
            if (-not $tier0Denied.ContainsKey($accountSID)) { $tier0Denied[$accountSID] = @() }
            if ($tier0Denied[$accountSID] -notcontains $logon) { $tier0Denied[$accountSID] += $logon }
        }
    }

    $text = @()
    if ($lockouts.Count -gt 0) { $text += "Locks out every account of $(@($lockouts | Select-Object -Unique) -join ', ')" }
    if ($tier0OnDCs.Count -gt 0) { $text += Format-GPOTier0LogonText -Lead 'Locks out' -Where 'on domain controllers' -ByLogon $tier0OnDCs -Total $subjects.Count }
    if ($tier0OnMembers.Count -gt 0) { $text += Format-GPOTier0LogonText -Lead 'Keeps' -Where 'off member computers' -ByLogon $tier0OnMembers -Total $subjects.Count }
    if ($localAdmin.Count -gt 0) {
        $localAdminText = @(foreach ($logon in $localAdmin) {
            if ($wholeAdminGroup -contains $logon) { "$logon (domain accounts in Administrators included)" } else { $logon }
        })
        $text += "Keeps local administrators off member computers: $($localAdminText -join ', ')"
    }

    $severity = 'Standard'
    if ($tier0OnMembers.Count -gt 0 -or $localAdmin.Count -gt 0) { $severity = 'Secure' }
    if ($lockouts.Count -gt 0 -or $tier0OnDCs.Count -gt 0) { $severity = 'Hint' }

    return [PSCustomObject]@{
        Text             = $text
        Severity         = $severity
        Tier0Logons      = @($tier0OnMembers.Keys)
        Tier0Denied      = $tier0Denied
        LocalAdminLogons = $localAdmin
    }
}

<#
.SYNOPSIS
    Which tier-0 accounts the policies that apply keep off member computers, per account.

.DESCRIPTION
    An account is kept off where a policy denies it - by its own SID or a group it is a
    member of - the local or Remote Desktop logon on member computers; on member computers
    means every one of them the policies reach through their links (user decision). The
    accounts are grouped by what holds for them, the gap first:

    - denied by no policy: a Hint with the card GPO_TIER0_LOGON_NOT_DENIED, a note where
      part of SYSVOL could not be read
    - denied on some member computers only: a Hint per coverage, and where the others sit
    - denied, on member computers that could not be counted: a note
    - denied on every member computer: Secure where that holds for all of them, else a note

    A group that is not all of the accounts names them.

.PARAMETER Subject
    The tier-0 accounts, as Get-GPOTier0Subject returns them.

.PARAMETER Policy
    The policies that are linked and enabled, each with _tier0Denied.

.PARAMETER Partial
    Part of SYSVOL could not be read.

.PARAMETER MemberComputer
    The distinguished names of the member computers; $null when they were not counted.

.PARAMETER GPOLinkage
    The linkage, as Get-GPOLinkage returns it; $null when it was not resolved.

.PARAMETER BlockingOU
    The distinguished names of the OUs that block inheritance.

.NOTES
    Internal helper function
#>
function Show-GPOTier0LogonConclusion {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)] [object[]]$Subject,
        [Parameter(Mandatory=$false)] [AllowEmptyCollection()] [object[]]$Policy = @(),
        [Parameter(Mandatory=$false)] [bool]$Partial = $false,
        [Parameter(Mandatory=$false)] [AllowNull()] $MemberComputer,
        [Parameter(Mandatory=$false)] [AllowNull()] $GPOLinkage,
        [Parameter(Mandatory=$false)] [AllowEmptyCollection()] [string[]]$BlockingOU = @()
    )

    $total = @($Subject).Count
    $keptOffBy = @('local', 'remote desktop')
    $counted = ($null -ne $MemberComputer) -and ($null -ne $GPOLinkage)
    $logonOrder = @($Script:LogonDenyRights.Values | ForEach-Object { $_.Logon })

    $none = @()
    $groups = [ordered]@{}
    $coverageBySet = @{}
    foreach ($account in @($Subject)) {
        $policies = @($Policy | Where-Object {
            $denied = $_._tier0Denied
            $denied -and $denied.ContainsKey($account.SID) -and
                @($denied[$account.SID] | Where-Object { $keptOffBy -contains $_ }).Count -gt 0
        })
        if ($policies.Count -eq 0) { $none += $account; continue }

        $kind = 'Uncounted'
        $coverage = $null
        if ($counted) {
            $setKey = @($policies | ForEach-Object { ([string]$_.GPOGUID).ToUpper() } | Sort-Object) -join ','
            if (-not $coverageBySet.ContainsKey($setKey)) {
                $coverageBySet[$setKey] = Get-GPOMemberCoverage -Policy $policies -GPOLinkage $GPOLinkage -Computer @($MemberComputer) -BlockingOU $BlockingOU
            }
            $coverage = $coverageBySet[$setKey]
            $kind = if ($coverage.Covered -ge $coverage.Total) { 'Full' } else { 'Partial' }
        }
        $groupKey = if ($kind -eq 'Partial') { "Partial|$($coverage.Covered)|$($coverage.Total)" } else { $kind }
        if (-not $groups.Contains($groupKey)) {
            $groups[$groupKey] = @{ Kind = $kind; Coverage = $coverage; Names = @(); Policies = @{}; Logons = @{}; SiteLinked = $false }
        }
        $group = $groups[$groupKey]
        $group.Names += $account.Name
        foreach ($p in $policies) {
            $group.Policies[([string]$p.GPOGUID).ToUpper()] = $true
            foreach ($logon in @($p._tier0Denied[$account.SID])) { $group.Logons[[string]$logon] = $true }
        }
        if ($coverage -and $coverage.SiteLinked) { $group.SiteLinked = $true }
    }

    # "All 7", or "2 of 7" with the accounts named.
    $describe = {
        param([string[]]$Names, [string]$AllForm)
        if (@($Names).Count -ge $total) { return @{ Subject = ($AllForm -f $total); Suffix = '' } }
        return @{ Subject = "$(@($Names).Count) of $total tier-0 account(s)"; Suffix = ": $(@($Names) -join ', ')" }
    }

    if ($none.Count -gt 0) {
        $d = & $describe @($none | ForEach-Object { $_.Name }) '{0} tier-0 account(s)'
        if ($Partial) {
            Show-Line "No readable policy denies $($d.Subject) the local or Remote Desktop logon on member computers$($d.Suffix)" -Class Note
        } else {
            Show-Line "No policy denies $($d.Subject) the local or Remote Desktop logon on member computers$($d.Suffix)" -Class Hint -FindingId 'GPO_TIER0_LOGON_NOT_DENIED'
        }
    }

    $ordered = @($groups.Values | Sort-Object @{ Expression = { switch ($_.Kind) { 'Partial' { 0 } 'Uncounted' { 1 } default { 2 } } } },
        @{ Expression = { if ($_.Coverage) { [int]$_.Coverage.Covered } else { 0 } }; Descending = $true })
    foreach ($group in $ordered) {
        $d = & $describe $group.Names 'All {0} tier-0 account(s)'
        $logons = @($logonOrder | Where-Object { $group.Logons.ContainsKey($_) }) -join ', '
        $policyCount = $group.Policies.Count
        switch ($group.Kind) {
            'Partial' {
                Show-Line "$($d.Subject) are denied the $logons logon on $($group.Coverage.Covered) of $($group.Coverage.Total) member computers by $policyCount policy(s)$($d.Suffix)" -Class Hint
                $outside = $group.Coverage.Total - $group.Coverage.Covered
                if ($group.SiteLinked) {
                    Show-Line "$outside member computer(s) sit outside the OUs the policies are linked to - a link on a site is not counted" -Class Note
                } else {
                    Show-Line "$outside member computer(s) sit outside the OUs the policies are linked to, or below an OU that blocks inheritance" -Class Note
                }
            }
            'Uncounted' {
                Show-Line "$($d.Subject) are denied the $logons logon by $policyCount policy(s) - the member computers they reach could not be counted$($d.Suffix)" -Class Note
            }
            default {
                $class = if (@($group.Names).Count -ge $total) { 'Secure' } else { 'Note' }
                Show-Line "$($d.Subject) are denied the $logons logon on member computers by $policyCount policy(s)$($d.Suffix)" -Class $class
            }
        }
    }
}
