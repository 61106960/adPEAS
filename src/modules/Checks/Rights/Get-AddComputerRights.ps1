function Get-AddComputerRights {
    <#
    .SYNOPSIS
    Analyzes "Add Computer to Domain" permissions and quota settings.

    .DESCRIPTION
    Performs comprehensive analysis of computer account creation permissions:

    1. ms-DS-MachineAccountQuota (Domain attribute)
       - Default: 10 (any authenticated user can add 10 computers)
       - Secure: 0 (only explicit permissions)

    2. ACL on the computer container (CN=Computers by default, redirectable)
       - CreateChild for the computer class, or GenericAll, on the container

    3. GPO User Rights Assignment
       - "Add workstations to domain" (SeMachineAccountPrivilege)

    .PARAMETER Domain
    Target domain (optional, uses current domain if not specified)

    .PARAMETER Server
    Domain Controller to query (optional, uses auto-discovery if not specified)

    .PARAMETER Credential
    PSCredential object for authentication (optional, uses current user if not specified)

    .PARAMETER IncludePrivileged
    Also lists the principals whose rights on the computer container are expected - the
    privileged groups and the defaults that hold them by design - as hints. Without it
    they are left out.

    .PARAMETER IncludeInactive
    Also lists the findings on policies that are not linked or not enabled, as notes.
    Without it they are counted and the policies named.

    .EXAMPLE
    Get-AddComputerRights

    .EXAMPLE
    Get-AddComputerRights -Domain "contoso.com" -Credential (Get-Credential)

    .NOTES
    Category: Rights
    Author: Alexander Sturz (@_61106960_)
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
        [switch]$IncludePrivileged,

        [switch]$IncludeInactive
    )

    begin {
        Write-Log "[Get-AddComputerRights] Starting check"
    }

    process {
        try {
            # Not $PSBoundParameters: the switches are no connection parameters
            $connectionParams = @{}
            if ($Domain) { $connectionParams['Domain'] = $Domain }
            if ($Server) { $connectionParams['Server'] = $Server }
            if ($Credential) { $connectionParams['Credential'] = $Credential }

            if (-not (Ensure-LDAPConnection @connectionParams)) {
                return
            }

            $domainDN = $Script:LDAPContext.DomainDN
            $domainFQDN = $Script:LDAPContext.Domain

            # Three cards: the quota, the delegations on the computer container, and the
            # policies that set SeMachineAccountPrivilege - each with a type of its own.
            Show-SubHeader "Checking ms-DS-MachineAccountQuota and who may use it..." -ObjectType "MachineAccountQuota"

            $quotaValue = 0

            # ===== Step 1: Check ms-DS-MachineAccountQuota =====
            # Escape DN for LDAP filter to prevent injection (RFC 4515)
            $escapedDomainDN = Escape-LDAPFilterDN -DistinguishedName $domainDN
            $domainResult = @(Get-DomainObject -LDAPFilter "(distinguishedName=$escapedDomainDN)" @connectionParams)[0]
            # $null -ne, not truthiness: a quota of 0 is the hardened state. LDAP returns
            # '0' as a string (true), but as [int] it is false and would read as the
            # default of 10.
            $machineQuota = if ($domainResult -and $null -ne $domainResult.'ms-DS-MachineAccountQuota') {
                $domainResult.'ms-DS-MachineAccountQuota'
            } else {
                $null
            }

            if ($null -ne $machineQuota) {
                $quotaValue = if ($machineQuota -is [array]) { [int]$machineQuota[0] } else { [int]$machineQuota }
            } else {
                # Not configured = defaults to 10
                $quotaValue = 10
            }
            # An unread domain object is not an unset quota: judged as the default, shown as
            # unknown.
            $quotaDisplay = if ($domainResult) { $quotaValue } else { 'Unknown - the domain object could not be read (10 unless changed)' }

            # ===== Step 2: Check ACL on the default computer container =====
            # From wellKnownObjects, not assumed: redircmp can point the default location
            # at an OU, and a machine account created with the quota then lands there.
            $computersContainerDN = "CN=Computers,$domainDN"
            try {
                $domainObject = @(Get-DomainObject -Identity $domainDN -Properties 'wellKnownObjects' @connectionParams)[0]
                foreach ($entry in @($domainObject.wellKnownObjects)) {
                    # DN-With-Binary: B:32:<GUID>:<DN>. AA312825768811D1ADED00C04FD8D5CD is
                    # the computer container.
                    if ("$entry" -match '^B:32:AA312825768811D1ADED00C04FD8D5CD:(.+)$') {
                        $computersContainerDN = $Matches[1]
                        break
                    }
                }
            } catch {
                Write-Log "[Get-AddComputerRights] Could not read wellKnownObjects: $($_.Exception.Message)"
            }
            Write-Log "[Get-AddComputerRights] Default computer container: $computersContainerDN"

            $createComputerAccounts = @()

            # No -ExplicitOnly: a CreateChild grant inherited from the domain root creates
            # computer accounts exactly as an explicit one does.
            $computerClassGUID = 'bf967a86-0de6-11d0-a285-00aa003049e2'
            $aclResult = Get-ObjectACL -DistinguishedName $computersContainerDN -Rights 'GenericAll','CreateChild' -AllowOnly @connectionParams
            $containerUnread = -not $aclResult

            if ($aclResult -and $aclResult.ACEs) {
                $seenSIDs = @{}

                foreach ($ace in $aclResult.ACEs) {
                    $trusteeSID = $ace.TrusteeSID

                    # Empty SID: orphaned or deleted principal
                    if ([string]::IsNullOrEmpty($trusteeSID)) {
                        Write-Log "[Get-AddComputerRights] Skipping ACE with empty SID"
                        continue
                    }

                    if ($seenSIDs.ContainsKey($trusteeSID)) { continue }

                    # An InheritOnly ACE is not effective on the container that carries it:
                    # it grants creation only in descendant containers, normally none.
                    # That settles the class question too. An inheritance filter names the
                    # children that may inherit (MS-DTYP, ACE) and the access check skips only
                    # INHERIT_ONLY_ACE: the wizard's "only the following objects" forms and
                    # inherited copies for another class arrive inherit-only, while an ACE
                    # with a class filter that is not inherit-only grants its rights here.
                    if (-not (Test-ACEAppliesToSelf -ACE $ace)) {
                        Write-Log "[Get-AddComputerRights] Skipping descendants-only ACE: $($ace.Trustee) ($trusteeSID), PropagationFlags=$($ace.PropagationFlags)"
                        continue
                    }

                    # GenericAll or CreateChild, for all classes or the computer class: an
                    # object ACE grants its rights on the class it names only (MS-DTYP
                    # 2.5.3.2), so Exchange setup's GenericAll on msExchDynamicDistributionList,
                    # inherited by CN=Computers, creates no computer.
                    # Get-ObjectACL hands an empty GUID over as $null.
                    $forComputers = (-not $ace.ObjectType) -or ($ace.ObjectType -eq $computerClassGUID)
                    $hasCreateChild = $forComputers -and
                        ((@($ace.RightsRaw) -contains 'GenericAll') -or (@($ace.RightsRaw) -contains 'CreateChild'))

                    if ($hasCreateChild) {
                        $seenSIDs[$trusteeSID] = $true

                        # Container context: SELF, Creator Owner and Pre-Windows 2000
                        # Compatible Access are normal here
                        $expectedCheck = Test-IsExpectedACLIdentity -SID $trusteeSID -Context 'Container'
                        if ($expectedCheck.Skip) {
                            Write-Log "[Get-AddComputerRights] Skipping expected identity: $($ace.Trustee) ($trusteeSID) - $($expectedCheck.Reason)"
                            continue
                        }

                        # Not covered by the quota row: CreateChild on the container creates
                        # computers without the quota and without SeMachineAccountPrivilege.

                        $severity = 'Finding'

                        if (-not $IncludePrivileged) {
                            $scopeResult = Test-IsExpectedInScope -Identity $trusteeSID -Scope 'ComputerContainerACL' -ReturnDetails

                            if ($scopeResult.Severity -eq 'Expected') {
                                Write-Log "[Get-AddComputerRights] CreateChild (expected): $($ace.Trustee) - $($scopeResult.Reason)"
                                continue
                            }

                            if ($scopeResult.Severity -eq 'Attention') {
                                Write-Log "[Get-AddComputerRights] CreateChild (attention): $($ace.Trustee) - $($scopeResult.Reason) - skipped (use -IncludePrivileged to include)"
                                continue
                            }

                            $severity = $scopeResult.Severity
                        } else {
                            # -IncludePrivileged: Show ALL accounts, but mark privileged ones for yellow display
                            $scopeResult = Test-IsExpectedInScope -Identity $trusteeSID -Scope 'ComputerContainerACL' -ReturnDetails
                            $severity = $scopeResult.Severity
                            Write-Log "[Get-AddComputerRights] IncludePrivileged: Including $($ace.Trustee) ($trusteeSID) with severity $severity"
                        }

                        $createComputerAccounts += [PSCustomObject]@{
                            SID = $trusteeSID
                            Name = $ace.Trustee
                            Severity = $severity
                        }
                    }
                }
            }

            # ===== Step 3: Check GPO User Rights Assignment =====
            # An empty result is both "no policy sets the privilege" and "SYSVOL was never
            # read"; ScanState tells them apart.
            $gpoScan = @{ Complete = $false }
            $gpoFindings = @(Check-GPOAddComputerRights -DomainFQDN $domainFQDN -ScanState $gpoScan @connectionParams)

            # The quota is a ceiling on SeMachineAccountPrivilege, not the privilege, so the
            # quota row needs the winning policy too and it is computed here.
            # The privilege takes effect on a domain controller only, so the winner comes
            # from the policies linked at the Domain Controllers OU and the domain root.
            $effectiveGPO = @($gpoFindings | Where-Object {
                $_._IsEffective -eq $true -and $_._PrecedenceScope -in @('DomainControllers', 'Domain')
            })[0]
            $effectiveIsDangerous = $effectiveGPO -and $effectiveGPO._HasBroadHolder

            # ===== Step 4: Output findings as objects =====

            # Asked once per check, by the first card that needs it: the line goes out where
            # it is asked.
            $sysvolPartial = $null

            # Finding 1: MachineAccountQuota as object
            # A quota > 0 is a Hint at most: it grants nothing without SeMachineAccountPrivilege
            if ($quotaValue -eq 0) {
                Show-Line "ms-DS-MachineAccountQuota is 0 - computer creation restricted to explicit permissions" -Class Secure
            } else {
                # Who may use the quota follows from the winning policy; without one the
                # Windows default grants SeMachineAccountPrivilege to Authenticated Users
                # on the domain controllers. Stated in the object, beside the quota.
                if ($effectiveGPO -and -not $effectiveIsDangerous) {
                    # Accounts, not EffectiveSetting: the latter explains precedence, not
                    # whom the privilege went to.
                    $restrictedTo = if (@($effectiveGPO.Accounts).Count -gt 0) { @($effectiveGPO.Accounts) -join ', ' } else { "nobody" }
                    $whoCanAdd = "Only $restrictedTo - no other account can use the quota"
                    $grantedBy = "GPO '$($effectiveGPO.displayName)' restricts SeMachineAccountPrivilege to $restrictedTo"
                    $quotaClass = 'Note'
                } elseif ($effectiveGPO) {
                    $grantedTo = if (@($effectiveGPO.Accounts).Count -gt 0) { @($effectiveGPO.Accounts) -join ', ' } else { "Authenticated Users" }
                    $whoCanAdd = "Any authenticated user, up to the quota"
                    $grantedBy = "GPO '$($effectiveGPO.displayName)' grants SeMachineAccountPrivilege to $grantedTo"
                    $quotaClass = 'Hint'
                } elseif (-not $gpoScan['Complete']) {
                    # SYSVOL not reached, or the scan broken off: whether a policy sets
                    # the privilege is not known, only what the default would be.
                    $whoCanAdd = "Any authenticated user by default, up to the quota"
                    $grantedBy = "Unknown - the policies in SYSVOL could not be read"
                    $quotaClass = 'Hint'
                } elseif (($sysvolPartial = [bool](Show-SYSVOLCoverageNote -FileFilter @('GptTmpl.inf')))) {
                    # Read, but not all of it - the note above names what is missing, and
                    # the policy for the domain controllers may be among it.
                    $whoCanAdd = "Any authenticated user by default, up to the quota"
                    $grantedBy = "Unknown - part of SYSVOL could not be read"
                    $quotaClass = 'Hint'
                } else {
                    $whoCanAdd = "Any authenticated user, up to the quota"
                    $grantedBy = "No policy - the Windows default grants SeMachineAccountPrivilege to Authenticated Users on the domain controllers"
                    $quotaClass = 'Hint'
                }

                $quotaObject = [PSCustomObject]@{
                    'ms-DS-MachineAccountQuota' = $quotaDisplay
                    whoCanAddComputers          = $whoCanAdd
                    privilegeGrantedBy          = $grantedBy
                }
                $quotaObject | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'MachineAccountQuota' -Force
                Show-Line "Who can add computers to the domain:" -Class $quotaClass
                Show-Object $quotaObject -Class $quotaClass
            }

            # Finding 2: delegated CreateChild on the computer container, inherited
            # grants included (show full AD objects)
            Show-SubHeader "Checking who may create computers in the computer container..." -ObjectType "AddComputerRight"
            if (@($createComputerAccounts).Count -gt 0) {
                $accountEntries = @(foreach ($account in $createComputerAccounts) {
                    # A SID outside S-1-5-21-* (S-1-1-0, S-1-5-11, S-1-5-32-*, S-1-16-*) has no
                    # object in the domain partition, so an objectSid query finds nothing;
                    # ConvertFrom-SID resolves it from $Script:SIDToName.
                    $isWellKnownSID = $account.SID -notmatch '^S-1-5-21-'

                    $adObject = $null
                    if (-not $isWellKnownSID) {
                        $sidHex = ConvertTo-LDAPSIDHex -SID $account.SID
                        if ($sidHex) {
                            $adObject = @(Get-DomainObject -LDAPFilter "(objectSid=$sidHex)" @connectionParams)[0]
                        }
                    }

                    # Held by a broad group, every member can create a machine account - the
                    # delegation source RBCD needs - whatever the quota. Same wording as
                    # Get-DangerousACLs, but it selects the container's own card.
                    $rightsText = "CreateChild (Computer) in the computer container"
                    if (Test-IsBroadTrustee -SID $account.SID) {
                        $rightsText += ' - granted to a broad group so every member holds it'
                    }

                    if ($adObject) {
                        $adObject | Add-Member -NotePropertyName 'dangerousRights' -NotePropertyValue $rightsText -Force
                        $adObject | Add-Member -NotePropertyName 'targetContainer' -NotePropertyValue $computersContainerDN -Force
                        if ($account.Severity -in @('Expected', 'Attention')) {
                            $adObject | Add-Member -NotePropertyName 'dangerousRightsSeverity' -NotePropertyValue 'Hint' -Force
                        }
                        $adObject | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'AddComputerRight' -Force
                        [PSCustomObject]@{ Object = $adObject; Class = $(if ([string]$adObject.dangerousRightsSeverity -in @('Expected', 'Attention', 'Hint')) { 'Hint' } else { 'Finding' }) }
                    } else {
                        # Well-known SID, or a foreign or deleted principal
                        $resolvedName = if ($isWellKnownSID) { ConvertFrom-SID -SID $account.SID } else { $account.Name }
                        $fallbackObject = [PSCustomObject]@{
                            sAMAccountName = $resolvedName
                            objectSid = $account.SID
                            dangerousRights = $rightsText
                            targetContainer = $computersContainerDN
                        }
                        if ($account.Severity -in @('Expected', 'Attention')) {
                            $fallbackObject | Add-Member -NotePropertyName 'dangerousRightsSeverity' -NotePropertyValue 'Hint' -Force
                        }
                        $fallbackObject | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'AddComputerRight' -Force
                        [PSCustomObject]@{ Object = $fallbackObject; Class = $(if ([string]$fallbackObject.dangerousRightsSeverity -in @('Expected', 'Attention', 'Hint')) { 'Hint' } else { 'Finding' }) }
                    }
                })
                Show-Line "Found $(@($createComputerAccounts).Count) account(s) with CreateChild rights in the computer container ($computersContainerDN):" -Class (Get-ObjectListClass -Entry $accountEntries -Default 'Hint')
                foreach ($accountEntry in $accountEntries) {
                    Show-Object $accountEntry.Object -Class $accountEntry.Class
                }
            } elseif ($containerUnread) {
                Show-Line "The ACL of the computer container ($computersContainerDN) could not be read - CreateChild delegations not checked" -Class Note
            } else {
                Show-Line "No unexpected account holds CreateChild for computers in the computer container ($computersContainerDN)" -Class Secure
            }

            # Finding 3: GPO grants SeMachineAccountPrivilege - as enriched native GPO objects
            # Hint at most: the privilege alone creates no computer without quota.
            # Every policy that defines the privilege is shown, a restricting one too: it
            # is the evidence that the quota is unreachable.
            Show-SubHeader "Checking which policies set SeMachineAccountPrivilege..." -ObjectType "AddComputerGPO"
            if (@($gpoFindings).Count -gt 0) {

                # A policy that is not linked or not enabled grants the privilege to nobody;
                # held back rather than dropped (Show-GPOInactiveSummary). The verdict comes
                # from Check-GPOAddComputerRights, where the linkage lives.
                $inactiveGPOs = @($gpoFindings | Where-Object { $_._ReachInactive })
                $shownGPOs    = if ($IncludeInactive) { @($gpoFindings) } else { @($gpoFindings | Where-Object { -not $_._ReachInactive }) }

                # The dormant list in Split-GPOFindingByReach's shape, built by hand: the
                # linkage and the status map exist only inside Check-GPOAddComputerRights.
                # One row per GPO here, so one entry per policy is one per finding.
                # Name and displayName: GPOGUID and GPOName are only the display labels
                # $Script:AttributeLabels puts on native GPO objects and read as empty.
                $dormantGPOs = @($inactiveGPOs | ForEach-Object {
                    [PSCustomObject]@{
                        GPOGUID  = "$($_.Name)"
                        GPOName  = "$($_.displayName)"
                        Category = if ($_._ReachUnlinked) { 'unlinked' } else { 'disabled' }
                    }
                })

                # The count of the held-back policies first, as fine print, then the
                # headline and the active ones, then the held-back policies by name.
                Show-GPOInactiveSummary `
                    -Unlinked @($inactiveGPOs | Where-Object { $_._ReachUnlinked }).Count `
                    -Disabled @($inactiveGPOs | Where-Object { -not $_._ReachUnlinked }).Count `
                    -Dormant $dormantGPOs `
                    -Listed:$IncludeInactive

                # Without a winner the Windows default holds on the domain controllers, and
                # that grants the privilege to Authenticated Users. With a quota of 0 the
                # privilege lets nobody add a computer account: what remains is the
                # delegations on the container, which the card above reports.
                $quotaBlocksPrivilege = ($quotaValue -eq 0)
                $lineClass = if ($effectiveIsDangerous -or -not $effectiveGPO) {
                    if ($quotaBlocksPrivilege) { "Note" } else { "Hint" }
                } else { "Secure" }
                if (@($shownGPOs).Count -gt 0) {
                    Show-Line "Found $(@($shownGPOs).Count) GPO(s) configuring SeMachineAccountPrivilege:" -Class $lineClass
                } else {
                    Show-Line "No policy that is linked and enabled configures SeMachineAccountPrivilege" -Class Note
                }

                # Highest precedence first. A scope missing from the map sorts as $null,
                # ahead of the domain-level winner, hence OtherOU.
                $scopePriorityMap = @{ "DomainControllers" = 1; "Domain" = 2; "OtherOU" = 3; "NotLinked" = 4 }
                $sortedGPOs = @($shownGPOs | Sort-Object @{Expression={$scopePriorityMap[$_._PrecedenceScope]}}, _PrecedenceOrder)

                foreach ($gpo in $sortedGPOs) {
                    $gpo | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'AddComputerGPO' -Force

                    # Green or yellow as the winner only: a policy on an ordinary OU is
                    # effective there, and restricting the privilege where it does not take
                    # effect protects nothing.
                    $isWinner = $effectiveGPO -and ("$($gpo.Name)" -eq "$($effectiveGPO.Name)")
                    $isDangerous = $gpo._HasBroadHolder
                    $objectClass = if ($gpo._ReachInactive) {
                        # Grey whatever the accounts say: the privilege is granted to nobody
                        # while the policy reaches nothing; EffectiveSetting says why.
                        'Note'
                    } elseif ($isWinner) {
                        if ($effectiveIsDangerous) { if ($quotaBlocksPrivilege) { "Note" } else { "Hint" } } else { "Secure" }
                    } else {
                        if ($isDangerous) { "Hint" } else { "Standard" }
                    }
                    Show-Object $gpo -Class $objectClass -Damped:($isWinner -and $effectiveIsDangerous -and $quotaBlocksPrivilege)
                }
                Show-GPOInactiveGroups -Dormant $dormantGPOs -Listed:$IncludeInactive
            } elseif (-not $gpoScan['Complete']) {
                Show-Line "The policies in SYSVOL could not be read - SeMachineAccountPrivilege was not checked" -Class Note
            } elseif ($(if ($null -eq $sysvolPartial) { [bool](Show-SYSVOLCoverageNote -FileFilter @('GptTmpl.inf')) } else { $sysvolPartial })) {
                # The SYSVOL walk skips a Policies folder it may not read, and the policy
                # for the domain controllers may be in it.
                Show-Line "No readable policy sets SeMachineAccountPrivilege" -Class Note
            } else {
                # Not a verdict of its own: the quota card says what the default means.
                Show-Line "No policy sets SeMachineAccountPrivilege - by default Authenticated Users hold it on the domain controllers" -Class Note
            }

        } catch {
            Write-Log "[Get-AddComputerRights] Error: $_" -Level Error
            Show-Line "Error during check - the rights to add computers to the domain could not be evaluated: $(Format-adPEASError $_)" -Class Finding
        }
    }

    end {
        Write-Log "[Get-AddComputerRights] Check completed"
    }
}

# Helper Function: Check GPO User Rights Assignment
function Check-GPOAddComputerRights {
    [CmdletBinding()]
    param(
        [string]$DomainFQDN,

        # Set to Complete = $true once every GptTmpl.inf was gone through. Untouched when
        # SYSVOL was not reached, Invoke-SMBAccess skipped or broke off the scan, or this
        # function threw - all of them return what an empty SYSVOL returns.
        [Parameter(Mandatory=$false)]
        [hashtable]$ScanState,

        [Parameter(Mandatory=$false)]
        [string]$Domain,

        [Parameter(Mandatory=$false)]
        [string]$Server,

        [Parameter(Mandatory=$false)]
        [System.Management.Automation.PSCredential]$Credential
    )

    try {
        # Not $PSBoundParameters: DomainFQDN and ScanState are no Get-DomainGPO parameters
        $connectionParams = @{}
        if ($Domain) { $connectionParams['Domain'] = $Domain }
        if ($Server) { $connectionParams['Server'] = $Server }
        if ($Credential) { $connectionParams['Credential'] = $Credential }

        $gpos = Get-DomainGPO @connectionParams

        # No policy object, so no file to read: that is a complete answer.
        if (-not $gpos -or @($gpos).Count -eq 0) {
            if ($ScanState) { $ScanState['Complete'] = $true }
            return @()
        }

        # Indexed once: every finding below reports its policy's state as GPOStatus
        $gpoStatusMap = Get-GPOStatusMap -GPO $gpos

        $dcServer = $Script:LDAPContext.Server
        $domainDN = $Script:LDAPContext.DomainDN
        $dcOUDN = "OU=Domain Controllers,$domainDN"

        # Precedence map: only links at the DC OU and the domain root decide the DC policy
        Write-Log "[Check-GPOAddComputerRights] Building GPO precedence map from GPO linkage data"
        $Script:gpoAddComputerPrecedenceMap = @{}

        $allGPOLinkage = Get-GPOLinkage
        if ($allGPOLinkage) {
            $dcOUDNUpper = $dcOUDN.ToUpper()
            $domainDNUpper = $domainDN.ToUpper()

            foreach ($gpoGUID in $allGPOLinkage.Keys) {
                foreach ($linkInfo in $allGPOLinkage[$gpoGUID]) {
                    if ($linkInfo.IsDisabled) { continue }

                    $linkDNUpper = $linkInfo.DistinguishedName.ToUpper()
                    $precedenceScope = $null

                    if ($linkDNUpper -eq $dcOUDNUpper) {
                        $precedenceScope = "DomainControllers"
                    } elseif ($linkDNUpper -eq $domainDNUpper) {
                        $precedenceScope = "Domain"
                    }

                    if ($precedenceScope -and -not $Script:gpoAddComputerPrecedenceMap.ContainsKey($gpoGUID)) {
                        $Script:gpoAddComputerPrecedenceMap[$gpoGUID] = [PSCustomObject]@{
                            GUID      = $gpoGUID
                            Scope     = $precedenceScope
                            LinkOrder = $linkInfo.LinkOrder
                        }
                    }
                }
            }
        }
        Write-Log "[Check-GPOAddComputerRights] Precedence map: $($Script:gpoAddComputerPrecedenceMap.Count) GPO(s) linked to DC OU or domain root"

        # Invoke-SMBAccess handles SimpleBind credentials and custom DNS
        $Script:gpoAddComputerFindings = @()

        Invoke-SMBAccess -Description "Scanning GPO User Rights Assignment" -ScriptBlock {
            $sysvolPath = "\\$dcServer\SYSVOL\$DomainFQDN\Policies"

            if (-not (Test-Path $sysvolPath)) {
                Write-Log "[Check-GPOAddComputerRights] SYSVOL path not accessible: $sysvolPath"
                return
            }

            # The cached SYSVOL listing, not a probe per GPO: most GPOs have no GptTmpl.inf,
            # and each probe costs an SMB round-trip.
            $gptTmplFiles = @(Get-CachedSYSVOLFiles -Filter "GptTmpl.inf")

            $gpoByGuid = @{}
            foreach ($g in $gpos) {
                if ($g.Name) { $gpoByGuid[$g.Name.ToUpper()] = $g }
            }

            $totalGPOs = $gptTmplFiles.Count
            $currentGPOIndex = 0
            foreach ($file in $gptTmplFiles) {
                # Extract GPO GUID from path: ...\Policies\{GUID}\Machine\...
                if ($file.FullName -notmatch '\\Policies\\(\{[^}]+\})\\') { continue }
                $gpo = $gpoByGuid[$Matches[1].ToUpper()]
                if (-not $gpo) { continue }
                # A copy: Get-DomainGPO hands out its session cache, and the rows added below
                # would show on every other card built from the same GPO.
                $gpo = $gpo.PSObject.Copy()

                $currentGPOIndex++
                if ($totalGPOs -gt $Script:ProgressThreshold) {
                    Show-Progress -Activity "Scanning GPO user rights assignment" -Current $currentGPOIndex -Total $totalGPOs -ObjectName $gpo.DisplayName
                }

                $content = Get-CachedSYSVOLContent -Path $file.FullName
                if ($content) {
                    if ($content -match '(?is)\[Privilege Rights\](.*?)(\[|$)') {
                        $privilegeRightsSection = $Matches[1]

                        # [ \t] and [^\r\n], not \s: \s matches a newline, so an empty
                        # "SeMachineAccountPrivilege =" would capture the next line as its
                        # accounts. Get-GPOUserRightsAssignment uses the same pattern.
                        if ($privilegeRightsSection -match '(?im)^[ \t]*SeMachineAccountPrivilege[ \t]*=[ \t]*([^\r\n]*)') {
                            $accountsLine = $Matches[1].Trim()
                            $accounts = $accountsLine -split ',' | ForEach-Object { $_.Trim().TrimStart('*') }

                            $accountNames = @()
                            $hasAuthenticatedUsers = $false
                            $hasEveryone = $false
                            # Broad by SID: Domain Users, BUILTIN\Users, INTERACTIVE hold the
                            # privilege as widely as Authenticated Users do.
                            $hasBroadHolder = $false

                            foreach ($account in $accounts) {
                                if ([string]::IsNullOrWhiteSpace($account)) { continue }
                                $accountName = ConvertFrom-SID -SID $account
                                $accountNames += $accountName

                                # S-1-5-11 = Authenticated Users, S-1-1-0 = Everyone.
                                # Equality, not -match: a substring regex also hits a longer
                                # SID that contains them. GptTmpl.inf may prefix a SID with '*'.
                                $accountSid = ([string]$account).Trim().TrimStart('*')
                                if ($accountSid -eq 'S-1-5-11') { $hasAuthenticatedUsers = $true }
                                if ($accountSid -eq 'S-1-1-0')  { $hasEveryone = $true }
                                if ($accountSid -match '^S-1-' -and (Test-IsBroadTrustee -SID $accountSid)) { $hasBroadHolder = $true }
                            }

                            $gpoLinkage = Get-GPOLinkage
                            $gpoGUIDKey = $gpo.Name.ToUpper()

                            # Three-valued: $null = the map could not be built (unknown, never
                            # dampened), @() = no entry, i.e. linked nowhere (dormant). A plain
                            # $gpoLinkage[$key] is $null in both cases, and @($linkage[$missingKey])
                            # holds one $null - Count 1, which looks linked.
                            $links = $null
                            if ($gpoLinkage) {
                                $links = @()
                                if ($gpoLinkage.ContainsKey($gpoGUIDKey)) { $links = @($gpoLinkage[$gpoGUIDKey]) }
                            }
                            $isDomainWide = $false

                            # Reset per GPO, or the previous GPO's links decide this one's
                            # scope when linkage is unresolved.
                            $activeLinks = @()
                            if ($links) {
                                $activeLinks = @($links | Where-Object { $_.LinkStatus -ne "Disabled" })
                                $isDomainWide = ($null -ne ($activeLinks | Where-Object { $_.Scope -eq "Domain" }))
                            }

                            # The map holds only links at the DC OU and the domain root. A
                            # policy absent from it is OtherOU with active links, NotLinked
                            # without, and Unknown when the lookup failed - a failed lookup
                            # proves no "linked nowhere".
                            $precedenceInfo = $Script:gpoAddComputerPrecedenceMap[$gpoGUIDKey]
                            $precedenceScope = if ($precedenceInfo) { $precedenceInfo.Scope }
                                               elseif ($null -eq $links) { "Unknown" }
                                               elseif ($activeLinks.Count -gt 0) { "OtherOU" }
                                               else { "NotLinked" }
                            $precedenceOrder = if ($precedenceInfo -and $precedenceInfo.LinkOrder) { $precedenceInfo.LinkOrder } else { 999 }

                            $gpo | Add-Member -NotePropertyName 'Accounts'              -NotePropertyValue $accountNames -Force
                            $gpo | Add-Member -NotePropertyName '_IsEffective'          -NotePropertyValue $false -Force
                            $gpo | Add-Member -NotePropertyName '_HasAnyLink'           -NotePropertyValue ([bool](@($links | Where-Object { $_ }).Count)) -Force

                            # Reach is stamped here, where linkage and status map exist.
                            # -eq $false: an unresolved linkage answers $null, not inactive.
                            $reach = Get-GPOReach -StatusEntry $gpoStatusMap[$gpoGUIDKey] -Scope 'Machine' -Link $links
                            $gpo | Add-Member -NotePropertyName '_ReachInactive' `
                                -NotePropertyValue ($reach.Reaches -eq $false) -Force
                            $gpo | Add-Member -NotePropertyName '_ReachUnlinked' `
                                -NotePropertyValue ([bool]($reach.Reason -like '*linked nowhere*')) -Force

                            # All link records, disabled ones included: the LinkedOUs
                            # transformer marks those and renders an empty list "Not linked".
                            $gpo | Add-Member -NotePropertyName 'LinkedOUs' `
                                -NotePropertyValue $(if ($null -eq $links) { 'Unknown - linkage could not be resolved' } else { @($links | Where-Object { $_ }) }) -Force

                            $gpoStatus = Get-GPOEffectiveStatus -StatusEntry $gpoStatusMap[$gpoGUIDKey] `
                                -Scope 'Machine' -Link $(if ($null -eq $links) { $null } else { @($links | Where-Object { $_ }) })
                            if ($gpoStatus) {
                                $gpo | Add-Member -NotePropertyName 'GPOStatus' -NotePropertyValue $gpoStatus -Force
                            }

                            # Internal precedence fields (not displayed, used for effective determination)
                            $gpo | Add-Member -NotePropertyName '_PrecedenceScope'        -NotePropertyValue $precedenceScope -Force
                            $gpo | Add-Member -NotePropertyName '_PrecedenceOrder'        -NotePropertyValue $precedenceOrder -Force
                            $gpo | Add-Member -NotePropertyName '_HasAuthenticatedUsers'  -NotePropertyValue $hasAuthenticatedUsers -Force
                            $gpo | Add-Member -NotePropertyName '_HasEveryone'            -NotePropertyValue $hasEveryone -Force
                            $gpo | Add-Member -NotePropertyName '_HasBroadHolder'         -NotePropertyValue $hasBroadHolder -Force

                            $Script:gpoAddComputerFindings += $gpo
                        }
                    }
                }
            }
            if ($totalGPOs -gt $Script:ProgressThreshold) {
                Show-Progress -Activity "Scanning GPO user rights assignment" -Completed
            }

            # A member of the hashtable, not a variable: an assignment in this block is
            # lost when it returns (it runs inside Invoke-SMBAccess).
            if ($ScanState) { $ScanState['Complete'] = $true }
        }

        $result = $Script:gpoAddComputerFindings
        $Script:gpoAddComputerFindings = $null
        $Script:gpoAddComputerPrecedenceMap = $null

        # DC OU GPOs take precedence over Domain GPOs; within a scope, the lower
        # _PrecedenceOrder wins (1 = highest). OtherOU takes no part in this contest.
        $linkedResults = @($result | Where-Object { $_._PrecedenceScope -in @('DomainControllers', 'Domain') })
        $effectiveGPO = $null
        if ($linkedResults.Count -gt 0) {
            $scopePriority = @{ "DomainControllers" = 1; "Domain" = 2 }
            $effectiveGPO = $linkedResults | Sort-Object @{Expression={$scopePriority[$_._PrecedenceScope]}}, _PrecedenceOrder | Select-Object -First 1
            if ($effectiveGPO) {
                $effectiveGPO._IsEffective = $true
                Write-Log "[Check-GPOAddComputerRights] Effective GPO: '$($effectiveGPO.displayName)' (Scope=$($effectiveGPO._PrecedenceScope), LinkOrder=$($effectiveGPO._PrecedenceOrder))"
            }
        }

        # A policy linked to an ordinary OU applies there, so it is effective too.
        foreach ($gpo in @($result | Where-Object { $_._PrecedenceScope -eq 'OtherOU' })) {
            $gpo._IsEffective = $true
        }

        foreach ($gpo in @($result)) {
            $gpo | Add-Member -NotePropertyName 'EffectiveSetting' -NotePropertyValue (
                Get-GPOEffectiveSettingText -Scope $gpo._PrecedenceScope `
                    -IsEffective $gpo._IsEffective `
                    -WinnerName $(if ($effectiveGPO) { [string]$effectiveGPO.displayName } else { $null }) `
                    -WinnerLinkOrder $(if ($effectiveGPO) { $effectiveGPO._PrecedenceOrder } else { $null }) `
                    -HasAnyLink $gpo._HasAnyLink
            ) -Force
        }

        return $result
    } catch {
        Write-Log "[Check-GPOAddComputerRights] Error: $_" -Level Error
        return @()
    }
}
