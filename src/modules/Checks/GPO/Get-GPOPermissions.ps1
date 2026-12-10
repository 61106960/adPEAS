function Get-GPOPermissions {
    <#
    .SYNOPSIS
    Detects dangerous permissions on Group Policy Objects (GPOs).

    .DESCRIPTION
    Analyzes Access Control Lists (ACLs) on all Group Policy Objects for dangerous permissions that allow non-privileged users to modify GPOs, leading to privilege escalation.

    Checks for:
    - WriteProperty / WriteDacl permissions on GPO objects
    - GenericAll / GenericWrite permissions
    - Non-privileged users with GPO modification rights
    - GPOs whose gPCFileSysPath names a folder other than their own in SYSVOL - the
      clients read the policy from there - and who may write that folder

    .PARAMETER Domain
    Target domain (optional, uses current domain if not specified)

    .PARAMETER Server
    Domain Controller to query (optional, uses auto-discovery if not specified)

    .PARAMETER Credential
    PSCredential object for authentication (optional, uses current user if not specified)

    .PARAMETER IncludePrivileged
    Also lists the principals whose rights on a GPO are expected - the privileged groups
    and the defaults that hold them by design - as hints. Without it they are left out.

    .PARAMETER OPSEC
    Connect to no host but the domain controllers: who may write the content folder of a
    policy that points to another server is reported as not checked.

    .EXAMPLE
    Get-GPOPermissions

    .EXAMPLE
    Get-GPOPermissions -Domain "contoso.com" -Credential (Get-Credential)

    .NOTES
    Category: GPO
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

        [Parameter(Mandatory=$false)]
        [switch]$OPSEC
    )

    begin {
        Write-Log "[Get-GPOPermissions] Starting check"

        # Deleting a linked GPO is a denial of service, so the delete rights belong here.
        # Ordered by what the right gives its holder; every match is collected, so the
        # order only decides how they are listed.
        #
        # Not Self and not ExtendedRight: no validated write is defined for a
        # groupPolicyContainer, and the one control access right that applies to the class
        # is Apply-Group-Policy - which decides who applies the policy, not who changes it.
        # An ACE that grants nothing else is skipped below.
        $Script:DangerousGPOAccessRights = @(
            'GenericAll',
            'WriteDacl',
            'WriteOwner',
            'GenericWrite',
            'WriteProperty',
            'CreateChild',
            'DeleteChild',
            'DeleteTree',
            'Delete'
        )

        # The four attributes of a groupPolicyContainer that hand over the policy content.
        # A WriteProperty ACE restricted to one of them is as good as full control of the
        # GPO; one restricted to any other attribute (e.g. gPCWQLFilter) is not.
        $Script:CriticalGPOAttributes = @(
            'gPCFileSysPath',
            'gPCMachineExtensionNames',
            'gPCUserExtensionNames',
            'versionNumber'
        )

        # The rights only an ACE without an ObjectType grants on the GPO. An object ACE grants
        # its mask on the attribute, property set or class its GUID names and nowhere else
        # (MS-ADTS 5.1.3.3.3), so none of these reaches the GPO from a scoped ACE: GenericAll
        # and GenericWrite scoped to an attribute write that attribute, and the rest drop out.
        $Script:UnscopedGPORights = @(
            'GenericAll',
            'GenericWrite',
            'WriteDacl',
            'WriteOwner',
            'CreateChild',
            'DeleteChild',
            'DeleteTree',
            'Delete'
        )
    }

    process {
        try {
            # Not $PSBoundParameters: IncludePrivileged and OPSEC are no connection parameters.
            $connectionParams = @{}
            if ($Domain) { $connectionParams['Domain'] = $Domain }
            if ($Server) { $connectionParams['Server'] = $Server }
            if ($Credential) { $connectionParams['Credential'] = $Credential }

            if (-not (Ensure-LDAPConnection @connectionParams)) {
                return
            }

            $domainDN = $Script:LDAPContext.DomainDN

            # The hosts and paths read for a redirected policy folder - see Get-UNCWriteAccess.
            # Fresh per run, cleared when the check ends.
            $Script:_uncWriteAccess = @{ Hosts = @{}; Paths = @{} }

            # ===== Step 1: Enumerate GPOs =====
            Show-SubHeader "Searching for dangerous GPO permissions..." -ObjectType "GPOPermission"

            $allGPOs = @(Get-DomainGPO @connectionParams)

            $gpoStatusMap = Get-GPOStatusMap -GPO $allGPOs

            if (-not $allGPOs -or @($allGPOs).Count -eq 0) {
                Show-Line "No GPOs found in domain" -Class Note
                return
            }

            # Every GPO's security descriptor in one query: Get-ObjectACL reads one object
            # per call, one LDAP round trip per GPO. -Raw keeps nTSecurityDescriptor as the
            # bytes Get-ObjectACL parses.
            $descriptorLookup = @{}
            try {
                $rawGPOs = @(Get-DomainObject -LDAPFilter '(objectClass=groupPolicyContainer)' `
                    -Properties 'distinguishedName', 'nTSecurityDescriptor' -Raw @connectionParams)

                foreach ($rawGPO in $rawGPOs) {
                    if ($rawGPO.distinguishedName -and $rawGPO.nTSecurityDescriptor) {
                        $descriptorLookup[[string]$rawGPO.distinguishedName] = $rawGPO.nTSecurityDescriptor
                    }
                }
                Write-Log "[Get-GPOPermissions] Prefetched $($descriptorLookup.Count) security descriptor(s) in one query"
            }
            catch {
                # Not fatal: the loop falls back to reading each descriptor itself.
                Write-Log "[Get-GPOPermissions] Descriptor prefetch failed, falling back to one read per GPO: $_" -Level Warning
            }

            # ===== Step 2: Enumerate Computers for Impact Analysis =====
            # Domain controllers included. objectSid and primaryGroupID for the security
            # filtering, which decides by the computer's token - see Test-GPOFilterCoversComputer.
            $allComputers = @(Get-DomainComputer -Properties "name","distinguishedName","objectSid","primaryGroupID" @connectionParams)
            # The containers above each computer, worked out once for every policy below.
            $computerChainCache = @{}

            if (-not $allComputers) {
                $allComputers = @()
            }

            # ===== Step 3: Get GPO Linkage =====
            $gpoLinkage = Get-GPOLinkage

            # ===== Step 4: Analyze GPO Permissions =====
            $vulnerableGPOsHash = @{}

            # The broad groups that may change a policy, per GUID, for the oneLinkAway row.
            # Change means rewrite what the policy applies - not delete it, nor a write that
            # cannot reach its content.
            $broadWritersByGUID = @{}
            $contentChangeRights = @('GenericAll', 'GenericWrite', 'WriteDacl', 'WriteOwner', 'WriteProperty')

            # GPOs whose security descriptor could not be read or parsed - not clean, unknown.
            $unreadGPOs = @()

            # GPOs with no dangerous ACE but a non-default owner. The owner holds WRITE_DAC
            # implicitly, so it is a finding on its own.
            $ownerOnlyGPOs = @{}

            $totalGPOs = @($allGPOs).Count
            $currentIndex = 0
            foreach ($gpo in $allGPOs) {
                $currentIndex++
                if ($totalGPOs -gt $Script:ProgressThreshold) { Show-Progress -Activity "Checking GPO permissions" -Current $currentIndex -Total $totalGPOs -ObjectName $gpo.displayName }
                $gpoDisplayName = $gpo.DisplayName
                $gpoDN = $gpo.DistinguishedName
                $gpoGUID = $gpo.Name

                Write-Log "[Get-GPOPermissions] Analyzing GPO: $gpoDisplayName ($gpoGUID)"

                try {
                    # Inherited ACEs count: a delegation on CN=Policies,CN=System reaches
                    # every GPO by inheritance. Deny ACEs are read too - Deny wins the access
                    # check, so they are netted out per trustee below.
                    $aclParams = @{ DistinguishedName = $gpoDN; DangerousOnly = $true }
                    if ($descriptorLookup.ContainsKey([string]$gpoDN)) {
                        $aclParams['SecurityDescriptor'] = $descriptorLookup[[string]$gpoDN]
                    }
                    $aclResult = Get-ObjectACL @aclParams @connectionParams

                    # $null means unread or unparsed, not "no dangerous ACEs".
                    if (-not $aclResult) {
                        Write-Log "[Get-GPOPermissions] Security descriptor of GPO '$gpoDisplayName' could not be read or parsed - its permissions are unknown" -Level Warning
                        $unreadGPOs += $gpoDisplayName
                        continue
                    }

                    # The owner holds READ_CONTROL and WRITE_DAC implicitly - it can grant
                    # itself every right without an ACE in the DACL - so a GPO owned by an
                    # ordinary account is under that account's control.
                    $ownerFinding = $null
                    if ($aclResult.OwnerSID -and -not (Test-IsDefaultOwner -SID $aclResult.OwnerSID)) {
                        $ownerFinding = [PSCustomObject]@{
                            Owner    = if ($aclResult.Owner) { $aclResult.Owner } else { ConvertFrom-SID -SID $aclResult.OwnerSID }
                            OwnerSID = $aclResult.OwnerSID
                        }
                        Write-Log "[Get-GPOPermissions] GPO '$gpoDisplayName' is owned by $($ownerFinding.Owner), which is not a default owner"
                    }

                    if (-not $aclResult.ACEs -or @($aclResult.ACEs).Count -eq 0) {
                        Write-Log "[Get-GPOPermissions] No dangerous ACEs found for GPO: $gpoDisplayName"
                        if ($ownerFinding) { $ownerOnlyGPOs[$gpoGUID] = @{ GPO = $gpo; Owner = $ownerFinding } }
                        continue
                    }

                    # Deny first, keyed by trustee, so the Allow ACEs below can be netted
                    # against it. Scope and inheritance decide which Allow a Deny reduces.
                    $deniedRights = @{}
                    foreach ($ace in @($aclResult.ACEs)) {
                        if ($ace.AccessControlType -ne 'Deny') { continue }
                        # A descendants-only Deny takes nothing from the rights on the GPO.
                        if (-not (Test-ACEAppliesToSelf -ACE $ace)) { continue }
                        $denySID = [string]$ace.TrusteeSID
                        if (-not $denySID) { continue }
                        if (-not $deniedRights.ContainsKey($denySID)) { $deniedRights[$denySID] = @() }
                        $deniedRights[$denySID] += [PSCustomObject]@{
                            Rights      = @($ace.RightsRaw)
                            ObjectType  = [string]$ace.ObjectType
                            IsInherited = [bool]$ace.IsInherited
                        }
                    }

                    $dangerousAces = @($aclResult.ACEs | Where-Object { $_.AccessControlType -eq 'Allow' })
                    Write-Log "[Get-GPOPermissions] Processing $($dangerousAces.Count) dangerous ACE(s) for GPO: $gpoDisplayName"
                    $vulnerableIdentities = @()

                    foreach ($ace in $dangerousAces) {
                        $aceSID = $ace.TrusteeSID
                        $aceRights = $ace.Rights  # String like "GenericAll, WriteProperty"
                        $aceRightsRaw = $ace.RightsRaw  # Array for matching

                        # Can occur with orphaned/deleted principals
                        if ([string]::IsNullOrEmpty($aceSID)) {
                            Write-Log "[Get-GPOPermissions] Skipping ACE with empty SID on GPO $gpoDisplayName (ACE object type: $($ace.GetType().FullName))"
                            continue
                        }

                        # A groupPolicyContainer has children - CN=Machine and CN=User - so an
                        # InheritOnly ACE on it grants nothing on the GPO itself. The settings
                        # live in SYSVOL and the link on the OU, so a right over those two
                        # sub-containers is no path to modifying the GPO.
                        if (-not (Test-ACEAppliesToSelf -ACE $ace)) {
                            Write-Log "[Get-GPOPermissions] Skipping descendants-only ACE on GPO $gpoDisplayName : $($ace.Trustee), PropagationFlags=$($ace.PropagationFlags)"
                            continue
                        }

                        # Every dangerous right of the ACE, minus what a Deny takes away from
                        # the same trustee. Only a Deny that covers what this ACE grants
                        # counts: one for the whole object, or one scoped to the same
                        # attribute - a Deny of gPCWQLFilter leaves the write of
                        # gPCFileSysPath. An inherited Deny is evaluated after every explicit
                        # ACE, so it takes nothing from an Allow written on the GPO.
                        $aceScope = [string]$ace.ObjectType
                        $deniedForTrustee = @()
                        if ($deniedRights.ContainsKey([string]$aceSID)) {
                            foreach ($deny in @($deniedRights[[string]$aceSID])) {
                                if ($deny.IsInherited -and -not $ace.IsInherited) { continue }
                                if ($deny.ObjectType -and $deny.ObjectType -ne $aceScope) { continue }
                                $deniedForTrustee += @($deny.Rights)
                            }
                        }

                        $matchedRights = @()
                        foreach ($dangerousRight in $Script:DangerousGPOAccessRights) {
                            if ($aceRightsRaw -notcontains $dangerousRight) { continue }
                            if ($deniedForTrustee -contains $dangerousRight) {
                                Write-Log "[Get-GPOPermissions] $aceSID holds $dangerousRight on GPO $gpoDisplayName but a Deny ACE takes it away"
                                continue
                            }
                            $matchedRights += $dangerousRight
                        }

                        # -DangerousOnly also hands over an ACE whose extended right resolves
                        # to DS-Replication, Force-Change-Password or All-Extended-Rights, and
                        # ConvertTo-ADRightsList names it instead of "ExtendedRight" - no
                        # entry of the list above matches. The ACE's own rights are the
                        # fallback, minus what a Deny takes away: an empty $matchedRights may
                        # also mean the Deny covered everything.
                        if (@($matchedRights).Count -eq 0 -and $aceRights) {
                            $remainingRaw = @(@($aceRightsRaw) | Where-Object { $deniedForTrustee -notcontains $_ })
                            if (@($aceRightsRaw).Count -eq 0) {
                                # No decomposed rights to subtract from, so nothing was denied.
                                $matchedRights = @([string]$aceRights)
                            } elseif (@($remainingRaw).Count -gt 0) {
                                $matchedRights = @(($remainingRaw -join ', '))
                            }
                        }

                        if (@($matchedRights).Count -eq 0) { continue }

                        # The rights the fallback above took from the ACE itself: an ACE that
                        # holds Self or extended rights alone grants nothing on the GPO but
                        # applying it - see $Script:DangerousGPOAccessRights.
                        $grantsWrite = @(@($aceRightsRaw) | Where-Object {
                            $deniedForTrustee -notcontains $_ -and $Script:DangerousGPOAccessRights -contains $_
                        }).Count -gt 0
                        if (@($aceRightsRaw).Count -gt 0 -and -not $grantsWrite) {
                            Write-Log "[Get-GPOPermissions] $($ace.Trustee) holds $aceRights on GPO $gpoDisplayName - Self or an extended right, which grants nothing on a GPO but applying it"
                            continue
                        }

                        # What the ACE is scoped to, and whether that scope still reaches
                        # the policy content. Get-ObjectACL resolves an ObjectType only when
                        # it is an extended right; Resolve-ObjectTypeGUID knows the attribute
                        # GUIDs as well. A GUID that resolves to nothing keeps the full
                        # finding - nothing rules out gPCFileSysPath - and is labelled with
                        # the raw GUID.
                        $aceObjectType = [string]$ace.ObjectType
                        $scopeLabel = ''
                        $scopeReachesPolicy = $true

                        if ($aceObjectType) {
                            # An object ACE grants its whole mask on the node its GUID names
                            # and nowhere else (MS-ADTS 5.1.3.3.3) - GenericAll and WriteDacl
                            # included. A right over the whole GPO is checked at the root of
                            # the object type tree, which such an ACE never reaches.
                            $resolvedScope = Resolve-ObjectTypeGUID -GUID $aceObjectType
                            if ($resolvedScope -and $resolvedScope.Type -eq 'SchemaClass') {
                                # Scoped to a child class: creates and deletes objects of that
                                # class below the GPO, and writes nothing of it.
                                Write-Log "[Get-GPOPermissions] $($ace.Trustee) holds $aceRights on GPO $gpoDisplayName scoped to the class $($resolvedScope.Name) - no right over the policy"
                                continue
                            }
                            # GenericAll and GenericWrite carry the WriteProperty bit, which is
                            # what they grant on the attribute; the rights over the whole
                            # object drop out.
                            $scopedRights = @()
                            if (@($matchedRights | Where-Object { @('GenericAll', 'GenericWrite', 'WriteProperty') -contains $_ }).Count -gt 0) {
                                $scopedRights += 'WriteProperty'
                            }
                            $scopedRights += @($matchedRights | Where-Object { $Script:UnscopedGPORights -notcontains $_ -and $_ -ne 'WriteProperty' })
                            if (@($scopedRights).Count -eq 0) { continue }
                            $matchedRights = $scopedRights

                            if ($resolvedScope -and $resolvedScope.Name) {
                                $scopeLabel = [string]$resolvedScope.Name
                                if ($resolvedScope.Type -eq 'Property' -and
                                    $Script:CriticalGPOAttributes -notcontains $scopeLabel) {
                                    $scopeReachesPolicy = $false
                                }
                            } else {
                                $scopeLabel = $aceObjectType
                            }
                        }

                        $dangerousRightMatched = @($matchedRights) -join ', '
                        if ($scopeLabel) {
                            $dangerousRightMatched = "$dangerousRightMatched : $scopeLabel"
                            if (-not $scopeReachesPolicy) {
                                # Read back by DANGEROUS_ACL_GPO_WRITEPROPERTY_SCOPED, which
                                # replaces the gPCFileSysPath card with one that describes
                                # what this attribute actually controls.
                                $dangerousRightMatched = "$dangerousRightMatched - does not carry the policy content"
                            }
                        }

                        # Creator Owner, SELF etc.
                        $expectedCheck = Test-IsExpectedACLIdentity -SID $aceSID -Context 'GPO'
                        if ($expectedCheck.Skip) {
                            Write-Log "[Get-GPOPermissions] Skipping expected identity $aceSID on GPO $gpoDisplayName : $($expectedCheck.Reason)"
                            continue
                        }

                        $identityName = if ($ace.Trustee) { $ace.Trustee } else { ConvertFrom-SID -SID $aceSID }

                        $severity = 'Finding'

                        if (-not $IncludePrivileged) {
                            $scopeResult = Test-IsExpectedInScope -Identity $aceSID -Scope 'GPO' -ReturnDetails

                            if ($scopeResult.Severity -eq 'Expected') {
                                Write-Log "[Get-GPOPermissions] Expected identity $aceSID has $aceRights on GPO $gpoDisplayName - $($scopeResult.Reason)"
                                continue
                            }

                            if ($scopeResult.Severity -eq 'Attention') {
                                Write-Log "[Get-GPOPermissions] Attention: $identityName has $aceRights on GPO $gpoDisplayName - $($scopeResult.Reason) - skipped (use -IncludePrivileged to include)"
                                continue
                            }

                            $severity = $scopeResult.Severity
                        } else {
                            # All accounts; privileged ones are rendered yellow
                            $scopeResult = Test-IsExpectedInScope -Identity $aceSID -Scope 'GPO' -ReturnDetails
                            $severity = $scopeResult.Severity
                            Write-Log "[Get-GPOPermissions] IncludePrivileged: Including $identityName ($aceSID) with severity $severity on GPO $gpoDisplayName"
                        }

                        # A write that cannot reach the policy content is no takeover. Only
                        # downgraded: Expected or Attention from the scope check stays.
                        if (-not $scopeReachesPolicy -and @('Expected', 'Attention') -notcontains $severity) {
                            $severity = 'Hint'
                        }

                        Write-Log "[Get-GPOPermissions] FINDING: $identityName has $dangerousRightMatched on GPO $gpoDisplayName (inherited: $([bool]$ace.IsInherited))"

                        $vulnerableIdentities += [PSCustomObject]@{
                            Identity = $identityName
                            SID = $aceSID
                            Rights = $aceRights
                            DangerousRight = $dangerousRightMatched
                            Severity = $severity
                            IsInherited = [bool]$ace.IsInherited
                        }
                    }

                    $broadNames = @($vulnerableIdentities | Where-Object {
                        $_.Severity -eq 'Finding' -and (Test-IsBroadTrustee -SID ([string]$_.SID)) -and
                        @(@(([string]$_.DangerousRight -split ' : ')[0] -split ',\s*') | Where-Object { $contentChangeRights -contains $_ }).Count -gt 0
                    } | ForEach-Object { [string]$_.Identity })
                    if ($broadNames.Count -gt 0) { $broadWritersByGUID[$gpoGUID] = $broadNames }

                    if (@($vulnerableIdentities).Count -gt 0) {
                        # Three-valued: $null when the linkage map could not be built, @() when
                        # the GPO is linked nowhere. A bare index on a $null map would also
                        # emit a "Cannot index into a null array" error record.
                        $links = $null
                        if ($null -ne $gpoLinkage) {
                            $links = @()
                            if ($gpoLinkage.ContainsKey($gpoGUID)) { $links = @($gpoLinkage[$gpoGUID]) }
                        }
                        $activeLinks = @()
                        $isDomainWide = $false
                        $linkCount = 0

                        if ($links) {
                            $activeLinks = @($links | Where-Object { $_.LinkStatus -ne "Disabled" })
                            $linkCount = $activeLinks.Count

                            $domainWideLink = $activeLinks | Where-Object { $_.Scope -eq "Domain" }
                            $isDomainWide = ($null -ne $domainWideLink)
                        }

                        $affectedComputerCount = 0
                        # The computers the links put in scope, for the security filtering below.
                        $inScopeComputers = New-Object System.Collections.ArrayList

                        # A link on a container reaches the computers below it, unless a
                        # container between them blocks inheritance and the link is not
                        # enforced - the rule the reachesDomainControllers row and the signing
                        # contest go by. The domain root is a link like any other. A site link
                        # matches no container of the domain - see below. Without the blocking
                        # containers (context unreadable) no link counts as blocked.
                        $containerLinks = @($activeLinks)
                        $blockedContainers = $null
                        $blockedOutComputers = 0
                        if ($containerLinks.Count -gt 0) {
                            $gpoContext = Get-DomainControllerGPOContext
                            if ($null -ne $gpoContext) { $blockedContainers = $gpoContext.BlockedContainers }

                            foreach ($computer in $allComputers) {
                                $computerDN = [string]$computer.distinguishedName
                                $computerChain = $computerChainCache[$computerDN]
                                if ($null -eq $computerChain) {
                                    $computerChain = @(Get-DNParentChain -DistinguishedName $computerDN -StopAt $domainDN)
                                    $computerChainCache[$computerDN] = $computerChain
                                }

                                $isCovered = $false
                                $passedBlock = $false
                                $stoppedByBlock = $false
                                foreach ($container in $computerChain) {
                                    foreach ($link in $containerLinks) {
                                        if (-not [string]::Equals([string]$link.DistinguishedName, $container, [System.StringComparison]::OrdinalIgnoreCase)) { continue }
                                        $linkEnforced = ($link.IsEnforced -eq $true) -or ($link.LinkStatus -eq 'Enforced')
                                        if ($linkEnforced -or -not $passedBlock) { $isCovered = $true; break }
                                        $stoppedByBlock = $true
                                    }
                                    if ($isCovered) { break }
                                    # A block on this container stops what comes from above it, not
                                    # what is linked here.
                                    if ($blockedContainers -and $blockedContainers.ContainsKey($container.ToLowerInvariant())) { $passedBlock = $true }
                                }

                                if ($isCovered) { [void]$inScopeComputers.Add($computer) }
                                elseif ($stoppedByBlock) { $blockedOutComputers++ }
                            }
                        }
                        $affectedComputerCount = $inScopeComputers.Count
                        $blockNote = $null
                        if ($blockedOutComputers -gt 0) {
                            $blockNote = "$blockedOutComputers computer(s) below its links are not counted: inheritance is blocked on the way and none of those links is enforced"
                        }

                        # Security filtering: a computer in scope applies the policy only if
                        # its token holds a principal granted Apply Group Policy and none
                        # denied it. Where the filtering is unknown, or lets every computer
                        # apply the policy, the link count stands.
                        $securityFilterNote = $null
                        $securityFilter = Get-GPOSecurityFilter -GPOGUID $gpoGUID
                        if ($null -ne $securityFilter -and -not ($securityFilter.Everyone -and @($securityFilter.DenySIDs).Count -eq 0)) {
                            $applyingComputers = 0
                            $undecidedComputers = 0
                            foreach ($computer in $inScopeComputers) {
                                $filterVerdict = Test-GPOFilterCoversComputer -Filter $securityFilter -Computer $computer
                                if ($filterVerdict -eq 'Yes') { $applyingComputers++ }
                                elseif ($filterVerdict -eq 'Unknown') { $undecidedComputers++ }
                            }
                            $affectedComputerCount = $applyingComputers
                            $securityFilterNote = "security filtering: $(Format-GPOSecurityFilter -Filter $securityFilter)"
                            if ($undecidedComputers -gt 0) {
                                $securityFilterNote += " - $undecidedComputers more computer(s) may apply it, whose membership could not be read"
                            }
                        }

                        # A site link applies to whichever computers sit in that site, and
                        # site membership follows the IP subnet a computer is in when it
                        # starts - nothing the directory records per computer. Unknown when
                        # the site is all there is; with OU links beside it the count is a
                        # lower bound, and the note says so.
                        $affectedComputersNote = $null
                        $hasSiteLink = @($activeLinks | Where-Object { $_.Scope -eq 'Site' }).Count -gt 0
                        if ($hasSiteLink -and -not $isDomainWide) {
                            if ($affectedComputerCount -eq 0) {
                                $affectedComputerCount = 'unknown - site membership follows IP subnets, not the directory'
                            } else {
                                $affectedComputersNote = 'plus the computers of the linked site(s), which the directory does not record - site membership follows IP subnets'
                            }
                        }
                        foreach ($extraNote in @($blockNote, $securityFilterNote)) {
                            if (-not $extraNote) { continue }
                            if ($affectedComputersNote) { $affectedComputersNote = "$affectedComputersNote; $extraNote" }
                            else { $affectedComputersNote = $extraNote }
                        }

                        # The full link records, disabled ones included - the LinkedOUs
                        # transformer marks those, renders an empty list as "Not linked" and
                        # gives each link its own row. Only the unresolved case needs a
                        # string: "Not linked" would be a claim the failed lookup cannot support.
                        $linkedOUsDisplay = $links
                        if ($null -eq $links) {
                            $linkedOUsDisplay = 'Unknown - linkage could not be resolved'
                            # Not 0: without the links nobody knows which computers it reaches.
                            $affectedComputerCount = 'Unknown - linkage could not be resolved'
                        }

                        # Inheritance is named because the remediation differs: an inherited
                        # ACE has to be removed at the container it comes from. Outside the
                        # parentheses, so it stays clear of the rights the
                        # DangerousPermissions triggers read.
                        $identityDisplay = ($vulnerableIdentities | ForEach-Object {
                            $row = "$($_.Identity) ($($_.DangerousRight))"
                            if ($_.IsInherited) {
                                $row = "$row [inherited - remove it at the parent container]"
                            }
                            $row
                        }) -join "`n"

                        # dangerousRightsSeverity colours the DangerousPermissions block
                        # (DANGEROUS_RIGHTS_CONTEXT): Expected, Attention or Hint render it
                        # yellow, anything else - or no value - red. One value for the whole
                        # block, since every trustee is joined into one attribute: yellow
                        # only when no trustee is worse than expected, privileged
                        # (-IncludePrivileged) or a write that cannot reach the policy
                        # content (Hint).
                        $unexpectedIdentities = @($vulnerableIdentities |
                            Where-Object { $_.Severity -notin @('Expected', 'Attention', 'Hint') })
                        $blockSeverity = if ($unexpectedIdentities.Count -eq 0) { 'Hint' } else { 'Finding' }

                        $enrichedGPO = $gpo.PSObject.Copy()
                        $enrichedGPO | Add-Member -NotePropertyName "DangerousPermissions" -NotePropertyValue $identityDisplay -Force
                        $enrichedGPO | Add-Member -NotePropertyName "dangerousRightsSeverity" -NotePropertyValue $blockSeverity -Force

                        # GPOOwner, not Owner: the generic 'Owner' attribute carries
                        # NON_DEFAULT_OWNER, a Hint, for every object type. An owner of a GPO
                        # controls code that runs on every machine the policy reaches, and a
                        # trigger cannot tell the object types apart.
                        if ($ownerFinding) {
                            $enrichedGPO | Add-Member -NotePropertyName "GPOOwner" -NotePropertyValue $ownerFinding.Owner -Force
                        }
                        $enrichedGPO | Add-Member -NotePropertyName "LinkedOUs" -NotePropertyValue $linkedOUsDisplay -Force
                        # Which links put a domain controller in scope - whoever can edit this
                        # policy then runs code there. Marked on LinkedOUs, no verdict.
                        Add-GPODomainControllerReach -Object $enrichedGPO -Reach (Get-GPODomainControllerReachDetail -Link $links -GPOGUID $gpoGUID)
                        Add-GPOConditionRow -Object $enrichedGPO -GPOGUID $gpoGUID

                        # The copy already carries GPOStatus from Get-DomainGPO; this adds what
                        # that attribute cannot know: links that exist and are all disabled.
                        # Scope 'Any' - a permission on the GPO object belongs to neither half
                        # of the policy. $links, not $linkedOUsDisplay: Get-GPOEffectiveStatus
                        # needs the $null that makes it decline to judge.
                        $gpoStatus = Get-GPOEffectiveStatus -StatusEntry $gpoStatusMap[$gpoGUID] `
                            -Scope 'Any' -Link $links
                        if ($gpoStatus) {
                            $enrichedGPO | Add-Member -NotePropertyName "GPOStatus" -NotePropertyValue $gpoStatus -Force
                        }
                        $enrichedGPO | Add-Member -NotePropertyName "affectedComputerCount" -NotePropertyValue $affectedComputerCount -Force
                        if ($affectedComputersNote) {
                            $enrichedGPO | Add-Member -NotePropertyName "affectedComputersNote" -NotePropertyValue $affectedComputersNote -Force
                        }
                        $enrichedGPO | Add-Member -NotePropertyName "IsDomainWide" -NotePropertyValue $isDomainWide -Force

                        $vulnerableGPOsHash[$gpoGUID] = $enrichedGPO
                    } elseif ($ownerFinding) {
                        # Every GPO carries write ACEs of Domain Admins, Enterprise Admins and
                        # SYSTEM, so once those are expected a non-default owner is often all
                        # that is left - and the owner can grant itself every right.
                        $ownerOnlyGPOs[$gpoGUID] = @{ GPO = $gpo; Owner = $ownerFinding }
                    }
                }
                catch {
                    Write-Log "[Get-GPOPermissions] Error analyzing GPO $gpoDisplayName : $_"
                    # A GPO that could not be evaluated is not a clean one.
                    $unreadGPOs += $gpoDisplayName
                }
            }
            if ($totalGPOs -gt $Script:ProgressThreshold) { Show-Progress -Activity "Checking GPO permissions" -Completed }

            # ===== Step 5: The other half of each policy - the SYSVOL folder =====
            #
            # The folder under \\<domain>\SYSVOL\<domain>\Policies\{GUID}\ holds the policy
            # content: Registry.pol, GptTmpl.inf, Scripts, ScheduledTasks.xml, GPT.ini.
            # Write access there rewrites what every machine in scope applies and needs no
            # permission on the directory object at all.
            #
            # Script-scoped, because the scriptblock Invoke-SMBAccess invokes runs in a
            # child scope: a plain assignment inside it would be discarded. Cleared in
            # Clear-SessionState.
            $Script:_gpoSysvolRows = @{}
            $Script:_gpoSysvolUnread = @()
            $Script:_gpoSysvolScanned = $false
            # A policy whose folder or gpt.ini is not there, and a folder named for no
            # policy object, are facts of their own - neither is an unreadable folder.
            $Script:_gpoSysvolMissing = @()
            $Script:_gpoSysvolOrphans = @()
            $Script:_gpoSysvolBroadWriters = @{}

            # Where the clients of each policy read its content from. The block below reads
            # this through the dynamic scope, hence the distinctive name.
            $gpoContentPathKinds = @{}
            foreach ($pathGPO in $allGPOs) {
                $pathGUID = [string]$pathGPO.Name
                if (-not $pathGUID) { continue }
                $gpoContentPathKinds[$pathGUID] = Get-GPOContentPathKind -Path ([string]$pathGPO.gPCFileSysPath) -GUID $pathGUID
            }

            Invoke-SMBAccess -Description "Reading the NTFS permissions of the GPO folders in SYSVOL" -ScriptBlock {
                $policiesPath = "\\$($Script:LDAPContext.Server)\SYSVOL\$($Script:LDAPContext.Domain)\Policies"

                if (-not (Test-Path $policiesPath)) {
                    Write-Log "[Get-GPOPermissions] SYSVOL is not reachable at $policiesPath - the folder permissions were not examined"
                    return
                }

                $Script:_gpoSysvolScanned = $true

                # The folders under Policies, by name. $null where the listing failed: then
                # no folder can be said to be missing.
                $policyFolders = $null
                $folderListErrors = @()
                $listedFolders = @(Get-ChildItem -Force -LiteralPath $policiesPath -Directory -ErrorAction SilentlyContinue -ErrorVariable +folderListErrors)
                if (@($folderListErrors).Count -eq 0) {
                    $policyFolders = @{}
                    foreach ($listedFolder in $listedFolders) { $policyFolders[[string]$listedFolder.Name] = $true }
                } else {
                    Write-Log "[Get-GPOPermissions] Could not list $policiesPath - missing and orphaned policy folders are not told apart: $($folderListErrors[0])"
                }

                # The policies with a gpt.ini, from the SYSVOL listing. A client opens the
                # gpt.ini of every policy in its scope before it applies any (MS-GPOL, GPO
                # Search). $null where the listing did not reach SYSVOL, and a policy whose
                # folder it could not read is left unknown rather than called empty.
                $gptIniGUIDs = $null
                $gptIniUnknown = @{}
                $gptIniFiles = @(Get-CachedSYSVOLFiles -Filter 'gpt.ini')
                $listingCoverage = Get-SYSVOLCacheCoverage
                if ($null -ne $listingCoverage -and $listingCoverage.Reachable) {
                    $gptIniGUIDs = @{}
                    foreach ($gptIniFile in $gptIniFiles) {
                        if ([string]$gptIniFile.FullName -match '(?i)\\Policies\\(\{[0-9A-F-]+\})\\gpt\.ini$') { $gptIniGUIDs[$Matches[1]] = $true }
                    }
                    foreach ($skippedPath in @($listingCoverage.SkippedPaths)) {
                        if ("$skippedPath" -match '(?i)\\Policies\\?$') { $gptIniGUIDs = $null; break }
                        if ("$skippedPath" -match '(?i)\\Policies\\(\{[0-9A-F-]+\})\\?$') { $gptIniUnknown[$Matches[1]] = $true }
                    }
                }

                $sysvolTotal = @($allGPOs).Count
                $sysvolIndex = 0
                foreach ($sysvolGPO in $allGPOs) {
                    $sysvolIndex++
                    if ($sysvolTotal -gt $Script:ProgressThreshold) {
                        Show-Progress -Activity "Checking GPO folder permissions in SYSVOL" -Current $sysvolIndex -Total $sysvolTotal -ObjectName $sysvolGPO.displayName
                    }

                    $sysvolGUID = [string]$sysvolGPO.Name
                    if (-not $sysvolGUID) { continue }

                    # Built from the GUID rather than taken from gPCFileSysPath. That
                    # attribute holds the domain DFS namespace path, a different SMB target
                    # than the DC hostname Invoke-SMBAccess authenticated against - a client
                    # that reaches one may not reach the other, and the mismatch fails
                    # silently.
                    $gpoFolder = Join-Path $policiesPath $sysvolGUID

                    # A policy whose gPCFileSysPath points elsewhere is applied from there.
                    # Its folder here, if it has one, is not what its clients read, and the
                    # content path card names who may write the folder they do read.
                    if ($gpoContentPathKinds.ContainsKey($sysvolGUID) -and
                        $gpoContentPathKinds[$sysvolGUID].Kind -eq 'Elsewhere') {
                        continue
                    }

                    if ($null -ne $policyFolders -and -not $policyFolders.ContainsKey($sysvolGUID)) {
                        $Script:_gpoSysvolMissing += [PSCustomObject]@{ GPO = $sysvolGPO; What = 'no folder' }
                        continue
                    }

                    $rules = Get-DirectoryAccessRules -Path $gpoFolder

                    # $null means unreadable, not "nobody may write it".
                    if ($null -eq $rules) {
                        $Script:_gpoSysvolUnread += ([string]$sysvolGPO.DisplayName)
                        continue
                    }

                    # Inherit-only rules count here: the children of a policy folder are
                    # the policy, so a Modify that reaches only them still rewrites it.
                    $folderWriters = @(Select-NTFSWriteAccess -Rules $rules -Target $gpoFolder `
                        -Caller 'Get-GPOPermissions' -IncludePrivileged:$IncludePrivileged)
                    $folderRows = @($folderWriters | ForEach-Object { $_.Row })

                    if (@($folderRows).Count -gt 0) {
                        $Script:_gpoSysvolRows[$sysvolGUID] = @($folderRows)
                    }

                    # Every trustee here may rewrite the policy content - see oneLinkAway.
                    $broadFolderWriters = @($folderWriters | Where-Object { Test-IsBroadTrustee -SID ([string]$_.SID) } |
                        ForEach-Object { [string]$_.Identity })
                    if ($broadFolderWriters.Count -gt 0) { $Script:_gpoSysvolBroadWriters[$sysvolGUID] = $broadFolderWriters }

                    if ($null -ne $gptIniGUIDs -and
                        -not $gptIniGUIDs.ContainsKey($sysvolGUID) -and -not $gptIniUnknown.ContainsKey($sysvolGUID)) {
                        $Script:_gpoSysvolMissing += [PSCustomObject]@{ GPO = $sysvolGPO; What = 'no gpt.ini' }
                    }
                }

                # Folders named like a policy GUID that no policy object read above has. Left
                # over from a deleted policy as a rule - or the folder of a policy this account
                # may not read, which security filtering can hide.
                if ($null -ne $policyFolders) {
                    $knownGUIDs = @{}
                    foreach ($knownGPO in $allGPOs) {
                        $knownGUID = [string]$knownGPO.Name
                        if (-not $knownGUID) { continue }
                        $knownGUIDs[$knownGUID] = $true
                        # A policy can be read from the folder of another GUID here, which
                        # is then in use rather than orphaned.
                        if ($gpoContentPathKinds.ContainsKey($knownGUID) -and
                            $gpoContentPathKinds[$knownGUID].Location -eq "Another folder in the domain's SYSVOL" -and
                            ([string]$knownGPO.gPCFileSysPath).TrimEnd([char]0x5C) -match '(?i)\\Policies\\(\{[0-9A-F-]+\})$') {
                            $knownGUIDs[$Matches[1]] = $true
                        }
                    }
                    foreach ($folderName in @($policyFolders.Keys | Sort-Object)) {
                        if ($folderName -match '^\{[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}$' -and
                            -not $knownGUIDs.ContainsKey($folderName)) {
                            $Script:_gpoSysvolOrphans += $folderName
                        }
                    }
                }

                if ($sysvolTotal -gt $Script:ProgressThreshold) {
                    Show-Progress -Activity "Checking GPO folder permissions in SYSVOL" -Completed
                }
            }

            # ===== Step 6: Policies their clients read from another folder =====
            # Read after the SYSVOL pass rather than inside it: the folder is on another share,
            # often on another server.
            $contentPathEntries = @(foreach ($pathGPO in $allGPOs) {
                $pathGUID = [string]$pathGPO.Name
                if (-not $gpoContentPathKinds.ContainsKey($pathGUID)) { continue }
                $pathState = $gpoContentPathKinds[$pathGUID]
                if ($pathState.Kind -eq 'SYSVOL') { continue }

                $pathLinks = $null
                if ($null -ne $gpoLinkage) {
                    $pathLinks = @()
                    if ($gpoLinkage.ContainsKey($pathGUID)) { $pathLinks = @($gpoLinkage[$pathGUID]) }
                }
                $pathLinkState = Get-GPOLinkState -Link $pathLinks
                $pathStatus = Get-GPOEffectiveStatus -StatusEntry $gpoStatusMap[$pathGUID] -Scope 'Any' -Link $pathLinks
                $pathValue = [string]$pathGPO.gPCFileSysPath

                $pathObj = [PSCustomObject]@{
                    displayName     = [string]$pathGPO.DisplayName
                    Name            = $pathGUID
                    gPCFileSysPath  = $pathValue
                    contentLocation = [string]$pathState.Location
                    linkState       = $pathLinkState
                }
                if ($pathStatus) {
                    $pathObj | Add-Member -NotePropertyName 'GPOStatus' -NotePropertyValue $pathStatus
                }

                # One domain controller's SYSVOL holds the same replicated folder, whose
                # permissions the permission card above already judged.
                if ($pathState.Kind -eq 'Elsewhere') {
                    $writersText = 'Not checked, because it is no network path'
                    if ($pathState.Location -ne 'Not a network path') {
                        $pathAccess = Get-UNCWriteAccess -Path @($pathValue) -Container -OPSEC:$OPSEC `
                            -Caller 'Get-GPOPermissions' -Runner 'the policy'
                        $writersText = 'Administrators and privileged accounts only'
                        if (@($pathAccess.Writers).Count -gt 0) {
                            $writersText = @($pathAccess.Rows) -join "`n"
                        } elseif (@($pathAccess.Unchecked).Count -gt 0) {
                            $writersText = 'Not checked, because ' + (@($pathAccess.Unchecked) -join '; ')
                        }
                    }
                    $pathObj | Add-Member -NotePropertyName 'contentWriters' -NotePropertyValue $writersText
                }
                $pathObj | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'GPOContentPath' -Force

                # Applied somewhere, as far as the directory says: an enabled link, or links
                # that could not be resolved, and not every setting switched off.
                $pathApplies = ($pathLinkState -ne 'Not linked') -and ([string]$pathStatus -notmatch '^All settings disabled')
                $pathClass = 'Note'
                if ($pathState.Kind -eq 'Elsewhere') {
                    $pathClass = 'Hint'
                    if ($pathApplies) { $pathClass = 'Finding' }
                } elseif ($pathApplies) {
                    $pathClass = 'Hint'
                }
                [PSCustomObject]@{ Object = $pathObj; Class = $pathClass; Damped = ($pathClass -ne 'Finding') }
            })

            $vulnerableGPOs = @($vulnerableGPOsHash.Values)

            # The SYSVOL rows join the card the directory half built: one policy, one card.
            foreach ($sysvolGUID in @($Script:_gpoSysvolRows.Keys)) {
                if (-not $vulnerableGPOsHash.ContainsKey($sysvolGUID)) { continue }
                $vulnerableGPOsHash[$sysvolGUID] | Add-Member -NotePropertyName 'SysvolPermissions' `
                    -NotePropertyValue ((@($Script:_gpoSysvolRows[$sysvolGUID])) -join "`n") -Force
            }

            # A policy whose DACL holds nothing dangerous but which needs a card anyway:
            # its owner is not a default one, or its SYSVOL folder is writable, or both.
            $gpoByGUID = @{}
            foreach ($indexedGPO in $allGPOs) {
                if ($indexedGPO.Name) { $gpoByGUID[[string]$indexedGPO.Name] = $indexedGPO }
            }

            $extraCardGUIDs = @{}
            foreach ($extraGUID in @($ownerOnlyGPOs.Keys)) { $extraCardGUIDs[$extraGUID] = $true }
            foreach ($extraGUID in @($Script:_gpoSysvolRows.Keys)) {
                if (-not $vulnerableGPOsHash.ContainsKey($extraGUID)) { $extraCardGUIDs[$extraGUID] = $true }
            }

            foreach ($extraGUID in @($extraCardGUIDs.Keys)) {
                $extraSource = $null
                if ($ownerOnlyGPOs.ContainsKey($extraGUID)) { $extraSource = $ownerOnlyGPOs[$extraGUID].GPO }
                elseif ($gpoByGUID.ContainsKey($extraGUID)) { $extraSource = $gpoByGUID[$extraGUID] }
                if (-not $extraSource) { continue }

                $extraCard = $extraSource.PSObject.Copy()

                if ($ownerOnlyGPOs.ContainsKey($extraGUID)) {
                    $extraCard | Add-Member -NotePropertyName "GPOOwner" -NotePropertyValue $ownerOnlyGPOs[$extraGUID].Owner.Owner -Force
                }
                if ($Script:_gpoSysvolRows.ContainsKey($extraGUID)) {
                    $extraCard | Add-Member -NotePropertyName "SysvolPermissions" `
                        -NotePropertyValue ((@($Script:_gpoSysvolRows[$extraGUID])) -join "`n") -Force
                }

                $extraLinks = $null
                if ($null -ne $gpoLinkage) {
                    $extraLinks = @()
                    if ($gpoLinkage.ContainsKey($extraGUID)) { $extraLinks = @($gpoLinkage[$extraGUID]) }
                }
                $extraLinksDisplay = $extraLinks
                if ($null -eq $extraLinks) {
                    $extraLinksDisplay = 'Unknown - linkage could not be resolved'
                }
                $extraCard | Add-Member -NotePropertyName "LinkedOUs" -NotePropertyValue $extraLinksDisplay -Force
                Add-GPODomainControllerReach -Object $extraCard -Reach (Get-GPODomainControllerReachDetail -Link $extraLinks -GPOGUID $extraGUID)
                Add-GPOConditionRow -Object $extraCard -GPOGUID $extraGUID

                $extraStatus = Get-GPOEffectiveStatus -StatusEntry $gpoStatusMap[$extraGUID] -Scope 'Any' -Link $extraLinks
                if ($extraStatus) {
                    $extraCard | Add-Member -NotePropertyName "GPOStatus" -NotePropertyValue $extraStatus -Force
                }

                $vulnerableGPOs += $extraCard
            }

            # A policy that applies nowhere is not harmless when a broad group may change
            # it: whatever a member writes into it applies the moment anyone links it - an
            # administrator reviving an old policy, or whoever may write gPLink on an OU, a
            # site or the domain. Only where the links are known.
            if ($null -ne $gpoLinkage) {
                foreach ($card in @($vulnerableGPOs)) {
                    $cardGUID = [string]$card.Name
                    $cardLinks = @()
                    if ($gpoLinkage.ContainsKey($cardGUID)) { $cardLinks = @($gpoLinkage[$cardGUID]) }
                    if (@($cardLinks | Where-Object { $_.LinkStatus -ne 'Disabled' }).Count -gt 0) { continue }

                    $cardWriters = @()
                    if ($broadWritersByGUID.ContainsKey($cardGUID)) { $cardWriters += @($broadWritersByGUID[$cardGUID]) }
                    if ($Script:_gpoSysvolBroadWriters.ContainsKey($cardGUID)) { $cardWriters += @($Script:_gpoSysvolBroadWriters[$cardGUID]) }
                    $cardWriters = @($cardWriters | Select-Object -Unique)
                    if ($cardWriters.Count -eq 0) { continue }

                    $notApplied = 'nothing links it'
                    if ($cardLinks.Count -gt 0) { $notApplied = 'its links are disabled' }
                    $card | Add-Member -NotePropertyName 'oneLinkAway' `
                        -NotePropertyValue "$($cardWriters -join ', ') may change it and $notApplied - one link applies whatever it then holds below that link" -Force
                }
            }

            # Same coverage contract as the OU permission checks: a clean conclusion drops
            # from Secure to Note when it does not cover everything.
            $coverageIncomplete = Show-OUPermissionsCoverageNote -UnreadOUs $unreadGPOs -TotalOUs @($allGPOs).Count

            # The SYSVOL half has its own coverage question: a folder that could not be
            # read says nothing about who may write it.
            $sysvolCoverageIncomplete = $false
            if (-not $Script:_gpoSysvolScanned) {
                Show-Line "SYSVOL was not reachable - the NTFS permissions of the policy folders were not examined" -Class Finding
                $sysvolCoverageIncomplete = $true
            }
            elseif (@($Script:_gpoSysvolUnread).Count -gt 0) {
                $unreadNames = @(@($Script:_gpoSysvolUnread) | Select-Object -First 10)
                $unreadMore = @($Script:_gpoSysvolUnread).Count - $unreadNames.Count
                $unreadList = ($unreadNames -join ', ') + $(if ($unreadMore -gt 0) { " and $unreadMore more" } else { '' })
                Show-Line "The NTFS permissions of $(@($Script:_gpoSysvolUnread).Count) of $(@($allGPOs).Count) policy folder(s) in SYSVOL could not be read - who may rewrite their content is unknown: $unreadList" -Class Finding
                $sysvolCoverageIncomplete = $true
            }

            if (@($vulnerableGPOs).Count -gt 0) {
                $ownerOnlyCount = @($ownerOnlyGPOs.Keys).Count
                $sysvolCount = @($Script:_gpoSysvolRows.Keys).Count
                $summary = "Found $(@($vulnerableGPOs).Count) GPO(s) with dangerous permissions, a writable SYSVOL folder or a non-default owner"
                $summaryDetail = @()
                if ($ownerOnlyCount -gt 0) { $summaryDetail += "$ownerOnlyCount of them by ownership alone" }
                if ($sysvolCount -gt 0) { $summaryDetail += "$sysvolCount with a writable policy folder" }
                if (@($summaryDetail).Count -gt 0) {
                    $summary = "$summary (" + ($summaryDetail -join ', ') + ")"
                }
                # A finding, unless all a policy is listed for is an ACE block rated Hint above.
                # A non-default owner or a writable policy folder is a finding of its own.
                $gpoEntries = @(foreach ($gpo in $vulnerableGPOs) {
                    $gpoClass = 'Finding'
                    if ([string]$gpo.dangerousRightsSeverity -eq 'Hint' -and
                        -not $gpo.PSObject.Properties['GPOOwner'] -and
                        -not $gpo.PSObject.Properties['SysvolPermissions']) {
                        $gpoClass = 'Hint'
                    }
                    # A hint is damped: the affectedComputerCount trigger (GPO_WIDE_IMPACT)
                    # would colour a widely linked policy red whatever its permissions are.
                    [PSCustomObject]@{ Object = $gpo; Class = $gpoClass; Damped = ($gpoClass -eq 'Hint') }
                })

                # As heavy as the heaviest policy below it.
                Show-Line $summary -Class (Get-ObjectListClass -Entry $gpoEntries)

                foreach ($gpoEntry in $gpoEntries) {
                    $gpoEntry.Object | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'GPOPermission' -Force
                    Show-Object $gpoEntry.Object -Class $gpoEntry.Class -Damped:$gpoEntry.Damped
                }
            }
            else {
                # Counts only the readable descriptors and names both halves of the policy.
                $readCount = @($allGPOs).Count - @($unreadGPOs).Count
                $conclusionClass = 'Secure'
                if ($coverageIncomplete -or $sysvolCoverageIncomplete) { $conclusionClass = 'Note' }
                Show-Line "No dangerous permissions, no non-default owner and no unexpected SYSVOL write access on $readCount of $(@($allGPOs).Count) GPO(s)" -Class $conclusionClass
            }

            # A card of its own, after the permissions: it is about where the content lives.
            if (@($contentPathEntries).Count -gt 0) {
                Show-SubHeader "Comparing the content path of each GPO with SYSVOL..." -ObjectType "GPOContentPath"
                Show-Line "$(@($contentPathEntries).Count) GPO(s) name a content path other than their folder in the domain's SYSVOL - their clients read the policy from there:" `
                    -Class (Get-ObjectListClass -Entry $contentPathEntries -Default 'Note') -FindingId 'GPO_CONTENT_PATH_REDIRECTED'
                foreach ($pathEntry in $contentPathEntries) {
                    Show-Object $pathEntry.Object -Class $pathEntry.Class -Damped:$pathEntry.Damped
                }
            }

            # A client that cannot open the gpt.ini of a policy in its scope stops - Event
            # 1058 reads "Group Policy processing aborted". Whether that reaches anybody is a
            # question of the links, and links that could not be resolved count as reaching
            # somebody. A card of its own: it is about the policy, not about who may write it.
            if (@($Script:_gpoSysvolMissing).Count -gt 0) {
                Show-SubHeader "Comparing the GPOs with their folders in SYSVOL..." -ObjectType "GPOSysvolMissing"
                $missingEntries = @(foreach ($missing in @($Script:_gpoSysvolMissing)) {
                    $missingGUID = [string]$missing.GPO.Name
                    $missingLinks = $null
                    if ($null -ne $gpoLinkage) {
                        $missingLinks = @()
                        if ($gpoLinkage.ContainsKey($missingGUID)) { $missingLinks = @($gpoLinkage[$missingGUID]) }
                    }
                    $linkState = Get-GPOLinkState -Link $missingLinks
                    $missingObj = [PSCustomObject]@{
                        displayName   = [string]$missing.GPO.DisplayName
                        Name          = $missingGUID
                        sysvolContent = $(if ($missing.What -eq 'no folder') { 'No policy folder' } else { 'No gpt.ini in the policy folder' })
                        linkState     = $linkState
                    }
                    $missingObj | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'GPOSysvolMissing' -Force
                    [PSCustomObject]@{ Object = $missingObj; Class = $(if ($linkState -eq 'Not linked') { 'Note' } else { 'Hint' }) }
                })
                Show-Line "$($missingEntries.Count) GPO(s) have no folder or no gpt.ini in SYSVOL on $($Script:LDAPContext.Server) - Group Policy processing aborts where they are linked:" `
                    -Class (Get-ObjectListClass -Entry $missingEntries -Default 'Note') -FindingId 'GPO_SYSVOL_GPT_MISSING'
                foreach ($missingEntry in $missingEntries) { Show-Object $missingEntry.Object -Class $missingEntry.Class }
            }

            if (@($Script:_gpoSysvolOrphans).Count -gt 0) {
                Show-SubHeader "Searching SYSVOL for policy folders without a GPO..." -ObjectType "GPOSysvolOrphan"
                Show-Line "$(@($Script:_gpoSysvolOrphans).Count) folder(s) in SYSVOL\Policies on $($Script:LDAPContext.Server) belong to no GPO this account can read - deleted, or hidden from it:" -Class Note -FindingId 'GPO_SYSVOL_FOLDER_ORPHANED'
                foreach ($orphanFolder in @($Script:_gpoSysvolOrphans)) {
                    $orphanObj = [PSCustomObject]@{
                        Name = [string]$orphanFolder
                        path = "\\$($Script:LDAPContext.Server)\SYSVOL\$($Script:LDAPContext.Domain)\Policies\$orphanFolder"
                    }
                    $orphanObj | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'GPOSysvolOrphan' -Force
                    Show-Object $orphanObj -Class Note
                }
            }

        } catch {
            Write-Log "[Get-GPOPermissions] Error: $_" -Level Error
            Show-Line "Error during check - GPO permissions could not be evaluated: $(Format-adPEASError $_)" -Class Finding
        } finally {
            $Script:_uncWriteAccess = $null
        }
    }

    end {
        Write-Log "[Get-GPOPermissions] Check completed"
    }
}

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
    if ($trimmedPath -notmatch '^\\\\([^\\]+)\\([^\\]+)\\(.+)$') {
        return [PSCustomObject]@{ Kind = 'Elsewhere'; Location = 'Not a network path' }
    }
    $pathHost = $Matches[1]
    $pathShare = $Matches[2]
    $pathRest = $Matches[3]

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
    Says whether a GPO is linked anywhere: Linked, Not linked, or Unknown.

.PARAMETER Link
    The links of the policy from Get-GPOLinkage: $null where the linkage could not be
    resolved, an empty list where nothing links it. A link without LinkStatus counts as
    enabled, and a policy whose links are all disabled as not linked.
#>
function Get-GPOLinkState {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        $Link
    )

    if ($null -eq $Link) { return 'Unknown - linkage could not be resolved' }
    if (@(@($Link) | Where-Object { $_ -and $_.LinkStatus -ne 'Disabled' }).Count -gt 0) { return 'Linked' }
    return 'Not linked'
}
