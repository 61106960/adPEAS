function Get-ProtectedUsersStatus {
    <#
    .SYNOPSIS
    Analyzes Protected Users coverage for Tier-0 accounts.

    .DESCRIPTION
    Evaluates how many true Tier-0 accounts are protected by the "Protected Users" security group.

    Tier-0 Definition (accounts that SHOULD be protected):
    - Domain Admins members
    - Enterprise Admins members (forest root)
    - Schema Admins members (forest root)
    - BUILTIN\Administrators members on DCs

    Excluded from protection metric (cannot use Protected Users):
    - krbtgt (service account)
    - DC$ computer accounts
    - gMSA accounts

    Additionally reports Operator group status (informational):
    - Account Operators
    - Backup Operators
    - Server Operators
    - Print Operators

    Severity based on protection coverage:
    - >80% protected = Secure
    - 20-80% protected = Hint
    - <20% protected = Finding

    Protected Users Security Features:
    - No NTLM, Digest, or CredSSP authentication
    - No DES/RC4 encryption for Kerberos (AES only), which also means an AS-REP for a
      member with DONT_REQ_PREAUTH comes back AES-encrypted: far slower to crack, not
      impossible. Enforcing pre-authentication is NOT among the documented effects, and
      claiming it here read as immunity from AS-REP roasting
    - Kerberos TGT lifetime limited to 4 hours (instead of 10)
    - No delegation possible (Unconstrained/Constrained/RBCD)
    - Credential caching disabled

    .PARAMETER Domain
    Target domain (optional, uses current domain if not specified)

    .PARAMETER Server
    Domain Controller to query (optional, uses auto-discovery if not specified)

    .PARAMETER Credential
    PSCredential object for authentication (optional, uses current user if not specified)

    .EXAMPLE
    Get-ProtectedUsersStatus

    .EXAMPLE
    Get-ProtectedUsersStatus -Domain "contoso.com" -Credential (Get-Credential)

    .NOTES
    Category: Accounts
    Author: Alexander Sturz (@_61106960_)
    #>

    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$false)]
        [string]$Domain,

        [Parameter(Mandatory=$false)]
        [string]$Server,

        [Parameter(Mandatory=$false)]
        [System.Management.Automation.PSCredential]$Credential
    )

    begin {
        Write-Log "[Get-ProtectedUsersStatus] Starting check"
    }

    process {
        try {
            # Ensure LDAP connection (displays error if needed)
            if (-not (Ensure-LDAPConnection @PSBoundParameters)) {
                return
            }

            Show-SubHeader "Analyzing Protected Users coverage for Tier-0 accounts..." -ObjectType "Tier0Account"

            $domainDN = $Script:LDAPContext.DomainDN
            $domainSID = $Script:LDAPContext.DomainSID

            # Get Domain Functional Level
            $domainObj = @(Get-DomainObject -Identity $domainDN @PSBoundParameters)[0]

            $functionalLevelValue = if ($domainObj.'msDS-Behavior-Version') { [int]$domainObj.'msDS-Behavior-Version' } else { 0 }

            # Protected Users requires Windows Server 2012 R2 (Level 6) or higher
            if ($functionalLevelValue -lt 6) {
                Show-Line "Protected Users feature not available (requires Domain Functional Level 2012 R2+)" -Class Note
                return
            }

            # ===== Step 1: Get Protected Users group members =====
            $protectedUsersSID = "$domainSID-525"
            Write-Log "[Get-ProtectedUsersStatus] Looking for Protected Users group with SID: $protectedUsersSID"
            $protectedUsersGroup = @(Get-DomainGroup -Identity $protectedUsersSID @PSBoundParameters)[0]

            if (-not $protectedUsersGroup) {
                Show-Line "Protected Users group not found (should exist at this functional level)" -Class Hint
                return
            }

            # Every member of Protected Users, as Get-DomainGroup -Recurse resolves it: direct,
            # through nested groups, and by primary group - of the group or of a group nested
            # in it - over every object class. Protected Users takes effect through the token,
            # so each of these paths protects an account, and filling the group from a role
            # group is the usual arrangement in a larger environment.
            $protectedMemberSIDs = @{}
            foreach ($protectedEntry in @(Get-DomainGroup -Identity $protectedUsersSID -Recurse @PSBoundParameters)) {
                if (-not $protectedEntry -or -not $protectedEntry.SID) { continue }
                $protectedName = [string]$protectedEntry.Name
                if (-not $protectedName) { $protectedName = [string]$protectedEntry.DistinguishedName }
                $protectedMemberSIDs[[string]$protectedEntry.SID] = $protectedName
            }

            Write-Log "[Get-ProtectedUsersStatus] Found $($protectedMemberSIDs.Count) members in Protected Users group"

            # ===== Step 2: Collect all Tier-0 account members =====
            # Get Tier-0 group SIDs from central definition
            $tier0GroupSIDs = Get-Tier0GroupSIDs -DomainSID $domainSID

            $tier0Accounts = @{}  # SID -> Account object (deduplicated)
            $tier0AccountGroups = @{}  # SID -> Array of group names (for display)
            # Members the group named but whose object could not be read: neither protected
            # nor unprotected as far as this check knows.
            $unreadTier0Members = @()

            foreach ($groupSID in $tier0GroupSIDs) {
                $groupObj = @(Get-DomainGroup -Identity $groupSID @PSBoundParameters)[0]

                if (-not $groupObj) {
                    # One entry of the Tier-0 list is an account: RID 500, the built-in
                    # Administrator. Asked for as a group it was never found - measured,
                    # "Group not found: <domain SID>-500" in every scan - so the account
                    # counted as Tier-0 only through a group it belongs to, and not at all
                    # once it belongs to none.
                    $builtinAdmin = $null
                    if ($groupSID -like "$domainSID-500") {
                        $builtinAdmin = @(Get-DomainUser -Identity $groupSID @PSBoundParameters)[0]
                    }
                    if ($builtinAdmin -and $builtinAdmin.objectSid) {
                        $adminSID = $builtinAdmin.objectSid
                        if (-not $tier0Accounts.ContainsKey($adminSID)) {
                            $tier0Accounts[$adminSID] = $builtinAdmin
                            $tier0AccountGroups[$adminSID] = @()
                        }
                        if ('Built-in Administrator (RID 500)' -notin $tier0AccountGroups[$adminSID]) {
                            $tier0AccountGroups[$adminSID] += 'Built-in Administrator (RID 500)'
                        }
                        continue
                    }
                    Write-Log "[Get-ProtectedUsersStatus] Group not found: $groupSID"
                    continue
                }

                $groupName = $groupObj.sAMAccountName
                Write-Log "[Get-ProtectedUsersStatus] Processing Tier-0 group: $groupName ($groupSID)"

                # Every member, as Get-DomainGroup -Recurse resolves it: direct, through nested
                # groups, and by primary group - of the group or of a group nested in it. Over
                # every object class: a computer or a gMSA in Domain Admins is Tier-0 as well,
                # and the exclusions below say why it cannot be protected.
                foreach ($memberEntry in @(Get-DomainGroup -Identity $groupSID -Recurse @PSBoundParameters)) {
                    if (-not $memberEntry -or -not $memberEntry.SID -or -not $memberEntry.DistinguishedName) { continue }
                    # A nested group is the path, not an account. A member of another domain
                    # is an account of that domain, which this one cannot read in full.
                    if ([string]$memberEntry.ObjectClass -eq 'group' -or $memberEntry.Domain) { continue }

                    $memberSID = [string]$memberEntry.SID
                    if (-not $tier0Accounts.ContainsKey($memberSID)) {
                        # The whole object: it is shown, and Show-Object decides the rows.
                        $member = @(Get-DomainObject -Identity ([string]$memberEntry.DistinguishedName) @PSBoundParameters)[0]
                        if (-not $member -or -not $member.objectSid) {
                            $unreadTier0Members += [string]$memberEntry.DistinguishedName
                            continue
                        }
                        $tier0Accounts[$memberSID] = $member
                        $tier0AccountGroups[$memberSID] = @()
                    }
                    if ($groupName -notin $tier0AccountGroups[$memberSID]) {
                        $tier0AccountGroups[$memberSID] += $groupName
                    }
                }
            }

            Write-Log "[Get-ProtectedUsersStatus] Found $($tier0Accounts.Count) unique Tier-0 accounts"

            # ===== Step 3: Filter out excluded accounts (krbtgt, DCs, gMSAs) =====
            $eligibleAccounts = @{}
            $excludedAccounts = @{}
            $disabledAccounts = @{}
            $totalTier0 = @($tier0Accounts.Keys).Count
            $currentIndex = 0

            foreach ($sid in $tier0Accounts.Keys) {
                $currentIndex++
                if ($totalTier0 -gt $Script:ProgressThreshold) {
                    Show-Progress -Activity "Analyzing Tier0 account protection" -Current $currentIndex -Total $totalTier0 -ObjectName $tier0Accounts[$sid].sAMAccountName
                }
                $account = $tier0Accounts[$sid]
                $exclusionCheck = Test-IsExcludedFromProtectedUsers -Account $account

                if ($exclusionCheck.IsExcluded) {
                    $excludedAccounts[$sid] = @{
                        Account = $account
                        Reason = $exclusionCheck.Reason
                    }
                    Write-Log "[Get-ProtectedUsersStatus] Excluded: $($account.sAMAccountName) - $($exclusionCheck.Reason)"
                } elseif (@($account.userAccountControl) -contains 'ACCOUNTDISABLE') {
                    # Disabled: it logs on nowhere today, but whoever may write the account can
                    # enable it. Outside the coverage, listed as a hint (user decision).
                    $disabledAccounts[$sid] = $account
                } else {
                    $eligibleAccounts[$sid] = $account
                }
            }
            if ($totalTier0 -gt $Script:ProgressThreshold) {
                Show-Progress -Activity "Analyzing Tier0 account protection" -Completed
            }

            Write-Log "[Get-ProtectedUsersStatus] Eligible for protection: $($eligibleAccounts.Count), Excluded: $($excludedAccounts.Count)"

            # ===== Step 4: Categorize eligible accounts =====
            $protectedTier0 = @()
            $unprotectedTier0 = @()

            foreach ($sid in $eligibleAccounts.Keys) {
                $account = $eligibleAccounts[$sid]
                $groups = $tier0AccountGroups[$sid] -join ', '

                if ($protectedMemberSIDs.ContainsKey($sid)) {
                    $protectedTier0 += [PSCustomObject]@{
                        Account = $account
                        Groups = $groups
                        IsProtected = $true
                    }
                } else {
                    $unprotectedTier0 += [PSCustomObject]@{
                        Account = $account
                        Groups = $groups
                        IsProtected = $false
                    }
                }
            }

            # ===== Step 4b: Authentication policy silos of the Tier-0 accounts =====
            # Protected Users and a silo are two halves of one protection: the group takes
            # NTLM, delegation and long-lived tickets away, the silo confines where the
            # account may sign on. Whether a silo applies cannot be read off the account -
            # the KDC needs the assignment, the membership and the silo's own enforcement -
            # so the rows say it. Nothing changes for an account without a link to a silo or
            # a policy, and without one the silos are not even read.
            $connectionParams = @{}
            foreach ($connectionKey in @('Domain', 'Server', 'Credential')) {
                if ($PSBoundParameters.ContainsKey($connectionKey)) { $connectionParams[$connectionKey] = $PSBoundParameters[$connectionKey] }
            }
            $authNRows = Get-Tier0AuthNPolicyRows -Account @($tier0Accounts.Values) -ConnectionParams $connectionParams

            # ===== Step 5: Calculate coverage and determine severity =====
            $totalEligible = $eligibleAccounts.Count
            $totalProtected = $protectedTier0.Count

            $coveragePercent = if ($totalEligible -gt 0) {
                [math]::Round(($totalProtected / $totalEligible) * 100, 1)
            } else { 0 }

            # ===== Step 6: Display results =====
            $unreadTier0Members = @($unreadTier0Members | Select-Object -Unique)
            if ($unreadTier0Members.Count -gt 0) {
                Show-Line "$($unreadTier0Members.Count) Tier-0 member(s) could not be read - not checked: $($unreadTier0Members -join ', ')" -Class Note
            }

            # The headline takes the class of the accounts under it; the coverage is in its text.
            if (@($unprotectedTier0).Count -gt 0) {
                Show-Line "Found $($unprotectedTier0.Count) unprotected Tier-0 account(s) ($totalProtected of $totalEligible in Protected Users, $coveragePercent%):" -Class Finding

                foreach ($item in $unprotectedTier0) {
                    $account = $item.Account
                    # Add tier0Groups property for display
                    # No row saying NOT PROTECTED: the line above says it of every account it
                    # lists. The context carries the verdict, and the tier0Groups row - why the
                    # account is Tier-0 - carries the card (tier0_unprotected).
                    $account | Add-Member -NotePropertyName 'tier0Groups' -NotePropertyValue $item.Groups -Force
                    Add-Tier0AuthNPolicyRow -Account $account -Rows $authNRows
                    $account | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'Tier0Account' -Force
                    $account | Add-Member -NotePropertyName '_adPEASContext' -NotePropertyValue 'Unprotected' -Force
                    Show-Object $account -Class Finding
                }
            } elseif ($totalEligible -eq 0) {
                Show-Line "No Tier-0 account that Protected Users applies to was found" -Class Note
            }

            if (@($protectedTier0).Count -gt 0) {
                if (@($unprotectedTier0).Count -gt 0) {
                    Show-Line "Protected Tier-0 accounts:" -Class Secure
                } else {
                    Show-Line "Found $totalEligible Tier-0 account(s) - all in Protected Users:" -Class Secure
                }

                foreach ($item in $protectedTier0) {
                    $account = $item.Account
                    # Its tier0Groups row is green (tier0_protected) - see above.
                    $account | Add-Member -NotePropertyName 'tier0Groups' -NotePropertyValue $item.Groups -Force
                    Add-Tier0AuthNPolicyRow -Account $account -Rows $authNRows
                    $account | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'Tier0Account' -Force
                    $account | Add-Member -NotePropertyName '_adPEASContext' -NotePropertyValue 'Protected' -Force
                    Show-Object $account -Class Secure
                }
            }

            # Disabled and outside Protected Users: unprotected the moment somebody enables it.
            $disabledUnprotected = @($disabledAccounts.Keys | Where-Object { -not $protectedMemberSIDs.ContainsKey($_) })
            if ($disabledUnprotected.Count -gt 0) {
                Show-Line "$($disabledUnprotected.Count) disabled Tier-0 account(s) outside Protected Users - unprotected once enabled:" -Class Hint
                foreach ($sid in $disabledUnprotected) {
                    $account = $disabledAccounts[$sid]
                    $account | Add-Member -NotePropertyName 'tier0Groups' -NotePropertyValue ($tier0AccountGroups[$sid] -join ', ') -Force
                    Add-Tier0AuthNPolicyRow -Account $account -Rows $authNRows
                    $account | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'Tier0Account' -Force
                    $account | Add-Member -NotePropertyName '_adPEASContext' -NotePropertyValue 'Disabled' -Force
                    Show-Object $account -Class Hint
                }
            }

            # Show excluded accounts (informational)
            if (@($excludedAccounts.Keys).Count -gt 0) {
                Show-Line "$($excludedAccounts.Count) account(s) excluded from metric (not applicable for Protected Users):" -Class Note

                foreach ($sid in $excludedAccounts.Keys) {
                    $info = $excludedAccounts[$sid]
                    $account = $info.Account
                    $account | Add-Member -NotePropertyName 'excludedReason' -NotePropertyValue $info.Reason -Force
                    Add-Tier0AuthNPolicyRow -Account $account -Rows $authNRows
                    $account | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'Tier0Account' -Force
                    $account | Add-Member -NotePropertyName '_adPEASContext' -NotePropertyValue 'Excluded' -Force
                    Show-Object $account -Class Note
                }
            }

            # ===== Step 7: Operator groups =====
            # A section of its own: under the Tier-0 header the OperatorGroup type never
            # titles a card. The four BUILTIN groups exist in every domain, so one that is
            # not returned was not read.
            Show-SubHeader "Checking operator groups for members..." -ObjectType "OperatorGroup"
            $operatorFindings = @()
            $operatorGroupsUnread = 0

            foreach ($operatorSID in $Script:OperatorSIDs) {
                $operatorGroup = @(Get-DomainGroup -Identity $operatorSID @PSBoundParameters)[0]

                if (-not $operatorGroup) { $operatorGroupsUnread++; continue }
                if (-not $operatorGroup.member) { continue }

                $memberCount = @($operatorGroup.member).Count
                if ($memberCount -eq 0) { continue }

                # Get member names and check protection status
                $memberNameList = @()
                $protectedCount = 0

                foreach ($memberDN in @($operatorGroup.member)) {
                    # Get-DomainObject, not Get-DomainUser: Get-DomainUser returns nothing for a
                    # nested group or a computer account in an operator group.
                    $memberObj = @(Get-DomainObject -Identity $memberDN -Properties 'objectSid' @PSBoundParameters)[0]
                    if ($memberObj -and $memberObj.objectSid) {
                        if ($protectedMemberSIDs.ContainsKey($memberObj.objectSid)) {
                            $protectedCount++
                        }
                        # Resolve SID to DOMAIN\sAMAccountName (handles cross-domain)
                        $resolvedName = ConvertFrom-SID -SID $memberObj.objectSid
                        $memberNameList += $resolvedName
                    } else {
                        # Fallback: extract CN from DN
                        if ($memberDN -match '^CN=([^,]+)') {
                            $memberNameList += $Matches[1]
                        } else {
                            $memberNameList += $memberDN
                        }
                    }
                }

                # Create PSCustomObject for display
                $operatorFindings += [PSCustomObject]@{
                    OperatorGroup = $operatorGroup.sAMAccountName
                    OperatorGroupDN = $operatorGroup.distinguishedName
                    MemberCount = $memberCount
                    ProtectedCount = $protectedCount
                    Members = $memberNameList -join "`n"
                }
            }

            if ($operatorGroupsUnread -gt 0) {
                Show-Line "$operatorGroupsUnread operator group(s) could not be read - not checked" -Class Note
            }
            if (@($operatorFindings).Count -gt 0) {
                Show-Line "Found $(@($operatorFindings).Count) operator group(s) with members:" -Class Hint

                foreach ($finding in $operatorFindings) {
                    $finding | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'OperatorGroup' -Force
                    Show-Object $finding -Class Hint
                }
            } elseif ($operatorGroupsUnread -eq 0) {
                Show-Line "No operator group has members" -Class Secure
            }

        } catch {
            Write-Log "[Get-ProtectedUsersStatus] Error: $_" -Level Error
            Show-Line "Error during check - the Protected Users coverage could not be evaluated: $(Format-adPEASError $_)" -Class Finding
        }
    }

    end {
        Write-Log "[Get-ProtectedUsersStatus] Check completed"
    }
}

<#
.SYNOPSIS
    Whether an authentication policy silo or policy applies to each Tier-0 account.

.DESCRIPTION
    The KDC applies a silo to an account only when the silo is assigned to it
    (msDS-AssignedAuthNPolicySilo) and lists it among its members
    (msDS-AuthNPolicySiloMembers, seen from the account as msDS-AuthNPolicySiloMembersBL) -
    MS-KILE 3.3.5.4. For a silo member the silo's enforcement decides, and a policy
    assigned directly to the account applies only where no silo does (MS-KILE 3.3.5.5).
    Windows exempts the built-in Administrator from both.

    One row each, starting with its verdict so that each card's pattern stands alone:
    - authenticationPolicySilo: "Enforced: SILO", "Audit only: SILO", "No policy: SILO",
      "Not applied: SILO (assigned, not a member)", "Not applied: SILO (member, not
      assigned)", "Exempt: SILO (built-in Administrator)"
    - authenticationPolicy: "Enforced: POLICY", "Audit only: POLICY", "Superseded: POLICY
      (the silo's policy applies)", "Exempt: POLICY (built-in Administrator)"

    The silos and policies are read only when an account carries a link to one.

.PARAMETER Account
    The Tier-0 accounts.

.PARAMETER ConnectionParams
    Domain, Server and Credential of the calling check.

.OUTPUTS
    Hashtable: lowercased DN of an account -> hashtable of its rows. Accounts without a
    link are absent.
#>
function Get-Tier0AuthNPolicyRows {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowEmptyCollection()]
        [object[]]$Account = @(),

        [Parameter(Mandatory = $false)]
        [hashtable]$ConnectionParams = @{}
    )

    $rows = @{}
    $linked = @($Account | Where-Object {
        $_ -and ($_.'msDS-AssignedAuthNPolicySilo' -or $_.'msDS-AuthNPolicySiloMembersBL' -or $_.'msDS-AssignedAuthNPolicy')
    })
    if ($linked.Count -eq 0) { return $rows }

    $silos = @{}
    $policies = @{}
    $configNC = [string]$Script:LDAPContext.ConfigurationNamingContext
    if ($configNC) {
        $authNBase = "CN=AuthN Policy Configuration,CN=Services,$configNC"
        try {
            foreach ($silo in @(Get-DomainObject -LDAPFilter '(objectClass=msDS-AuthNPolicySilo)' -SearchBase $authNBase `
                    -Properties 'distinguishedName', 'name', 'msDS-AuthNPolicySiloEnforced', 'msDS-UserAuthNPolicy', 'msDS-ComputerAuthNPolicy', 'msDS-ServiceAuthNPolicy' @ConnectionParams)) {
                if ($silo.distinguishedName) { $silos[([string]$silo.distinguishedName).ToLowerInvariant()] = $silo }
            }
            foreach ($policy in @(Get-DomainObject -LDAPFilter '(objectClass=msDS-AuthNPolicy)' -SearchBase $authNBase `
                    -Properties 'distinguishedName', 'name', 'msDS-AuthNPolicyEnforced' @ConnectionParams)) {
                if ($policy.distinguishedName) { $policies[([string]$policy.distinguishedName).ToLowerInvariant()] = $policy }
            }
        } catch {
            Write-Log "[Get-ProtectedUsersStatus] The authentication policy silos could not be read: $_"
        }
    }

    foreach ($entry in $linked) {
        $isBuiltinAdmin = ([string]$entry.objectSid) -match '-500$'
        $assignedSilo = [string]@($entry.'msDS-AssignedAuthNPolicySilo')[0]
        $memberOf = @(@($entry.'msDS-AuthNPolicySiloMembersBL') | Where-Object { $_ } | ForEach-Object { [string]$_ })
        $entryRows = @{}

        $siloApplies = $false
        if ($assignedSilo) {
            $siloName = Get-Tier0AuthNName -DistinguishedName $assignedSilo -Known $silos
            $silo = $silos[$assignedSilo.ToLowerInvariant()]
            if ($isBuiltinAdmin) {
                $entryRows['authenticationPolicySilo'] = "Exempt: $siloName (built-in Administrator)"
            } elseif ($memberOf -notcontains $assignedSilo) {
                $entryRows['authenticationPolicySilo'] = "Not applied: $siloName (assigned, not a member)"
            } elseif (-not $silo) {
                $entryRows['authenticationPolicySilo'] = "Unknown: $siloName (the silo could not be read)"
            } elseif (([string]@($silo.'msDS-AuthNPolicySiloEnforced')[0]) -ne 'TRUE') {
                $entryRows['authenticationPolicySilo'] = "Audit only: $siloName"
            } elseif (-not ($silo.'msDS-UserAuthNPolicy' -or $silo.'msDS-ComputerAuthNPolicy' -or $silo.'msDS-ServiceAuthNPolicy')) {
                $entryRows['authenticationPolicySilo'] = "No policy: $siloName"
            } else {
                $entryRows['authenticationPolicySilo'] = "Enforced: $siloName"
                $siloApplies = $true
            }
        } elseif ($memberOf.Count -gt 0) {
            $names = @($memberOf | ForEach-Object { Get-Tier0AuthNName -DistinguishedName $_ -Known $silos }) -join ', '
            $entryRows['authenticationPolicySilo'] = "Not applied: $names (member, not assigned)"
        }

        $assignedPolicy = [string]@($entry.'msDS-AssignedAuthNPolicy')[0]
        if ($assignedPolicy) {
            $policyName = Get-Tier0AuthNName -DistinguishedName $assignedPolicy -Known $policies
            $policy = $policies[$assignedPolicy.ToLowerInvariant()]
            if ($isBuiltinAdmin) {
                $entryRows['authenticationPolicy'] = "Exempt: $policyName (built-in Administrator)"
            } elseif ($siloApplies) {
                $entryRows['authenticationPolicy'] = "Superseded: $policyName (the silo's policy applies)"
            } elseif ($policy -and ([string]@($policy.'msDS-AuthNPolicyEnforced')[0]) -eq 'TRUE') {
                $entryRows['authenticationPolicy'] = "Enforced: $policyName"
            } elseif ($policy) {
                $entryRows['authenticationPolicy'] = "Audit only: $policyName"
            } else {
                $entryRows['authenticationPolicy'] = "Unknown: $policyName (the policy could not be read)"
            }
        }

        if ($entryRows.Count -gt 0 -and $entry.distinguishedName) {
            $rows[([string]$entry.distinguishedName).ToLowerInvariant()] = $entryRows
        }
    }
    return $rows
}

<#
.SYNOPSIS
    The name of a silo or policy, from the object read or from its DN.
#>
function Get-Tier0AuthNName {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$DistinguishedName,

        [Parameter(Mandatory = $false)]
        [hashtable]$Known = @{}
    )

    $object = $Known[$DistinguishedName.ToLowerInvariant()]
    if ($object -and $object.name) { return [string]$object.name }
    if ($DistinguishedName -match '^CN=((?:\\.|[^,])+)') { return $Matches[1] }
    return $DistinguishedName
}

<#
.SYNOPSIS
    Puts the silo and policy rows Get-Tier0AuthNPolicyRows computed on an account.
#>
function Add-Tier0AuthNPolicyRow {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Account,

        [Parameter(Mandatory = $false)]
        [hashtable]$Rows = @{}
    )

    if (-not $Account -or -not $Account.distinguishedName) { return }
    $entryRows = $Rows[([string]$Account.distinguishedName).ToLowerInvariant()]
    if (-not $entryRows) { return }
    foreach ($rowName in @($entryRows.Keys)) {
        $Account | Add-Member -NotePropertyName $rowName -NotePropertyValue $entryRows[$rowName] -Force
    }
}
