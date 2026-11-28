<#
.SYNOPSIS
    Identifies accounts with password reset rights on OUs containing privileged users.

.DESCRIPTION
    Scans Organizational Units that contain members of privileged groups for principals
    who have password reset extended rights. Password reset rights allow an account to
    reset another user's password without knowing the current password.

    Privileged groups analyzed (SID-based, language-independent):

    Domain Groups:
    - Domain Admins (RID 512)
    - Enterprise Admins (RID 519)
    - Schema Admins (RID 518)
    - Group Policy Creator Owners (RID 520)
    - Key Admins (RID 526)
    - Enterprise Key Admins (RID 527)
    - Cert Publishers (RID 517)

    Built-in Groups:
    - Administrators (S-1-5-32-544)
    - Account Operators (S-1-5-32-548)
    - Server Operators (S-1-5-32-549)
    - Print Operators (S-1-5-32-550)
    - Backup Operators (S-1-5-32-551)
    - Hyper-V Administrators (S-1-5-32-578)
    - Remote Management Users (S-1-5-32-580)

    The module identifies OUs by analyzing where members of these groups are actually located,
    not by guessing OU names. Uses LDAP_MATCHING_RULE_IN_CHAIN (OID 1.2.840.113556.1.4.1941)
    for recursive group membership resolution, finding users in nested groups as well.

.PARAMETER Domain
    Domain to query. Uses current domain if not specified.

.PARAMETER Server
    Domain Controller to query. Uses auto-discovery if not specified.

.PARAMETER Credential
    PSCredential object for authentication.

.PARAMETER IncludePrivileged
    Also lists the privileged principals and the Exchange service groups, whose reset
    rights are by design, as hints. Without it only the non-privileged ones are listed.

.PARAMETER IncludeAllOUs
    Analyze all OUs (not just those containing privileged users). The privileged accounts
    are read all the same: a delegation that reaches one is a finding, one on an OU of
    ordinary accounts a hint.

.EXAMPLE
    Get-PasswordResetRights
    Scans OUs containing privileged users for password reset rights.

.EXAMPLE
    Get-PasswordResetRights -IncludeAllOUs
    Scans all OUs in the domain.

.EXAMPLE
    Get-PasswordResetRights -Domain "contoso.com" -Credential (Get-Credential)
    Scans with alternate credentials.

.OUTPUTS
    Findings of non-privileged accounts with password reset rights on critical OUs.

.NOTES
    Category: Rights
    Author: Alexander Sturz (@_61106960_)
#>

function Get-PasswordResetRights {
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
        [switch]$IncludeAllOUs
    )

    begin {
        Write-Log "[Get-PasswordResetRights] Starting check"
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

            $domainSID = $Script:LDAPContext.DomainSID
            $privilegedOUs = @{}  # Hashtable to deduplicate OUs
            # Privileged accounts whose own ACL has inheritance switched off. A
            # delegation at their OU does not reach them, so they must not pull the OU
            # into scope and must not be named as reachable - but the reader is told how
            # many there were, because a smaller scope needs its reason.
            #
            # Declared here rather than beside $allFindings, which comes after the loop
            # that fills it.
            #
            # Keyed by DN: the member query runs once per privileged group and is recursive,
            # so one Domain Admin comes back for Domain Admins, Administrators, Enterprise
            # Admins and the rest - measured, five times for one account.
            $protectedTargetDNs = @{}
            $protectedTargets = 0

            # With -IncludeAllOUs every OU is read, and the header and the headline say so.
            if ($IncludeAllOUs) {
                Show-SubHeader "Analyzing password reset rights on all OUs and containers..." -ObjectType "PasswordResetRight"
            } else {
                Show-SubHeader "Analyzing password reset rights on OUs with privileged users..." -ObjectType "PasswordResetRight"
            }

            if ($IncludeAllOUs) {
                # Every organizational unit, and the containers directly under the domain
                # root. The default path below reaches containers too, because it takes the
                # parent of each privileged account and CN=Users is such a parent, and
                # -IncludeAllOUs exists to widen the scan, not to narrow it.
                $allOUs = @(Get-DomainObject -LDAPFilter "(objectClass=organizationalUnit)" @connectionParams) +
                          @(Get-PrincipalContainer @connectionParams)

                if ($allOUs) {
                    foreach ($ou in $allOUs) {
                        $ouDN = $ou.distinguishedName
                        if (-not $privilegedOUs.ContainsKey($ouDN)) {
                            $privilegedOUs[$ouDN] = [PSCustomObject]@{
                                DN = $ouDN
                                Name = $ou.name
                                Type = "All OUs"
                                PrivilegedUsers = @()
                            }
                        }
                    }
                }
                Write-Log "[Get-PasswordResetRights] Analyzing all $($privilegedOUs.Keys.Count) OUs"
            }

            # The privileged accounts and the OUs they sit in, in both modes. With -IncludeAllOUs
            # they decide which delegation reaches one - a finding - and which only reaches
            # ordinary accounts - a hint (user decision). The groups by SID: domain-relative
            # RIDs and well-known SIDs in one list.
            $privilegedGroups = @(
                # Domain-relative groups (RID combined with domain SID)
                @{ SID = "$domainSID-512"; Name = 'Domain Admins' },
                @{ SID = "$domainSID-519"; Name = 'Enterprise Admins' },
                @{ SID = "$domainSID-518"; Name = 'Schema Admins' },
                @{ SID = "$domainSID-520"; Name = 'Group Policy Creator Owners' },
                @{ SID = "$domainSID-526"; Name = 'Key Admins' },
                @{ SID = "$domainSID-527"; Name = 'Enterprise Key Admins' },
                @{ SID = "$domainSID-517"; Name = 'Cert Publishers' },
                # Well-known built-in groups (fixed SIDs)
                @{ SID = 'S-1-5-32-544'; Name = 'Administrators' },
                @{ SID = 'S-1-5-32-548'; Name = 'Account Operators' },
                @{ SID = 'S-1-5-32-549'; Name = 'Server Operators' },
                @{ SID = 'S-1-5-32-550'; Name = 'Print Operators' },
                @{ SID = 'S-1-5-32-551'; Name = 'Backup Operators' },
                @{ SID = 'S-1-5-32-578'; Name = 'Hyper-V Administrators' },
                @{ SID = 'S-1-5-32-580'; Name = 'Remote Management Users' }
            )

            # Process all privileged groups (using LDAP_MATCHING_RULE_IN_CHAIN for recursive lookup)
            foreach ($groupInfo in $privilegedGroups) {
                $groupSID = $groupInfo.SID
                $groupName = $groupInfo.Name

                Write-Log "[Get-PasswordResetRights] Analyzing members of $groupName ($groupSID) (recursive)"

                # Get group by SID
                $groupSIDHex = ConvertTo-LDAPSIDHex -SID $groupSID
                if (-not $groupSIDHex) { continue }

                # First get the group DN (use [0] to handle referral-chasing returning multiple results)
                $group = @(Get-DomainObject -LDAPFilter "(objectSid=$groupSIDHex)" @connectionParams)[0]
                if (-not $group) {
                    Write-Log "[Get-PasswordResetRights] Group $groupName not found"
                    continue
                }

                $groupDN = $group.distinguishedName
                # Escape DN for LDAP filter to prevent injection (RFC 4515)
                $escapedGroupDN = Escape-LDAPFilterDN -DistinguishedName $groupDN

                # Get ALL members recursively using LDAP_MATCHING_RULE_IN_CHAIN (OID 1.2.840.113556.1.4.1941)
                # This finds users who are members directly OR through nested group membership.
                #
                # Disabled members are filtered out server-side. Without that filter the
                # built-in Administrator account, which is disabled in many domains, and
                # every retired admin account would pull their container - usually
                # CN=Users - into scope, and every default delegation there would become
                # a finding justified by "contains privileged users". Somebody who wants
                # every OU regardless has -IncludeAllOUs.
                #
                # nTSecurityDescriptor and -Raw: the descriptor is needed per member for
                # the inheritance test below, it is not loaded unless it is asked for,
                # and without -Raw it arrives as a structured object rather than the
                # bytes ConvertTo-AccessRules takes. Same shape as
                # Get-WeakCertificateMapping uses for the same reason.
                $memberFilter = "(&(memberOf:1.2.840.113556.1.4.1941:=$escapedGroupDN)" +
                                "(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
                $members = @(Get-DomainUser -LDAPFilter $memberFilter `
                    -Properties 'distinguishedName', 'sAMAccountName', 'nTSecurityDescriptor' -Raw @connectionParams)

                # And the accounts whose primary group is the group or a group nested in
                # it: primaryGroupID leaves no trace in memberOf, so the in-chain filter
                # cannot see them. Get-DomainGroup -Recurse names them, and their
                # attributes come in one query of the same shape.
                $knownMemberDNs = @{}
                foreach ($knownMember in $members) {
                    if ($knownMember -and $knownMember.distinguishedName) { $knownMemberDNs[[string]$knownMember.distinguishedName] = $true }
                }
                $primaryDNs = @(@(Get-DomainGroup -Identity $groupSID -Recurse @connectionParams) | Where-Object {
                    $_ -and $_.Membership -eq 'Primary group' -and -not $_.Domain -and $_.DistinguishedName -and
                        -not $knownMemberDNs.ContainsKey([string]$_.DistinguishedName)
                } | ForEach-Object { [string]$_.DistinguishedName })
                if ($primaryDNs.Count -gt 0) {
                    $dnClauses = ($primaryDNs | ForEach-Object { "(distinguishedName=$(Escape-LDAPFilterDN -DistinguishedName $_))" }) -join ''
                    $members += @(Get-DomainUser -LDAPFilter "(&(|$dnClauses)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))" `
                        -Properties 'distinguishedName', 'sAMAccountName', 'nTSecurityDescriptor' -Raw @connectionParams)
                }

                if ($members) {
                    foreach ($member in $members) {
                        $memberDN = $member.distinguishedName
                        $memberName = $member.sAMAccountName

                        # These are the accounts SDProp protects: AdminSDHolder
                        # overwrites their ACL hourly and switches inheritance off while
                        # doing it, so a delegation at their OU never reaches them and
                        # they are not targetablePrivilegedUsers.
                        #
                        # Measured rather than inferred from adminCount: that flag is
                        # set when an account joins a protected group and is not
                        # cleared when it leaves, and the inheritance block can be
                        # switched back on by hand (see Get-WeakCertificateMapping).
                        # AreAccessRulesProtected is the state that decides it.
                        #
                        # A descriptor that cannot be read leaves the account in scope.
                        # Unreadable is not protected, and assuming otherwise is how a
                        # check ends up reporting "secure" about something it never saw.
                        # PSObject.Properties rather than a direct reference: a
                        # caller that asked for other attributes hands over an object
                        # without this one, and under Set-StrictMode -Version Latest
                        # naming a property that is not there throws - which the
                        # try/catch around this whole check would swallow, taking the
                        # analysis down silently.
                        $memberDescriptorBytes = $null
                        if ($member.PSObject.Properties['nTSecurityDescriptor']) {
                            $memberDescriptorBytes = $member.nTSecurityDescriptor
                        }

                        if ($memberDescriptorBytes) {
                            $memberSD = $null
                            try {
                                $memberSD = ConvertTo-AccessRules -SecurityDescriptorBytes $memberDescriptorBytes
                            } catch {
                                Write-Log "[Get-PasswordResetRights] Could not read the descriptor of '$memberDN': $_"
                            }

                            if ($memberSD -and $memberSD.SecurityDescriptor -and
                                $memberSD.SecurityDescriptor.AreAccessRulesProtected) {
                                Write-Log "[Get-PasswordResetRights] Inheritance is disabled on '$memberDN' - an OU delegation does not reach it"
                                $protectedTargetDNs[[string]$memberDN] = $true
                                continue
                            }
                        }

                        # Extract parent OU/Container from member DN.
                        # The separator is the first comma that is NOT escaped: a common
                        # name like "Doe\, Jane" contains a literal comma, and splitting
                        # on it would produce a DN that does not exist ("Jane,OU=...").
                        if ($memberDN -match '^CN=(?:[^,\\]|\\.)*,(.+)$') {
                            $parentDN = $Matches[1]

                            if (-not $privilegedOUs.ContainsKey($parentDN)) {
                                # Determine if it's an OU or Container
                                $ouType = if ($parentDN -match '^OU=') { "OU" } else { "Container" }
                                # The name as the -IncludeAllOUs branch reads it from the
                                # object: unescaped, and whole where it carries a comma.
                                $parentParts = Split-LDAPDN -DistinguishedName $parentDN

                                $privilegedOUs[$parentDN] = [PSCustomObject]@{
                                    DN = $parentDN
                                    Name = $(if ($parentParts) { $parentParts.RDNValue } else { $parentDN })
                                    Type = "$ouType containing $groupName member(s)"
                                    PrivilegedUsers = @()
                                }
                            }

                            # Track which privileged users are in this OU
                            $privilegedOUs[$parentDN].PrivilegedUsers += "$memberName ($groupName)"
                        }
                    }
                }
            }

            Write-Log "[Get-PasswordResetRights] Found $($privilegedOUs.Keys.Count) OU(s)/Container(s) with privileged users"

            $protectedTargets = $protectedTargetDNs.Count

            if ($privilegedOUs.Keys.Count -eq 0) {
                Write-Log "[Get-PasswordResetRights] No OUs with privileged users found"
                if ($protectedTargets -gt 0) {
                    # A note: it says why the scope is smaller, and their own DACL is not read.
                    Show-Line "$protectedTargets privileged account(s) have inheritance disabled - no OU delegation reaches them, and their own ACL is not read here" -Class Note
                    # Not "no OUs with privileged users": those accounts are in an OU, it is
                    # just not one a delegation could reach them through.
                    Show-Line "No other privileged account was found, so no OU or container was analyzed" -Class Note
                } else {
                    Show-Line "No OUs with privileged users found to analyze" -Class Note
                }
                return
            }

            $allFindings = @()
            $unreadOUs = @()

            # Analyze each OU for password reset rights
            foreach ($ouDN in $privilegedOUs.Keys) {
                $ouInfo = $privilegedOUs[$ouDN]
                Write-Log "[Get-PasswordResetRights] Analyzing: $($ouInfo.Name) ($ouDN)"

                # Get-OUPermissions uses session context automatically
                $ouPermissions = Get-OUPermissions -DistinguishedName $ouDN -CheckType 'PasswordReset'

                # An OU whose descriptor could not be read has no findings either, and
                # must not count as analyzed in the conclusion below. Only an explicit
                # $false counts as unread - see Get-DangerousOUPermissions.
                if (-not $ouPermissions -or $ouPermissions.Read -eq $false) {
                    $unreadOUs += $ouDN
                }

                if (-not $ouPermissions -or -not $ouPermissions.Findings) {
                    continue
                }

                # Add findings with OU context
                $allowedSeverities = if ($IncludePrivileged) { @('Critical', 'High', 'Info') } else { @('Critical', 'High') }
                foreach ($finding in $ouPermissions.Findings) {
                    # Filter by severity
                    if ($finding.Severity -notin $allowedSeverities) {
                        continue
                    }

                    # Check if this is an Exchange service group
                    # Exchange groups have by-design permissions that cannot be removed
                    $isExchangeService = $false
                    $exchangeCheck = Test-IsExchangeServiceGroup -Identity $finding.SID
                    if ($exchangeCheck.IsExchangeService) {
                        $isExchangeService = $true
                        Write-Log "[Get-PasswordResetRights] Exchange service group detected: $($finding.Principal)"
                    }

                    # Determine display severity:
                    # - Exchange service groups -> 'Attention' (yellow, by-design)
                    # - Privileged accounts (Info from Get-OUPermissions) with -IncludePrivileged -> 'Attention' (yellow)
                    # - Non-privileged -> original severity (Critical/High)
                    $isPrivilegedAccount = $finding.Severity -eq 'Info'
                    $displaySeverity = if ($isExchangeService) { 'Attention' }
                        elseif ($isPrivilegedAccount) { 'Attention' }
                        else { $finding.Severity }

                    $allFindings += [PSCustomObject]@{
                        OU              = $ouInfo.Name
                        OUType          = $ouInfo.Type
                        DistinguishedName = $ouDN
                        Principal       = $finding.Principal
                        SID             = $finding.SID
                        Right           = $finding.Right
                        Severity        = $displaySeverity
                        Inherited       = $finding.InheritedFrom
                        PrivilegedUsers = $ouInfo.PrivilegedUsers
                        IsExchangeService = $isExchangeService
                        IsPrivilegedAccount = $isPrivilegedAccount
                    }
                }
            }

            # How many were really examined, and the class the clean conclusion deserves:
            # Note, not Secure, where a descriptor could not be read.
            $totalOUs = @($privilegedOUs.Keys).Count
            $readOUs = $totalOUs - @($unreadOUs).Count
            $readScope = Format-OUContainerCount -DistinguishedName @(@($privilegedOUs.Keys) | Where-Object { $unreadOUs -notcontains $_ })

            # Said once for the whole scan: it is the reason the scope is smaller than the
            # list of privileged accounts. A note, not a verdict - the accounts' own DACL,
            # into which ADUC copies the delegation when inheritance is turned off, is not
            # read here.
            if ($protectedTargets -gt 0) {
                Show-Line "$protectedTargets privileged account(s) have inheritance disabled - no OU delegation reaches them, and their own ACL is not read here" -Class Note
            }
            $coverageIncomplete = Show-OUPermissionsCoverageNote -UnreadOUs $unreadOUs -TotalOUs $totalOUs
            $conclusionClass = 'Secure'
            if ($coverageIncomplete) { $conclusionClass = 'Note' }

            if (@($allFindings).Count -eq 0) {
                if ($totalOUs -gt 0 -and $readOUs -le 0) {
                    Show-Line "Password reset rights were not evaluated - no security descriptor could be read" -Class Note
                } else {
                    Show-Line "No dangerous password reset rights detected in the $readScope analyzed" -Class $conclusionClass
                }
                return
            }

            # Group by principal (each principal may have rights on multiple OUs)
            $groupedByPrincipal = @($allFindings | Group-Object -Property SID)

            # Separate Exchange service groups from other findings for display
            $exchangeFindings = @($groupedByPrincipal | Where-Object { $_.Group[0].IsExchangeService -eq $true })
            $nonExchangeFindings = @($groupedByPrincipal | Where-Object { $_.Group[0].IsExchangeService -ne $true })

            # Display non-Exchange findings as Finding (red)
            if (@($nonExchangeFindings).Count -gt 0) {
                $countText = if ($IncludePrivileged) { "$(@($nonExchangeFindings).Count) account(s)" } else { "$(@($nonExchangeFindings).Count) non-privileged account(s)" }
                $scopeText = if ($IncludeAllOUs) { 'on the OUs and containers analyzed' } else { 'on OUs containing privileged users' }

                # Collected first: the headline above them is as heavy as the heaviest - with
                # -IncludePrivileged a privileged holder is a hint.
                $principalEntries = @()
                foreach ($principalGroup in $nonExchangeFindings) {
                    $sid = $principalGroup.Name
                    $principal = $principalGroup.Group[0].Principal
                    $affectedOUs = @($principalGroup.Group | ForEach-Object { $_.DistinguishedName } | Select-Object -Unique)

                    # Collect all privileged users that could be targeted
                    $targetableUsers = @()
                    foreach ($finding in $principalGroup.Group) {
                        if ($finding.PrivilegedUsers) {
                            $targetableUsers += $finding.PrivilegedUsers
                        }
                    }
                    $targetableUsers = $targetableUsers | Select-Object -Unique

                    # Check if this principal is privileged (for yellow display)
                    $isPriv = $principalGroup.Group[0].IsPrivilegedAccount
                    # A finding where the delegation reaches a privileged account; on OUs that
                    # hold none - the helpdesk delegation -IncludeAllOUs lists - a hint (user
                    # decision).
                    $resetSeverity = if ($isPriv -or @($targetableUsers).Count -eq 0) { 'Hint' } else { 'Finding' }

                    # Check if this is a well-known SID (S-1-5-X without domain sub-authorities)
                    # Well-known SIDs resolve to unhelpful ForeignSecurityPrincipal objects
                    $isWellKnownSID = $sid -match '^S-1-5-\d+$'

                    # Try to resolve the SID to a full AD object (skip for well-known SIDs)
                    $adObject = $null
                    if (-not $isWellKnownSID) {
                        $sidHex = ConvertTo-LDAPSIDHex -SID $sid
                        if ($sidHex) {
                            $adObject = @(Get-DomainObject -LDAPFilter "(objectSid=$sidHex)" @connectionParams)[0]
                        }
                    }

                    if ($adObject) {
                        $adObject | Add-Member -NotePropertyName 'dangerousRights' -NotePropertyValue "Password Reset (ForceChangePassword)" -Force
                        $adObject | Add-Member -NotePropertyName 'affectedOUs' -NotePropertyValue $affectedOUs -Force
                        if (@($targetableUsers).Count -gt 0) {
                            $adObject | Add-Member -NotePropertyName 'targetablePrivilegedUsers' -NotePropertyValue $targetableUsers -Force
                        }
                        # The colour of the dangerousRights row comes from this property alone;
                        # without it the row is grey.
                        $adObject | Add-Member -NotePropertyName 'dangerousRightsSeverity' -NotePropertyValue $resetSeverity -Force
                        $adObject | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'PasswordResetRight' -Force
                        $principalEntries += [PSCustomObject]@{ Object = $adObject; Class = $(if ([string]$adObject.dangerousRightsSeverity -in @('Expected', 'Attention', 'Hint')) { 'Hint' } else { 'Finding' }) }
                    } else {
                        # Fallback for well-known SIDs, foreign/deleted principals
                        $resolvedName = if ($isWellKnownSID) { ConvertFrom-SID -SID $sid } else { $principal }
                        $fallbackObject = [PSCustomObject]@{
                            sAMAccountName = $resolvedName
                            objectSid = $sid
                            dangerousRights = "Password Reset (ForceChangePassword)"
                            affectedOUs = $affectedOUs
                        }
                        if (@($targetableUsers).Count -gt 0) {
                            $fallbackObject | Add-Member -NotePropertyName 'targetablePrivilegedUsers' -NotePropertyValue $targetableUsers -Force
                        }
                        $fallbackObject | Add-Member -NotePropertyName 'dangerousRightsSeverity' -NotePropertyValue $resetSeverity -Force
                        $fallbackObject | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'PasswordResetRight' -Force
                        $principalEntries += [PSCustomObject]@{ Object = $fallbackObject; Class = $(if ([string]$fallbackObject.dangerousRightsSeverity -in @('Expected', 'Attention', 'Hint')) { 'Hint' } else { 'Finding' }) }
                    }
                }

                Show-Line "Found $countText with password reset rights ${scopeText}:" -Class (Get-ObjectListClass -Entry $principalEntries -Default 'Hint')
                foreach ($principalEntry in $principalEntries) {
                    Show-Object $principalEntry.Object -Class $principalEntry.Class
                }
            }

            # Display Exchange service group findings as Hint (yellow) - by-design permissions
            # Only shown with -IncludePrivileged (Exchange groups are privileged by design)
            if ($IncludePrivileged -and @($exchangeFindings).Count -gt 0) {
                # A group label over its own objects, after the accounts above.
                Show-Line "Found $(@($exchangeFindings).Count) Exchange service group(s) with password reset rights (by design, cannot be removed):" -Class Hint

                foreach ($principalGroup in $exchangeFindings) {
                    $sid = $principalGroup.Name
                    $principal = $principalGroup.Group[0].Principal
                    $affectedOUs = @($principalGroup.Group | ForEach-Object { $_.DistinguishedName } | Select-Object -Unique)

                    # Collect all privileged users that could be targeted
                    $targetableUsers = @()
                    foreach ($finding in $principalGroup.Group) {
                        if ($finding.PrivilegedUsers) {
                            $targetableUsers += $finding.PrivilegedUsers
                        }
                    }
                    $targetableUsers = $targetableUsers | Select-Object -Unique

                    # Check if this is a well-known SID (S-1-5-X without domain sub-authorities)
                    $isWellKnownSID = $sid -match '^S-1-5-\d+$'

                    # Try to resolve the SID to a full AD object (skip for well-known SIDs)
                    $adObject = $null
                    if (-not $isWellKnownSID) {
                        $sidHex = ConvertTo-LDAPSIDHex -SID $sid
                        if ($sidHex) {
                            $adObject = @(Get-DomainObject -LDAPFilter "(objectSid=$sidHex)" @connectionParams)[0]
                        }
                    }

                    if ($adObject) {
                        $adObject | Add-Member -NotePropertyName 'dangerousRights' -NotePropertyValue "Password Reset (ForceChangePassword)" -Force
                        $adObject | Add-Member -NotePropertyName 'affectedOUs' -NotePropertyValue $affectedOUs -Force
                        # Mark as Exchange service group for display formatting
                        $adObject | Add-Member -NotePropertyName 'dangerousRightsSeverity' -NotePropertyValue 'Hint' -Force
                        $adObject | Add-Member -NotePropertyName '_isExchangeGroup' -NotePropertyValue $true -Force
                        if (@($targetableUsers).Count -gt 0) {
                            $adObject | Add-Member -NotePropertyName 'targetablePrivilegedUsers' -NotePropertyValue $targetableUsers -Force
                        }
                        $adObject | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'PasswordResetRight' -Force
                        Show-Object $adObject -Class Hint
                    } else {
                        # Fallback for well-known SIDs, foreign/deleted principals
                        $resolvedName = if ($isWellKnownSID) { ConvertFrom-SID -SID $sid } else { $principal }
                        $fallbackObject = [PSCustomObject]@{
                            sAMAccountName = $resolvedName
                            objectSid = $sid
                            dangerousRights = "Password Reset (ForceChangePassword)"
                            affectedOUs = $affectedOUs
                            dangerousRightsSeverity = 'Hint'
                        }
                        if (@($targetableUsers).Count -gt 0) {
                            $fallbackObject | Add-Member -NotePropertyName 'targetablePrivilegedUsers' -NotePropertyValue $targetableUsers -Force
                        }
                        $fallbackObject | Add-Member -NotePropertyName '_isExchangeGroup' -NotePropertyValue $true -Force
                        $fallbackObject | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'PasswordResetRight' -Force
                        Show-Object $fallbackObject -Class Hint
                    }
                }
            }

            # If no non-Exchange findings were displayed (and Exchange is hidden without -IncludePrivileged)
            if (@($nonExchangeFindings).Count -eq 0 -and (-not $IncludePrivileged -or @($exchangeFindings).Count -eq 0)) {
                Show-Line "No dangerous password reset rights detected in the $readScope analyzed" -Class $conclusionClass
            }

        } catch {
            # Say so on the console, not only in the log - an aborted check is otherwise
            # indistinguishable from a domain with nothing to report.
            Write-Log "[Get-PasswordResetRights] Error: $_" -Level Error
            Show-Line "Error during check - password reset rights could not be evaluated: $(Format-adPEASError $_)" -Class Finding
        }
    }

    end {
        Write-Log "[Get-PasswordResetRights] Analysis completed"
    }
}
