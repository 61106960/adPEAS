function Get-DangerousACLs {
    <#
    .SYNOPSIS
    Detects dangerous ACL permissions on the Domain root object.

    .DESCRIPTION
    Analyzes Access Control Lists (ACLs) on the Domain root object for dangerous permissions that allow privilege escalation to Domain Admin:

    - DCSync Rights (DS-Replication-Get-Changes + DS-Replication-Get-Changes-All)
    - GenericAll (Full Control)
    - GenericWrite (Write all properties)
    - WriteDacl (Modify permissions)
    - WriteOwner (Take ownership)
    Focuses on NON-privileged accounts with these rights (privilege escalation vector).

    .PARAMETER Domain
    Target domain (optional, uses current domain if not specified)

    .PARAMETER Server
    Domain Controller to query (optional, uses auto-discovery if not specified)

    .PARAMETER Credential
    PSCredential object for authentication (optional, uses current user if not specified)

    .EXAMPLE
    Get-DangerousACLs

    .EXAMPLE
    Get-DangerousACLs -Domain "contoso.com" -Credential (Get-Credential)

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
        [switch]$IncludePrivileged
    )

    begin {
        Write-Log "[Get-DangerousACLs] Starting check"
    }

    process {
        try {
            # Not $PSBoundParameters: IncludePrivileged is no connection parameter
            $connectionParams = @{}
            if ($Domain) { $connectionParams['Domain'] = $Domain }
            if ($Server) { $connectionParams['Server'] = $Server }
            if ($Credential) { $connectionParams['Credential'] = $Credential }

            if (-not (Ensure-LDAPConnection @connectionParams)) {
                return
            }

            $domainDN = $Script:LDAPContext.DomainDN

            # ===== Step 1: Get Domain Root ACLs using Get-ObjectACL =====
            Show-SubHeader "Analyzing Domain root ACLs..." -ObjectType "DangerousACL"

            Write-Log "[Get-DangerousACLs] Domain DN: $domainDN"

            $aclResult = Get-ObjectACL -DistinguishedName $domainDN -DangerousOnly -AllowOnly @connectionParams

            if (-not $aclResult) {
                Show-Line "Failed to retrieve ACLs for domain root" -Class Note
                return
            }

            Write-Log "[Get-DangerousACLs] Retrieved $($aclResult.ACECount) dangerous ACEs"

            # ===== Step 2: Analyze ACEs =====

            $dcsyncAccounts = @{}
            $dangerousRightsAccounts = @()

            # The owner holds READ_CONTROL and WRITE_DAC implicitly and can grant itself any
            # ACE, so an empty DACL is no protection against it. It goes through the same
            # scope check, SID resolution and rendering as every ACE here, so no separate
            # default-owner test: Administrators, SYSTEM, Domain Admins and Enterprise Admins
            # come back Expected from scope 'DomainRootACL', any other owner Finding (measured).
            if ($aclResult.OwnerSID) {
                Write-Log "[Get-DangerousACLs] Domain object owner: $($aclResult.Owner) ($($aclResult.OwnerSID)) - the scope check below decides"
                $dangerousRightsAccounts += [PSCustomObject]@{
                    Name   = $(if ($aclResult.Owner) { $aclResult.Owner } else { $aclResult.OwnerSID })
                    SID    = $aclResult.OwnerSID
                    # Not "Owner (implicit WriteDacl)": that text matches the WriteDacl
                    # pattern on dangerousRights and selects the DANGEROUS_ACL_WRITEDACL
                    # card, whose remediation removes an ACE that is not there.
                    Rights = @('Owner of the domain object')
                }
            }

            # Object-specific ACEs on the domain object that hand the domain over, by the
            # ObjectTypeName Get-ObjectACL resolves for attributes and extended rights.
            # DS-Replication-Synchronize and -Manage-Topology are absent: they move
            # replication around without reading anything out of it.
            # Change-PDC is the only role-transfer right that acts on the domain object; the
            # other four apply to their role holder - RID Manager$, CN=Infrastructure,
            # CN=Partitions, the schema container (r-change-* pages of the AD schema
            # reference) - so on the domain object they authorise nothing.
            $criticalDomainObjectTypes = @(
                'GP-Link',
                'Reanimate-Tombstones',
                'DS-Install-Replica',
                'Migrate-SID-History',
                'Change-PDC',
                # Raising the quota hands every authenticated user a computer account,
                # the delegation source RBCD needs. Get-AddComputerRights reads the
                # value; only this check asks who may write it.
                'ms-DS-MachineAccountQuota'
            )

            foreach ($ace in $aclResult.ACEs) {
                $trusteeSID = $ace.TrusteeSID
                $trusteeName = $ace.Trustee
                $objectType = $ace.ObjectType

                # Only INHERIT_ONLY_ACE decides whether the ACE applies to the domain object.
                # "Full control over all descendant objects" at the root is inherit-only with
                # an empty InheritedObjectType and grants nothing here; its inherited copy
                # reaches the OUs with InheritOnly cleared (measured), and
                # Get-DangerousOUPermissions reports it there.
                # An InheritedObjectType alone is no reason to skip: it names the children
                # that may inherit (MS-DTYP, ACE), and the access check skips only
                # INHERIT_ONLY_ACE - "this object and descendant user objects" grants its
                # rights on the domain object too, DCSync included.
                if (-not (Test-ACEAppliesToSelf -ACE $ace)) {
                    Write-Log "[Get-DangerousACLs] Skipping descendants-only ACE: Trustee=$trusteeName, PropagationFlags=$($ace.PropagationFlags)"
                    continue
                }

                $hasDCSync = $false
                foreach ($right in $ace.RightsRaw) {
                    if ($right -match 'DS-Replication-Get-Changes') {
                        if (-not $dcsyncAccounts.ContainsKey($trusteeSID)) {
                            $dcsyncAccounts[$trusteeSID] = @{
                                SID = $trusteeSID
                                Name = $trusteeName
                                Rights = @()
                            }
                        }
                        $dcsyncAccounts[$trusteeSID].Rights += $right
                        $hasDCSync = $true
                    }
                }

                if (-not $hasDCSync) {
                    $isObjectSpecific = ($objectType -and $objectType -ne '' -and $objectType -ne '00000000-0000-0000-0000-000000000000')

                    if ($isObjectSpecific) {
                        # CreateChild limited to a class creates objects of that class: a
                        # computer its creator controls (an RBCD source), a user, or a
                        # managed service account the creator then owns.
                        $creatableClass = $null
                        if (@($ace.RightsRaw) -contains 'CreateChild') {
                            foreach ($className in @('computer', 'user', 'msDS-GroupManagedServiceAccount', 'msDS-DelegatedManagedServiceAccount')) {
                                $classGuid = $Script:SchemaClassGUIDs[$className]
                                if ($classGuid -and ([string]$classGuid).ToLowerInvariant() -eq ([string]$objectType).ToLowerInvariant()) {
                                    $creatableClass = $className
                                    break
                                }
                            }
                        }
                        if ($creatableClass) {
                            $dangerousRightsAccounts += [PSCustomObject]@{
                                SID = $trusteeSID
                                Name = $trusteeName
                                Rights = @("CreateChild ($creatableClass)")
                            }
                            continue
                        }

                        # Most object-specific ACEs hand nothing over; these do. Write
                        # access to GP-Link links a GPO to the domain object - code
                        # execution on every machine, DCs included.
                        if ($criticalDomainObjectTypes -contains $ace.ObjectTypeName) {
                            # An extended-right ACE already carries the resolved name in
                            # RightsRaw, so naming it twice would read as a repetition.
                            $objectRight = $ace.Rights
                            if ($ace.RightsRaw -notcontains $ace.ObjectTypeName) {
                                $objectRight = "$($ace.Rights) ($($ace.ObjectTypeName))"
                            }

                            $dangerousRightsAccounts += [PSCustomObject]@{
                                SID = $trusteeSID
                                Name = $trusteeName
                                Rights = @($objectRight)
                            }
                        } else {
                            Write-Log "[Get-DangerousACLs] Skipping object-specific ACE: Trustee=$trusteeName, ObjectType=$objectType ($($ace.ObjectTypeName))"
                        }
                        continue
                    }

                    # WriteProperty with no ObjectType writes every property of the domain
                    # object (gPLink, ms-DS-MachineAccountQuota, minPwdLength), and a plain
                    # WriteProperty mask does not contain GenericWrite (0x00020028).
                    # Self stays out: no validated write applies to the domain object
                    # (Validated-MS-DS-Behavior-Version applies to NTDS-DSA). CreateChild
                    # without a class creates any child, computers and managed service
                    # accounts among them.
                    $dangerousRights = @($ace.RightsRaw | Where-Object {
                        $_ -in @('GenericAll', 'GenericWrite', 'WriteDacl', 'WriteOwner', 'WriteProperty', 'CreateChild')
                    })

                    if (@($dangerousRights).Count -gt 0) {
                        $dangerousRightsAccounts += [PSCustomObject]@{
                            SID = $trusteeSID
                            Name = $trusteeName
                            Rights = $dangerousRights
                        }
                    }

                    # 'ExtendedRight' with no ObjectType is CONTROL_ACCESS over every
                    # extended right of the domain object, both replication rights
                    # included: full DCSync. The name match above never sees it -
                    # Get-ObjectACL resolves no name for an empty GUID. GenericAll carries
                    # ExtendedRight in its mask and is already reported as full control;
                    # listing it here too would read as two backdoors for one ACE.
                    if (($ace.RightsRaw -contains 'ExtendedRight') -and ($ace.RightsRaw -notcontains 'GenericAll')) {
                        if (-not $dcsyncAccounts.ContainsKey($trusteeSID)) {
                            $dcsyncAccounts[$trusteeSID] = @{
                                SID = $trusteeSID
                                Name = $trusteeName
                                Rights = @()
                            }
                        }
                        $dcsyncAccounts[$trusteeSID].Rights += @(
                            'All-Extended-Rights',
                            'DS-Replication-Get-Changes',
                            'DS-Replication-Get-Changes-All'
                        )
                    }
                }
            }

            # ===== Step 3: Collect non-privileged findings =====
            $dcsyncFindings = @()
            $dangerousRightsFindings = @()

            # A broad group holding a right on the domain object is a configuration
            # accident, not a delegation. The class already tops out at Finding, so the
            # right text carries the difference and selects a card of its own.
            # No comma in this text or any text appended to a right:
            # Convert-DangerousRightsToRenderValues splits dangerousRights on ',\s*', so a
            # comma reads as "next right" - it breaks the console line and leaves any
            # ExcludePattern in the discarded tail, which hands the row a stronger card.
            $broadGroupNote = ' - granted to a broad group so every member holds it'
            # Test-IsBroadTrustee (adPEAS-SIDs.ps1) asks both broad-group lists.
            function Test-TrusteeIsBroad {
                param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$SID)
                return [bool](Test-IsBroadTrustee -SID $SID)
            }

            if ($dcsyncAccounts.Count -gt 0) {
                foreach ($sid in $dcsyncAccounts.Keys) {
                    $account = $dcsyncAccounts[$sid]
                    $rights = $account.Rights
                    $accountName = $account.Name

                    $hasGetChanges = $rights -contains 'DS-Replication-Get-Changes'
                    $hasGetChangesAll = $rights -contains 'DS-Replication-Get-Changes-All'
                    $hasGetChangesFiltered = $rights -contains 'DS-Replication-Get-Changes-In-Filtered-Set'

                    $canDCSync = $hasGetChanges -and $hasGetChangesAll

                    # One replication right without the other is no DCSync, and $hasDCSync
                    # keeps its ACE out of the generic branch, so it is added to the generic
                    # block here: same trustee gate and severity as every other right on
                    # this object, with a text that says what the holder can do.
                    if (-not $canDCSync -and ($hasGetChanges -or $hasGetChangesAll -or $hasGetChangesFiltered)) {
                        $partialText = "$(@($rights | Select-Object -Unique) -join ', ') - inert without DS-Replication-Get-Changes and one ACE short of DCSync"
                        if ($hasGetChanges) {
                            # Not inert: replicates the whole directory except the secrets,
                            # every security descriptor included.
                            $partialText = "$(@($rights | Select-Object -Unique) -join ', ') - replicates the directory except secrets but is one right short of DCSync"
                        }

                        $dangerousRightsAccounts += [PSCustomObject]@{
                            SID = $sid
                            Name = $accountName
                            Rights = @($partialText)
                            # Only the replication scope knows who holds these by default.
                            Scope = 'DCSync'
                            # The right names behind the text, for the scope check.
                            RawRights = @($rights | Select-Object -Unique)
                        }
                    }

                    if ($canDCSync) {
                        $rightsDisplay = "DS-Replication-Get-Changes, DS-Replication-Get-Changes-All"
                        if ($hasGetChangesFiltered) {
                            $rightsDisplay += ", DS-Replication-Get-Changes-In-Filtered-Set"
                        }
                        if ($rights -contains 'All-Extended-Rights') {
                            # One ACE granting every extended right: a different remediation.
                            $rightsDisplay = "All Extended Rights (grants DS-Replication-Get-Changes and DS-Replication-Get-Changes-All)"
                        }

                        # DCSync already has the highest BaseScore, so only the card can
                        # separate "everyone can replicate" from "a backup account can";
                        # the remediations differ.
                        if (Test-TrusteeIsBroad -SID $sid) {
                            $rightsDisplay += $broadGroupNote
                        }

                        $severity = 'Finding'

                        if (-not $IncludePrivileged) {
                            $scopeResult = Test-IsExpectedInScope -Identity $sid -Scope 'DCSync' -ReturnDetails

                            if ($scopeResult.Severity -eq 'Expected') {
                                Write-Log "[Get-DangerousACLs] DCSync rights (expected): $accountName - $($scopeResult.Reason)"
                                continue
                            }

                            if ($scopeResult.Severity -eq 'Attention') {
                                Write-Log "[Get-DangerousACLs] DCSync rights (attention): $accountName - $($scopeResult.Reason) - skipped (use -IncludePrivileged to include)"
                                continue
                            }

                            $severity = $scopeResult.Severity
                        } else {
                            # -IncludePrivileged: Show ALL accounts, but mark privileged ones for yellow display
                            $scopeResult = Test-IsExpectedInScope -Identity $sid -Scope 'DCSync' -ReturnDetails
                            $severity = $scopeResult.Severity
                            Write-Log "[Get-DangerousACLs] IncludePrivileged: Including DCSync $accountName ($sid) with severity $severity"
                        }

                        $dcsyncFindings += [PSCustomObject]@{
                            Name = $accountName
                            SID = $sid
                            Rights = $rightsDisplay
                            Severity = $severity
                        }
                    }
                }
            }

            if (@($dangerousRightsAccounts).Count -gt 0) {
                $groupedAccounts = $dangerousRightsAccounts | Group-Object -Property SID

                foreach ($group in $groupedAccounts) {
                    $sid = $group.Name
                    $accountName = $group.Group[0].Name

                    # Each scope judges its own rights: the replication scope knows which
                    # replication right a group holds by default, the domain root scope
                    # everything else. Judged together, the default replication right of
                    # the read-only domain controllers waved a WriteDacl beside it through.
                    $keptRights = @()
                    $keptSeverities = @()
                    $scopeGroups = @($group.Group | Group-Object -Property {
                        if ($_.PSObject.Properties['Scope'] -and $_.Scope) { [string]$_.Scope } else { 'DomainRootACL' }
                    })
                    foreach ($scopeGroup in $scopeGroups) {
                        $itemScope = [string]$scopeGroup.Name
                        $scopeRights = @($scopeGroup.Group | ForEach-Object { $_.Rights } | Select-Object -Unique)
                        $scopeRawRights = @($scopeGroup.Group | ForEach-Object {
                            if ($_.PSObject.Properties['RawRights']) { $_.RawRights }
                        } | Select-Object -Unique)

                        $scopeResult = Test-IsExpectedInScope -Identity $sid -Scope $itemScope -Rights $scopeRawRights -ReturnDetails
                        if (-not $IncludePrivileged -and $scopeResult.Severity -eq 'Expected') {
                            Write-Log "[Get-DangerousACLs] Dangerous rights (expected): $accountName - $($scopeRights -join ', ') - $($scopeResult.Reason)"
                            continue
                        }
                        if (-not $IncludePrivileged -and $scopeResult.Severity -eq 'Attention') {
                            Write-Log "[Get-DangerousACLs] Dangerous rights (attention): $accountName - $($scopeRights -join ', ') - $($scopeResult.Reason) - skipped (use -IncludePrivileged to include)"
                            continue
                        }
                        $keptRights += $scopeRights
                        $keptSeverities += [string]$scopeResult.Severity
                    }
                    if (@($keptRights).Count -eq 0) { continue }

                    $rightsDisplay = @($keptRights | Select-Object -Unique) -join ', '
                    if (Test-TrusteeIsBroad -SID $sid) {
                        $rightsDisplay += $broadGroupNote
                    }

                    # -IncludePrivileged keeps the expected ones and marks them for yellow
                    $severity = @($keptSeverities)[0]
                    if ($keptSeverities -contains 'Finding') { $severity = 'Finding' }
                    elseif ($keptSeverities -contains 'Attention') { $severity = 'Attention' }
                    if ($IncludePrivileged) {
                        Write-Log "[Get-DangerousACLs] IncludePrivileged: Including $accountName ($sid) with severity $severity"
                    }

                    $dangerousRightsFindings += [PSCustomObject]@{
                        Name = $accountName
                        SID = $sid
                        Rights = $rightsDisplay
                        Severity = $severity
                    }
                }
            }

            # ===== Step 4: Output findings with full AD objects =====
            if (@($dcsyncFindings).Count -gt 0) {
                $countText = if ($IncludePrivileged) { "$(@($dcsyncFindings).Count) account(s)" } else { "$(@($dcsyncFindings).Count) non-privileged account(s)" }
                Show-Line "Found $countText with DCSync rights" -Class Finding

                foreach ($finding in $dcsyncFindings) {
                    $sidHex = ConvertTo-LDAPSIDHex -SID $finding.SID
                    $adObject = $null

                    if ($sidHex) {
                        $adObject = @(Get-DomainObject -LDAPFilter "(objectSid=$sidHex)" @connectionParams)[0]
                    }

                    if ($adObject) {
                        $adObject | Add-Member -NotePropertyName 'dangerousRights' -NotePropertyValue $finding.Rights -Force
                        $adObject | Add-Member -NotePropertyName 'dangerousRightsSeverity' -NotePropertyValue $finding.Severity -Force
                        $adObject | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'DangerousACL' -Force
                        Show-Object $adObject -Class $(if ([string]$adObject.dangerousRightsSeverity -in @('Expected', 'Attention', 'Hint')) { 'Hint' } else { 'Finding' })
                    } else {
                        # Unresolvable SID, e.g. a foreign domain principal
                        $syntheticObject = [PSCustomObject]@{
                            sAMAccountName = $finding.Name
                            objectSid = $finding.SID
                            objectClass = 'foreignSecurityPrincipal'
                            dangerousRights = $finding.Rights
                            dangerousRightsSeverity = $finding.Severity
                        }
                        $syntheticObject | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'DangerousACL' -Force
                        Show-Object $syntheticObject -Class $(if ([string]$syntheticObject.dangerousRightsSeverity -in @('Expected', 'Attention', 'Hint')) { 'Hint' } else { 'Finding' })
                    }
                }
            }

            if (@($dangerousRightsFindings).Count -gt 0) {
                $countText = if ($IncludePrivileged) { "$(@($dangerousRightsFindings).Count) account(s)" } else { "$(@($dangerousRightsFindings).Count) non-privileged account(s)" }
                Show-Line "Found $countText with dangerous rights on domain root" -Class Finding

                foreach ($finding in $dangerousRightsFindings) {
                    $sidHex = ConvertTo-LDAPSIDHex -SID $finding.SID
                    $adObject = $null

                    if ($sidHex) {
                        $adObject = @(Get-DomainObject -LDAPFilter "(objectSid=$sidHex)" @connectionParams)[0]
                    }

                    if ($adObject) {
                        $adObject | Add-Member -NotePropertyName 'dangerousRights' -NotePropertyValue $finding.Rights -Force
                        $adObject | Add-Member -NotePropertyName 'dangerousRightsSeverity' -NotePropertyValue $finding.Severity -Force
                        $adObject | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'DangerousACL' -Force
                        Show-Object $adObject -Class $(if ([string]$adObject.dangerousRightsSeverity -in @('Expected', 'Attention', 'Hint')) { 'Hint' } else { 'Finding' })
                    } else {
                        # Unresolvable SID, e.g. a foreign domain principal
                        $syntheticObject = [PSCustomObject]@{
                            sAMAccountName = $finding.Name
                            objectSid = $finding.SID
                            objectClass = 'foreignSecurityPrincipal'
                            dangerousRights = $finding.Rights
                            dangerousRightsSeverity = $finding.Severity
                        }
                        $syntheticObject | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'DangerousACL' -Force
                        Show-Object $syntheticObject -Class $(if ([string]$syntheticObject.dangerousRightsSeverity -in @('Expected', 'Attention', 'Hint')) { 'Hint' } else { 'Finding' })
                    }
                }
            }

            if (@($dcsyncFindings).Count -eq 0 -and @($dangerousRightsFindings).Count -eq 0) {
                Show-Line "No dangerous ACLs detected on domain root" -Class Secure
            }

        } catch {
            # On the console too: a log entry alone makes an aborted check look like a
            # domain with nothing to report.
            Write-Log "[Get-DangerousACLs] Error: $_" -Level Error
            Show-Line "Error during check - domain root ACLs could not be evaluated: $(Format-adPEASError $_)" -Class Finding
        }
    }

    end {
        Write-Log "[Get-DangerousACLs] Check completed"
    }
}

