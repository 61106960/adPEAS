<#
.SYNOPSIS
    Who outside Tier-0 controls the accounts that can take over the domain.

.DESCRIPTION
    A holder of DCSync, or of full control, WriteDacl, WriteOwner or ownership of the domain
    object, can take over the domain, and so can whoever controls that holder. Examined
    for each holder: the holder itself; for a group, every member down the nesting, nested
    groups included, because writing their member list joins the holder; and for an
    account whose description Entra ID Connect wrote, the server named there, whose sync
    engine stores the account's password.

    On each object the owner and every ACE that applies to the object itself are read -
    not inherit-only, inherited ones included:
    - every class: GenericAll, GenericWrite, WriteDacl, WriteOwner, WriteProperty on every
      attribute
    - users and computers: all extended rights, the password reset right, WriteProperty on
      msDS-KeyCredentialLink and servicePrincipalName
    - computers also: WriteProperty on msDS-AllowedToActOnBehalfOfOtherIdentity - by name
      or through the User-Account-Restrictions property set - and on dNSHostName
    - groups: WriteProperty on member, Self-Membership, and Self on every validated write
    An object ACE grants on the attribute, extended right or validated write it names and
    nowhere else (MS-DTYP 2.5.3.2).

    Left out: CREATOR OWNER and SELF, the holders themselves, Tier-0, and whoever the
    domain root scope expects. Account Operators hold full control over every account and
    group AdminSDHolder does not protect, through the default security descriptor of
    those classes; they are counted, not listed (user decision). Exchange service groups
    and a redundant grant to a member of an expected group are by design and are listed
    only with -IncludePrivileged, as are Account Operators.

.PARAMETER Holders
    PSCustomObject per holder: SID, Name, and Label - the right that makes it a holder.

.PARAMETER ConnectionParams
    Domain, Server and Credential, where the caller was given them.

.PARAMETER IncludePrivileged
    Lists the trustees left out as by design, with what makes them so.

.OUTPUTS
    PSCustomObject: Entries (Object and Class per trustee and object), ObjectCount (objects
    whose ACL was read), AccountOperatorObjects (how many of those Account Operators
    control), Unread (names of objects whose ACL could not be read) and NotExamined (one
    sentence per holder, member or server that was not examined).

.NOTES
    Internal helper function
#>
function Get-TakeoverHolderControl {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [array]$Holders,

        [Parameter(Mandatory = $false)]
        [hashtable]$ConnectionParams = @{},

        [Parameter(Mandatory = $false)]
        [switch]$IncludePrivileged
    )

    $noGuid = '00000000-0000-0000-0000-000000000000'
    $accountOperatorsSID = 'S-1-5-32-548'
    # CREATOR OWNER and SELF: placeholders the default security descriptors write.
    $placeholderSIDs = @('S-1-3-0', 'S-1-5-10')
    $passwordResetGuid = '00299570-246d-11d0-a768-00aa006e0529'
    $memberGuid = 'bf9679c0-0de6-11d0-a285-00aa003049e2'
    $accountAttributes = @{
        '5b47d60f-6090-40b2-9f37-2a4de88f3063' = 'msDS-KeyCredentialLink'
        'f3a64788-5306-11d1-a9c5-0000f80367c1' = 'servicePrincipalName'
    }
    $computerAttributes = @{
        '3f78c3e5-f79a-46bd-a0b8-9d18116ddc79' = 'msDS-AllowedToActOnBehalfOfOtherIdentity'
        # The property set carries the RBCD attribute from the Windows Server 2012 schema on.
        '4c164200-20c0-11d0-a768-00aa006e0529' = 'User-Account-Restrictions - carries msDS-AllowedToActOnBehalfOfOtherIdentity'
        '72e39547-7b18-11d1-adef-00c04fd8d5cd' = 'dNSHostName'
    }

    $targets = [ordered]@{}
    # Appended to by the nested functions below, which an assignment could not do: it
    # would create a local copy in theirs.
    $notExamined = New-Object 'System.Collections.Generic.List[string]'

    # One entry per object, however many ways it matters.
    function Add-TakeoverTarget {
        param($Object, [string]$Path)
        $dn = [string]@($Object.distinguishedName)[0]
        if (-not $dn) { return }
        if (-not $targets.Contains($dn)) {
            $classes = @($Object.objectClass | ForEach-Object { [string]$_ })
            $kind = 'user'
            if ($classes -contains 'computer') { $kind = 'computer' }
            elseif ($classes -contains 'group') { $kind = 'group' }
            $name = [string]@($Object.sAMAccountName)[0]
            if (-not $name) { $name = [string]@($Object.name)[0] }
            if (-not $name) { $name = $dn }
            $targets[$dn] = [PSCustomObject]@{
                DN    = $dn
                Name  = $name
                SID   = [string]@($Object.objectSid)[0]
                Kind  = $kind
                Paths = @()
            }
        }
        if ($targets[$dn].Paths -notcontains $Path) { $targets[$dn].Paths += $Path }
    }

    # An account Entra ID Connect created names the server whose sync engine stores its
    # password.
    function Add-EntraConnectServer {
        param($Account, [string]$Path)
        $parsed = ConvertFrom-EntraConnectDescription -Description $Account.description
        if (-not $parsed) { return }
        $accountName = [string]@($Account.sAMAccountName)[0]
        $serverName = @($parsed.Server -split '\.')[0]
        $escaped = Escape-LDAPFilterValue -Value $serverName
        $server = $null
        try {
            $server = @(Get-DomainObject -LDAPFilter "(&(objectCategory=computer)(|(sAMAccountName=$escaped`$)(name=$escaped)))" @ConnectionParams)[0]
        } catch {
            Write-Log "[Get-TakeoverHolderControl] Lookup of Entra Connect server $serverName failed: $_"
        }
        if (-not $server) {
            $notExamined.Add("The Entra Connect server $($parsed.Server) that $accountName names was not found in this domain - not checked")
            return
        }
        Add-TakeoverTarget -Object $server -Path "Entra Connect server of $accountName - $Path"
    }

    foreach ($holder in @($Holders)) {
        if (-not $holder -or -not $holder.SID) { continue }
        $holderObject = $null
        $sidHex = ConvertTo-LDAPSIDHex -SID ([string]$holder.SID)
        if ($sidHex) {
            try {
                $holderObject = @(Get-DomainObject -LDAPFilter "(objectSid=$sidHex)" @ConnectionParams)[0]
            } catch {
                Write-Log "[Get-TakeoverHolderControl] Lookup of $($holder.Name) failed: $_"
            }
        }
        $holderClasses = @($holderObject.objectClass | ForEach-Object { [string]$_ })
        if (-not $holderObject -or $holderClasses -contains 'foreignSecurityPrincipal') {
            $notExamined.Add("$($holder.Name) is not an object of this domain - who controls it was not checked")
            continue
        }

        Add-TakeoverTarget -Object $holderObject -Path ([string]$holder.Label)
        if ($holderClasses -contains 'group') {
            $holderName = [string]@($holderObject.sAMAccountName)[0]
            $members = $null
            try {
                $members = @(Get-DomainGroup -Identity ([string]$holder.SID) -Recurse @ConnectionParams)
            } catch {
                Write-Log "[Get-TakeoverHolderControl] Members of $holderName could not be read: $_"
            }
            if ($null -eq $members) {
                $notExamined.Add("The members of $holderName could not be read - not checked")
                continue
            }
            $foreignMembers = 0
            foreach ($member in $members) {
                if (-not $member -or -not $member.DistinguishedName) { continue }
                if ($member.Domain) { $foreignMembers++; continue }
                $memberObject = $null
                try {
                    $memberObject = @(Get-DomainObject -Identity ([string]$member.DistinguishedName) @ConnectionParams)[0]
                } catch {
                    Write-Log "[Get-TakeoverHolderControl] Member $($member.DistinguishedName) could not be read: $_"
                }
                if (-not $memberObject) {
                    $notExamined.Add("The member $($member.Name) of $holderName could not be read - not checked")
                    continue
                }
                $memberPath = "Member of $holderName - $($holder.Label)"
                Add-TakeoverTarget -Object $memberObject -Path $memberPath
                Add-EntraConnectServer -Account $memberObject -Path $memberPath
            }
            if ($foreignMembers -gt 0) {
                $notExamined.Add("$foreignMembers member(s) of $holderName belong to another domain - not checked")
            }
        } else {
            Add-EntraConnectServer -Account $holderObject -Path ([string]$holder.Label)
        }
    }

    # A trustee that is one of the objects examined can take over the domain already.
    $targetSIDs = @{}
    foreach ($target in $targets.Values) {
        if ($target.SID) { $targetSIDs[$target.SID] = $true }
    }

    $verdictBySID = @{}
    function Get-TakeoverTrusteeVerdict {
        param([string]$SID)
        if ($verdictBySID.ContainsKey($SID)) { return $verdictBySID[$SID] }
        $verdict = [PSCustomObject]@{ Kind = 'Finding'; Reason = $null }
        if (-not $SID -or $placeholderSIDs -contains $SID -or $targetSIDs.ContainsKey($SID)) {
            $verdict.Kind = 'Skip'
        } elseif ($SID -eq $accountOperatorsSID) {
            $verdict.Kind = 'AccountOperators'
            $verdict.Reason = 'the default of every new account and group'
        } elseif ((Test-IsPrivileged -Identity $SID).Category -eq 'Privileged') {
            $verdict.Kind = 'Skip'
        } else {
            $scopeResult = Test-IsExpectedInScope -Identity $SID -Scope 'DomainRootACL' -ReturnDetails
            switch ([string]$scopeResult.Severity) {
                'Expected' { $verdict.Kind = 'Skip' }
                'Attention' {
                    $verdict.Kind = 'Attention'
                    $verdict.Reason = 'expected in this scope'
                    if ($scopeResult.IsExchangeService) { $verdict.Reason = 'granted by Exchange setup' }
                    elseif ($scopeResult.MemberOfExpectedGroup) { $verdict.Reason = "redundant for a member of $($scopeResult.MemberOfExpectedGroup)" }
                }
            }
        }
        $verdictBySID[$SID] = $verdict
        return $verdict
    }

    function Get-TakeoverControlRight {
        param($ACE, [string]$Kind)
        $raw = @($ACE.RightsRaw | ForEach-Object { [string]$_ })
        $objectType = ([string]$ACE.ObjectType).ToLowerInvariant()
        $granted = @()
        if (-not $objectType -or $objectType -eq $noGuid) {
            $granted += @($raw | Where-Object { $_ -in @('GenericAll', 'GenericWrite', 'WriteDacl', 'WriteOwner', 'WriteProperty') })
            if ($raw -notcontains 'GenericAll') {
                # CONTROL_ACCESS with no object type is every extended right, the password
                # reset among them; Self with none is every validated write, Self-Membership
                # among them.
                if ($Kind -ne 'group' -and $raw -contains 'ExtendedRight') { $granted += 'All extended rights' }
                if ($Kind -eq 'group' -and $raw -contains 'Self') { $granted += 'Self-Membership' }
            }
            return ,$granted
        }
        $writes = $raw -contains 'WriteProperty'
        if ($Kind -eq 'group') {
            if ($objectType -eq $memberGuid) {
                if ($writes) { $granted += 'WriteProperty (member)' }
                if ($raw -contains 'Self') { $granted += 'Self-Membership' }
            }
            return ,$granted
        }
        if ($objectType -eq $passwordResetGuid -and ($raw -contains 'ExtendedRight' -or $raw -contains 'User-Force-Change-Password')) {
            $granted += 'Password reset'
        }
        if ($writes -and $accountAttributes.ContainsKey($objectType)) {
            $granted += "WriteProperty ($($accountAttributes[$objectType]))"
        }
        if ($writes -and $Kind -eq 'computer' -and $computerAttributes.ContainsKey($objectType)) {
            $granted += "WriteProperty ($($computerAttributes[$objectType]))"
        }
        return ,$granted
    }

    $entries = @()
    $unread = @()
    $objectCount = 0
    $accountOperatorObjects = 0
    foreach ($target in $targets.Values) {
        $aclResult = $null
        try {
            $aclResult = Get-ObjectACL -DistinguishedName $target.DN -DangerousOnly -AllowOnly -ExcludeDenied @ConnectionParams
        } catch {
            Write-Log "[Get-TakeoverHolderControl] ACL of $($target.DN) could not be read: $_"
        }
        if (-not $aclResult) {
            $unread += $target.Name
            continue
        }
        $objectCount++

        # Rights per trustee, so a trustee with several ACEs is one row.
        $rightsBySID = [ordered]@{}
        $nameBySID = @{}
        # An owner an OWNER RIGHTS ACE takes the DACL from controls nothing by owning it.
        # A result without the answer keeps the owner: unknown is not restricted.
        $ownerControls = $true
        if ($aclResult.PSObject.Properties['OwnerCanWriteDacl']) { $ownerControls = [bool]$aclResult.OwnerCanWriteDacl }
        if ($aclResult.OwnerSID -and $ownerControls) {
            $rightsBySID[[string]$aclResult.OwnerSID] = @('Owner')
            $nameBySID[[string]$aclResult.OwnerSID] = $(if ($aclResult.Owner) { [string]$aclResult.Owner } else { [string]$aclResult.OwnerSID })
        }
        foreach ($ace in @($aclResult.ACEs)) {
            # Inherit-only applies to the children alone; a class named for inheritance
            # does not take the ACE off this object (MS-DTYP, ACE).
            if (-not (Test-ACEAppliesToSelf -ACE $ace)) { continue }
            $granted = Get-TakeoverControlRight -ACE $ace -Kind $target.Kind
            if (@($granted).Count -eq 0) { continue }
            $sid = [string]$ace.TrusteeSID
            if (-not $rightsBySID.Contains($sid)) {
                $rightsBySID[$sid] = @()
                $nameBySID[$sid] = $(if ($ace.Trustee) { [string]$ace.Trustee } else { $sid })
            }
            $rightsBySID[$sid] = @($rightsBySID[$sid]) + @($granted)
        }

        foreach ($sid in @($rightsBySID.Keys)) {
            $verdict = Get-TakeoverTrusteeVerdict -SID $sid
            if ($verdict.Kind -eq 'Skip') { continue }
            if ($verdict.Kind -eq 'AccountOperators') { $accountOperatorObjects++ }
            if ($verdict.Kind -ne 'Finding' -and -not $IncludePrivileged) {
                Write-Log "[Get-TakeoverHolderControl] $($nameBySID[$sid]) on $($target.Name): $($verdict.Reason) - skipped (use -IncludePrivileged to include)"
                continue
            }

            # Full control says everything else, and GenericWrite every property write.
            $rights = @($rightsBySID[$sid] | Select-Object -Unique)
            if ($rights -contains 'GenericAll') {
                $rights = @($rights | Where-Object { $_ -in @('Owner', 'GenericAll') })
            } elseif ($rights -contains 'GenericWrite') {
                $rights = @($rights | Where-Object { $_ -ne 'WriteProperty' -and $_ -notlike 'WriteProperty (*' -and $_ -ne 'Self-Membership' })
            }
            $rightsText = $rights -join ', '
            if (Test-IsBroadTrustee -SID $sid) { $rightsText += ' - granted to a broad group so every member holds it' }
            if ($verdict.Kind -ne 'Finding') { $rightsText += " - expected: $($verdict.Reason)" }

            $row = [PSCustomObject]@{
                Trustee          = $nameBySID[$sid]
                TrusteeSID       = $sid
                controlledObject = $target.Name
                takeoverPath     = ($target.Paths -join '; ')
                controlRights    = $rightsText
            }
            $row | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'DomainTakeoverControl' -Force
            $entries += [PSCustomObject]@{
                Object = $row
                Class  = $(if ($verdict.Kind -eq 'Finding') { 'Finding' } else { 'Hint' })
            }
        }
    }

    return [PSCustomObject]@{
        Entries                = @($entries)
        ObjectCount            = $objectCount
        AccountOperatorObjects = $accountOperatorObjects
        Unread                 = @($unread)
        NotExamined            = @($notExamined)
    }
}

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

    Then asks who controls those accounts. A holder of DCSync, or of full control,
    WriteDacl, WriteOwner or ownership of the domain object, outside Tier-0 - typically
    the MSOL_ account of Entra ID Connect - is Tier 0 in all but name, and so is whoever
    can reset its password, write its msDS-KeyCredentialLink or rewrite its DACL. Examined
    are the holder, every member of a holder group, and the Entra Connect server an MSOL_
    account names in its description; see Get-TakeoverHolderControl for the rights read.

    .PARAMETER Domain
    Target domain (optional, uses current domain if not specified)

    .PARAMETER Server
    Domain Controller to query (optional, uses auto-discovery if not specified)

    .PARAMETER Credential
    PSCredential object for authentication (optional, uses current user if not specified)

    .PARAMETER IncludePrivileged
    Also lists the principals whose rights on the domain root are expected - the privileged
    groups and the defaults that hold them by design, the replication rights of the domain
    controllers among them - as hints. Without it they are left out. The same for the
    principals that control a holder by design: Account Operators, the Exchange service
    groups, and a grant to a member of an expected group. Account Operators are then
    listed per object in place of the line that counts them.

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

            $aclResult = Get-ObjectACL -DistinguishedName $domainDN -DangerousOnly -AllowOnly -ExcludeDenied @connectionParams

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
            # An OWNER RIGHTS ACE that takes the DACL from the owner leaves it nothing to report.
            $domainOwnerControls = $true
            if ($aclResult.PSObject.Properties['OwnerCanWriteDacl']) { $domainOwnerControls = [bool]$aclResult.OwnerCanWriteDacl }
            if ($aclResult.OwnerSID -and -not $domainOwnerControls) {
                Write-Log "[Get-DangerousACLs] Domain object owner $($aclResult.OwnerSID): an OWNER RIGHTS ACE takes its implicit rights - not reported"
            }
            if ($aclResult.OwnerSID -and $domainOwnerControls) {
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

            # The holders outside Tier-0 of a right that takes over the domain, for step 5.
            # A broad group is left out: who controls Everyone is no question.
            $takeoverHolders = [ordered]@{}
            $takeoverRootRights = @('GenericAll', 'WriteDacl', 'WriteOwner', 'Owner of the domain object')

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
                        # DCSync needs DS-Replication-Get-Changes and -Get-Changes-All;
                        # In-Filtered-Set is neither, so it alone leaves both missing.
                        $missingCount = @(@($hasGetChanges, $hasGetChangesAll) | Where-Object { -not $_ }).Count
                        $shortText = if ($missingCount -eq 1) { 'one right short of DCSync' } else { 'two rights short of DCSync' }
                        $partialText = "$(@($rights | Select-Object -Unique) -join ', ') - inert without DS-Replication-Get-Changes and $shortText"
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

                        if ($severity -eq 'Finding' -and -not (Test-TrusteeIsBroad -SID $sid)) {
                            if (-not $takeoverHolders.Contains($sid)) {
                                $takeoverHolders[$sid] = [PSCustomObject]@{ SID = $sid; Name = $accountName; DCSync = $false; RootRights = @() }
                            }
                            $takeoverHolders[$sid].DCSync = $true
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

                        $heldRootRights = @($scopeRights | Where-Object { $takeoverRootRights -contains $_ })
                        if ([string]$scopeResult.Severity -eq 'Finding' -and $heldRootRights.Count -gt 0 -and -not (Test-TrusteeIsBroad -SID $sid)) {
                            if (-not $takeoverHolders.Contains($sid)) {
                                $takeoverHolders[$sid] = [PSCustomObject]@{ SID = $sid; Name = $accountName; DCSync = $false; RootRights = @() }
                            }
                            $takeoverHolders[$sid].RootRights = @(@($takeoverHolders[$sid].RootRights) + $heldRootRights | Select-Object -Unique)
                        }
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
            # Each list under a headline as heavy as the heaviest account in it: with
            # -IncludePrivileged an expected holder is a hint.
            function New-DangerousACLEntry {
                param($Finding)
                $sidHex = ConvertTo-LDAPSIDHex -SID $Finding.SID
                $adObject = $null
                if ($sidHex) {
                    $adObject = @(Get-DomainObject -LDAPFilter "(objectSid=$sidHex)" @connectionParams)[0]
                }
                if ($adObject) {
                    $adObject | Add-Member -NotePropertyName 'dangerousRights' -NotePropertyValue $Finding.Rights -Force
                    $adObject | Add-Member -NotePropertyName 'dangerousRightsSeverity' -NotePropertyValue $Finding.Severity -Force
                    # The MSOL_ account of Entra ID Connect: its password is stored on the
                    # server named here, which makes that server as much Tier 0 as the account.
                    $entraParsed = ConvertFrom-EntraConnectDescription -Description $adObject.description
                    if ($entraParsed) {
                        $adObject | Add-Member -NotePropertyName 'entraConnectServer' -NotePropertyValue $entraParsed.Server -Force
                        $adObject | Add-Member -NotePropertyName 'entraM365Tenant' -NotePropertyValue $entraParsed.Tenant -Force
                    }
                } else {
                    # Unresolvable SID, e.g. a foreign domain principal
                    $adObject = [PSCustomObject]@{
                        sAMAccountName = $Finding.Name
                        objectSid = $Finding.SID
                        objectClass = 'foreignSecurityPrincipal'
                        dangerousRights = $Finding.Rights
                        dangerousRightsSeverity = $Finding.Severity
                    }
                }
                $adObject | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'DangerousACL' -Force
                [PSCustomObject]@{
                    Object = $adObject
                    Class  = $(if ([string]$adObject.dangerousRightsSeverity -in @('Expected', 'Attention', 'Hint')) { 'Hint' } else { 'Finding' })
                }
            }

            if (@($dcsyncFindings).Count -gt 0) {
                $countText = if ($IncludePrivileged) { "$(@($dcsyncFindings).Count) account(s)" } else { "$(@($dcsyncFindings).Count) non-privileged account(s)" }
                $dcsyncEntries = @(foreach ($finding in $dcsyncFindings) { New-DangerousACLEntry -Finding $finding })
                Show-Line "Found $countText with DCSync rights:" -Class (Get-ObjectListClass -Entry $dcsyncEntries -Default 'Hint')
                foreach ($entry in $dcsyncEntries) { Show-Object $entry.Object -Class $entry.Class }
            }

            if (@($dangerousRightsFindings).Count -gt 0) {
                $countText = if ($IncludePrivileged) { "$(@($dangerousRightsFindings).Count) account(s)" } else { "$(@($dangerousRightsFindings).Count) non-privileged account(s)" }
                $rightsEntries = @(foreach ($finding in $dangerousRightsFindings) { New-DangerousACLEntry -Finding $finding })
                Show-Line "Found $countText with dangerous rights on domain root:" -Class (Get-ObjectListClass -Entry $rightsEntries -Default 'Hint')
                foreach ($entry in $rightsEntries) { Show-Object $entry.Object -Class $entry.Class }
            }

            if (@($dcsyncFindings).Count -eq 0 -and @($dangerousRightsFindings).Count -eq 0) {
                Show-Line "No dangerous ACLs detected on domain root" -Class Secure
            }

            # ===== Step 5: Who controls the holders =====
            Show-SubHeader "Analyzing who controls the accounts that can take over the domain..." -ObjectType "DomainTakeoverControl"

            # Its own catch: an error here says what failed under the card it belongs to.
            try {
                if ($takeoverHolders.Count -eq 0) {
                    Show-Line "No account outside Tier-0 can take over the domain - there is no holder to examine" -Class Secure
                    return
                }

                $holderList = @(foreach ($holder in $takeoverHolders.Values) {
                    $labels = @()
                    if ($holder.DCSync) { $labels += 'DCSync' }
                    $rootRights = @($holder.RootRights | Where-Object { $_ -ne 'Owner of the domain object' })
                    if ($rootRights -contains 'GenericAll') { $rootRights = @('GenericAll') }
                    if ($rootRights.Count -gt 0) { $labels += "$($rootRights -join ' and ') on the domain object" }
                    if (@($holder.RootRights) -contains 'Owner of the domain object') { $labels += 'Owner of the domain object' }
                    [PSCustomObject]@{ SID = $holder.SID; Name = $holder.Name; Label = ($labels -join ' and ') }
                })

                $control = Get-TakeoverHolderControl -Holders $holderList -ConnectionParams $connectionParams -IncludePrivileged:$IncludePrivileged

                foreach ($line in @($control.NotExamined)) {
                    Show-Line $line -Class Note
                }
                foreach ($name in @($control.Unread)) {
                    Show-Line "The ACL of $name could not be read - not checked" -Class Note
                }

                $controlEntries = @($control.Entries)
                if ($controlEntries.Count -gt 0) {
                    # One row per principal and object: the two counts differ wherever one
                    # principal controls several.
                    $principalCount = @($controlEntries | ForEach-Object { [string]$_.Object.TrusteeSID } | Sort-Object -Unique).Count
                    $whoText = if ($IncludePrivileged) { "$principalCount principal(s)" } else { "$principalCount principal(s) outside Tier-0" }
                    Show-Line "Found $whoText with control over an account that can take over the domain:" -Class (Get-ObjectListClass -Entry $controlEntries -Default 'Hint')
                    foreach ($entry in $controlEntries) { Show-Object $entry.Object -Class $entry.Class }
                }

                # Said once, not per object: the default security descriptor of the user,
                # computer and group classes gives Account Operators full control, and whether
                # that matters depends on whether anybody is in the group (user decision).
                # -IncludePrivileged lists them per object, which the line would only repeat.
                $accountOperatorClass = $null
                if ($control.AccountOperatorObjects -gt 0 -and -not $IncludePrivileged) {
                    $accountOperatorMembers = $null
                    try {
                        $accountOperatorMembers = @(Get-DomainGroup -Identity 'S-1-5-32-548' -Recurse @connectionParams |
                            Where-Object { $_ -and [string]$_.ObjectClass -ne 'group' }).Count
                    } catch {
                        Write-Log "[Get-DangerousACLs] Members of Account Operators could not be read: $_"
                    }
                    $reach = if ($control.AccountOperatorObjects -eq $control.ObjectCount) { "all $($control.ObjectCount)" } else { "$($control.AccountOperatorObjects) of $($control.ObjectCount)" }
                    $membersText = ''
                    $accountOperatorClass = 'Note'
                    if ($null -ne $accountOperatorMembers -and $accountOperatorMembers -gt 0) {
                        $membersText = " ($accountOperatorMembers member(s))"
                        $accountOperatorClass = 'Hint'
                    } elseif ($null -ne $accountOperatorMembers) {
                        $membersText = ' (no members)'
                    }
                    Show-Line "Account Operators$membersText control $reach of the objects examined - the default of every new account and group" -Class $accountOperatorClass -FindingId 'DOMAIN_TAKEOVER_HOLDER_CONTROL'
                }

                if ($controlEntries.Count -eq 0 -and @($control.Unread).Count -eq 0 -and @($control.NotExamined).Count -eq 0 -and $accountOperatorClass -ne 'Hint') {
                    Show-Line "No principal outside Tier-0 controls an account that can take over the domain" -Class Secure
                }
            } catch {
                Write-Log "[Get-DangerousACLs] Holder control error: $_" -Level Error
                Show-Line "Error during check - who controls the accounts that can take over the domain could not be evaluated: $(Format-adPEASError $_)" -Class Finding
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

