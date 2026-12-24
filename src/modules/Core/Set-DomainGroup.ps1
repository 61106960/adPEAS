function Set-DomainGroup {
<#
.SYNOPSIS
    Modifies group objects in Active Directory.

.DESCRIPTION
    Set-DomainGroup is a flexible helper function for modifying group objects in AD.
    It supports various operations via parameter sets:

    - Add members to group (requires WriteProperty on member attribute)
    - Remove members from group (requires WriteProperty on member attribute)
    - Clear all members from group (requires WriteProperty on member attribute)
    - Set/Clear group description
    - Convert between Security and Distribution group types
    - Change the group scope: Global, Universal, DomainLocal (requires write access to groupType)
    - Owner modification (requires TakeOwnership permission)
    - ACL modification (requires WriteDacl permission)

.PARAMETER Identity
    sAMAccountName, DistinguishedName, SID or DOMAIN\group format.

.PARAMETER AddMember
    User/computer/group to add as member. Accepts sAMAccountName, DN, SID, or DOMAIN\name format.
    Can be array for multiple members.
    A principal of a trusted domain outside the forest is given by its SID: adPEAS does not
    contact the other domain. The domain controller creates the foreign security principal
    without checking the SID against a trust, so a mistyped SID becomes an orphaned object of
    its own. Only a Domain Local group accepts such a member (see -SetScope).

.PARAMETER RemoveMember
    User/computer/group to remove from group. Accepts sAMAccountName, DN, or DOMAIN\name format.
    Can be array for multiple members.

.PARAMETER ClearMembers
    Remove ALL members from the group.
    Requires -Force parameter to confirm the destructive operation.

.PARAMETER SetDescription
    Set the description attribute of the group.
    Useful for camouflage or documentation.

.PARAMETER ClearDescription
    Remove the description attribute from the group.

.PARAMETER ConvertToSecurity
    Convert a Distribution group to a Security group.
    Security groups can be used for permissions assignment.

.PARAMETER ConvertToDistribution
    Convert a Security group to a Distribution group.
    Distribution groups cannot be used for permissions (effectively "disarms" the group).

.PARAMETER SetScope
    New scope of the group: Global, Universal or DomainLocal. The Security/Distribution type
    stays as it is.
    Global accepts members of its own domain only, Universal members of every domain in the
    forest, DomainLocal additionally principals of trusted domains outside the forest.
    AD converts between Global and DomainLocal only through Universal, so that change takes
    two writes. If the second one is refused, the group is set back to its original scope.
    The domain controller enforces the nesting rules; the error says which one was violated.
    A domain local group grants nothing outside its own domain: where the group is used in
    ACLs of other domains in the forest, those ACEs stop applying.
    Builtin groups (CN=Builtin) keep their fixed scope.

.PARAMETER Owner
    New owner for the group object (DOMAIN\user or DN format).

.PARAMETER GrantRights
    Rights to grant to a principal. Values: GenericAll, GenericWrite, WriteMembers, WriteDacl, WriteOwner.

.PARAMETER Principal
    Principal to grant rights to (used with -GrantRights).

.PARAMETER Force
    Required for -ClearMembers to confirm removal of all members.

.PARAMETER PassThru
    Returns a result object instead of only console output.
    Useful for scripting and automation.

.PARAMETER Domain
    Target domain.

.PARAMETER Server
    Specific Domain Controller.

.PARAMETER Credential
    PSCredential object for authentication.

.EXAMPLE
    Set-DomainGroup -Identity "Domain Admins" -AddMember "eviluser"
    Adds user to Domain Admins group.

.EXAMPLE
    Set-DomainGroup -Identity "Domain Admins" -RemoveMember "eviluser"
    Removes user from Domain Admins group.

.EXAMPLE
    Set-DomainGroup -Identity "Backup Operators" -AddMember @("user1","user2","computer1$")
    Adds multiple members to group.

.EXAMPLE
    Set-DomainGroup -Identity "IT-Support" -ClearMembers -Force
    Removes ALL members from the IT-Support group.

.EXAMPLE
    Set-DomainGroup -Identity "IT-Support" -SetDescription "Legitimate IT Support Group"
    Sets a description for camouflage purposes.

.EXAMPLE
    Set-DomainGroup -Identity "IT-Support" -ClearDescription
    Removes the description from the group.

.EXAMPLE
    Set-DomainGroup -Identity "MailGroup" -ConvertToSecurity
    Converts a Distribution group to Security group (can now assign permissions).

.EXAMPLE
    Set-DomainGroup -Identity "Domain Admins" -ConvertToDistribution
    Converts Security group to Distribution group (disarms the group for permissions).

.EXAMPLE
    Set-DomainGroup -Identity "IT-Support" -SetScope DomainLocal
    Set-DomainGroup -Identity "IT-Support" -AddMember "S-1-5-21-4444444444-5555555555-6666666666-1105"
    Changes the global group to Domain Local (via Universal), then adds a user of a trusted
    domain outside the forest by its SID.

.EXAMPLE
    Set-DomainGroup -Identity "Project-X" -SetScope Universal
    Lets the group take members from every domain in the forest.

.EXAMPLE
    Set-DomainGroup -Identity "Domain Admins" -Owner "DOMAIN\attacker"
    Takes ownership of Domain Admins group.

.EXAMPLE
    Set-DomainGroup -Identity "Domain Admins" -GrantRights WriteMembers -Principal "DOMAIN\attacker"
    Grants WriteMembers rights to attacker on Domain Admins group.

.OUTPUTS
    PSCustomObject with operation result

.NOTES
    Author: Alexander Sturz (@_61106960_)
#>
    [CmdletBinding(DefaultParameterSetName='AddMember')]
    param(
        [Parameter(Position=0, Mandatory=$true, ValueFromPipeline=$true, ParameterSetName='AddMember')]
        [Parameter(Position=0, Mandatory=$true, ValueFromPipeline=$true, ParameterSetName='RemoveMember')]
        [Parameter(Position=0, Mandatory=$true, ValueFromPipeline=$true, ParameterSetName='ClearMembers')]
        [Parameter(Position=0, Mandatory=$true, ValueFromPipeline=$true, ParameterSetName='SetDescription')]
        [Parameter(Position=0, Mandatory=$true, ValueFromPipeline=$true, ParameterSetName='ClearDescription')]
        [Parameter(Position=0, Mandatory=$true, ValueFromPipeline=$true, ParameterSetName='ConvertToSecurity')]
        [Parameter(Position=0, Mandatory=$true, ValueFromPipeline=$true, ParameterSetName='ConvertToDistribution')]
        [Parameter(Position=0, Mandatory=$true, ValueFromPipeline=$true, ParameterSetName='SetScope')]
        [Parameter(Position=0, Mandatory=$true, ValueFromPipeline=$true, ParameterSetName='SetOwner')]
        [Parameter(Position=0, Mandatory=$true, ValueFromPipeline=$true, ParameterSetName='GrantRights')]
        [Alias('samAccountName', 'Name', 'Group')]
        [string]$Identity,

        # Member operations
        [Parameter(ParameterSetName='AddMember', Mandatory=$true)]
        [string[]]$AddMember,

        [Parameter(ParameterSetName='RemoveMember', Mandatory=$true)]
        [string[]]$RemoveMember,

        [Parameter(ParameterSetName='ClearMembers', Mandatory=$true)]
        [switch]$ClearMembers,

        # Description operations
        [Parameter(ParameterSetName='SetDescription', Mandatory=$true)]
        [string]$SetDescription,

        [Parameter(ParameterSetName='ClearDescription', Mandatory=$true)]
        [switch]$ClearDescription,

        # Group Type conversion
        [Parameter(ParameterSetName='ConvertToSecurity', Mandatory=$true)]
        [switch]$ConvertToSecurity,

        [Parameter(ParameterSetName='ConvertToDistribution', Mandatory=$true)]
        [switch]$ConvertToDistribution,

        # Group scope change
        [Parameter(ParameterSetName='SetScope', Mandatory=$true)]
        [ValidateSet('Global','Universal','DomainLocal')]
        [string]$SetScope,

        # Owner modification
        [Parameter(ParameterSetName='SetOwner', Mandatory=$true)]
        [string]$Owner,

        # ACL modification
        [Parameter(ParameterSetName='GrantRights', Mandatory=$true)]
        [ValidateSet('GenericAll','GenericWrite','WriteMembers','WriteDacl','WriteOwner')]
        [string]$GrantRights,

        [Parameter(ParameterSetName='GrantRights', Mandatory=$true)]
        [string]$Principal,

        # Force flag for destructive operations
        [Parameter(ParameterSetName='ClearMembers', Mandatory=$false)]
        [switch]$Force,

        # Authentication parameters
        [Parameter(Mandatory=$false)]
        [string]$Domain,

        [Parameter(Mandatory=$false)]
        [switch]$PassThru,

        [Parameter(Mandatory=$false)]
        [string]$Server,

        [Parameter(Mandatory=$false)]
        [System.Management.Automation.PSCredential]$Credential
    )

    begin {
        Write-Log "[Set-DomainGroup] Starting group modification: $Identity"
    }

    process {
        # Ensure LDAP connection at start of process block
        $ConnectionParams = @{}
        if ($Domain) { $ConnectionParams['Domain'] = $Domain }
        if ($Server) { $ConnectionParams['Server'] = $Server }
        if ($Credential) { $ConnectionParams['Credential'] = $Credential }

        if (-not (Ensure-LDAPConnection @ConnectionParams)) {
            if ($PassThru) {
                return [PSCustomObject]@{
                    Operation = $PSCmdlet.ParameterSetName
                    Group = $Identity
                    Success = $false
                    Message = "No LDAP connection available"
                }
            }
            return
        }

        # Appended to a decoded write error by the catch below. $ruleHint names the AD rule the
        # write may have broken and is left out on an access-rights rejection; $failureNote
        # (the state a two-step scope change left behind) always goes in.
        $ruleHint = $null
        $failureNote = $null

        try {
            # Find the target group
            Write-Log "[Set-DomainGroup] Searching for group: $Identity"
            # -Raw: ConvertFrom-LDAPAttribute turns groupType into a display string like
            # "Global Security Group" outside Raw mode. The groupType writes below need the
            # actual bitmask, and [int]$TargetGroup.groupType on that string throws. member/description/sAMAccountName/distinguishedName have no special
            # conversion either way, so Raw does not change anything else this reads.
            $TargetGroup = @(Get-DomainGroup -Identity $Identity -Raw @ConnectionParams)[0]

            if (-not $TargetGroup) {
                throw "Group '$Identity' not Found"
            }

            $GroupDN = $TargetGroup.distinguishedName
            Write-Log "[Set-DomainGroup] Found group: $GroupDN"

            # Build case-insensitive lookup for existing members (DN comparison must be case-insensitive)
            $ExistingMembersLower = @()
            if ($TargetGroup.member) {
                $ExistingMembersLower = @($TargetGroup.member | ForEach-Object { $_.ToLower() })
            }

            # Perform operation based on ParameterSet
            switch ($PSCmdlet.ParameterSetName) {
                'AddMember' {
                    Write-Log "[Set-DomainGroup] Adding member(s) to: $($TargetGroup.sAMAccountName)"

                    $AddedMembers = @()
                    $AddedMemberDNs = @()
                    $AddedBySID = @()
                    $SkippedMembers = @()
                    $FailedMembers = @()

                    $OwnDomainSIDPrefix = $null
                    if ($Script:LDAPContext -and $Script:LDAPContext.DomainSID) {
                        $OwnDomainSIDPrefix = "$($Script:LDAPContext.DomainSID)-"
                    }

                    foreach ($MemberIdentity in $AddMember) {
                        try {
                            # Resolve member to DN (user, computer, group, or an existing foreign
                            # security principal, which carries the foreign SID as its objectSid)
                            $MemberObject = @(Get-DomainObject -Identity $MemberIdentity @ConnectionParams)[0]
                            $ViaSID = $false
                            if ($MemberObject) {
                                $MemberDN = $MemberObject.distinguishedName
                            }
                            elseif ($MemberIdentity -match '^S-1-5-\d+(-\d+)*$' -and
                                    -not ($OwnDomainSIDPrefix -and $MemberIdentity.StartsWith($OwnDomainSIDPrefix, [System.StringComparison]::OrdinalIgnoreCase))) {
                                # <SID=...> leaves the lookup to the domain controller: an object of
                                # another domain in the forest it finds through the GC; for any other
                                # domain SID it creates a foreign security principal without asking a
                                # trust (measured: accepted the SID of a domain that does not exist).
                                $MemberDN = "<SID=$MemberIdentity>"
                                $ViaSID = $true
                            }
                            else {
                                $notFound = "Member '$MemberIdentity' not found"
                                if ($MemberIdentity -match '^[^\\]+\\.+$' -and $MemberIdentity -notmatch '^(CN|OU|DC)=') {
                                    $notFound += " - a principal of a trusted domain outside the forest is added by its SID"
                                }
                                throw $notFound
                            }

                            # Check if already member (case-insensitive DN comparison)
                            if ($ExistingMembersLower -contains $MemberDN.ToLower()) {
                                Write-Log "[Set-DomainGroup] $MemberIdentity is already a member - skipping"
                                $SkippedMembers += $MemberIdentity
                                continue
                            }

                            # Add member to list
                            $AddedMembers += $MemberIdentity
                            $AddedMemberDNs += $MemberDN
                            if ($ViaSID) { $AddedBySID += $MemberIdentity }
                            Write-Log "[Set-DomainGroup] Queued member for add: $MemberIdentity ($MemberDN)"

                        } catch {
                            Write-adPEASWarning "[Set-DomainGroup] Failed to resolve member '$MemberIdentity': $_"
                            $FailedMembers += $MemberIdentity
                        }
                    }

                    # Commit all changes at once via ModifyRequest (only if we actually have members to add)
                    if ($AddedMembers.Count -gt 0) {
                        # Only a domain local group may contain a foreign security principal
                        # (ERROR_DS_NO_FPO_IN_UNIVERSAL_GROUPS, ERROR_DS_GLOBAL_CANT_HAVE_CROSSDOMAIN_MEMBER).
                        if ($AddedBySID.Count -gt 0 -and -not ([int]$TargetGroup.groupType -band 0x4)) {
                            $ruleHint = "A principal of a trusted domain outside the forest can only join a Domain Local group - change the scope first: -SetScope DomainLocal"
                        }

                        $ModifyRequest = New-Object System.DirectoryServices.Protocols.ModifyRequest
                        $ModifyRequest.DistinguishedName = $GroupDN

                        foreach ($dn in $AddedMemberDNs) {
                            $Modification = New-Object System.DirectoryServices.Protocols.DirectoryAttributeModification
                            $Modification.Name = "member"
                            $Modification.Operation = [System.DirectoryServices.Protocols.DirectoryAttributeOperation]::Add
                            $Modification.Add($dn) | Out-Null
                            $ModifyRequest.Modifications.Add($Modification) | Out-Null
                        }

                        # No catch-and-rethrow-as-string here: the exception has to reach
                        # Resolve-LDAPWriteError intact, or the server sub-error is lost.
                        $Response = $Script:LdapConnection.SendRequest($ModifyRequest)
                        if ($Response.ResultCode -ne [System.DirectoryServices.Protocols.ResultCode]::Success) {
                            throw "LDAP ModifyRequest failed: $($Response.ResultCode) - $($Response.ErrorMessage)"
                        }

                        if (-not $PassThru) {
                            $msg = "Successfully added $($AddedMembers.Count) member(s) to: $($TargetGroup.sAMAccountName)"
                            if ($SkippedMembers.Count -gt 0) {
                                $msg += " ($($SkippedMembers.Count) already existed)"
                            }
                            Show-Line $msg -Class Hint
                            if ($AddedBySID.Count -gt 0) {
                                Show-Line "Added by SID, which the DC does not check: $($AddedBySID -join ', ')" -Class Note
                            }
                        }
                    } elseif ($SkippedMembers.Count -gt 0 -and $FailedMembers.Count -eq 0) {
                        # All members already existed
                        if (-not $PassThru) {
                            Show-Line "All $($SkippedMembers.Count) member(s) already exist in: $($TargetGroup.sAMAccountName)" -Class Note
                        }
                    }

                    if ($PassThru) {
                        return [PSCustomObject]@{
                            Operation = "AddMember"
                            Group = $TargetGroup.sAMAccountName
                            DistinguishedName = $GroupDN
                            AddedMembers = $AddedMembers
                            AddedBySID = $AddedBySID
                            SkippedMembers = $SkippedMembers
                            FailedMembers = $FailedMembers
                            Success = ($FailedMembers.Count -eq 0)
                            Message = "Added $($AddedMembers.Count), skipped $($SkippedMembers.Count) (already existed), $($FailedMembers.Count) failed"
                        }
                    }
                }

                'RemoveMember' {
                    Write-Log "[Set-DomainGroup] Removing member(s) from: $($TargetGroup.sAMAccountName)"

                    $RemovedMembers = @()
                    $RemovedMemberDNs = @()
                    $SkippedMembers = @()
                    $FailedMembers = @()

                    foreach ($MemberIdentity in $RemoveMember) {
                        try {
                            # Resolve member to DN (user, computer, group; DOMAIN\name within the forest via the GC)
                            $MemberObject = @(Get-DomainObject -Identity $MemberIdentity @ConnectionParams)[0]
                            if (-not $MemberObject) {
                                throw "Member '$MemberIdentity' not found"
                            }
                            $MemberDN = $MemberObject.distinguishedName

                            # Check if actually a member (case-insensitive DN comparison)
                            if ($ExistingMembersLower -notcontains $MemberDN.ToLower()) {
                                Write-Log "[Set-DomainGroup] $MemberIdentity is not a member - skipping"
                                $SkippedMembers += $MemberIdentity
                                continue
                            }

                            # Add member to removal list
                            $RemovedMembers += $MemberIdentity
                            $RemovedMemberDNs += $MemberDN
                            Write-Log "[Set-DomainGroup] Queued member for removal: $MemberIdentity"

                        } catch {
                            Write-adPEASWarning "[Set-DomainGroup] Failed to resolve member '$MemberIdentity': $_"
                            $FailedMembers += $MemberIdentity
                        }
                    }

                    # Commit all changes at once via ModifyRequest (only if we actually have members to remove)
                    if ($RemovedMembers.Count -gt 0) {
                        try {
                            $ModifyRequest = New-Object System.DirectoryServices.Protocols.ModifyRequest
                            $ModifyRequest.DistinguishedName = $GroupDN

                            foreach ($dn in $RemovedMemberDNs) {
                                $Modification = New-Object System.DirectoryServices.Protocols.DirectoryAttributeModification
                                $Modification.Name = "member"
                                $Modification.Operation = [System.DirectoryServices.Protocols.DirectoryAttributeOperation]::Delete
                                $Modification.Add($dn) | Out-Null
                                $ModifyRequest.Modifications.Add($Modification) | Out-Null
                            }

                            $Response = $Script:LdapConnection.SendRequest($ModifyRequest)
                            if ($Response.ResultCode -ne [System.DirectoryServices.Protocols.ResultCode]::Success) {
                                throw "LDAP ModifyRequest failed: $($Response.ResultCode) - $($Response.ErrorMessage)"
                            }

                            if (-not $PassThru) {
                                $msg = "Successfully removed $($RemovedMembers.Count) member(s) from: $($TargetGroup.sAMAccountName)"
                                if ($SkippedMembers.Count -gt 0) {
                                    $msg += " ($($SkippedMembers.Count) were not members)"
                                }
                                Show-Line $msg -Class Hint
                            }
                        } catch {
                            throw "Failed to commit changes: $_"
                        }
                    } elseif ($SkippedMembers.Count -gt 0 -and $FailedMembers.Count -eq 0) {
                        # None of the specified members were in the group
                        if (-not $PassThru) {
                            Show-Line "None of the $($SkippedMembers.Count) specified member(s) were in: $($TargetGroup.sAMAccountName)" -Class Note
                        }
                    }

                    if ($PassThru) {
                        return [PSCustomObject]@{
                            Operation = "RemoveMember"
                            Group = $TargetGroup.sAMAccountName
                            DistinguishedName = $GroupDN
                            RemovedMembers = $RemovedMembers
                            SkippedMembers = $SkippedMembers
                            FailedMembers = $FailedMembers
                            Success = ($FailedMembers.Count -eq 0)
                            Message = "Removed $($RemovedMembers.Count), skipped $($SkippedMembers.Count) (not members), $($FailedMembers.Count) failed"
                        }
                    }
                }

                # ===== Clear All Members =====
                'ClearMembers' {
                    Write-Log "[Set-DomainGroup] Clearing all members from: $($TargetGroup.sAMAccountName)"

                    # Get current member count
                    $CurrentMembers = @()
                    if ($TargetGroup.member) {
                        if ($TargetGroup.member -is [System.Array]) {
                            $CurrentMembers = @($TargetGroup.member)
                        }
                        else {
                            $CurrentMembers = @($TargetGroup.member)
                        }
                    }

                    if ($CurrentMembers.Count -eq 0) {
                        if ($PassThru) {
                            return [PSCustomObject]@{
                                Operation = "ClearMembers"
                                Group = $TargetGroup.sAMAccountName
                                DistinguishedName = $GroupDN
                                Success = $true
                                Message = "Group has no members (no change)"
                            }
                        } else {
                            Show-Line "Group has no members: $($TargetGroup.sAMAccountName)" -Class Note
                        }
                    }
                    elseif (-not $Force) {
                        if ($PassThru) {
                            return [PSCustomObject]@{
                                Operation = "ClearMembers"
                                Group = $TargetGroup.sAMAccountName
                                DistinguishedName = $GroupDN
                                MemberCount = $CurrentMembers.Count
                                Success = $false
                                Message = "Group has $($CurrentMembers.Count) members. Use -Force to confirm removal of all members."
                            }
                        } else {
                            Show-Line "Group '$($TargetGroup.sAMAccountName)' has $($CurrentMembers.Count) members" -Class Note
                            Show-Line "Use -Force to confirm removal of all members" -Class Note
                        }
                    }
                    else {
                        try {
                            # Clear all members via ModifyRequest
                            $ModifyRequest = New-Object System.DirectoryServices.Protocols.ModifyRequest
                            $ModifyRequest.DistinguishedName = $GroupDN

                            $Modification = New-Object System.DirectoryServices.Protocols.DirectoryAttributeModification
                            $Modification.Name = "member"
                            $Modification.Operation = [System.DirectoryServices.Protocols.DirectoryAttributeOperation]::Delete

                            $ModifyRequest.Modifications.Add($Modification) | Out-Null

                            $Response = $Script:LdapConnection.SendRequest($ModifyRequest)
                            if ($Response.ResultCode -ne [System.DirectoryServices.Protocols.ResultCode]::Success) {
                                throw "LDAP ModifyRequest failed: $($Response.ResultCode) - $($Response.ErrorMessage)"
                            }

                            if ($PassThru) {
                                return [PSCustomObject]@{
                                    Operation = "ClearMembers"
                                    Group = $TargetGroup.sAMAccountName
                                    DistinguishedName = $GroupDN
                                    RemovedCount = $CurrentMembers.Count
                                    Success = $true
                                    Message = "Removed all $($CurrentMembers.Count) member(s)"
                                }
                            } else {
                                Show-Line "Successfully removed all $($CurrentMembers.Count) member(s) from: $($TargetGroup.sAMAccountName)" -Class Hint
                            }
                        } catch {
                            throw "Failed to clear members: $_"
                        }
                    }
                }

                # ===== Description Operations =====
                'SetDescription' {
                    Write-Log "[Set-DomainGroup] Setting description for: $($TargetGroup.sAMAccountName)"

                    try {
                        $CurrentDescription = $TargetGroup.description
                        Write-Log "[Set-DomainGroup] Current description: $CurrentDescription"

                        if ($CurrentDescription -eq $SetDescription) {
                            if ($PassThru) {
                                return [PSCustomObject]@{
                                    Operation = "SetDescription"
                                    Group = $TargetGroup.sAMAccountName
                                    DistinguishedName = $GroupDN
                                    Success = $true
                                    Message = "Description already set to this value (no change)"
                                }
                            } else {
                                Show-Line "Description already set to this value: $($TargetGroup.sAMAccountName)" -Class Note
                            }
                        }
                        else {
                            # Set description via ModifyRequest
                            $ModifyRequest = New-Object System.DirectoryServices.Protocols.ModifyRequest
                            $ModifyRequest.DistinguishedName = $GroupDN

                            $Modification = New-Object System.DirectoryServices.Protocols.DirectoryAttributeModification
                            $Modification.Name = "description"
                            $Modification.Operation = [System.DirectoryServices.Protocols.DirectoryAttributeOperation]::Replace
                            $Modification.Add($SetDescription) | Out-Null

                            $ModifyRequest.Modifications.Add($Modification) | Out-Null

                            $Response = $Script:LdapConnection.SendRequest($ModifyRequest)
                            if ($Response.ResultCode -ne [System.DirectoryServices.Protocols.ResultCode]::Success) {
                                throw "LDAP ModifyRequest failed: $($Response.ResultCode) - $($Response.ErrorMessage)"
                            }

                            if ($PassThru) {
                                return [PSCustomObject]@{
                                    Operation = "SetDescription"
                                    Group = $TargetGroup.sAMAccountName
                                    DistinguishedName = $GroupDN
                                    OldDescription = $CurrentDescription
                                    NewDescription = $SetDescription
                                    Success = $true
                                    Message = "Description updated"
                                }
                            } else {
                                Show-Line "Successfully set description for: $($TargetGroup.sAMAccountName)" -Class Hint
                            }
                        }
                    } catch {
                        throw "Failed to set description: $_"
                    }
                }

                'ClearDescription' {
                    Write-Log "[Set-DomainGroup] Clearing description for: $($TargetGroup.sAMAccountName)"

                    try {
                        $CurrentDescription = $TargetGroup.description

                        if (-not $CurrentDescription) {
                            if ($PassThru) {
                                return [PSCustomObject]@{
                                    Operation = "ClearDescription"
                                    Group = $TargetGroup.sAMAccountName
                                    DistinguishedName = $GroupDN
                                    Success = $true
                                    Message = "Description already empty (no change)"
                                }
                            } else {
                                Show-Line "Description already empty: $($TargetGroup.sAMAccountName)" -Class Note
                            }
                        }
                        else {
                            # Clear description via ModifyRequest
                            $ModifyRequest = New-Object System.DirectoryServices.Protocols.ModifyRequest
                            $ModifyRequest.DistinguishedName = $GroupDN

                            $Modification = New-Object System.DirectoryServices.Protocols.DirectoryAttributeModification
                            $Modification.Name = "description"
                            $Modification.Operation = [System.DirectoryServices.Protocols.DirectoryAttributeOperation]::Delete

                            $ModifyRequest.Modifications.Add($Modification) | Out-Null

                            $Response = $Script:LdapConnection.SendRequest($ModifyRequest)
                            if ($Response.ResultCode -ne [System.DirectoryServices.Protocols.ResultCode]::Success) {
                                throw "LDAP ModifyRequest failed: $($Response.ResultCode) - $($Response.ErrorMessage)"
                            }

                            if ($PassThru) {
                                return [PSCustomObject]@{
                                    Operation = "ClearDescription"
                                    Group = $TargetGroup.sAMAccountName
                                    DistinguishedName = $GroupDN
                                    OldDescription = $CurrentDescription
                                    Success = $true
                                    Message = "Description cleared"
                                }
                            } else {
                                Show-Line "Successfully cleared description for: $($TargetGroup.sAMAccountName)" -Class Hint
                            }
                        }
                    } catch {
                        throw "Failed to clear description: $_"
                    }
                }

                # ===== Group Type Conversion =====
                'ConvertToSecurity' {
                    Write-Log "[Set-DomainGroup] Converting to Security group: $($TargetGroup.sAMAccountName)"

                    try {
                        # Get current groupType
                        $CurrentGroupType = [int]$TargetGroup.groupType

                        Write-Log "[Set-DomainGroup] Current groupType: $CurrentGroupType (0x$($CurrentGroupType.ToString('X')))"

                        # groupType values:
                        # Global Security:       -2147483646 (0x80000002)
                        # DomainLocal Security:  -2147483644 (0x80000004)
                        # Universal Security:    -2147483640 (0x80000008)
                        # Global Distribution:    2 (0x2)
                        # DomainLocal Distribution: 4 (0x4)
                        # Universal Distribution:   8 (0x8)

                        # SECURITY_ENABLED = 0x80000000 (-2147483648)
                        $SECURITY_ENABLED = [int]0x80000000

                        # Check if already a security group
                        if (($CurrentGroupType -band $SECURITY_ENABLED) -ne 0) {
                            if ($PassThru) {
                                return [PSCustomObject]@{
                                    Operation = "ConvertToSecurity"
                                    Group = $TargetGroup.sAMAccountName
                                    DistinguishedName = $GroupDN
                                    Success = $true
                                    Message = "Group is already a Security group (no change)"
                                }
                            } else {
                                Show-Line "Group is already a Security group: $($TargetGroup.sAMAccountName)" -Class Note
                            }
                        }
                        else {
                            # Add SECURITY_ENABLED flag
                            $NewGroupType = $CurrentGroupType -bor $SECURITY_ENABLED
                            Write-Log "[Set-DomainGroup] New groupType: $NewGroupType (0x$($NewGroupType.ToString('X')))"

                            # Set groupType via ModifyRequest
                            $ModifyRequest = New-Object System.DirectoryServices.Protocols.ModifyRequest
                            $ModifyRequest.DistinguishedName = $GroupDN

                            $Modification = New-Object System.DirectoryServices.Protocols.DirectoryAttributeModification
                            $Modification.Name = "groupType"
                            $Modification.Operation = [System.DirectoryServices.Protocols.DirectoryAttributeOperation]::Replace
                            $Modification.Add([string]$NewGroupType) | Out-Null

                            $ModifyRequest.Modifications.Add($Modification) | Out-Null

                            $Response = $Script:LdapConnection.SendRequest($ModifyRequest)
                            if ($Response.ResultCode -ne [System.DirectoryServices.Protocols.ResultCode]::Success) {
                                throw "LDAP ModifyRequest failed: $($Response.ResultCode) - $($Response.ErrorMessage)"
                            }

                            if ($PassThru) {
                                return [PSCustomObject]@{
                                    Operation = "ConvertToSecurity"
                                    Group = $TargetGroup.sAMAccountName
                                    DistinguishedName = $GroupDN
                                    OldGroupType = $CurrentGroupType
                                    NewGroupType = $NewGroupType
                                    Success = $true
                                    Message = "Converted to Security group - can now be used for permissions"
                                }
                            } else {
                                Show-Line "Successfully converted to Security group: $($TargetGroup.sAMAccountName)" -Class Hint
                                Show-Line "Group can now be used for permission assignments!" -Class Finding
                            }
                        }
                    } catch {
                        throw "Failed to convert to Security group: $_"
                    }
                }

                'ConvertToDistribution' {
                    Write-Log "[Set-DomainGroup] Converting to Distribution group: $($TargetGroup.sAMAccountName)"

                    try {
                        # Get current groupType
                        $CurrentGroupType = [int]$TargetGroup.groupType

                        Write-Log "[Set-DomainGroup] Current groupType: $CurrentGroupType (0x$($CurrentGroupType.ToString('X')))"

                        # SECURITY_ENABLED = 0x80000000 (-2147483648)
                        $SECURITY_ENABLED = [int]0x80000000

                        # Check if already a distribution group
                        if (($CurrentGroupType -band $SECURITY_ENABLED) -eq 0) {
                            if ($PassThru) {
                                return [PSCustomObject]@{
                                    Operation = "ConvertToDistribution"
                                    Group = $TargetGroup.sAMAccountName
                                    DistinguishedName = $GroupDN
                                    Success = $true
                                    Message = "Group is already a Distribution group (no change)"
                                }
                            } else {
                                Show-Line "Group is already a Distribution group: $($TargetGroup.sAMAccountName)" -Class Note
                            }
                        }
                        else {
                            # Remove SECURITY_ENABLED flag
                            $NewGroupType = $CurrentGroupType -band (-bnot $SECURITY_ENABLED)
                            Write-Log "[Set-DomainGroup] New groupType: $NewGroupType (0x$($NewGroupType.ToString('X')))"

                            # Set groupType via ModifyRequest
                            $ModifyRequest = New-Object System.DirectoryServices.Protocols.ModifyRequest
                            $ModifyRequest.DistinguishedName = $GroupDN

                            $Modification = New-Object System.DirectoryServices.Protocols.DirectoryAttributeModification
                            $Modification.Name = "groupType"
                            $Modification.Operation = [System.DirectoryServices.Protocols.DirectoryAttributeOperation]::Replace
                            $Modification.Add([string]$NewGroupType) | Out-Null

                            $ModifyRequest.Modifications.Add($Modification) | Out-Null

                            $Response = $Script:LdapConnection.SendRequest($ModifyRequest)
                            if ($Response.ResultCode -ne [System.DirectoryServices.Protocols.ResultCode]::Success) {
                                throw "LDAP ModifyRequest failed: $($Response.ResultCode) - $($Response.ErrorMessage)"
                            }

                            if ($PassThru) {
                                return [PSCustomObject]@{
                                    Operation = "ConvertToDistribution"
                                    Group = $TargetGroup.sAMAccountName
                                    DistinguishedName = $GroupDN
                                    OldGroupType = $CurrentGroupType
                                    NewGroupType = $NewGroupType
                                    Success = $true
                                    Message = "Converted to Distribution group - can no longer be used for permissions"
                                }
                            } else {
                                Show-Line "Successfully converted to Distribution group: $($TargetGroup.sAMAccountName)" -Class Hint
                                Show-Line "Group can no longer be used for permissions (effectively disarmed)!" -Class Finding
                            }
                        }
                    } catch {
                        throw "Failed to convert to Distribution group: $_"
                    }
                }

                # ===== Group Scope Change =====
                'SetScope' {
                    Write-Log "[Set-DomainGroup] Changing scope of $($TargetGroup.sAMAccountName) to $SetScope"

                    $OriginalGroupType = [int]$TargetGroup.groupType
                    Write-Log "[Set-DomainGroup] Current groupType: $OriginalGroupType (0x$($OriginalGroupType.ToString('X8')))"

                    # groupType scope bits; 0x1 marks a group created by the system (CN=Builtin)
                    $GROUP_TYPE_BUILTIN_LOCAL = 0x1
                    $GROUP_TYPE_SCOPE_MASK = 0xE
                    $ScopeFlags = [ordered]@{ Global = 0x2; DomainLocal = 0x4; Universal = 0x8 }

                    if ($OriginalGroupType -band $GROUP_TYPE_BUILTIN_LOCAL) {
                        throw "Group '$($TargetGroup.sAMAccountName)' is a builtin group - its scope is fixed"
                    }

                    $CurrentScope = $null
                    foreach ($scopeName in $ScopeFlags.Keys) {
                        if ($OriginalGroupType -band $ScopeFlags[$scopeName]) { $CurrentScope = $scopeName }
                    }
                    if (-not $CurrentScope) {
                        throw "Group '$($TargetGroup.sAMAccountName)' has no scope bit in groupType 0x$($OriginalGroupType.ToString('X8'))"
                    }

                    if ($CurrentScope -eq $SetScope) {
                        if ($PassThru) {
                            return [PSCustomObject]@{
                                Operation = "SetScope"
                                Group = $TargetGroup.sAMAccountName
                                DistinguishedName = $GroupDN
                                OldScope = $CurrentScope
                                NewScope = $SetScope
                                Success = $true
                                Message = "Group is already $SetScope (no change)"
                            }
                        } else {
                            Show-Line "Group is already $($SetScope): $($TargetGroup.sAMAccountName)" -Class Note
                        }
                    }
                    else {
                        # AD converts between Global and DomainLocal only through Universal; a
                        # direct groupType write is refused with ERROR_NOT_SUPPORTED (measured)
                        $ScopePath = @($SetScope)
                        if (($CurrentScope -eq 'Global' -and $SetScope -eq 'DomainLocal') -or
                            ($CurrentScope -eq 'DomainLocal' -and $SetScope -eq 'Global')) {
                            $ScopePath = @('Universal', $SetScope)
                        }

                        # The membership rule each target scope imposes - what the DC checks
                        # against the group's members and its own memberships. The DomainLocal
                        # rule holds for Universal -> DomainLocal too, which Microsoft's scope
                        # documentation lists as unrestricted (measured: refused with 0x2164).
                        $ScopeRules = @{
                            Universal   = 'A universal group cannot contain a domain local group and cannot be a member of a global group.'
                            Global      = 'A global group cannot contain a universal group or a member of another domain.'
                            DomainLocal = 'A domain local group can only be a member of domain local groups of its own domain.'
                        }

                        $SendGroupType = {
                            param([int]$Value)
                            $ModifyRequest = New-Object System.DirectoryServices.Protocols.ModifyRequest
                            $ModifyRequest.DistinguishedName = $GroupDN

                            $Modification = New-Object System.DirectoryServices.Protocols.DirectoryAttributeModification
                            $Modification.Name = "groupType"
                            $Modification.Operation = [System.DirectoryServices.Protocols.DirectoryAttributeOperation]::Replace
                            $Modification.Add([string]$Value) | Out-Null
                            $ModifyRequest.Modifications.Add($Modification) | Out-Null

                            $Response = $Script:LdapConnection.SendRequest($ModifyRequest)
                            if ($Response.ResultCode -ne [System.DirectoryServices.Protocols.ResultCode]::Success) {
                                throw "LDAP ModifyRequest failed: $($Response.ResultCode) - $($Response.ErrorMessage)"
                            }
                        }

                        $AppliedGroupType = $OriginalGroupType
                        $AppliedScope = $CurrentScope
                        for ($step = 0; $step -lt $ScopePath.Count; $step++) {
                            $StepScope = $ScopePath[$step]
                            $NewGroupType = ($AppliedGroupType -band (-bnot $GROUP_TYPE_SCOPE_MASK)) -bor $ScopeFlags[$StepScope]
                            Write-Log "[Set-DomainGroup] Step $($step + 1): $AppliedScope -> $StepScope, groupType 0x$($NewGroupType.ToString('X8'))"
                            $ruleHint = $ScopeRules[$StepScope]

                            try {
                                & $SendGroupType $NewGroupType
                            } catch {
                                $stepError = $_
                                if ($step -gt 0) {
                                    $refusedStep = "Step $($step + 1) of $($ScopePath.Count) ($AppliedScope -> $StepScope) was refused"
                                    try {
                                        & $SendGroupType $OriginalGroupType
                                        $failureNote = "$refusedStep; the group was set back to $CurrentScope."
                                    } catch {
                                        $failureNote = "$refusedStep, and setting it back to $CurrentScope failed too - the group is now $AppliedScope."
                                    }
                                }
                                throw $stepError.Exception
                            }

                            $AppliedGroupType = $NewGroupType
                            $AppliedScope = $StepScope
                        }

                        $PathText = (@($CurrentScope) + $ScopePath) -join ' -> '
                        if ($PassThru) {
                            return [PSCustomObject]@{
                                Operation = "SetScope"
                                Group = $TargetGroup.sAMAccountName
                                DistinguishedName = $GroupDN
                                OldScope = $CurrentScope
                                NewScope = $SetScope
                                Path = $PathText
                                OldGroupType = $OriginalGroupType
                                NewGroupType = $AppliedGroupType
                                Success = $true
                                Message = "Scope changed: $PathText"
                            }
                        } else {
                            Show-Line "Successfully changed scope of $($TargetGroup.sAMAccountName): $PathText" -Class Hint
                            if ($SetScope -eq 'DomainLocal') {
                                Show-Line "Group now accepts principals of trusted domains outside the forest: -AddMember <SID>" -Class Hint
                            }
                        }
                    }
                }

                'SetOwner' {
                    Write-Log "[Set-DomainGroup] Setting owner for: $($TargetGroup.sAMAccountName)"

                    try {
                        $Result = Set-DomainObject -Identity $GroupDN -SetOwner -Principal $Owner @ConnectionParams

                        # Check for explicit failure or null result
                        if ($null -eq $Result) {
                            throw "Set-DomainObject returned no result - operation may have failed silently"
                        }
                        if ($Result -is [PSCustomObject] -and $Result.PSObject.Properties['Success'] -and -not $Result.Success) {
                            throw "Set-DomainObject failed: $($Result.Message)"
                        }
                        if ($Result -eq $false) {
                            throw "Set-DomainObject returned false"
                        }

                        if ($PassThru) {
                            return [PSCustomObject]@{
                                Operation = "SetOwner"
                                Group = $TargetGroup.sAMAccountName
                                DistinguishedName = $GroupDN
                                NewOwner = $Owner
                                Success = $true
                                Message = "Owner successfully changed"
                            }
                        } else {
                            Show-Line "Successfully changed owner of $($TargetGroup.sAMAccountName) to: $Owner" -Class Hint
                        }
                    } catch {
                        throw "Failed to set owner: $_"
                    }
                }

                'GrantRights' {
                    Write-Log "[Set-DomainGroup] Granting $GrantRights rights to $Principal on: $($TargetGroup.sAMAccountName)"

                    try {
                        # Map GrantRights to either Rights or ExtendedRight and call Set-DomainObject
                        $Result = switch ($GrantRights) {
                            'GenericAll'   { Set-DomainObject -Identity $GroupDN -GrantACE -Principal $Principal -Rights GenericAll @ConnectionParams }
                            'GenericWrite' { Set-DomainObject -Identity $GroupDN -GrantACE -Principal $Principal -Rights GenericWrite @ConnectionParams }
                            'WriteDacl'    { Set-DomainObject -Identity $GroupDN -GrantACE -Principal $Principal -Rights WriteDacl @ConnectionParams }
                            'WriteOwner'   { Set-DomainObject -Identity $GroupDN -GrantACE -Principal $Principal -Rights WriteOwner @ConnectionParams }
                            'WriteMembers' { Set-DomainObject -Identity $GroupDN -GrantACE -Principal $Principal -ExtendedRight AddMember @ConnectionParams }
                        }

                        # Check for explicit failure or null result
                        if ($null -eq $Result) {
                            throw "Set-DomainObject returned no result - operation may have failed silently"
                        }
                        if ($Result -is [PSCustomObject] -and $Result.PSObject.Properties['Success'] -and -not $Result.Success) {
                            throw "Set-DomainObject failed: $($Result.Message)"
                        }
                        if ($Result -eq $false) {
                            throw "Set-DomainObject returned false"
                        }

                        if ($PassThru) {
                            return [PSCustomObject]@{
                                Operation = "GrantRights"
                                Group = $TargetGroup.sAMAccountName
                                DistinguishedName = $GroupDN
                                Principal = $Principal
                                Rights = $GrantRights
                                Success = $true
                                Message = "Rights successfully granted"
                            }
                        } else {
                            Show-Line "Successfully granted $GrantRights to $Principal on: $($TargetGroup.sAMAccountName)" -Class Hint
                        }
                    } catch {
                        throw "Failed to grant rights: $_"
                    }
                }
            }

        } catch {
            # Decode the LDAP write failure into an actionable message (LDAP ResultCode
            # + AD server sub-error) instead of the generic ".NET" exception text.
            $writeError = Resolve-LDAPWriteError -Exception $_.Exception -Operation "modify group '$Identity'"
            $errorText = $writeError.Formatted
            $accessDenied = ($writeError.ResultCode -eq 50 -or $writeError.ExtendedCode -eq 0x00002098 -or $writeError.ExtendedCode -eq 0x00000005)
            if ($ruleHint -and -not $accessDenied) {
                $errorText += [Environment]::NewLine + '  ' + "Rule: $ruleHint"
            }
            if ($failureNote) {
                $errorText += [Environment]::NewLine + '  ' + $failureNote
            }
            Write-Log ("[Set-DomainGroup] Error: " + $errorText)

            if ($PassThru) {
                return [PSCustomObject]@{
                    Operation  = $PSCmdlet.ParameterSetName
                    Group      = $Identity
                    Success    = $false
                    ResultCode = $writeError.ResultCode
                    ResultName = $writeError.ResultName
                    Message    = $errorText
                }
            } else {
                Write-Error ("[Set-DomainGroup] Failed to modify group '$Identity'." + [Environment]::NewLine + '  ' + $errorText)
            }
        } finally {
            # No cleanup needed - ModifyRequest does not create persistent objects
        }
    }

    end {
        Write-Log "[Set-DomainGroup] Group modification completed"
    }
}
