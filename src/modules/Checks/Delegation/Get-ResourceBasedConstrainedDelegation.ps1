function Get-ResourceBasedConstrainedDelegation {
    <#
    .SYNOPSIS
    Identifies accounts with Resource-Based Constrained Delegation (RBCD) configured.

    .DESCRIPTION
    Detects computer and user accounts configured with Resource-Based Constrained Delegation, a newer delegation model where the target resource controls who can delegate to it.

    RBCD vs. Traditional Constrained Delegation:
    - Traditional: Source (delegating service) defines where it can delegate
    - RBCD: Target (resource) defines who can delegate to it
    - RBCD uses msDS-AllowedToActOnBehalfOfOtherIdentity attribute (Security Descriptor)
    - RBCD doesn't require Domain Admin to configure (can be self-managed)

    .PARAMETER Domain
    Target domain (optional, uses current domain if not specified)

    .PARAMETER Server
    Domain Controller to query (optional, uses auto-discovery if not specified)

    .PARAMETER Credential
    PSCredential object for authentication (optional, uses current user if not specified)

    .EXAMPLE
    Get-ResourceBasedConstrainedDelegation

    .EXAMPLE
    Get-ResourceBasedConstrainedDelegation -Domain "contoso.com" -Credential (Get-Credential)

    .NOTES
    Category: Delegation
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
        Write-Log "[Get-ResourceBasedConstrainedDelegation] Starting check"
    }

    process {
        try {
            # Ensure LDAP connection (displays error if needed)
            if (-not (Ensure-LDAPConnection @PSBoundParameters)) {
                return
            }

            Show-SubHeader "Searching for accounts with RBCD configured..." -ObjectType "RBCDelegation"

            # The connection parameters as a hashtable, for the helpers that take one
            $connectionParams = @{}
            foreach ($connectionKey in @('Domain', 'Server', 'Credential')) {
                if ($PSBoundParameters.ContainsKey($connectionKey)) { $connectionParams[$connectionKey] = $PSBoundParameters[$connectionKey] }
            }

            $rbcdComputers = @(Get-DomainComputer -RBCD -Enabled -ShowOwner @PSBoundParameters)
            $rbcdUsers = @(Get-DomainUser -RBCD -Enabled -ShowOwner @PSBoundParameters)
            # Neither person nor computer: a managed service account's objectCategory is its
            # own class, so both base filters drop it - and msDS-AllowedToActOnBehalfOf-
            # OtherIdentity on a gMSA is the same delegation as on any other account.
            $rbcdMSAs = @(Get-DomainUser -GMSA -RBCD -Enabled -ShowOwner @PSBoundParameters)

            # Combine results
            $rbcdAccounts = $rbcdComputers + $rbcdUsers + $rbcdMSAs

            if (@($rbcdAccounts).Count -eq 0) {
                Show-Line "No accounts with Resource-Based Constrained Delegation found" -Class "Secure"
                return
            }

            $totalComputers = @($rbcdComputers).Count
            $totalUsers = @($rbcdUsers).Count
            $totalMSAs = @($rbcdMSAs).Count
            $total = @($rbcdAccounts).Count

            $populations = "$totalComputers computers, $totalUsers users"
            if ($totalMSAs -gt 0) { $populations = "$populations, $totalMSAs managed service accounts" }

            # SID -> User, Computer, Group or Unknown, for the principals named below
            $principalKinds = @{}
            # Each resource with its class; the lead line takes the heaviest, after all are judged
            $judged = @()

            # Which of these resources is a domain controller. One query for the whole
            # check, names only - these objects are never displayed. An RBCD entry on a
            # domain controller's own computer account is a path to the whole domain:
            # whoever is listed may ask for a ticket to it as any account, including a
            # Domain Admin.
            $dcIdentity = @{}
            try {
                foreach ($dc in @(Get-DomainComputer -DomainController -Properties 'dNSHostName', 'sAMAccountName', 'name' @PSBoundParameters)) {
                    foreach ($candidate in @($dc.dNSHostName, $dc.sAMAccountName, $dc.name)) {
                        if ($candidate) { $dcIdentity[([string]$candidate).Trim().TrimEnd('$').ToLower()] = $true }
                    }
                }
            } catch {
                Write-Log "[Get-ResourceBasedConstrainedDelegation] Domain controllers could not be enumerated: $_" -Level Warning
            }
            if ($dcIdentity.Count -eq 0) {
                Show-Line "Domain Controllers could not be enumerated - RBCD targets are not checked against them" -Class "Note"
            }

            foreach ($account in $rbcdAccounts) {
                # Add type marker for HTML report
                $account | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'RBCDelegation' -Force
                if (@($rbcdMSAs) -contains $account) {
                    $account | Add-Member -NotePropertyName 'accountKind' -NotePropertyValue 'Managed service account' -Force
                }

                # Is the resource itself a domain controller?
                $targetIsDC = $false
                foreach ($targetName in @($account.sAMAccountName, $account.dNSHostName, $account.name)) {
                    if (-not $targetName) { continue }
                    if ($dcIdentity.ContainsKey(([string]$targetName).Trim().TrimEnd('$').ToLower())) { $targetIsDC = $true }
                }

                # And who is listed. The attribute arrives decoded: one name per Allow ACE
                # of the security descriptor, or the sentinel below when the descriptor is
                # there and allows nobody.
                #
                # A descriptor the decoder could not read arrives as the raw byte array;
                # iterated, it would yield one "principal" per byte.
                $rawPrincipals = $account.'msDS-AllowedToActOnBehalfOfOtherIdentity'
                $undecoded = ($rawPrincipals -is [byte[]])
                $principals = @()
                if (-not $undecoded) { $principals = @($rawPrincipals | Where-Object { $_ }) }
                $emptyDescriptor = ($principals.Count -eq 1 -and ([string]$principals[0]) -eq '[SD present, no Allow ACEs]')

                # An entry the decoder marked inert carries generic rights only. AD accepts
                # it, the KDC does not honour it (see ConvertFrom-LDAPAttribute): it names a
                # principal and lets it delegate nothing. A descriptor of such entries only is
                # a leftover, like one that allows nobody - on a domain controller too.
                $inertPattern = '^(.+) \[inert: generic rights only\]$'

                # What an entry that names only a SID stands for (Get-UnresolvedSIDState). A
                # SID of this domain that no object carries and no account holds in its
                # sIDHistory is a deleted principal: SIDs are never issued again, so nobody
                # can ever use the entry.
                $sidStates = @{}
                foreach ($principal in $principals) {
                    $sidText = ([string]$principal).Trim()
                    if ($sidText -match $inertPattern) { continue }
                    if ($sidText -match '^S-1-') { $sidStates[$sidText] = Get-UnresolvedSIDState -SID $sidText -ConnectionParams $connectionParams }
                }

                # Neither an inert entry nor a deleted principal lets anybody delegate.
                $livePrincipals = @($principals | Where-Object {
                    $liveText = ([string]$_).Trim()
                    ($liveText -notmatch $inertPattern) -and -not ($sidStates.ContainsKey($liveText) -and $sidStates[$liveText].State -eq 'Deleted')
                })
                $delegatesNobody = $emptyDescriptor -or ($principals.Count -gt 0 -and $livePrincipals.Count -eq 0)

                if ($targetIsDC -and -not $delegatesNobody) {
                    $account | Add-Member -NotePropertyName 'rbcdTarget' -NotePropertyValue (
                        'Domain controller - whoever is listed below can request a ticket to it as any account, including a Domain Admin') -Force
                }

                $rbcdClass = 'Hint'
                if ($undecoded) {
                    $account | Add-Member -NotePropertyName 'rbcdPrincipalRisk' -NotePropertyValue (
                        'Unknown - the security descriptor could not be decoded, so who may delegate to this resource is not visible here') -Force
                } elseif ($emptyDescriptor) {
                    # A descriptor that allows nobody delegates nothing: a leftover of a
                    # removed configuration.
                    $account | Add-Member -NotePropertyName 'rbcdPrincipalRisk' -NotePropertyValue (
                        'None - the attribute is set and its descriptor allows nobody, which is a leftover rather than a delegation') -Force
                    $rbcdClass = 'Note'
                } else {
                    $risks = @()
                    foreach ($principal in $principals) {
                        $principalText = ([string]$principal).Trim()
                        if (-not $principalText) { continue }

                        if ($principalText -match $inertPattern) {
                            $inertName = $Matches[1]
                            $risks += "${inertName}: none - the entry carries generic rights only, which the KDC does not honour, so it delegates nothing"
                            continue
                        }

                        # $label names the entry in the risk text, $evalName is what is judged.
                        # They differ where an account holds the entry through sIDHistory.
                        $label = $principalText
                        $evalName = $principalText

                        # An entry that names only a SID - see $sidStates above.
                        if ($sidStates.ContainsKey($principalText)) {
                            $sidState = $sidStates[$principalText]
                            if ($sidState.State -eq 'Deleted') {
                                $risks += "${principalText}: deleted - no account holds this SID any more, so the entry delegates nothing"
                                continue
                            } elseif ($sidState.State -eq 'DeletedOrHidden') {
                                # An account that is not privileged cannot tell a deleted
                                # principal from one it may not read.
                                $risks += "${principalText}: deleted, or not visible to this account - who holds it cannot be told from here"
                                continue
                            } elseif ($sidState.State -eq 'SIDHistory') {
                                # That account receives the SID in its token: it holds the entry.
                                $label = "$principalText (in the sIDHistory of $($sidState.Carrier))"
                                $evalName = $sidState.Carrier
                            } elseif ($sidState.State -eq 'Present') {
                                # An object without a name - judged by its SID
                                $evalName = $sidState.SID
                            } elseif ($sidState.State -eq 'Foreign') {
                                # Possibly a real principal of a trusted domain. Worth naming:
                                # the entry may still grant delegation, and nobody can tell
                                # from the report who holds it.
                                $risks += "${principalText}: unresolved - a principal of another domain that may still hold the delegation"
                                $rbcdClass = 'Finding'
                                continue
                            } else {
                                $risks += "${principalText}: unresolved - a principal that could not be identified and may still hold the delegation"
                                $rbcdClass = 'Finding'
                                continue
                            }
                        }

                        $principalSID = $null
                        try { $principalSID = ConvertTo-SID -Identity $evalName } catch { }

                        if ($principalSID -and (Test-IsBroadTrustee -SID ([string]$principalSID))) {
                            # Everyone, Authenticated Users, Domain Users, Domain Computers:
                            # every member may impersonate any account to this resource.
                            $risks += "${label}: a broad group - every member of it can impersonate any account to this resource"
                            $rbcdClass = 'Finding'
                            continue
                        }

                        $verdict = $null
                        try {
                            $verdict = Test-IsExpectedInScope -Identity $evalName -Scope 'KerberosDelegation' -ReturnDetails
                        } catch {
                            Write-Log "[Get-ResourceBasedConstrainedDelegation] Scope check failed for '$evalName': $_"
                        }
                        if ($verdict -and $verdict.Severity -eq 'Expected') {
                            $risks += "${label}: expected - $($verdict.Reason)"
                            continue
                        }

                        # The kind of account decides (user decision). A computer or a service
                        # account is the front-end case RBCD is made for. A user account is
                        # not: whoever knows its password can ask for a ticket to this
                        # resource as any account.
                        $principalKind = 'Unknown'
                        if ($principalSID) {
                            $sidKey = [string]$principalSID
                            if (-not $principalKinds.ContainsKey($sidKey)) {
                                $principalKinds[$sidKey] = Get-RBCDPrincipalKind -SID $sidKey -ConnectionParams $connectionParams
                            }
                            $principalKind = $principalKinds[$sidKey]
                        }
                        switch ($principalKind) {
                            'User' {
                                $risks += "${label}: a user account - whoever knows its password can impersonate any account to this resource"
                                $rbcdClass = 'Finding'
                            }
                            'Computer' {
                                $risks += "${label}: a computer or service account - the front-end case RBCD is made for"
                            }
                            'Group' {
                                $risks += "${label}: a group - each of its members can impersonate any account to this resource"
                            }
                            default {
                                $risks += "${label}: unresolved - a principal that could not be identified and may still hold the delegation"
                                $rbcdClass = 'Finding'
                            }
                        }
                    }

                    if ($risks.Count -gt 0) {
                        $account | Add-Member -NotePropertyName 'rbcdPrincipalRisk' -NotePropertyValue $risks -Force
                    }
                    if ($delegatesNobody) { $rbcdClass = 'Note' }
                }

                # A domain controller as the resource outranks whatever the principals are -
                # as long as the descriptor lets anybody delegate at all.
                if ($targetIsDC -and -not $delegatesNobody) { $rbcdClass = 'Finding' }

                $judged += [PSCustomObject]@{ Account = $account; Class = $rbcdClass }
            }

            $leadClass = 'Note'
            if (@($judged | Where-Object { $_.Class -eq 'Finding' }).Count -gt 0) { $leadClass = 'Finding' }
            elseif (@($judged | Where-Object { $_.Class -eq 'Hint' }).Count -gt 0) { $leadClass = 'Hint' }
            Show-Line "Found $total account(s) with Resource-Based Constrained Delegation ($populations):" -Class $leadClass
            foreach ($entry in $judged) {
                Show-Object $entry.Account -Class $entry.Class
            }

        } catch {
            Write-Log "[Get-ResourceBasedConstrainedDelegation] Error: $_" -Level Error
            Show-Line "Error during check - resource-based constrained delegation could not be evaluated: $(Format-adPEASError $_)" -Class Finding
        }
    }

    end {
        Write-Log "[Get-ResourceBasedConstrainedDelegation] Check completed"
    }
}

function Get-RBCDPrincipalKind {
    <#
    .SYNOPSIS
    Whether a principal named in msDS-AllowedToActOnBehalfOfOtherIdentity is a user, a
    computer or service account, or a group.

    .DESCRIPTION
    By objectClass. Managed service accounts (sMSA, gMSA, dMSA) derive from computer and
    count as computers; inetOrgPerson derives from user and counts as a user.

    .PARAMETER SID
    The principal's SID.

    .PARAMETER ConnectionParams
    Domain, Server and Credential of the session.

    .OUTPUTS
    User, Computer, Group, or Unknown when the object could not be read.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$SID,

        [Parameter(Mandatory = $false)]
        [hashtable]$ConnectionParams = @{}
    )

    try {
        $principal = @(Get-DomainObject -LDAPFilter "(objectSid=$SID)" -Properties 'objectClass' @ConnectionParams)[0]
    } catch {
        Write-Log "[Get-RBCDPrincipalKind] Lookup of $SID failed: $_"
        return 'Unknown'
    }
    if (-not $principal) { return 'Unknown' }

    $classes = @($principal.objectClass | ForEach-Object { ([string]$_).ToLowerInvariant() })
    if ($classes -contains 'computer') { return 'Computer' }
    if ($classes -contains 'group') { return 'Group' }
    if ($classes -contains 'user') { return 'User' }
    return 'Unknown'
}