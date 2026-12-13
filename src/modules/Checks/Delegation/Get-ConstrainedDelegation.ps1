function Get-DelegationTargetHost {
    <#
    .SYNOPSIS
    Returns the host out of an SPN held in msDS-AllowedToDelegateTo.

    .DESCRIPTION
    An SPN is "service/host", optionally followed by ":port" and by "/servicename".
    Only the host part decides whether a delegation target is a Domain Controller,
    so that is all this returns; the caller compares it against the known DC names.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory=$false)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$SPN
    )

    if ([string]::IsNullOrWhiteSpace($SPN)) { return $null }

    $slash = $SPN.IndexOf('/')
    if ($slash -lt 0) { return $null }

    # Not $host - that is the automatic variable holding the PowerShell host object.
    $targetHost = $SPN.Substring($slash + 1)

    # Cut the instance port and the trailing service name, whichever comes first.
    $cut = $targetHost.IndexOfAny([char[]]@(':', '/'))
    if ($cut -ge 0) { $targetHost = $targetHost.Substring(0, $cut) }

    if ([string]::IsNullOrWhiteSpace($targetHost)) { return $null }
    return $targetHost.Trim()
}

function Get-ConstrainedDelegation {
    <#
    .SYNOPSIS
    Identifies accounts with Constrained Delegation enabled.

    .DESCRIPTION
    Detects computer and user accounts configured with Constrained Delegation, which allows a service to impersonate users to specific services only.

    Two Types of Constrained Delegation:
    1. Standard Constrained Delegation (msDS-AllowedToDelegateTo attribute)
       - Requires user to authenticate with Kerberos
       - Delegation limited to specific SPNs
    2. Protocol Transition (TRUSTED_TO_AUTH_FOR_DELEGATION flag)
       - Allows delegation without Kerberos authentication from user
       - Service can accept non-Kerberos authentication and still delegate
       - Higher security risk

    Two things raise an account above the rest of the list.

    A target on a Domain Controller is a direct path to Domain Admin, and it is matched
    on the host rather than on the service class. Restricting the service class is not a
    control: S4U2Proxy hands back a ticket encrypted with the target host's account key,
    and every SPN registered to that account shares that key, so a ticket obtained for
    time/DC01 can be rewritten to ldap/DC01 and will decrypt. Delegation to any SPN on a
    Domain Controller is therefore worth as much to an attacker as delegation to ldap.

    An account carrying TRUSTED_TO_AUTH_FOR_DELEGATION with no target list at all is
    reported too. It is not reachable through msDS-AllowedToDelegateTo and so falls
    outside the query above, but the flag still buys a forwardable S4U2Self ticket for
    any user against the account's own services, and set on its own it is far more often
    a leftover or a foothold than a configuration anybody intended.

    .PARAMETER Domain
    Target domain (optional, uses current domain if not specified)

    .PARAMETER Server
    Domain Controller to query (optional, uses auto-discovery if not specified)

    .PARAMETER Credential
    PSCredential object for authentication (optional, uses current user if not specified)

    .EXAMPLE
    Get-ConstrainedDelegation

    .EXAMPLE
    Get-ConstrainedDelegation -Domain "contoso.com" -Credential (Get-Credential)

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
        Write-Log "[Get-ConstrainedDelegation] Starting check"
    }

    process {
        try {
            # Ensure LDAP connection (displays error if needed)
            if (-not (Ensure-LDAPConnection @PSBoundParameters)) {
                return
            }

            Show-SubHeader "Searching for accounts with Constrained Delegation..." -ObjectType "ConstrainedDelegation"

            $constrainedComputers = @(Get-DomainComputer -Constrained -Enabled -ShowOwner @PSBoundParameters)
            $constrainedUsers = @(Get-DomainUser -Constrained -Enabled -ShowOwner @PSBoundParameters)
            # Managed service accounts fall out of both base filters - objectCategory is
            # single-valued and theirs is ms-DS-Group-Managed-Service-Account - and a gMSA
            # is exactly the kind of account delegation gets configured on.
            $constrainedMSAs = @(Get-DomainUser -GMSA -Constrained -Enabled -ShowOwner @PSBoundParameters)

            # Protocol transition with no target list at all. Filtered on the server rather
            # than with Where-Object, and kept apart from the two queries above because
            # msDS-AllowedToDelegateTo is exactly what these accounts do not have.
            #
            # A read-only domain controller fills this condition exactly, by design: its
            # userAccountControl is WORKSTATION_TRUST_ACCOUNT + TRUSTED_TO_AUTH_FOR_DELEGATION
            # + PARTIAL_SECRETS_ACCOUNT, and it has no msDS-AllowedToDelegateTo. So every RODC
            # in every domain was reported as a red delegation anomaly, with the remediation
            # "clear the flag if delegation is not in use" - which, carried out on an RODC,
            # breaks the RODC. It also buried what this bucket exists for: an ordinary server
            # with protocol transition and no target.
            #
            # The two markers are the ones Get-DomainComputer's own -DomainController switch
            # already uses: PARTIAL_SECRETS_ACCOUNT (0x4000000) and the Read-only Domain
            # Controllers primary group. Excluded server-side, so the count in the summary
            # line is right as well.
            $noTargetFilter = '(&(!(msDS-AllowedToDelegateTo=*))(!(userAccountControl:1.2.840.113556.1.4.803:=67108864))(!(primaryGroupID=521)))'
            $transitionOnlyComputers = @(Get-DomainComputer -TrustedToAuth -Enabled -ShowOwner -LDAPFilter $noTargetFilter @PSBoundParameters)
            $transitionOnlyUsers = @(Get-DomainUser -TrustedToAuth -Enabled -ShowOwner -LDAPFilter $noTargetFilter @PSBoundParameters)
            $transitionOnlyMSAs = @(Get-DomainUser -GMSA -TrustedToAuth -Enabled -ShowOwner -LDAPFilter $noTargetFilter @PSBoundParameters)

            foreach ($account in ($transitionOnlyComputers + $transitionOnlyUsers + $transitionOnlyMSAs)) {
                $account | Add-Member -NotePropertyName 'DelegationAnomaly' `
                    -NotePropertyValue 'Protocol transition enabled without any delegation target' -Force
            }

            # Named on the row, because a delegation finding on something that is neither a
            # server nor a user account leaves a reader guessing which it is.
            foreach ($account in ($constrainedMSAs + $transitionOnlyMSAs)) {
                $account | Add-Member -NotePropertyName 'accountKind' `
                    -NotePropertyValue 'Managed service account' -Force
            }

            # Combine results
            $constrainedAccounts = $constrainedComputers + $constrainedUsers + $constrainedMSAs +
                                   $transitionOnlyComputers + $transitionOnlyUsers + $transitionOnlyMSAs

            if (@($constrainedAccounts).Count -eq 0) {
                Show-Line "No accounts with Constrained Delegation found" -Class "Secure"
                return
            }

            # Which delegation targets are Domain Controllers. One query for the whole
            # check, and only the names are read - these objects are never displayed, so
            # -Properties here is the internal-use case, not the display path.
            $dcNames = @{}
            $dcSPNs = @{}
            try {
                foreach ($dc in @(Get-DomainComputer -DomainController -Properties 'dNSHostName', 'sAMAccountName', 'name', 'servicePrincipalName' @PSBoundParameters)) {
                    foreach ($candidate in @($dc.dNSHostName, $dc.name, ($dc.sAMAccountName -replace '\$$', ''))) {
                        if (-not [string]::IsNullOrWhiteSpace($candidate)) {
                            $dcNames[$candidate.Trim()] = $true
                        }
                    }
                    # The KDC finds a target SPN on the account that registered it, and a
                    # DC registers SPNs whose host is none of its names -
                    # ldap/<DSA GUID>._msdcs.<forest>, the replication SPN
                    # E3514235-4B06-11D1-AB04-00C04FC2DCD2/<DSA GUID>/<domain> - so those count
                    # as they stand. HOST/<name> stands for every service class sPNMappings
                    # maps to it (cifs, http, ...), so its name counts like the DC's own,
                    # an alias from msDS-AdditionalDnsHostName included.
                    foreach ($registered in @($dc.servicePrincipalName)) {
                        $registeredSPN = ([string]$registered).Trim()
                        if (-not $registeredSPN) { continue }
                        $dcSPNs[$registeredSPN] = $true
                        if ($registeredSPN -like 'HOST/*') {
                            $registeredHost = Get-DelegationTargetHost -SPN $registeredSPN
                            if ($registeredHost) { $dcNames[$registeredHost] = $true }
                        }
                    }
                }
            } catch {
                Write-Log "[Get-ConstrainedDelegation] Could not enumerate Domain Controllers: $_" -Level Warning
            }

            # A failed DC lookup must not quietly downgrade every finding to "no DC target",
            # which would read as a clean result. Say so instead.
            if ($dcNames.Count -eq 0) {
                Show-Line "Domain Controllers could not be enumerated - delegation targets are not checked against them" -Class "Note"
            } else {
                foreach ($account in $constrainedAccounts) {
                    $targetsOnDC = @(
                        foreach ($spn in @($account.'msDS-AllowedToDelegateTo')) {
                            $targetHost = Get-DelegationTargetHost -SPN $spn
                            if (($targetHost -and $dcNames.ContainsKey($targetHost)) -or $dcSPNs.ContainsKey(([string]$spn).Trim())) { $spn }
                        }
                    )
                    if ($targetsOnDC.Count -gt 0) {
                        $account | Add-Member -NotePropertyName 'DelegationTargetsOnDC' -NotePropertyValue $targetsOnDC -Force
                    }
                }
            }

            # Counted by kind. A managed service account has objectClass computer, and is
            # named apart as the rows name it. A target on a Domain Controller and protocol
            # transition without a target are rows of each account, not lines of the card.
            $totalComputers = 0
            $totalUsers = 0
            $totalMSAs = 0
            $totalProtocolTransition = 0

            foreach ($account in $constrainedAccounts) {
                if ([string]$account.accountKind -eq 'Managed service account') {
                    $totalMSAs++
                } elseif ($account.objectClass -icontains "computer") {
                    $totalComputers++
                } else {
                    $totalUsers++
                }
                if (@($account.userAccountControl) -contains "TRUSTED_TO_AUTH_FOR_DELEGATION") {
                    $totalProtocolTransition++
                }
            }

            $total = @($constrainedAccounts).Count
            $populations = "$totalComputers computers, $totalUsers users"
            if ($totalMSAs -gt 0) { $populations = "$populations, $totalMSAs managed service accounts" }
            Show-Line "Found $total account(s) with Constrained Delegation ($populations, $totalProtocolTransition with Protocol Transition):" -Class "Finding"

            $totalAccounts = @($constrainedAccounts).Count
            $currentIndex = 0
            foreach ($account in $constrainedAccounts) {
                $currentIndex++
                if ($totalAccounts -gt $Script:ProgressThreshold) { Show-Progress -Activity "Analyzing constrained delegation" -Current $currentIndex -Total $totalAccounts -ObjectName $account.sAMAccountName }
                # Add type marker for HTML report
                $account | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'ConstrainedDelegation' -Force
                Show-Object $account -Class Finding
            }
            if ($totalAccounts -gt $Script:ProgressThreshold) { Show-Progress -Activity "Analyzing constrained delegation" -Completed }

        } catch {
            Write-Log "[Get-ConstrainedDelegation] Error: $_" -Level Error
            Show-Line "Error during check - constrained delegation could not be evaluated: $(Format-adPEASError $_)" -Class Finding
        }
    }

    end {
        Write-Log "[Get-ConstrainedDelegation] Check completed"
    }
}
