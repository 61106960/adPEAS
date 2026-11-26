function Get-InactiveAdminAccounts {
    <#
    .SYNOPSIS
    Detects inactive privileged user accounts, and accounts that keep adminCount=1 without a
    privileged group.

    .DESCRIPTION
    Reads the enabled accounts that are a member of a privileged or operator group, or carry
    adminCount=1, and reports two things on two cards:

    - Privileged accounts without a logon within -InactiveDays (lastLogonTimestamp), and
      those that never logged on.
    - Accounts whose adminCount=1 no privileged or operator group explains - former admins
      that keep the AdminSDHolder ACL with inheritance disabled. Active or not: such an
      account is no privileged account, and its stale mark is the same either way.

    .PARAMETER Domain
    Target domain (optional, uses current domain if not specified)

    .PARAMETER Server
    Domain Controller to query (optional, uses auto-discovery if not specified)

    .PARAMETER Credential
    PSCredential object for authentication (optional, uses current user if not specified)

    .PARAMETER InactiveDays
    Number of days without login to consider an account inactive (default: 180). A full
    scan hands on its own -InactiveDays.

    .EXAMPLE
    Get-InactiveAdminAccounts

    .EXAMPLE
    Get-InactiveAdminAccounts -InactiveDays 90

    .NOTES
    Category: Accounts
    Author: Alexander Sturz (@_61106960_)
    Privileged Groups Checked: Uses Test-IsPrivileged with SID-based detection (language-independent)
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
        [int]$InactiveDays = 180
    )

    begin {
        Write-Log "[Get-InactiveAdminAccounts] Starting check"
    }

    process {
        try {
            # Not $PSBoundParameters: InactiveDays is no parameter of Ensure-LDAPConnection.
            $connectionParams = @{}
            if ($Domain) { $connectionParams['Domain'] = $Domain }
            if ($Server) { $connectionParams['Server'] = $Server }
            if ($Credential) { $connectionParams['Credential'] = $Credential }

            if (-not (Ensure-LDAPConnection @connectionParams)) {
                # Ensure-LDAPConnection has already shown the error
                return
            }

            Show-SubHeader "Searching for inactive privileged accounts (>$InactiveDays days)..." -ObjectType "InactiveAdmin"

            # Membership in a privileged group OR adminCount=1, not adminCount alone:
            # AdminSDHolder does not protect every group adPEAS counts as privileged or
            # operator (Group Policy Creator Owners never receives adminCount), and SDProp
            # runs hourly, so a recent addition is not marked yet.
            # -Enabled on purpose: disabling a former admin is good practice, not a finding.
            # Who can re-enable one is a question of rights on the object, which
            # Get-NonDefaultUserOwners answers - it reads disabled accounts for that reason.
            $privilegedFilter = Get-PrivilegedAccountFilter -IncludeOperators @connectionParams
            $adminAccounts = @(Get-DomainUser -Enabled -LDAPFilter $privilegedFilter @connectionParams)

            # A candidate that only adminCount brought in is no privileged account, active or
            # not: it goes to a card of its own instead of being counted as an inactive admin.
            $privilegedAccounts = @()
            $orphanedAccounts = @()
            foreach ($account in $adminAccounts) {
                if (Test-OrphanedAdminCount -Account $account) { $orphanedAccounts += $account }
                else { $privilegedAccounts += $account }
            }

            $inactiveAccounts = @()
            $totalInactive = 0

            if ($privilegedAccounts.Count -gt 0) {
                # Two passes: Test-AccountActivity leaves a never-logged-on account out of
                # -IsInactive and reports it under -NeverLoggedIn. A privileged account that
                # was created and never used is the extreme case of inactive.
                $inactiveAdmins = @($privilegedAccounts | Test-AccountActivity -IsInactive -InactiveDays $InactiveDays -IncludeDetails)
                $inactiveAdmins += @($privilegedAccounts | Test-AccountActivity -NeverLoggedIn -IncludeDetails)
                # No dedupe: both passes decide by the same timestamp, so no account is in both.
                $totalInactive = $inactiveAdmins.Count
                $currentIndex = 0

                foreach ($account in $inactiveAdmins) {
                    $currentIndex++
                    if ($totalInactive -gt $Script:ProgressThreshold) {
                        Show-Progress -Activity "Processing inactive admin accounts" -Current $currentIndex -Total $totalInactive -ObjectName $account.sAMAccountName
                    }
                    $account | Add-Member -NotePropertyName 'daysSinceLastLogon' -NotePropertyValue $account.ActivityDetails.DaysSinceActivity -Force

                    # Said rather than implied: a never-logged-on account has no "days since".
                    if ($null -eq $account.ActivityDetails.DaysSinceActivity) {
                        $account | Add-Member -NotePropertyName 'neverLoggedOn' -NotePropertyValue 'The account has never logged on - it was created and not used' -Force
                    }
                    $inactiveAccounts += $account
                }
            }

            if ($totalInactive -gt $Script:ProgressThreshold) {
                Show-Progress -Activity "Processing inactive admin accounts" -Completed
            }

            if (@($inactiveAccounts).Count -gt 0) {
                Show-Line "Found $(@($inactiveAccounts).Count) inactive privileged account(s) (>$InactiveDays days):" -Class Finding

                foreach ($account in $inactiveAccounts) {
                    $account | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'InactiveAdmin' -Force
                    Show-Object $account -Class Finding
                }
            } else {
                Show-Line "No inactive privileged accounts found" -Class Secure
            }

            Show-SubHeader "Searching for accounts that keep adminCount=1 without a privileged group..." -ObjectType "OrphanedAdminCount"
            if ($orphanedAccounts.Count -gt 0) {
                Show-Line "Found $($orphanedAccounts.Count) enabled account(s) with adminCount=1 and no privileged group:" -Class Hint
                foreach ($account in $orphanedAccounts) {
                    $account | Add-Member -NotePropertyName 'isOrphaned' -NotePropertyValue $true -Force
                    $account | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'OrphanedAdminCount' -Force
                    Show-Object $account -Class Hint
                }
            } else {
                Show-Line "No enabled account keeps adminCount=1 without a privileged group" -Class Secure
            }

        } catch {
            Write-Log "[Get-InactiveAdminAccounts] Error: $_" -Level Error
            Show-Line "Error during check - inactive privileged accounts could not be evaluated: $(Format-adPEASError $_)" -Class Finding
        }
    }

    end {
        Write-Log "[Get-InactiveAdminAccounts] Check completed"
    }
}

<#
.SYNOPSIS
    Whether an account's adminCount=1 is left over: no privileged or operator group
    explains it.

.DESCRIPTION
    SID-based through Test-IsPrivileged, so independent of the directory language. The
    primary group counts: primaryGroupID puts the group's RID in the token but appears in
    no memberOf attribute, so a Domain Admin by primary group would otherwise look
    orphaned. An account without adminCount=1 is never orphaned: the candidate filter
    brought it in by a membership the directory resolved, nested or not.
#>
function Test-OrphanedAdminCount {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] $Account)

    # Read by name: under Set-StrictMode -Version Latest (Pester) a missing property is an
    # error, and a missing attribute means no adminCount and no primary-group privilege.
    $adminCount = if ($Account.PSObject.Properties['adminCount']) { [string]$Account.adminCount } else { '' }
    if ($adminCount -ne '1') { return $false }

    $primaryRID = if ($Account.PSObject.Properties['primaryGroupID']) { [string]$Account.primaryGroupID } else { '' }
    if ($primaryRID -and $Script:LDAPContext.DomainSID) {
        $primaryCheck = Test-IsPrivileged -Identity "$($Script:LDAPContext.DomainSID)-$primaryRID" -IncludeOperators
        if ($primaryCheck.Category -in @('Privileged', 'Operator')) { return $false }
    }

    $memberOf = if ($Account.PSObject.Properties['memberOf']) { @($Account.memberOf) } else { @() }
    foreach ($groupDN in $memberOf) {
        # 'Operator' counts: the candidate filter includes operators, and Test-IsPrivileged
        # answers the four operator groups with IsPrivileged = $false.
        $category = (Test-IsPrivileged -Identity $groupDN -IncludeOperators).Category
        if ($category -in @('Privileged', 'Operator')) { return $false }
    }
    return $true
}
