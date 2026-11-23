function Get-InactiveAdminAccounts {
    <#
    .SYNOPSIS
    Detects inactive privileged user accounts (adminCount=1).

    .DESCRIPTION
    Identifies privileged user accounts (adminCount=1) that have been inactive for an extended period based on lastLogonTimestamp.
    Also detects orphaned admin accounts: accounts with adminCount=1 but no current privileged group memberships (former admins with AdminSDHolder protection).

    .PARAMETER Domain
    Target domain (optional, uses current domain if not specified)

    .PARAMETER Server
    Domain Controller to query (optional, uses auto-discovery if not specified)

    .PARAMETER Credential
    PSCredential object for authentication (optional, uses current user if not specified)

    .PARAMETER InactiveDays
    Number of days without login to consider an account inactive (default: 180)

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
            $adminAccounts = Get-DomainUser -Enabled -LDAPFilter $privilegedFilter @connectionParams

            $inactiveAccounts = @()

            if ($adminAccounts) {
                # Two passes: Test-AccountActivity leaves a never-logged-on account out of
                # -IsInactive and reports it under -NeverLoggedIn. A privileged account that
                # was created and never used is the extreme case of inactive.
                $inactiveAdmins = @($adminAccounts | Test-AccountActivity -IsInactive -InactiveDays $InactiveDays -IncludeDetails)
                $inactiveAdmins += @($adminAccounts | Test-AccountActivity -NeverLoggedIn -IncludeDetails)
                # No dedupe: both passes decide by the same timestamp, so no account is in both.
                $inactiveAdmins = @($inactiveAdmins)
                $totalInactive = $inactiveAdmins.Count
                $currentIndex = 0

                foreach ($account in $inactiveAdmins) {
                    $currentIndex++
                    if ($totalInactive -gt $Script:ProgressThreshold) { 
                        Show-Progress -Activity "Processing inactive admin accounts" -Current $currentIndex -Total $totalInactive -ObjectName $account.sAMAccountName
                    }
                    $daysSinceLogon = $account.ActivityDetails.DaysSinceActivity

                    # Orphaned = a left-over adminCount without any privileged membership.
                    # SID-based through Test-IsPrivileged, so independent of the directory language.
                    $privilegedGroups = @()
                    $isOrphaned = $true

                    # The primary group first: primaryGroupID puts the group's RID in the token
                    # but appears in no memberOf attribute, so a Domain Admin by primary group
                    # would otherwise look orphaned.
                    # Read by name: under Set-StrictMode -Version Latest (Pester) a missing
                    # property is an error, and a missing attribute means no primary-group privilege.
                    $primaryRID = $null
                    if ($account.PSObject.Properties['primaryGroupID']) {
                        $primaryRID = [string]$account.primaryGroupID
                    }
                    if ($primaryRID -and $Script:LDAPContext.DomainSID) {
                        $primarySID = "$($Script:LDAPContext.DomainSID)-$primaryRID"
                        $primaryCheck = Test-IsPrivileged -Identity $primarySID -IncludeOperators
                        if ($primaryCheck.Category -in @('Privileged', 'Operator')) {
                            $primaryName = [string]$primaryCheck.MatchedGroup
                            if (-not $primaryName) { $primaryName = $primarySID }
                            $privilegedGroups += [PSCustomObject]@{
                                Name        = $primaryName
                                SID         = $primarySID
                                DisplayText = $primaryName
                            }
                            $isOrphaned = $false
                        }
                    }

                    if ($account.memberOf) {
                        foreach ($groupDN in $account.memberOf) {
                            # Test-IsPrivileged accepts DN and resolves to SID internally
                            $category = (Test-IsPrivileged -Identity $groupDN -IncludeOperators).Category
                            # 'Operator' counts: the candidate filter includes operators, and
                            # Test-IsPrivileged answers the four operator groups with
                            # IsPrivileged = $false, so IsPrivileged alone would call them orphaned.
                            if ($category -in @('Privileged', 'Operator')) {
                                $groupName = if ($groupDN -match '^CN=([^,]+)') { $matches[1] } else { $groupDN }
                                $groupSID = ConvertTo-SID -Identity $groupDN

                                $privilegedGroups += [PSCustomObject]@{
                                    Name = $groupName
                                    SID = $groupSID
                                    DisplayText = $groupName
                                }
                                $isOrphaned = $false
                            }
                        }
                    }

                    # privilegedGroups is not attached: memberOf already shows the membership.
                    $account | Add-Member -NotePropertyName 'daysSinceLastLogon' -NotePropertyValue $daysSinceLogon -Force
                    $account | Add-Member -NotePropertyName 'isOrphaned' -NotePropertyValue $isOrphaned -Force

                    # Said rather than implied: a never-logged-on account has no "days since".
                    if ($null -eq $daysSinceLogon) {
                        $account | Add-Member -NotePropertyName 'neverLoggedOn' -NotePropertyValue 'The account has never logged on - it was created and not used' -Force
                    }


                    $inactiveAccounts += $account
                }
            }

            if ($totalInactive -gt $Script:ProgressThreshold) {
                Show-Progress -Activity "Processing inactive admin accounts" -Completed
            }

            if (@($inactiveAccounts).Count -gt 0) {
                $orphanedCount = @($inactiveAccounts | Where-Object { $_.isOrphaned }).Count
                $orphanedInfo = if ($orphanedCount -gt 0) { ", $orphanedCount orphaned (adminCount=1 but no privileged groups)" } else { "" }
                Show-Line "Found $(@($inactiveAccounts).Count) inactive privileged account(s) (>$InactiveDays days$orphanedInfo):" -Class Finding

                foreach ($account in $inactiveAccounts) {
                    $account | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'InactiveAdmin' -Force
                    Show-Object $account -Class Finding
                }
            } else {
                Show-Line "No inactive privileged accounts found" -Class Secure
            }

        } catch {
            Write-Log "[Get-InactiveAdminAccounts] Error: $_" -Level Error
            Show-Line "Error during check - inactive privileged accounts could not be evaluated: $_" -Class Finding
        }
    }

    end {
        Write-Log "[Get-InactiveAdminAccounts] Check completed"
    }
}
