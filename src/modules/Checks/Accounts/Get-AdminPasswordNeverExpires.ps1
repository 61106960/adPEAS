function Get-AdminPasswordNeverExpires {
    <#
    .SYNOPSIS
    Detects privileged accounts with "Password never expires" flag set and stale passwords.

    .DESCRIPTION
    Lists the privileged accounts with DONT_EXPIRE_PASSWORD set. The candidates are the
    members of a privileged group and the accounts with adminCount=1; Test-IsPrivileged
    confirms each, so an orphaned adminCount is not reported.

    Every account found is a hint (user decision), in two groups: a password older than
    -PasswordAgeDays or of unknown age, and a newer one - an account that requires a smart
    card to log on as well: its NT hash does not roll while the password never expires.
    pwdLastSet 0 counts as unknown age: with the flag set it does not force a change at the
    next logon, the password keeps working and only its time is gone (measured).

    .PARAMETER Domain
    Target domain (optional, uses current domain if not specified)

    .PARAMETER Server
    Domain Controller to query (optional, uses auto-discovery if not specified)

    .PARAMETER Credential
    PSCredential object for authentication (optional, uses current user if not specified)

    .PARAMETER PasswordAgeDays
    Minimum password age in days to report (default: 365)

    .EXAMPLE
    Get-AdminPasswordNeverExpires

    .EXAMPLE
    Get-AdminPasswordNeverExpires -PasswordAgeDays 180

    .EXAMPLE
    Get-AdminPasswordNeverExpires -Domain "contoso.com" -Credential (Get-Credential)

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
        [System.Management.Automation.PSCredential]$Credential,

        [Parameter(Mandatory=$false)]
        [int]$PasswordAgeDays = 365
    )

    begin {
        Write-Log "[Get-AdminPasswordNeverExpires] Starting check"
    }

    process {
        try {
            # Build connection parameters (exclude PasswordAgeDays which is not a connection parameter)
            $connectionParams = @{}
            if ($Domain) { $connectionParams['Domain'] = $Domain }
            if ($Server) { $connectionParams['Server'] = $Server }
            if ($Credential) { $connectionParams['Credential'] = $Credential }

            # Ensure LDAP connection (displays error if needed)
            if (-not (Ensure-LDAPConnection @connectionParams)) {
                # Return without output to avoid redundant error display
                return
            }

            Show-SubHeader "Searching for privileged accounts with password never expires..." -ObjectType "PasswordNeverExpires"

            # Calculate FileTime for password age threshold
            $thresholdDate = (Get-Date).AddDays(-$PasswordAgeDays)
            $thresholdFileTime = $thresholdDate.ToFileTime()

            # The age is a grading, not an entry condition: the flag says the password will
            # never rotate, the age only how long that has been true. pwdLastSet 0 is no
            # exception: DONT_EXPIRE_PASSWD wins over it, so the password is not expired and
            # the logon works with it (measured) - it is a password of unknown age.

            Write-Log "[Get-AdminPasswordNeverExpires] Password age threshold: $PasswordAgeDays days (before $(Format-adPEASDate $thresholdDate 'yyyy-MM-dd'))"

            # The candidate set is membership in a privileged group OR adminCount=1, not
            # adminCount alone. AdminSDHolder does not protect every group adPEAS counts as
            # privileged or operator - Group Policy Creator Owners has no adminCount at all - and it
            # propagates hourly, so an account added this morning is not marked yet.
            $privilegedFilter = Get-PrivilegedAccountFilter -IncludeOperators @connectionParams
            $candidates = Get-DomainUser -PasswordNeverExpires -LDAPFilter $privilegedFilter -ShowOwner @connectionParams

            if (-not $candidates -or @($candidates).Count -eq 0) {
                Show-Line "No privileged account has 'password never expires' set" -Class Secure
                return
            }

            # Annotated, not filtered: without -IsActive or -IsInactive, -IncludeDetails
            # only adds ActivityDetails and passes everything through.
            $candidates = @($candidates | Test-AccountActivity -IncludeDetails)

            Write-Log "[Get-AdminPasswordNeverExpires] Found $(@($candidates).Count) candidate(s), verifying actual privilege status..."

            # Verify each candidate is actually privileged (not just orphaned adminCount).
            # A password older than the threshold, or of unknown age.
            $vulnerableAccounts = @()
            $unknownAgeCount = 0
            # The accounts that carry the flag but whose password is newer than the
            # threshold - reported, not dropped.
            $recentAccounts = @()
            $smartcardCount = 0
            $totalCandidates = @($candidates).Count
            $currentIndex = 0

            foreach ($user in $candidates) {
                $currentIndex++

                # Progress indicator for large candidate counts
                if ($totalCandidates -gt $Script:ProgressThreshold) {
                    Show-Progress -Activity "Verifying privileged accounts" `
                                 -Current $currentIndex `
                                 -Total $totalCandidates `
                                 -ObjectName $user.sAMAccountName
                }

                $privCheck = Test-IsPrivileged -Identity $user

                if ($privCheck.IsPrivileged -or $privCheck.Category -eq 'Operator') {
                    # Add privilege information to the user object
                    $user | Add-Member -NotePropertyName 'PrivilegedGroup' -NotePropertyValue $privCheck.MatchedGroup -Force
                    $user | Add-Member -NotePropertyName 'PrivilegeCategory' -NotePropertyValue $privCheck.Category -Force

                    # How long the password has already stood decides the grading, with a
                    # smart card as well: SMARTCARD_REQUIRED makes the password no logon
                    # credential, but the NT hash behind it rolls only when the password
                    # expires, so one extracted once stays valid for NTLM (user decision).
                    #
                    # ActivityDetails is asked for by name first. Under Set-StrictMode
                    # -Version Latest - which Pester applies - reading a property that is not
                    # there is an error rather than $null, and a missing annotation has to
                    # mean "age unknown", not a broken check.
                    $passwordDays = $null
                    if ($user.PSObject.Properties['ActivityDetails'] -and $user.ActivityDetails) {
                        $passwordDays = $user.ActivityDetails.DaysSincePasswordChange
                    }

                    if (@($user.userAccountControl) -contains 'SMARTCARD_REQUIRED') { $smartcardCount++ }
                    if ($null -eq $passwordDays) {
                        $unknownAgeCount++
                        $vulnerableAccounts += $user
                    }
                    elseif ($passwordDays -ge $PasswordAgeDays) {
                        $vulnerableAccounts += $user
                    }
                    else {
                        $recentAccounts += $user
                    }

                    Write-Log "[Get-AdminPasswordNeverExpires] Verified: $($user.sAMAccountName) is $($privCheck.Category) via $($privCheck.MatchedGroup)"
                } else {
                    Write-Log "[Get-AdminPasswordNeverExpires] Filtered out: $($user.sAMAccountName) has orphaned adminCount (Category: $($privCheck.Category))"
                }
            }

            # Clear progress bar
            if ($totalCandidates -gt $Script:ProgressThreshold) {
                Show-Progress -Activity "Verifying privileged accounts" -Completed
            }

            # Fine print first: a smart card does not make the flag harmless.
            if ($smartcardCount -gt 0) {
                Show-Line "$smartcardCount of the accounts below require a smart card - their NT hash does not roll either while the password never expires" -Class Note
            }

            # Hint, old passwords included (user decision): an indicator, not a weakness to
            # exploit on its own.
            if (@($vulnerableAccounts).Count -gt 0) {
                $ageText = "password > $PasswordAgeDays days old"
                if ($unknownAgeCount -gt 0) { $ageText = "password > $PasswordAgeDays days old or of unknown age" }
                Show-Line "Found $(@($vulnerableAccounts).Count) privileged account(s) with password never expires ($ageText):" -Class Hint

                foreach ($user in $vulnerableAccounts) {
                    $user | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'PasswordNeverExpires' -Force
                    Show-Object $user -Class Hint
                }
            }

            if (@($recentAccounts).Count -gt 0) {
                Show-Line "$(@($recentAccounts).Count) further privileged account(s) carry the flag with a password newer than $PasswordAgeDays days:" -Class Hint

                foreach ($user in $recentAccounts) {
                    $user | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'PasswordNeverExpires' -Force
                    Show-Object $user -Class Hint
                }
            }

            if (@($vulnerableAccounts).Count -eq 0 -and @($recentAccounts).Count -eq 0) {
                Show-Line "No privileged account has 'password never expires' set (filtered $(@($candidates).Count) candidate(s) with orphaned adminCount)" -Class Secure
            }

        } catch {
            Write-Log "[Get-AdminPasswordNeverExpires] Error: $_" -Level Error
            Show-Line "Error during check - privileged accounts whose password never expires could not be evaluated: $(Format-adPEASError $_)" -Class Finding
        }
    }

    end {
        Write-Log "[Get-AdminPasswordNeverExpires] Check completed"
    }
}
