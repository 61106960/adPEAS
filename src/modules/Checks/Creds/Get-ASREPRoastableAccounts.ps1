function Get-ASREPRoastableAccounts {
    <#
    .SYNOPSIS
    Detects user accounts vulnerable to AS-REP Roasting attacks.

    .DESCRIPTION
    Identifies user accounts with "Do not require Kerberos preauthentication" enabled (userAccountControl flag DONT_REQ_PREAUTH / 4194304).
    AS-REP Roasting allows attackers to request AS-REP responses without valid credentials, which can then be cracked offline to recover plaintext passwords.

    .PARAMETER Domain
    Target domain (optional, uses current domain if not specified)

    .PARAMETER Server
    Domain Controller to query (optional, uses auto-discovery if not specified)

    .PARAMETER Credential
    PSCredential object for authentication (optional, uses current user if not specified)

    .PARAMETER OPSEC
    When enabled, skips active AS-REP hash extraction (Kerberos AS-REQ without pre-authentication).
    Detection of vulnerable accounts via LDAP query is always performed (passive).
    Use this in environments where Kerberos traffic is monitored.

    .PARAMETER NoSecrets
    Sends no AS-REQ, so no hash is extracted: the accounts are listed and rated as without
    it.

    .EXAMPLE
    Get-ASREPRoastableAccounts

    .EXAMPLE
    Get-ASREPRoastableAccounts -NoSecrets

    .EXAMPLE
    Get-ASREPRoastableAccounts -Domain "contoso.com" -Credential (Get-Credential)

    .NOTES
    Category: Creds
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
        [switch]$OPSEC,

        [Parameter(Mandatory=$false)]
        [switch]$NoSecrets
    )

    begin {
        Write-Log "[Get-ASREPRoastableAccounts] Starting AS-REP Roastable accounts check"
    }

    process {
        try {
            # Connection parameters only - Ensure-LDAPConnection takes neither -OPSEC nor -NoSecrets
            $connectionParams = @{}
            if ($Domain) { $connectionParams['Domain'] = $Domain }
            if ($Server) { $connectionParams['Server'] = $Server }
            if ($Credential) { $connectionParams['Credential'] = $Credential }

            # Ensure LDAP connection (displays error if needed)
            if (-not (Ensure-LDAPConnection @connectionParams)) {
                return
            }

            Show-SubHeader "Searching for AS-REP Roastable accounts (DONT_REQ_PREAUTH)..." -ObjectType "ASREPRoastable"

            # -Enabled for the same reason Get-KerberoastableAccounts uses it: a disabled
            # account cannot be roasted, the KDC answers KDC_ERR_CLIENT_REVOKED, and
            # reporting it is noise that hides the accounts an attacker can actually use.
            # An expired account gets the same answer (measured): no hash, and no
            # Kerberoasting through it either. Left out the same way (user decision).
            # Never expiring is 0, no value, or 0x7FFFFFFFFFFFFFFF, which is above any time.
            $nowFileTime = (Get-adPEASReferenceTime).ToFileTime()
            $notExpiredFilter = "(|(!(accountExpires=*))(accountExpires=0)(accountExpires>=$nowFileTime))"
            $asrepRoastableUsers = @(Get-DomainUser -PreauthNotRequired -Enabled -LDAPFilter $notExpiredFilter -ShowOwner @connectionParams)

            # And the managed service accounts. objectCategory is single-valued and carries
            # the most specific class, so an MSA is neither (objectCategory=person) nor
            # (objectCategory=computer) and is outside both base filters - while
            # DONT_REQUIRE_PREAUTH on an MSA is the same AS-REP roast as on any account.
            # Its password is 240 random bytes, which makes its own hash impractical to
            # crack: the account is damped to a hint below, unless it opens Kerberoasting
            # for everybody, which needs no crack at all.
            $asrepRoastableMSAs = @(Get-DomainUser -GMSA -PreauthNotRequired -Enabled -LDAPFilter $notExpiredFilter -ShowOwner @connectionParams)
            foreach ($msa in $asrepRoastableMSAs) {
                $msa | Add-Member -NotePropertyName 'accountKind' -NotePropertyValue 'Managed service account' -Force
            }
            $asrepRoastableUsers = @($asrepRoastableUsers) + @($asrepRoastableMSAs)

            if (@($asrepRoastableUsers).Count -gt 0) {
                # Kerberoasting without pre-authentication: an account that needs none lets
                # anybody send an AS-REQ for it whose service name is any account with an
                # SPN, and the KDC answers with a service ticket encrypted with that
                # account's key. Every account below therefore makes every kerberoastable
                # account roastable without any credentials - said on each of them, since
                # removing the last one is what closes the path. Counted with the kerberoast
                # check's own filter; -Properties because only the number is used here.
                $domainSIDForRoast = $Script:LDAPContext['DomainSID']
                $krbtgtExclusion = if ($domainSIDForRoast) {
                    "(&(!(objectSid=$domainSIDForRoast-502))(!(msDS-SecondaryKrbTgtNumber=*)))"
                } else {
                    "(&(!(samAccountName=krbtgt))(!(msDS-SecondaryKrbTgtNumber=*)))"
                }
                $spnAccounts = @(Get-DomainUser -SPN -Enabled -LDAPFilter $krbtgtExclusion -Properties 'sAMAccountName' @connectionParams)

                # Which of them is in Protected Users. One query for the whole check, and
                # only when there is something to annotate.
                #
                # Protected Users does not force pre-authentication - that is not among the
                # documented effects of the group - so a member with DONT_REQ_PREAUTH still
                # answers with an AS-REP. What the group does is forbid RC4, so that AS-REP
                # comes back AES-encrypted: far slower to crack, not unobtainable.
                $protectedSIDs = @{}
                try {
                    $domainSID = $Script:LDAPContext.DomainSID
                    if ($domainSID) {
                        $protectedGroup = @(Get-DomainGroup -Identity "$domainSID-525" @connectionParams)[0]
                        if ($protectedGroup -and $protectedGroup.distinguishedName) {
                            # Recursively, and over every object class, the way
                            # Get-ProtectedUsersStatus asks: the group takes effect through
                            # the token, so a nested group protects its members exactly as a
                            # direct membership does. Escape-LDAPFilterDN because a group DN
                            # holding a parenthesis otherwise produces a filter the server
                            # rejects.
                            $escapedProtectedDN = Escape-LDAPFilterDN -DistinguishedName ([string]$protectedGroup.distinguishedName)
                            foreach ($protectedObj in @(Get-DomainObject -LDAPFilter "(memberOf:1.2.840.113556.1.4.1941:=$escapedProtectedDN)" -Properties 'objectSid' @connectionParams)) {
                                if ($protectedObj.objectSid) { $protectedSIDs[[string]$protectedObj.objectSid] = $true }
                            }
                        }
                    }
                } catch {
                    # A group that does not exist is not an error - below Domain Functional
                    # Level 2012 R2 there is none, and then no account can be a member.
                    Write-Log "[Get-ASREPRoastableAccounts] Protected Users membership could not be read: $_" -Level Warning
                    Show-Line "Protected Users membership could not be read - members are not marked below" -Class "Note"
                }

                $canTestASREPRoast = -not ($OPSEC -or $NoSecrets)

                # Above the headline, with the Protected Users line: in the HTML report the
                # line directly over the first object is the headline.
                if ($OPSEC) {
                    Show-Line "Skipping hash extraction (OPSEC mode)" -Class "Note"
                } elseif ($NoSecrets) {
                    Show-Line "Skipping hash extraction (NoSecrets mode)" -Class "Note"
                }

                $rows = @()
                $totalUsers = @($asrepRoastableUsers).Count
                $currentIndex = 0
                foreach ($user in $asrepRoastableUsers) {
                    $currentIndex++
                    if ($totalUsers -gt $Script:ProgressThreshold) { Show-Progress -Activity "Analyzing AS-REP Roastable accounts" -Current $currentIndex -Total $totalUsers -ObjectName $user.sAMAccountName }
                    # If testing enabled, perform AS-REP Roast and add hash as attribute
                    if ($canTestASREPRoast) {
                        $testDomain = if ($Domain) { $Domain } else { $Script:LDAPContext.Domain }
                        $testDC = if ($Server) { $Server } else { $Script:LDAPContext.Server }

                        # Per account: an exception that reached the outer catch would drop
                        # every account after the failing one, and the partial result would
                        # look complete.
                        $roastResult = $null
                        try {
                            $roastResult = Invoke-ASREPRoast -SAMAccountName $user.sAMAccountName -Domain $testDomain -DomainController $testDC
                        } catch {
                            Write-Log "[Get-ASREPRoastableAccounts] AS-REP roast failed for $($user.sAMAccountName): $_"
                            $user | Add-Member -NotePropertyName 'ASREPRoastError' -NotePropertyValue "Failed: $_" -Force
                        }

                        if ($null -eq $roastResult) { $roastResult = [PSCustomObject]@{ Success = $false; Hash = $null; Error = $null } }

                        if ($roastResult.Success -and $roastResult.Hash) {
                            # From the central table, by the AS-REP column: 19600 and 19700
                            # are the TGS-REP modes for etypes 17 and 18 and cannot parse an
                            # AS-REP hash ("Token length exception"). An etype without a mode
                            # there, DES included, gets no mode rather than a wrong one.
                            $hashcatMode = $null
                            if ($null -ne $roastResult.EncryptionType -and
                                $Script:KERBEROS_ENCRYPTION_TYPES.ContainsKey([int]$roastResult.EncryptionType)) {
                                $hashcatMode = $Script:KERBEROS_ENCRYPTION_TYPES[[int]$roastResult.EncryptionType].HashcatModeASREP
                            }

                            # Add hash info as attributes to the user object
                            $hashLabel = "Hashcat mode not available for $($roastResult.EncryptionTypeName) AS-REP - crack with a tool that reads this etype"
                            if ($null -ne $hashcatMode) {
                                $hashLabel = "Hashcat (mode $hashcatMode, $($roastResult.EncryptionTypeName))"
                            }
                            $user | Add-Member -NotePropertyName 'ASREPRoastingHash' -NotePropertyValue $roastResult.Hash -Force
                            $user | Add-Member -NotePropertyName 'ASREPRoastingHashType' -NotePropertyValue $hashLabel -Force
                            $user | Add-Member -NotePropertyName 'ASREPRoastEncryption' -NotePropertyValue $roastResult.EncryptionType -Force
                        }
                        elseif ($roastResult.Error) {
                            $user | Add-Member -NotePropertyName 'ASREPRoastError' -NotePropertyValue "Failed: $($roastResult.Error)" -Force
                        }
                    }

                    # Same reasoning as in Get-KerberoastableAccounts: the hash of a
                    # privileged account is worth incomparably more than that of a service
                    # account, and AS-REP roasting needs no credentials at all to obtain it.
                    $privileged = Test-IsPrivileged -Identity $user -IncludeOperators
                    if ($privileged -and $privileged.IsPrivileged) {
                        $user | Add-Member -NotePropertyName 'PrivilegedRoastTarget' `
                            -NotePropertyValue $privileged.Reason -Force
                    }

                    if ($user.objectSid -and $protectedSIDs.ContainsKey([string]$user.objectSid)) {
                        $user | Add-Member -NotePropertyName 'protectedUsersMember' -NotePropertyValue (
                            'Yes - RC4 is refused for members, so the AS-REP is AES-encrypted and far slower to crack') -Force
                    }

                    if (@($spnAccounts).Count -gt 0) {
                        $user | Add-Member -NotePropertyName 'kerberoastWithoutPreauth' -NotePropertyValue (
                            "$(@($spnAccounts).Count) kerberoastable account(s) can be roasted through this account without any credentials") -Force
                    }

                    # A managed service account's own hash is out of reach; it stays a
                    # finding only for the Kerberoasting it opens, which needs no crack.
                    $isMSA = ([string]$user.accountKind -eq 'Managed service account')
                    $damped = $isMSA -and @($spnAccounts).Count -eq 0

                    $user | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'ASREPRoastable' -Force
                    $rows += [PSCustomObject]@{ Object = $user; Class = $(if ($damped) { 'Hint' } else { 'Finding' }); Damped = $damped }
                }
                if ($totalUsers -gt $Script:ProgressThreshold) { Show-Progress -Activity "Analyzing AS-REP Roastable accounts" -Completed }

                # No lines counting the privileged accounts and the Protected Users members:
                # each account carries what it is - PrivilegedRoastTarget with the reason,
                # protectedUsersMember with what membership changes - with its own severity
                # and card. Show-Object writes the blank line after each account itself.
                Show-Line "Found $(@($rows).Count) AS-REP Roastable account(s):" -Class (Get-ObjectListClass -Entry $rows -Default 'Hint')
                foreach ($row in $rows) {
                    Show-Object $row.Object -Class $row.Class -Damped:$row.Damped
                }
            } else {
                Show-Line "No AS-REP Roastable accounts found" -Class "Secure"
            }

        } catch {
            Write-Log "[Get-ASREPRoastableAccounts] Error: $_" -Level Error
            Show-Line "Error during check - AS-REP roastable accounts could not be evaluated: $(Format-adPEASError $_)" -Class Finding
        }
    }

    end {
        Write-Log "[Get-ASREPRoastableAccounts] Check completed"
    }
}
