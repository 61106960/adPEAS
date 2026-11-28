function Get-NonDefaultUserOwners {
    <#
    .SYNOPSIS
    Identifies user accounts with non-default owners.

    .DESCRIPTION
    Enumerates all user accounts and checks if the owner of the security descriptor is different from the expected default (Domain Admins).

    Non-default ownership can indicate:
    - User created by a non-admin (e.g., via delegation)
    - Ownership changed post-creation
    - Potential for privilege escalation (owner has implicit control)

    .PARAMETER Domain
    Target domain (optional, uses current domain if not specified)

    .PARAMETER Server
    Domain Controller to query (optional, uses auto-discovery if not specified)

    .PARAMETER Credential
    PSCredential object for authentication (optional, uses current user if not specified)

    .PARAMETER OPSEC
    Skips the check: reading the owners takes the security descriptor of every user account.

    .PARAMETER IncludeHealthMailboxes
    Include Exchange Health Mailboxes in output. By default, the accounts in CN=Monitoring
    Mailboxes,CN=Microsoft Exchange System Objects are filtered out: Exchange creates its health
    mailboxes there, owned by the server that created them. An account elsewhere is reported
    whatever its name.

    .EXAMPLE
    Get-NonDefaultUserOwners

    .EXAMPLE
    Get-NonDefaultUserOwners -Domain "contoso.com" -Credential (Get-Credential)

    .EXAMPLE
    Get-NonDefaultUserOwners -IncludeHealthMailboxes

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
        [switch]$IncludeHealthMailboxes,

        [Parameter(Mandatory=$false)]
        [switch]$OPSEC
    )

    begin {
        Write-Log "[Get-NonDefaultUserOwners] Starting check"
    }

    process {
        try {
            # Build connection parameters (exclude IncludeHealthMailboxes which is not a connection parameter)
            $connectionParams = @{}
            if ($Domain) { $connectionParams['Domain'] = $Domain }
            if ($Server) { $connectionParams['Server'] = $Server }
            if ($Credential) { $connectionParams['Credential'] = $Credential }

            # Ensure LDAP connection (displays error if needed)
            if (-not (Ensure-LDAPConnection @connectionParams)) {
                return
            }

            Show-SubHeader "Searching for users with non-default owners..." -ObjectType "NonDefaultOwner"

            # OPSEC mode: Skip heavy-load enumeration
            if ($OPSEC) {
                Show-Line "OPSEC mode: Skipping the owners of user accounts (reading them takes the security descriptor of every user)" -Class Note
                return
            }

            # Step 1: Bulk-load all users with owner info in a single LDAP query
            # -ShowOwner adds nTSecurityDescriptor to the query and extracts Owner/OwnerSID clientside
            # -Properties 'distinguishedName' keeps network traffic minimal (only DN + nTSecurityDescriptor)
            #
            # Disabled accounts are included. Ownership carries WriteDacl implicitly, so the
            # owner of a disabled privileged account can grant itself the rights to enable
            # it and set its password - the takeover path is the ownership, and the
            # account's current state is a step in it rather than a reason to ignore it.
            $usersWithOwner = @(Get-DomainUser -ShowOwner -Properties 'distinguishedName' @connectionParams)

            Write-Log "[Get-NonDefaultUserOwners] Found $($usersWithOwner.Count) users, filtering non-default owners clientside..."

            $nonDefaultOwnerUsers = @()
            $nonDefaultOwnerDNs = @()
            $filteredHealthMailboxes = 0
            $currentIndex = 0
            $totalUsers = $usersWithOwner.Count
            # A user whose descriptor came back without an owner was not evaluated - counted,
            # so the verdict below does not pass it off as a default owner.
            $unreadableOwners = 0
            # A non-default owner whose account could not be loaded again for display. Named,
            # not dropped: the owner was read, and the reader can go and look.
            $unreloadedOwners = @()

            foreach ($user in $usersWithOwner) {
                $currentIndex++

                # Progress indicator for large user counts
                if ($totalUsers -gt 50) {
                    Show-Progress -Activity "Checking user owners" -Current $currentIndex -Total $totalUsers
                }

                if (-not $user.OwnerSID) {
                    $unreadableOwners++
                    Write-Log "[Get-NonDefaultUserOwners] No owner in the security descriptor of '$($user.distinguishedName)' - not evaluated"
                    continue
                }

                # Check if owner is non-default (clientside, no LDAP)
                if (-not (Test-IsDefaultOwner -SID $user.OwnerSID)) {
                    $dn = if ($user.distinguishedName -is [array]) { $user.distinguishedName[0] } else { $user.distinguishedName }

                    # Exchange creates its health mailboxes in this container, so the container
                    # identifies one, before the full object is loaded. The name does not: any
                    # account can be called HealthMailbox..., and one elsewhere is reported.
                    if (-not $IncludeHealthMailboxes) {
                        if ($dn -like '*,CN=Monitoring Mailboxes,CN=Microsoft Exchange System Objects,*') {
                            $filteredHealthMailboxes++
                            Write-Log "[Get-NonDefaultUserOwners] Filtered Exchange Health Mailbox: $dn"
                            continue
                        }
                    }

                    $nonDefaultOwnerDNs += [PSCustomObject]@{
                        DN = $dn
                        Owner = $user.Owner
                        OwnerSID = $user.OwnerSID
                    }
                }
            }

            # Clear progress bar
            if ($totalUsers -gt 50) {
                Show-Progress -Activity "Checking user owners" -Completed
            }

            Write-Log "[Get-NonDefaultUserOwners] Found $($nonDefaultOwnerDNs.Count) user(s) with non-default owners, loading full objects..."

            # Step 2: Only for findings, fetch full user objects for Show-Object display
            $totalFindings = $nonDefaultOwnerDNs.Count
            $currentIndex = 0
            foreach ($finding in $nonDefaultOwnerDNs) {
                $currentIndex++
                if ($totalFindings -gt $Script:ProgressThreshold) {
                    Show-Progress -Activity "Loading user details" -Current $currentIndex -Total $totalFindings
                }

                $fullUser = @(Get-DomainUser -Identity $finding.DN @connectionParams)[0]

                if ($fullUser) {
                    # Add owner info to user object for display
                    $fullUser | Add-Member -NotePropertyName 'Owner' -NotePropertyValue $finding.Owner -Force
                    $fullUser | Add-Member -NotePropertyName 'OwnerSID' -NotePropertyValue $finding.OwnerSID -Force

                    # Who created the account, and whether that is still who owns it: an
                    # account created through a delegation is owned by its creator, the
                    # ordinary case, while an owner that is NOT the creator was re-assigned
                    # by somebody with the rights to do it. Without the creator the two look
                    # identical. The attribute comes with the full object this loop already
                    # loaded, so it costs no extra query.
                    $creatorSID = [string]$fullUser.'mS-DS-CreatorSID'
                    if ($creatorSID) {
                        $creatorName = ConvertFrom-SID -SID $creatorSID
                        if (-not $creatorName) { $creatorName = $creatorSID }
                        $fullUser | Add-Member -NotePropertyName 'creator' -NotePropertyValue $creatorName -Force
                        $fullUser | Add-Member -NotePropertyName 'creatorSID' -NotePropertyValue $creatorSID -Force

                        if ($creatorSID -eq [string]$finding.OwnerSID) {
                            $fullUser | Add-Member -NotePropertyName 'ownerIsCreator' -NotePropertyValue 'True - the account is owned by the principal that created it' -Force
                        } else {
                            $fullUser | Add-Member -NotePropertyName 'ownerIsCreator' -NotePropertyValue 'False - ownership was re-assigned after the account was created' -Force
                            $fullUser | Add-Member -NotePropertyName 'ownershipChanged' -NotePropertyValue 'The owner is not the principal that created this account. Ownership does not change by itself: somebody with the rights to do it took control of this user object.' -Force
                        }
                    } else {
                        # No mS-DS-CreatorSID: created by a member of the administrators, or
                        # by a domain controller. Say so rather than implying the creator and
                        # the owner match.
                        $fullUser | Add-Member -NotePropertyName 'ownerIsCreator' -NotePropertyValue 'Unknown - the object records no creator' -Force
                    }

                    $nonDefaultOwnerUsers += $fullUser
                } else {
                    # Read a moment earlier and not read back: deleted in between, or moved out
                    # of reach of this account.
                    Write-Log "[Get-NonDefaultUserOwners] Non-default owner found, but the account could not be read again: $($finding.DN)"
                    $unreloadedOwners += $finding
                }
            }

            if ($totalFindings -gt $Script:ProgressThreshold) {
                Show-Progress -Activity "Loading user details" -Completed
            }

            # Output results
            # Above the headline: three non-default owners among descriptors of which a
            # hundred more could not be read is not the same result as one that read all.
            if ((@($nonDefaultOwnerUsers).Count -gt 0 -or @($unreloadedOwners).Count -gt 0) -and $unreadableOwners -gt 0) {
                Show-Line "$unreadableOwners of $totalUsers user object(s) carried no owner in their security descriptor and were not evaluated" -Class Note
            }
            foreach ($lost in $unreloadedOwners) {
                $lostOwner = if ($lost.Owner) { $lost.Owner } else { $lost.OwnerSID }
                Show-Line "Non-default owner $lostOwner on an account that could not be read again: $($lost.DN)" -Class Note
            }

            if (@($nonDefaultOwnerUsers).Count -gt 0) {
                # Hint, as NON_DEFAULT_USER_OWNERS and the Owner row say.
                Show-Line "Found $(@($nonDefaultOwnerUsers).Count) user(s) with non-default owners:" -Class Hint

                foreach ($user in $nonDefaultOwnerUsers) {
                    $user | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'NonDefaultOwner' -Force
                    Show-Object $user -Class Hint
                }

            } elseif (@($unreloadedOwners).Count -gt 0) {
                # Not green: non-default owners were found, and the domain was not cleared.
                Show-Line "Nothing could be reported - no account with a non-default owner could be read again" -Class Note
            } elseif ($unreadableOwners -ge $totalUsers -and $totalUsers -gt 0) {
                Show-Line "User ownership was not evaluated - no security descriptor carried an owner" -Class Note
            } elseif ($unreadableOwners -gt 0) {
                Show-Line "The users whose owner could be read all have default owners ($unreadableOwners of $totalUsers carried no owner in their security descriptor)" -Class Note
            } else {
                if ($filteredHealthMailboxes -gt 0) {
                    Show-Line "All users have default owners (filtered $filteredHealthMailboxes Exchange Health Mailboxes)" -Class Secure
                } else {
                    Show-Line "All users have default owners" -Class Secure
                }
            }

        } catch {
            Write-Log "[Get-NonDefaultUserOwners] Error: $_" -Level Error
            Show-Line "Error during check - the owners of user accounts could not be evaluated: $(Format-adPEASError $_)" -Class Finding
        }
    }

    end {
        Write-Log "[Get-NonDefaultUserOwners] Check completed"
    }
}
