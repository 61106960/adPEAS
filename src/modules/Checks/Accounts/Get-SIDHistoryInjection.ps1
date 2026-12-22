function Get-SIDHistoryInjection {
    <#
    .SYNOPSIS
    Detects accounts with privileged SIDs in sIDHistory (SID History Injection attack vector).

    .DESCRIPTION
    Identifies user and computer accounts that have privileged SIDs stored in their sIDHistory attribute.

    For a SID of another domain it also says where the source domain is: a domain of this
    forest (the Global Catalog lists them), a domain this domain trusts (securityIdentifier
    on its trust objects), or neither - the leftover of a migration from a domain that is
    gone or no longer trusted, counted in a line of its own for every account.

    .PARAMETER Domain
    Target domain (optional, uses current domain if not specified)

    .PARAMETER Server
    Domain Controller to query (optional, uses auto-discovery if not specified)

    .PARAMETER Credential
    PSCredential object for authentication (optional, uses current user if not specified)

    .PARAMETER IncludeNonPrivileged
    Also report accounts with non-privileged SIDs in sIDHistory (migration artifacts)

    .EXAMPLE
    Get-SIDHistoryInjection

    .EXAMPLE
    Get-SIDHistoryInjection -IncludeNonPrivileged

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
        [switch]$IncludeNonPrivileged
    )

    begin {
        Write-Log "[Get-SIDHistoryInjection] Starting check"
    }

    process {
        try {
            # Build connection parameters (exclude IncludeNonPrivileged which is not a connection parameter)
            $connectionParams = @{}
            if ($Domain) { $connectionParams['Domain'] = $Domain }
            if ($Server) { $connectionParams['Server'] = $Server }
            if ($Credential) { $connectionParams['Credential'] = $Credential }

            # Ensure LDAP connection (displays error if needed)
            if (-not (Ensure-LDAPConnection @connectionParams)) {
                return
            }

            Show-SubHeader "Searching for SID History Injection (privileged SIDs in sIDHistory)..." -ObjectType "SIDHistory"

            # Query all objects with sIDHistory attribute set
            $objectsWithSIDHistory = Get-DomainObject -LDAPFilter "(sIDHistory=*)" @connectionParams

            # sIDHistory holds the SID an account had in a *source* domain, and what can
            # be written there is narrow ("Using DsAddSidHistory", Microsoft): the source
            # principal's own SID; source and destination in different forests; a source
            # with a well-known RID (Administrator, Domain Admins, ...) only into a
            # destination with the same RID; no well-known SID such as BUILTIN at all. A
            # move within the forest carries the account's own SID as well. So:
            #
            #   own domain, or no domain at all -> no migration wrote it. Privileged:
            #       injection. Any other RID: the same anomaly with a less obvious target.
            #   well-known privileged RID of a domain of this forest -> injection.
            #   well-known privileged RID of another forest -> injection, unless the object
            #       carries that very RID (a migrated well-known group, or the built-in
            #       Administrator migrated onto this domain's Administrator).
            #   any other SID of another domain -> migration leftover.
            $ownDomainSID = $Script:LDAPContext.DomainSID
            if ([string]::IsNullOrWhiteSpace($ownDomainSID)) {
                # Unknown origin is not the same statement as either answer: the RID alone
                # decides then, rather than accusing or clearing an account on a comparison
                # the check could not make.
                Write-Log "[Get-SIDHistoryInjection] Domain SID unknown - sIDHistory entries cannot be sorted by source domain" -Level Warning
                $ownDomainSID = $null
            }

            $privilegedFindings = @()
            $ownDomainFindings = @()
            $foreignPrivilegedFindings = @()
            $nonPrivilegedFindings = @()

            # Where a SID of another domain comes from: a domain of this forest, a domain
            # this domain trusts, or neither. sIDHistory bridges a migration; a SID whose
            # source domain is neither is the leftover of one that ended with the domain
            # gone or the trust removed. It still goes into the token at every logon here
            # and is honoured by every ACL that names it, and nothing in the directory
            # says what it was. Read only where there is a SID history to sort; $null in
            # either table means it could not be read.
            $forestDomains = @{}
            $trustedDomains = @{}
            $orphanedAccounts = @()
            $orphanedDomainSIDs = @()
            if ($objectsWithSIDHistory) {
                $forestDomains = Get-ForestDomainSID
                try {
                    foreach ($trustObject in @(Get-DomainObject -LDAPFilter '(objectClass=trustedDomain)' @connectionParams)) {
                        if ($trustObject -and $trustObject.securityIdentifier) {
                            $trustedDomains[[string]$trustObject.securityIdentifier] = [string]$trustObject.trustPartner
                        }
                    }
                } catch {
                    Write-Log "[Get-SIDHistoryInjection] Could not read the trusts: $_"
                    $trustedDomains = $null
                }
            }

            if ($objectsWithSIDHistory) {
                Write-Log "[Get-SIDHistoryInjection] Found $(@($objectsWithSIDHistory).Count) object(s) with sIDHistory"

                $totalObjects = @($objectsWithSIDHistory).Count
                $currentIndex = 0
                foreach ($obj in $objectsWithSIDHistory) {
                    $currentIndex++
                    if ($totalObjects -gt $Script:ProgressThreshold) { Show-Progress -Activity "Checking SID history" -Current $currentIndex -Total $totalObjects -ObjectName $obj.sAMAccountName }
                    $sidHistoryRaw = @($obj.sIDHistory)
                    $privilegedSIDs = @()
                    $ownDomainSIDs = @()
                    $foreignPrivilegedSIDs = @()
                    $nonPrivilegedSIDs = @()
                    # Source domain of every foreign SID on this account, domain SID -> text.
                    $sourceTexts = [ordered]@{}
                    $accountOrphaned = $false

                    foreach ($sidEntry in $sidHistoryRaw) {
                        # Convert byte array to SID string if needed
                        $sidString = $null
                        if ($sidEntry -is [byte[]]) {
                            try {
                                $secId = New-Object System.Security.Principal.SecurityIdentifier($sidEntry, 0)
                                $sidString = $secId.Value
                            } catch {
                                Write-Log "[Get-SIDHistoryInjection] Failed to convert sIDHistory byte array: $_"
                                continue
                            }
                        } elseif ($sidEntry -is [string]) {
                            $sidString = $sidEntry
                        } else {
                            continue
                        }

                        if (-not $sidString) { continue }

                        # Check if this sIDHistory SID is privileged
                        $privilegeCheck = Test-IsPrivileged -Identity $sidString -IncludeOperators
                        $resolvedName = ConvertFrom-SID -SID $sidString

                        $sidInfo = [PSCustomObject]@{
                            SID = $sidString
                            ResolvedName = if ($resolvedName -and $resolvedName -ne $sidString) { $resolvedName } else { "[Unresolved]" }
                            Category = $privilegeCheck.Category
                            Reason = $privilegeCheck.Reason
                        }

                        # Privileged in the source domain is decided by the RID there: a
                        # trusted forest's -519 is that forest's Enterprise Admins, which is
                        # what makes it worth injecting. Test-IsPrivileged answers for this
                        # forest only.
                        $ridSuffix = Get-SIDRIDSuffix -SID $sidString
                        $isWellKnownPrivilegedRID = [bool]($ridSuffix -and
                            ($ridSuffix -in $Script:PrivilegedRIDSuffixes -or $ridSuffix -in $Script:OperatorRIDSuffixes))
                        $isPrivilegedRID = ($privilegeCheck.Category -in @('Privileged', 'Operator')) -or $isWellKnownPrivilegedRID

                        # -like with the domain SID plus a dash, not -match: the SID is a
                        # value, not a pattern, and the trailing dash is what keeps a
                        # different domain whose SID merely starts with the same digits
                        # from counting as this one.
                        $isOwnDomain = $false
                        if ($ownDomainSID) { $isOwnDomain = ($sidString -like "$ownDomainSID-*") }

                        # Only an S-1-5-21 SID belongs to a domain at all, and only such a
                        # SID can be a migration record. A BUILTIN or NT AUTHORITY SID -
                        # S-1-5-32-548 and the like - is not from any source domain:
                        # DsAddSidHistory refuses them.
                        #
                        # Without a domain SID to compare against, nothing is treated as
                        # foreign, rather than clearing an account on a comparison the
                        # check could not make.
                        $isDomainSID = ($sidString -like 'S-1-5-21-*')
                        $isForeignDomain = $false
                        if ($ownDomainSID) {
                            $isForeignDomain = $isDomainSID -and (-not $isOwnDomain)
                        }

                        if ($isForeignDomain) {
                            $sourceDomainSID = $sidString -replace '-\d+$', ''
                            if (-not $sourceTexts.Contains($sourceDomainSID)) {
                                $sourceTexts[$sourceDomainSID] = if ($null -ne $forestDomains -and $forestDomains.ContainsKey($sourceDomainSID)) {
                                    "$($forestDomains[$sourceDomainSID]) - a domain of this forest"
                                } elseif ($null -ne $trustedDomains -and $trustedDomains.ContainsKey($sourceDomainSID)) {
                                    "$($trustedDomains[$sourceDomainSID]) - trusted by this domain"
                                } elseif ($null -eq $forestDomains -or $null -eq $trustedDomains) {
                                    "$sourceDomainSID - unknown: the domains of the forest or the trusts could not be read"
                                } else {
                                    $accountOrphaned = $true
                                    if ($orphanedDomainSIDs -notcontains $sourceDomainSID) { $orphanedDomainSIDs += $sourceDomainSID }
                                    "$sourceDomainSID - neither a domain of this forest nor trusted by this domain"
                                }
                            }
                        }

                        # A well-known privileged RID of another domain: what DsAddSidHistory
                        # allows there is the principal with the same RID, and only across
                        # forests. A well-known RID names one object type (-500 a user, -512
                        # a group), so the same RID is the same type as well.
                        $injectedForeign = $false
                        if ($isPrivilegedRID -and $isForeignDomain -and $isWellKnownPrivilegedRID) {
                            $sourceDomainOfSID = $sidString -replace '-\d+$', ''
                            $fromThisForest = ($null -ne $forestDomains -and $forestDomains.ContainsKey($sourceDomainOfSID))
                            $objectRID = Get-SIDRIDSuffix -SID ([string]$obj.objectSid)
                            $isSameRIDPrincipal = ($objectRID -eq $ridSuffix)
                            if ($fromThisForest) {
                                $injectedForeign = $true
                                $sidInfo | Add-Member -NotePropertyName 'Origin' -NotePropertyValue 'Forest' -Force
                            } elseif (-not $isSameRIDPrincipal) {
                                $injectedForeign = $true
                                $sidInfo | Add-Member -NotePropertyName 'Origin' -NotePropertyValue 'OtherForest' -Force
                            }
                        }

                        if ($isPrivilegedRID -and (-not $isForeignDomain -or $injectedForeign)) {
                            $privilegedSIDs += $sidInfo
                            Write-Log "[Get-SIDHistoryInjection] $($obj.sAMAccountName) has a privileged SID no migration explains in sIDHistory: $sidString ($resolvedName)"
                        } elseif ($isPrivilegedRID) {
                            $foreignPrivilegedSIDs += $sidInfo
                            Write-Log "[Get-SIDHistoryInjection] $($obj.sAMAccountName) has a privileged SID of another domain in sIDHistory: $sidString ($resolvedName)"
                        } elseif ($isOwnDomain -or ($ownDomainSID -and -not $isDomainSID)) {
                            $ownDomainSIDs += $sidInfo
                            Write-Log "[Get-SIDHistoryInjection] $($obj.sAMAccountName) has a SID of this domain in sIDHistory: $sidString ($resolvedName)"
                        } else {
                            $nonPrivilegedSIDs += $sidInfo
                            Write-Log "[Get-SIDHistoryInjection] $($obj.sAMAccountName) has non-privileged SID in sIDHistory: $sidString"
                        }
                    }

                    if ($accountOrphaned) { $orphanedAccounts += [string]$obj.sAMAccountName }
                    $sourceDisplay = @($sourceTexts.Values)

                    # Add findings
                    if (@($privilegedSIDs).Count -gt 0) {
                        # Format privileged SIDs for display
                        $privilegedSIDsDisplay = ($privilegedSIDs | ForEach-Object {
                            if ($_.ResolvedName -ne "[Unresolved]") {
                                "$($_.ResolvedName) ($($_.SID))"
                            } else {
                                $_.SID
                            }
                        }) -join ", "

                        $obj | Add-Member -NotePropertyName 'privilegedSIDHistory' -NotePropertyValue $privilegedSIDsDisplay -Force
                        $obj | Add-Member -NotePropertyName 'privilegedSIDHistoryCount' -NotePropertyValue @($privilegedSIDs).Count -Force
                        if ($sourceDisplay.Count -gt 0) {
                            $obj | Add-Member -NotePropertyName 'sidHistorySource' -NotePropertyValue $sourceDisplay -Force
                        }

                        # Why no migration explains it, by where the SID comes from.
                        $origins = @($privilegedSIDs | ForEach-Object { [string]$_.Origin })
                        $reasons = @()
                        if (@($origins | Where-Object { -not $_ }).Count -gt 0) {
                            $reasons += 'it belongs to this very domain or to no domain at all'
                        }
                        if ($origins -contains 'Forest') {
                            $reasons += 'it belongs to another domain of this forest, and a migration within a forest carries the account''s own SID'
                        }
                        if ($origins -contains 'OtherForest') {
                            $reasons += 'it is a well-known privileged RID of another forest on an object that does not carry that RID, where DsAddSidHistory writes it only into the principal with the same RID'
                        }
                        $obj | Add-Member -NotePropertyName 'sidHistoryNotFromSourceDomain' -NotePropertyValue (
                            $(if ($ownDomainSID) {
                                "This is a privileged SID that no migration can have written: $($reasons -join '; '). The entry was put there deliberately."
                            } else {
                                'This is a privileged SID. The SID of this domain could not be read, so whether the entry comes from here or from a source domain is undecided.'
                            })
                        ) -Force

                        $privilegedFindings += $obj
                    }

                    if (@($ownDomainSIDs).Count -gt 0 -and @($privilegedSIDs).Count -eq 0) {
                        $ownDomainDisplay = ($ownDomainSIDs | ForEach-Object {
                            if ($_.ResolvedName -ne "[Unresolved]") { "$($_.ResolvedName) ($($_.SID))" } else { $_.SID }
                        }) -join ", "

                        $obj | Add-Member -NotePropertyName 'ownDomainSIDHistory' -NotePropertyValue $ownDomainDisplay -Force
                        $obj | Add-Member -NotePropertyName 'sidHistoryOwnDomain' -NotePropertyValue (
                            'This SID belongs to this domain, or to no domain at all. sIDHistory holds the SID an account had in a source domain, so such an entry is an anomaly whatever its RID - the account it points at may be unprivileged and still hold the access an attacker wanted.'
                        ) -Force

                        $ownDomainFindings += $obj
                    }

                    if (@($foreignPrivilegedSIDs).Count -gt 0 -and @($privilegedSIDs).Count -eq 0) {
                        $foreignPrivilegedDisplay = ($foreignPrivilegedSIDs | ForEach-Object {
                            if ($_.ResolvedName -ne "[Unresolved]") { "$($_.ResolvedName) ($($_.SID))" } else { $_.SID }
                        }) -join ", "

                        $obj | Add-Member -NotePropertyName 'foreignPrivilegedSIDHistory' -NotePropertyValue $foreignPrivilegedDisplay -Force
                        $obj | Add-Member -NotePropertyName 'sidHistoryForeignPrivileged' -NotePropertyValue (
                            'This is a privileged SID of another domain that a migration can explain - a well-known principal migrated with DsAddSidHistory (a group such as Domain Admins, or the built-in Administrator) carries it in the principal with the same RID. Across a trust without SID filtering it is honoured as what it was in the source domain, and sidHistorySource says whether a trust still leads there.'
                        ) -Force
                        $obj | Add-Member -NotePropertyName 'sidHistorySource' -NotePropertyValue $sourceDisplay -Force

                        $foreignPrivilegedFindings += $obj
                    }

                    if ($IncludeNonPrivileged -and @($nonPrivilegedSIDs).Count -gt 0 -and @($privilegedSIDs).Count -eq 0 -and @($ownDomainSIDs).Count -eq 0 -and @($foreignPrivilegedSIDs).Count -eq 0) {
                        # Only add to non-privileged if no privileged SIDs found (avoid duplicates)
                        $nonPrivilegedSIDsDisplay = ($nonPrivilegedSIDs | ForEach-Object {
                            if ($_.ResolvedName -ne "[Unresolved]") {
                                "$($_.ResolvedName) ($($_.SID))"
                            } else {
                                $_.SID
                            }
                        }) -join ", "

                        $obj | Add-Member -NotePropertyName 'nonPrivilegedSIDHistory' -NotePropertyValue $nonPrivilegedSIDsDisplay -Force
                        $obj | Add-Member -NotePropertyName 'sIDHistoryCount' -NotePropertyValue $nonPrivilegedSIDs.Count -Force
                        if ($sourceDisplay.Count -gt 0) {
                            $obj | Add-Member -NotePropertyName 'sidHistorySource' -NotePropertyValue $sourceDisplay -Force
                        }

                        $nonPrivilegedFindings += $obj
                    }
                }
            }
            if ($totalObjects -gt $Script:ProgressThreshold) { Show-Progress -Activity "Checking SID history" -Completed }

            # Output results
            if (@($privilegedFindings).Count -gt 0) {
                Show-Line "Found $(@($privilegedFindings).Count) account(s) with a privileged SID in sIDHistory that no migration explains:" -Class Finding

                foreach ($finding in $privilegedFindings) {
                    $finding | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'SIDHistory' -Force
                    $finding | Add-Member -NotePropertyName '_adPEASContext' -NotePropertyValue 'Privileged' -Force
                    Show-Object $finding -Class Finding
                }
            } elseif (@($ownDomainFindings).Count -eq 0 -and @($foreignPrivilegedFindings).Count -eq 0 -and
                      @($orphanedAccounts).Count -eq 0) {
                # Only where nothing below follows on this card: a Secure line outranks a Hint.
                Show-Line "No account holds a privileged SID in sIDHistory that no migration explains" -Class Secure
            }

            # A SID of this domain with any RID. Reported whether or not
            # -IncludeNonPrivileged was given: this is not a migration artifact, and the
            # account the SID points at can hold access that no group membership shows.
            if (@($ownDomainFindings).Count -gt 0) {
                Show-Line "Found $(@($ownDomainFindings).Count) account(s) whose sIDHistory holds a SID of this domain or of no domain (not a migration artifact):" -Class Finding

                foreach ($finding in $ownDomainFindings) {
                    $finding | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'SIDHistory' -Force
                    $finding | Add-Member -NotePropertyName '_adPEASContext' -NotePropertyValue 'Local SID' -Force
                    Show-Object $finding -Class Finding
                }
            }

            # A migrated well-known group, or a SID privileged in its source domain by more
            # than its RID: worth a look rather than an accusation.
            if (@($foreignPrivilegedFindings).Count -gt 0) {
                Show-Line "Found $(@($foreignPrivilegedFindings).Count) account(s) whose sIDHistory holds a privileged SID of another domain (check SID filtering on the trust):" -Class Hint

                foreach ($finding in $foreignPrivilegedFindings) {
                    $finding | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'SIDHistory' -Force
                    $finding | Add-Member -NotePropertyName '_adPEASContext' -NotePropertyValue 'Migrated privileged SID' -Force
                    Show-Object $finding -Class Hint
                }
            }

            # SID history whose source domain is neither in this forest nor trusted, for
            # every account and whether or not -IncludeNonPrivileged was given: a leftover
            # to remove, which the per-account rows above show only for privileged SIDs.
            if (@($orphanedAccounts).Count -gt 0) {
                Show-Line ("$(@($orphanedAccounts).Count) account(s) carry sIDHistory from $(@($orphanedDomainSIDs).Count) domain(s) " +
                           "neither trusted nor in this forest - migration leftovers: $(@($orphanedDomainSIDs) -join ', ')") -Class Hint -FindingId 'SID_HISTORY_ORPHANED'
            }

            # Non-privileged findings (migration artifacts) - only if requested. A type of
            # their own: under SIDHistory the card would carry the injection help and verdict.
            if ($IncludeNonPrivileged -and @($nonPrivilegedFindings).Count -gt 0) {
                Show-SubHeader "Migration artifacts (non-privileged sIDHistory)..." -ObjectType "SIDHistoryMigration"
                Show-Line "Found $(@($nonPrivilegedFindings).Count) account(s) with non-privileged SIDs in sIDHistory (migration artifacts):" -Class Hint

                foreach ($finding in $nonPrivilegedFindings) {
                    $finding | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'SIDHistoryMigration' -Force
                    $finding | Add-Member -NotePropertyName '_adPEASContext' -NotePropertyValue 'Migration' -Force
                    Show-Object $finding -Class Hint
                }
            }

        } catch {
            Write-Log "[Get-SIDHistoryInjection] Error: $_" -Level Error
            Show-Line "Error during check - SID history could not be evaluated: $(Format-adPEASError $_)" -Class Finding
        }
    }

    end {
        Write-Log "[Get-SIDHistoryInjection] Check completed"
    }
}
