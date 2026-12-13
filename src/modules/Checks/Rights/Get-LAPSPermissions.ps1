function Get-LAPSPermissions {
    <#
    .SYNOPSIS
    Analyzes LAPS password read permissions across Organizational Units.

    .DESCRIPTION
    Scans all OUs containing computers and identifies who has permissions to read LAPS password attributes:

    - ms-Mcs-AdmPwd (Legacy LAPS)
    - msLAPS-Password (Windows LAPS Native)

    .PARAMETER Domain
    Target domain (optional, uses current domain if not specified)

    .PARAMETER Server
    Domain Controller to query (optional, uses auto-discovery if not specified)

    .PARAMETER Credential
    PSCredential object for authentication (optional, uses current user if not specified)

    .PARAMETER IncludePrivileged
    Also report privileged accounts with LAPS read access (shown as yellow/Hint severity).

    .EXAMPLE
    Get-LAPSPermissions

    .EXAMPLE
    Get-LAPSPermissions -Domain "contoso.com" -Credential (Get-Credential)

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
        Write-Log "[Get-LAPSPermissions] Starting check"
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

            Show-SubHeader "Analyzing LAPS read permissions by OU..." -ObjectType "LAPSPermission"

            # One definition of "does this domain run LAPS", shared with
            # Get-LAPSConfiguration and Get-LAPSCredentialAccess and cached for the session.
            $lapsSchema = Get-LAPSSchemaPresence @connectionParams
            $lapsLegacySchemaPresent = $lapsSchema.LegacyPresent
            $windowsLAPSSchemaPresent = $lapsSchema.NativePresent

            if (-not $lapsLegacySchemaPresent -and -not $windowsLAPSSchemaPresent) {
                Show-Line "No LAPS schema found" -Class Note
                return
            }

            # The LAPS attributes' schemaIDGUIDs are the forest's own, read from its schema.
            # Without them a delegation on a LAPS attribute cannot be recognised and only
            # blanket reads are found - so that is said, and the run cannot end on Secure.
            $lapsGUIDsMissing = (-not $lapsSchema.AttributeGUIDs) -or (@($lapsSchema.AttributeGUIDs.Keys).Count -eq 0)
            if ($lapsGUIDsMissing) {
                Show-Line "LAPS attribute GUIDs not readable from the schema - delegated LAPS reads were not evaluated" -Class Note
            }

            # Every enabled computer, and the activity measured per OU rather than used
            # to build the scope. Test-AccountActivity -IsActive drops a machine that has
            # not logged on within $Script:DefaultInactiveDays and one that never logged
            # on, and for LAPS those are the interesting ones: the password rotates when
            # the machine checks in, so a dormant machine is precisely the one whose
            # stored password is still the current local administrator password, and a
            # staging or imaging OU of pre-staged machines is the most convenient route
            # to a golden image.
            #
            # A decommissioned computer, which would invent an OU nobody has to clean up
            # any more, is a disabled one, and -Enabled filters it server-side. Activity
            # shapes the text instead of the scope, so a reader can still tell a live OU
            # from a graveyard.
            $allComputers = @(Get-DomainComputer -Enabled -Properties "distinguishedName","lastLogonTimestamp" @connectionParams)
            $activeDNs = @{}
            foreach ($active in @($allComputers | Test-AccountActivity -IsActive)) {
                if ($active.distinguishedName) { $activeDNs[[string]$active.distinguishedName] = $true }
            }

            $computersByOU = @{}
            $activeByOU = @{}
            foreach ($computer in $allComputers) {
                $dn = $computer.distinguishedName
                # Split-LDAPDN, not a regex: a computer name may hold an escaped comma.
                $parsedComputer = Split-LDAPDN -DistinguishedName "$dn"
                if ($parsedComputer -and $parsedComputer.Parent) {
                    $ouDN = $parsedComputer.Parent
                    if (-not $computersByOU.ContainsKey($ouDN)) {
                        $computersByOU[$ouDN] = 0
                        $activeByOU[$ouDN] = 0
                    }
                    $computersByOU[$ouDN]++
                    if ($activeDNs.ContainsKey([string]$dn)) { $activeByOU[$ouDN]++ }
                }
            }

            Write-Log "[Get-LAPSPermissions] Found $(@($computersByOU.Keys).Count) unique OUs with computers"

            # Analyze permissions for each OU
            $ouPermissionsResults = @()
            $filteredFindings = @()
            $allowedSeverities = if ($IncludePrivileged) { @('Critical', 'High', 'Medium', 'Info') } else { @('Critical', 'High', 'Medium') }

            $totalOUs = $computersByOU.Keys.Count
            $currentIndex = 0
            $unreadOUs = @()
            foreach ($ouDN in $computersByOU.Keys) {
                $currentIndex++
                if ($totalOUs -gt $Script:ProgressThreshold) { Show-Progress -Activity "Checking LAPS permissions" -Current $currentIndex -Total $totalOUs -ObjectName $ouDN }
                $computerCount = $computersByOU[$ouDN]
                $activeCount = $activeByOU[$ouDN]
                Write-Log "[Get-LAPSPermissions] Analyzing OU: $ouDN ($computerCount computers, $activeCount active)"

                try {
                    # Get-OUPermissions uses session context automatically
                    $ouPerms = Get-OUPermissions -DistinguishedName $ouDN -CheckType 'LAPS'

                    # An OU whose descriptor could not be read has no findings either, and
                    # must not count as analyzed in the conclusion below. Only an explicit
                    # $false counts as unread - see Get-DangerousOUPermissions.
                    if (-not $ouPerms -or $ouPerms.Read -eq $false) {
                        $unreadOUs += $ouDN
                    }

                    if ($ouPerms -and $ouPerms.Findings) {
                        $legacyReaders = @()
                        $nativeReaders = @()

                        # Whether the trustee holds CONTROL_ACCESS anywhere on this OU,
                        # which is not the same question as whether one ACE carries it.
                        # Set-AdmPwdReadPasswordPermission writes two ACEs - a ReadProperty
                        # on the attribute and All Extended Rights - and they arrive here as
                        # two findings for the same principal, only the second of which has
                        # GrantsControlAccess. They are also sorted into different lists, and
                        # the legacy list keeps the first entry per SID, so the attribute
                        # finding never sees the other one. Judging it alone downgrades the
                        # standard LAPS delegation - the common case, and a real finding -
                        # to a hint.
                        $controlAccessBySID = @{}
                        foreach ($caFinding in $ouPerms.Findings) {
                            if ($caFinding.GrantsControlAccess -ne $true) { continue }
                            $caSID = [string]$caFinding.SID
                            if ($caSID) { $controlAccessBySID[$caSID] = $true }
                        }

                        # One entry per principal keeps the heaviest of its findings.
                        $severityRank = @{ 'Critical' = 4; 'High' = 3; 'Medium' = 2; 'Info' = 1 }

                        foreach ($finding in $ouPerms.Findings) {
                            $principal = $finding.Principal
                            $sid = $finding.SID
                            $severity = $finding.Severity

                            # Filtered before the lists below keep one entry per principal: a
                            # read of msLAPS-PasswordExpirationTime (Low) that comes first in
                            # the DACL would otherwise take the place of the same principal's
                            # read of the password.
                            if ($severity -notin $allowedSeverities) { continue }

                            # A read short of CONTROL_ACCESS does not reach a LAPS password
                            # while the attribute is confidential in the schema: MS-ADTS
                            # requires READ_PROPERTY *and* CONTROL_ACCESS for such an
                            # attribute, which is why Set-AdmPwdReadPasswordPermission writes
                            # two ACEs. That holds for a blanket "read all properties" ACE and
                            # for a ReadProperty ACE on the attribute itself, which the ADUC
                            # checkbox "Read ms-Mcs-AdmPwd" without "All extended rights"
                            # produces. Reported as a password read, a helpdesk or monitoring
                            # read on a computer OU would have the customer remove a
                            # permission that grants nothing, believing LAPS compromised.
                            #
                            # Three states, not two. The right is live when the ACE carries
                            # CONTROL_ACCESS, live as well when the attribute is NOT
                            # confidential (then a plain read is enough), and otherwise
                            # blocked by the flag - which is worth a hint rather than a
                            # finding, because it becomes live the moment the flag is
                            # cleared.
                            # The severity stays where it is, so the row keeps its place in
                            # the report - it is the label and the card behind it that
                            # change. Dropping the severity instead would take the row out
                            # of the output altogether, which is the other way to be wrong
                            # about it.
                            $holdsControlAccess = ($finding.GrantsControlAccess -eq $true) -or
                                                  ($controlAccessBySID.ContainsKey([string]$finding.SID))
                            $blockedByConfidentialFlag = ((-not $holdsControlAccess) -and
                                                          ($Script:LAPSSchemaInfo.PasswordConfidential -eq $true))

                            # Which generation this right reads is decided here, where the
                            # Right string is still at hand, and carried on the reader: in a
                            # domain part way through the migration that is the difference
                            # between reading the password of the machines already moved
                            # and of the ones still on the legacy attribute.

                            # Match Legacy LAPS (ms-Mcs-AdmPwd)
                            if ($finding.Right -match 'ms-Mcs-AdmPwd') {
                                $existingLegacy = @($legacyReaders | Where-Object { $_.SID -eq $sid })[0]
                                if (-not $existingLegacy) {
                                    $legacyReaders += [PSCustomObject]@{
                                        Principal = $principal
                                        SID = $sid
                                        Severity = $severity
                                        BlockedByConfidentialFlag = $blockedByConfidentialFlag
                                        Generation = 'Legacy'
                                    }
                                } elseif ($severityRank[[string]$severity] -gt $severityRank[[string]$existingLegacy.Severity]) {
                                    $existingLegacy.Severity = $severity
                                    $existingLegacy.BlockedByConfidentialFlag = $blockedByConfidentialFlag
                                }
                            }
                            # Match Windows LAPS (msLAPS-*) - includes EncryptedPassword, EncryptedPasswordHistory, Password, etc.
                            # Also match "All Properties" which covers all LAPS types
                            elseif ($finding.Right -match 'msLAPS-' -or $finding.Right -match 'All Properties') {
                                # The encrypted attribute is kept apart from the
                                # plaintext one. Reading msLAPS-EncryptedPassword
                                # returns a blob that only the principal named in
                                # ADPasswordEncryptionPrincipal can open through
                                # NCryptUnprotectSecret, so it is not a password read -
                                # and reporting it as one teaches the reader that the
                                # encrypted generation buys nothing.
                                $thisGeneration = if ($finding.Right -match 'All Properties') {
                                    # A read on every property covers whichever
                                    # attribute the machine actually carries.
                                    'Legacy and Windows LAPS'
                                } elseif ($finding.Right -match 'msLAPS-Encrypted') {
                                    'Windows LAPS (encrypted)'
                                } else {
                                    'Windows LAPS'
                                }

                                $existingNative = @($nativeReaders | Where-Object { $_.SID -eq $sid })[0]
                                if (-not $existingNative) {
                                    $nativeReaders += [PSCustomObject]@{
                                        Principal = $principal
                                        SID = $sid
                                        Severity = $severity
                                        BlockedByConfidentialFlag = $blockedByConfidentialFlag
                                        Generation = $thisGeneration
                                    }
                                } elseif ($existingNative.Generation -eq 'Windows LAPS (encrypted)' -and
                                          $thisGeneration -ne 'Windows LAPS (encrypted)') {
                                    # A plaintext or all-properties read outranks a blob
                                    # read: the same principal gets the password without
                                    # the decryptor. Upgrading in place rather than adding
                                    # a second entry keeps one row per principal, which is
                                    # what this check reports - and stops the order the
                                    # findings happen to arrive in deciding the verdict.
                                    $existingNative.Generation = $thisGeneration
                                }
                                if ($existingNative -and $severityRank[[string]$severity] -gt $severityRank[[string]$existingNative.Severity]) {
                                    $existingNative.Severity = $severity
                                    $existingNative.BlockedByConfidentialFlag = $blockedByConfidentialFlag
                                }
                            }
                        }

                        # Filter findings by allowed severities
                        # Check each reader for Exchange service group membership
                        $allReaders = $legacyReaders + $nativeReaders
                        $matchedReaders = @($allReaders | Where-Object { $_.Severity -in $allowedSeverities })

                        foreach ($reader in $matchedReaders) {
                            # Check if this is an Exchange service group
                            $exchangeCheck = Test-IsExchangeServiceGroup -Identity $reader.SID
                            if ($exchangeCheck.IsExchangeService) {
                                $reader | Add-Member -NotePropertyName 'IsExchangeService' -NotePropertyValue $true -Force
                                $reader | Add-Member -NotePropertyName 'OriginalSeverity' -NotePropertyValue $reader.Severity -Force
                                $reader.Severity = 'Attention'
                                Write-Log "[Get-LAPSPermissions] Exchange service group detected: $($reader.Principal)"
                            } else {
                                $reader | Add-Member -NotePropertyName 'IsExchangeService' -NotePropertyValue $false -Force
                                # Mark privileged accounts (Info from Get-OUPermissions) for yellow display
                                $isPriv = $reader.Severity -eq 'Info'
                                $reader | Add-Member -NotePropertyName 'IsPrivilegedAccount' -NotePropertyValue $isPriv -Force
                                if ($isPriv) {
                                    $reader | Add-Member -NotePropertyName 'OriginalSeverity' -NotePropertyValue $reader.Severity -Force
                                    $reader.Severity = 'Attention'
                                }
                            }
                        }

                        if (@($matchedReaders).Count -gt 0) {
                            $filteredFindings += [PSCustomObject]@{
                                OU = $ouDN
                                ComputerCount = $computerCount
                                ActiveComputerCount = $activeCount
                                MatchedReaders = $matchedReaders
                                LegacyReaders = $legacyReaders
                                NativeReaders = $nativeReaders
                            }
                        }

                        $ouPermissionsResults += [PSCustomObject]@{
                            OU = $ouDN
                            ComputerCount = $computerCount
                            ActiveComputerCount = $activeCount
                            LegacyReaders = $legacyReaders
                            NativeReaders = $nativeReaders
                        }
                    }
                } catch {
                    if ($unreadOUs -notcontains $ouDN) { $unreadOUs += $ouDN }
                    Write-Log "[Get-LAPSPermissions] Failed to query permissions for OU '$ouDN': $_"
                }
            }
            if ($totalOUs -gt $Script:ProgressThreshold) { Show-Progress -Activity "Checking LAPS permissions" -Completed }

            # How many were really examined, and the class the clean conclusion deserves:
            # not Secure where an OU or the LAPS attribute GUIDs could not be read.
            $readOUs = $totalOUs - @($unreadOUs).Count
            $readScope = Format-OUContainerCount -DistinguishedName @(@($computersByOU.Keys) | Where-Object { $unreadOUs -notcontains $_ })
            $coverageIncomplete = Show-OUPermissionsCoverageNote -UnreadOUs $unreadOUs -TotalOUs $totalOUs
            $conclusionClass = 'Secure'
            if ($coverageIncomplete -or $lapsGUIDsMissing) { $conclusionClass = 'Note' }

            # Names the right and which LAPS generation it reads, so the reader can tell
            # whether the principal can read the password of the machines already migrated,
            # of the ones still on the old attribute, or of both.
            function Get-LAPSRightLabel {
                param($ReaderInfo)

                # A principal whose only right is a blanket read of all properties does
                # not reach the password while the attribute is confidential, so the
                # label says that instead of "LAPS Password Read" - and a different
                # finding definition hangs off this text, a hint rather than a finding.
                if ($ReaderInfo.AllBlockedByConfidentialFlag -eq $true) {
                    return 'Read all properties - blocked by the confidential flag on the LAPS password attribute, live as soon as that flag is cleared'
                }

                $generations = @($ReaderInfo.Generations)
                if ($generations.Count -eq 0) { return 'LAPS Password Read' }

                # Only the encrypted attribute, and nothing else that carries the
                # password: the right returns a blob rather than a password, so the
                # label says so and a hint hangs off this wording instead of the
                # password-read finding. Same shape as the confidential-flag case
                # above. If the principal also reads a plaintext attribute the
                # generation list holds that too, and this branch is not taken.
                $encryptedOnly = ($generations.Count -eq 1) -and
                                 ($generations -contains 'Windows LAPS (encrypted)')
                if ($encryptedOnly) {
                    return 'LAPS Password Read (Windows LAPS - encrypted) - needs the authorized decryptor named in ADPasswordEncryptionPrincipal to open the blob'
                }

                return ('LAPS Password Read (' + (($generations | Sort-Object) -join ', ') + ')')
            }

            # ===== Who can open an encrypted Windows LAPS password =====
            #
            # A right on msLAPS-EncryptedPassword returns a blob, which only the principal it
            # was encrypted for can open: ADPasswordEncryptionPrincipal of the Windows LAPS
            # policy, or Domain Admins of the computer's domain where no policy names one.
            # Listed as each GPO sets it - which GPO wins for which OU is not computed here,
            # and a policy delivered by Intune or set locally is not visible in the directory.
            # Fine print above the readers: it says what an encrypted-only read is worth.
            if ($windowsLAPSSchemaPresent) {
                $decryptorParts = @()
                $lapsGPOConfig = $null
                try { $lapsGPOConfig = Get-LAPSGPOConfig } catch {
                    Write-Log "[Get-LAPSPermissions] Windows LAPS policies could not be read: $_"
                }
                $sysvolCoverage = Get-SYSVOLCacheCoverage
                $policiesComplete = ($null -ne $lapsGPOConfig) -and ($lapsGPOConfig['Complete'] -ne $false) -and
                    -not ($sysvolCoverage -and (-not $sysvolCoverage.Reachable -or $sysvolCoverage.SkippedCount -gt 0)) -and
                    @(Get-SYSVOLFileGap -FileFilter 'Registry.pol').Count -eq 0
                if ($lapsGPOConfig -and $lapsGPOConfig.Native) {
                    foreach ($nativePolicy in @($lapsGPOConfig.Native.Values | Sort-Object { [string]$_['GPOName'] })) {
                        $policyName = [string]$nativePolicy['GPOName']
                        if ($nativePolicy.ContainsKey('ADPasswordEncryptionEnabled') -and [string]$nativePolicy['ADPasswordEncryptionEnabled'] -eq '0') {
                            $decryptorParts += "none - stored unencrypted (GPO '$policyName')"
                            continue
                        }
                        $principalValue = ''
                        if ($nativePolicy.ContainsKey('ADPasswordEncryptionPrincipal')) { $principalValue = ([string]$nativePolicy['ADPasswordEncryptionPrincipal']).Trim() }
                        if (-not $principalValue) { continue }

                        # A SID is resolved for the reader. ConvertFrom-SID answers an
                        # unresolvable one with a text that already carries the SID, which
                        # must not be followed by the SID a second time.
                        $principalText = $principalValue
                        if ($principalValue -match '^S-1-\d+(-\d+)+$') {
                            $resolvedName = ConvertFrom-SID -SID $principalValue
                            if ($resolvedName -and -not ([string]$resolvedName).Contains($principalValue)) {
                                $principalText = "$resolvedName ($principalValue)"
                            } elseif ($resolvedName) {
                                $principalText = [string]$resolvedName
                            }
                        }
                        $decryptorParts += "$principalText (GPO '$policyName')"
                    }
                }
                $decryptorParts += 'Domain Admins (default where no policy names one)'
                $decryptorLabel = if ($policiesComplete) { 'Windows LAPS decryptor (from GPO)' } else { 'Windows LAPS decryptor (policies not read completely - one not read may name another)' }
                Show-Line "$($decryptorLabel): $($decryptorParts -join '; ')" -Class Note
            }
            # ===== Output findings =====
            if (@($filteredFindings).Count -gt 0) {
                # Group findings by principal and deduplicate OUs - a principal may have multiple LAPS property rights on the same OU
                # Track Exchange, privileged, and non-privileged separately
                $allReaderSIDs = @{}
                $exchangeReaderSIDs = @{}
                $privilegedReaderSIDs = @{}

                foreach ($finding in $filteredFindings) {
                    foreach ($reader in $finding.MatchedReaders) {
                        $sid = $reader.SID
                        $isExchange = $reader.IsExchangeService -eq $true
                        $isPriv = $reader.IsPrivilegedAccount -eq $true

                        # Choose correct hashtable based on status
                        $targetHash = if ($isExchange) { $exchangeReaderSIDs }
                            elseif ($isPriv) { $privilegedReaderSIDs }
                            else { $allReaderSIDs }

                        if (-not $targetHash.ContainsKey($sid)) {
                            $targetHash[$sid] = @{
                                Principal = $reader.Principal
                                SID = $sid
                                OUs = @()
                                Generations = @()
                                IsExchangeService = $isExchange
                                IsPrivilegedAccount = $isPriv

                                # Starts true and is cleared by the first contribution that
                                # does reach a password. A principal holding a blanket read
                                # on one OU and a delegated read of the password attribute
                                # on another has the password, and the label has to say so.
                                AllBlockedByConfidentialFlag = $true
                            }
                        }

                        if ($reader.BlockedByConfidentialFlag -ne $true) {
                            $targetHash[$sid].AllBlockedByConfidentialFlag = $false
                        }
                        # Only add OU if not already in the list (deduplicate)
                        # The active count is named only when it differs. Saying
                        # "3 computers, 3 active" on every line would add a word and no
                        # information; saying "12 computers, 3 active" tells the reader
                        # nine machines hold a password LAPS has not rotated since they
                        # went quiet - which is the password that still works on them.
                        $ouEntry = if ($null -ne $finding.ActiveComputerCount -and $finding.ActiveComputerCount -ne $finding.ComputerCount) {
                            "$($finding.OU) ($($finding.ComputerCount) computers, $($finding.ActiveComputerCount) active)"
                        } else {
                            "$($finding.OU) ($($finding.ComputerCount) computers)"
                        }
                        if ($targetHash[$sid].OUs -notcontains $ouEntry) {
                            $targetHash[$sid].OUs += $ouEntry
                        }

                        # A principal can hold a right on both generations, and on several
                        # OUs, so the labels accumulate per principal rather than replace.
                        if ($reader.Generation -and $targetHash[$sid].Generations -notcontains $reader.Generation) {
                            $targetHash[$sid].Generations += $reader.Generation
                        }
                    }
                }

                # Batch resolve all unique SIDs to AD objects (avoids N+1 LDAP queries in display loops)
                $sidObjectMap = @{}
                $allUniqueSIDs = @(@($allReaderSIDs.Keys) + @($privilegedReaderSIDs.Keys) + @($exchangeReaderSIDs.Keys) | Sort-Object -Unique)
                $resolvableSIDs = @($allUniqueSIDs | Where-Object { $_ -notmatch '^S-1-5-\d+$' })

                if ($resolvableSIDs.Count -gt 0) {
                    $totalSIDs = $resolvableSIDs.Count
                    $currentSIDIndex = 0
                    foreach ($resolveSID in $resolvableSIDs) {
                        $currentSIDIndex++
                        if ($totalSIDs -gt $Script:ProgressThreshold) {
                            Show-Progress -Activity "Resolving account details" -Current $currentSIDIndex -Total $totalSIDs
                        }
                        $sidHex = ConvertTo-LDAPSIDHex -SID $resolveSID
                        if ($sidHex) {
                            $obj = @(Get-DomainObject -LDAPFilter "(objectSid=$sidHex)" @connectionParams)[0]
                            if ($obj) { $sidObjectMap[$resolveSID] = $obj }
                        }
                    }
                    if ($totalSIDs -gt $Script:ProgressThreshold) {
                        Show-Progress -Activity "Resolving account details" -Completed
                    }
                }

                # The non-privileged, non-Exchange readers. Built first, so the headline takes
                # the class of the heaviest reader below it: a read the confidential flag blocks
                # is a hint, and a list of those alone is no finding.
                if ($allReaderSIDs.Keys.Count -gt 0) {
                    $readerEntries = @()

                    foreach ($sid in $allReaderSIDs.Keys) {
                        $readerInfo = $allReaderSIDs[$sid]
                        $isWellKnownSID = $sid -match '^S-1-5-\d+$'
                        $adObject = if ($sidObjectMap.ContainsKey($sid)) { $sidObjectMap[$sid] } else { $null }

                        # A read the confidential flag blocks is not a password read, and an
                        # encrypted-only read returns a blob only the decryptor opens: both rows
                        # are hints. The colour of the dangerousRights row comes from this
                        # property alone; without it the row is grey (measured), so a password
                        # read says Finding.
                        $readerSeverity = 'Finding'
                        $readerGenerations = @($readerInfo.Generations)
                        $encryptedOnlyReader = ($readerGenerations.Count -eq 1) -and ($readerGenerations -contains 'Windows LAPS (encrypted)')
                        if ($readerInfo.AllBlockedByConfidentialFlag -eq $true -or $encryptedOnlyReader) { $readerSeverity = 'Hint' }

                        if ($adObject) {
                            $adObject | Add-Member -NotePropertyName 'dangerousRights' -NotePropertyValue (Get-LAPSRightLabel -ReaderInfo $readerInfo) -Force
                            $adObject | Add-Member -NotePropertyName 'affectedOUs' -NotePropertyValue $readerInfo.OUs -Force
                            if ($readerSeverity) {
                                $adObject | Add-Member -NotePropertyName 'dangerousRightsSeverity' -NotePropertyValue $readerSeverity -Force
                            }
                            $adObject | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'LAPSPermission' -Force
                            $readerEntries += [PSCustomObject]@{ Object = $adObject; Class = $(if ([string]$adObject.dangerousRightsSeverity -in @('Expected', 'Attention', 'Hint')) { 'Hint' } else { 'Finding' }) }
                        } else {
                            $resolvedName = if ($isWellKnownSID) { ConvertFrom-SID -SID $sid } else { $readerInfo.Principal }
                            $fallbackObject = [PSCustomObject]@{
                                sAMAccountName = $resolvedName
                                objectSid = $sid
                                dangerousRights = (Get-LAPSRightLabel -ReaderInfo $readerInfo)
                                affectedOUs = $readerInfo.OUs
                            }
                            if ($readerSeverity) {
                                $fallbackObject | Add-Member -NotePropertyName 'dangerousRightsSeverity' -NotePropertyValue $readerSeverity -Force
                            }
                            $fallbackObject | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'LAPSPermission' -Force
                            $readerEntries += [PSCustomObject]@{ Object = $fallbackObject; Class = $(if ([string]$fallbackObject.dangerousRightsSeverity -in @('Expected', 'Attention', 'Hint')) { 'Hint' } else { 'Finding' }) }
                        }
                    }

                    # Counted apart: a reader the confidential flag blocks, or one that gets the
                    # encrypted password only, holds the right but reads no password in clear.
                    $limitedReaders = @($readerEntries | Where-Object { $_.Class -eq 'Hint' }).Count
                    $readerText = "Found $($allReaderSIDs.Keys.Count) non-privileged account(s) with LAPS read access"
                    if ($limitedReaders -gt 0) { $readerText = "$readerText, $limitedReaders of them unable to read the password in clear" }
                    Show-Line "${readerText}:" -Class (Get-ObjectListClass -Entry $readerEntries)
                    foreach ($readerEntry in $readerEntries) { Show-Object $readerEntry.Object -Class $readerEntry.Class }
                }

                # Display privileged findings as Hint (yellow) when -IncludePrivileged
                if ($IncludePrivileged -and $privilegedReaderSIDs.Keys.Count -gt 0) {
                    Show-Line "Found $($privilegedReaderSIDs.Keys.Count) privileged account(s) with LAPS read access (expected):" -Class Hint

                    foreach ($sid in $privilegedReaderSIDs.Keys) {
                        $readerInfo = $privilegedReaderSIDs[$sid]
                        $isWellKnownSID = $sid -match '^S-1-5-\d+$'
                        $adObject = if ($sidObjectMap.ContainsKey($sid)) { $sidObjectMap[$sid] } else { $null }

                        if ($adObject) {
                            $adObject | Add-Member -NotePropertyName 'dangerousRights' -NotePropertyValue (Get-LAPSRightLabel -ReaderInfo $readerInfo) -Force
                            $adObject | Add-Member -NotePropertyName 'affectedOUs' -NotePropertyValue $readerInfo.OUs -Force
                            $adObject | Add-Member -NotePropertyName 'dangerousRightsSeverity' -NotePropertyValue 'Hint' -Force
                            $adObject | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'LAPSPermission' -Force
                            Show-Object $adObject -Class Hint
                        } else {
                            $resolvedName = if ($isWellKnownSID) { ConvertFrom-SID -SID $sid } else { $readerInfo.Principal }
                            $fallbackObject = [PSCustomObject]@{
                                sAMAccountName = $resolvedName
                                objectSid = $sid
                                dangerousRights = (Get-LAPSRightLabel -ReaderInfo $readerInfo)
                                affectedOUs = $readerInfo.OUs
                                dangerousRightsSeverity = 'Hint'
                            }
                            $fallbackObject | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'LAPSPermission' -Force
                            Show-Object $fallbackObject -Class Hint
                        }
                    }
                }

                # Display Exchange service group findings as Hint (yellow) - by-design permissions
                # Only shown with -IncludePrivileged (Exchange groups are privileged by design)
                if ($IncludePrivileged -and $exchangeReaderSIDs.Keys.Count -gt 0) {
                    Show-Line "Found $($exchangeReaderSIDs.Keys.Count) Exchange service group(s) with LAPS read access (by design, cannot be removed):" -Class Hint

                    foreach ($sid in $exchangeReaderSIDs.Keys) {
                        $readerInfo = $exchangeReaderSIDs[$sid]
                        $isWellKnownSID = $sid -match '^S-1-5-\d+$'
                        $adObject = if ($sidObjectMap.ContainsKey($sid)) { $sidObjectMap[$sid] } else { $null }

                        if ($adObject) {
                            $adObject | Add-Member -NotePropertyName 'dangerousRights' -NotePropertyValue (Get-LAPSRightLabel -ReaderInfo $readerInfo) -Force
                            $adObject | Add-Member -NotePropertyName 'affectedOUs' -NotePropertyValue $readerInfo.OUs -Force
                            $adObject | Add-Member -NotePropertyName 'dangerousRightsSeverity' -NotePropertyValue 'Hint' -Force
                            $adObject | Add-Member -NotePropertyName '_isExchangeGroup' -NotePropertyValue $true -Force
                            $adObject | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'LAPSPermission' -Force
                            Show-Object $adObject -Class Hint
                        } else {
                            $resolvedName = if ($isWellKnownSID) { ConvertFrom-SID -SID $sid } else { $readerInfo.Principal }
                            $fallbackObject = [PSCustomObject]@{
                                sAMAccountName = $resolvedName
                                objectSid = $sid
                                dangerousRights = (Get-LAPSRightLabel -ReaderInfo $readerInfo)
                                affectedOUs = $readerInfo.OUs
                                dangerousRightsSeverity = 'Hint'
                            }
                            $fallbackObject | Add-Member -NotePropertyName '_isExchangeGroup' -NotePropertyValue $true -Force
                            $fallbackObject | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'LAPSPermission' -Force
                            Show-Object $fallbackObject -Class Hint
                        }
                    }
                }

                # If no non-Exchange findings were displayed (and Exchange is hidden without -IncludePrivileged)
                if ($allReaderSIDs.Keys.Count -eq 0 -and $privilegedReaderSIDs.Keys.Count -eq 0 -and (-not $IncludePrivileged -or $exchangeReaderSIDs.Keys.Count -eq 0)) {
                    Show-Line "No non-privileged accounts with LAPS read access found in the $readScope analyzed" -Class $conclusionClass
                }

            } elseif ($totalOUs -gt 0 -and $readOUs -le 0) {
                Show-Line "LAPS read permissions were not evaluated - no security descriptor could be read" -Class Note
            } else {
                Show-Line "No non-privileged accounts with LAPS read access found in the $readScope analyzed" -Class $conclusionClass
            }


        } catch {
            # Say so on the console, not only in the log - an aborted check is otherwise
            # indistinguishable from a domain with nothing to report.
            Write-Log "[Get-LAPSPermissions] Error: $_" -Level Error
            Show-Line "Error during check - LAPS read permissions could not be evaluated: $(Format-adPEASError $_)" -Class Finding
        }
    }

    end {
        Write-Log "[Get-LAPSPermissions] Check completed"
    }
}
