function Convert-LAPSRawComputer {
    <#
    .SYNOPSIS
    Converts every attribute of a computer from a -Raw query the way an ordinary query does.

    .DESCRIPTION
    A -Raw query answers every attribute as LDAP sends it, and a card would show them so -
    "userAccountControl: 4096", "pwdLastSet: 133839533787743374". Every attribute but the
    ones named goes through ConvertFrom-LDAPAttribute, the conversion each object of a normal
    query gets.

    .PARAMETER Computer
    The computer object; converted in place.

    .PARAMETER Except
    Attributes to leave as they are - the caller has its own use for them.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Computer,

        [Parameter(Mandatory = $false)]
        [string[]]$Except = @()
    )

    foreach ($property in @($Computer.PSObject.Properties)) {
        if ($Except -icontains $property.Name) { continue }
        try {
            $converted = ConvertFrom-LDAPAttribute -Name $property.Name -Value $property.Value
        } catch {
            Write-Log "[Convert-LAPSRawComputer] Could not convert $($property.Name): $_"
            continue
        }
        $Computer.PSObject.Properties.Remove($property.Name)
        if (-not $converted) { continue }
        foreach ($convertedName in $converted.Keys) {
            $Computer | Add-Member -NotePropertyName $convertedName -NotePropertyValue $converted[$convertedName] -Force
        }
    }
}

function Resolve-LAPSEncryptedComputer {
    <#
    .SYNOPSIS
    Decrypts a computer's Windows LAPS blob onto the object, if this account may.

    .DESCRIPTION
    The only reliable test of whether an encrypted LAPS password is readable is whether
    NCryptUnprotectSecret opens the blob. On success the password, the account name and the
    update timestamp are added to the object and the blob is removed, so what goes to the
    report is the password rather than the envelope it came in - and the finding definitions
    see msLAPS-Password, which is what they describe.

    The object comes from a -Raw query, which answers every attribute as LDAP sends it, and
    the card would read "userAccountControl: 4096", "pwdLastSet: 133839533787743374". Every
    attribute but the blob goes through ConvertFrom-LDAPAttribute (Convert-LAPSRawComputer),
    the conversion each object of a normal query gets.

    .PARAMETER Computer
    A computer object from a -Raw query, carrying msLAPS-EncryptedPassword.

    .PARAMETER Attribute
    The attribute that holds the blob: msLAPS-EncryptedPassword, or on a domain controller
    msLAPS-EncryptedDSRMPassword, the password of its Directory Services Restore Mode
    administrator. The same envelope either way.

    .PARAMETER DecryptionError
    Optional. Receives why the blob did not open - the reason ConvertFrom-LAPSEncryptedPassword
    gives - and $null when it opened or there was no blob to try.

    .OUTPUTS
    [bool] whether the password is now on the object.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [AllowNull()]
        $Computer,

        [Parameter(Mandatory = $false)]
        [ref]$DecryptionError,

        [Parameter(Mandatory = $false)]
        [ValidateSet('msLAPS-EncryptedPassword', 'msLAPS-EncryptedDSRMPassword')]
        [string]$Attribute = 'msLAPS-EncryptedPassword'
    )

    if ($DecryptionError) { $DecryptionError.Value = $null }
    if (-not $Computer) { return $false }
    $blob = $Computer.$Attribute
    if (-not $blob) { return $false }

    $decryptedInfo = ConvertFrom-LAPSEncryptedPassword -Blob $blob -Decrypt
    if (-not $decryptedInfo -or -not $decryptedInfo.DecryptionSucceeded) {
        if ($DecryptionError) {
            $DecryptionError.Value = if ($decryptedInfo -and $decryptedInfo.DecryptionError) { [string]$decryptedInfo.DecryptionError }
                                     elseif ($decryptedInfo) { 'decryption returned no password' }
                                     else { 'the blob could not be parsed' }
        }
        return $false
    }

    Convert-LAPSRawComputer -Computer $Computer -Except @($Attribute)

    # The account says which password this is: a domain controller's restore mode
    # administrator is not the local administrator a member's LAPS password belongs to.
    $account = $decryptedInfo.Account
    if ($Attribute -eq 'msLAPS-EncryptedDSRMPassword') {
        $account = if ($account) { "$account (Directory Services Restore Mode)" } else { 'Directory Services Restore Mode administrator' }
    }

    $Computer | Add-Member -NotePropertyName 'msLAPS-Password' -NotePropertyValue $decryptedInfo.Password -Force
    $Computer | Add-Member -NotePropertyName 'msLAPS-Account' -NotePropertyValue $account -Force
    $Computer | Add-Member -NotePropertyName 'msLAPS-Updated' -NotePropertyValue $decryptedInfo.UpdateTimestamp -Force
    # The envelope has served its purpose, and leaving it on the object would have the row
    # claim both states at once.
    $Computer.PSObject.Properties.Remove($Attribute)

    return $true
}

function Get-LAPSCredentialAccess {
    <#
    .SYNOPSIS
    Tests if the current user account can read LAPS passwords.

    .DESCRIPTION
    Performs an actual read test on LAPS password attributes to determine if the current authenticated user has access to LAPS credentials.

    This check:
    - Attempts to read ms-Mcs-AdmPwd (Legacy LAPS) from computers
    - Attempts to read msLAPS-Password (Windows LAPS v2 plaintext) from computers
    - Attempts to read msLAPS-EncryptedPassword (Windows LAPS v2 encrypted) from computers,
      and msLAPS-EncryptedDSRMPassword (the restore mode password) from domain controllers
    - Parses encrypted LAPS metadata (timestamp, target SID)
    - Attempts decryption via NCryptUnprotectSecret if authorized
    - Reports which computers' passwords are accessible
    - Lists the computers whose decryptor group the bound account is in but whose blob was
      not decrypted here, with the reason - Windows' error code, or a host in no domain - and
      rates them by the account, as a password that was read: a finding for an account that
      is not privileged, expected for one that is
    - Decrypts only where the bound account's groups name the blob's decryptor. A blob can
      open without the bound account - from the Windows key cache, or with the logon's own
      credentials after an NTLM bind - so where its groups cannot be read the encrypted
      passwords are counted as not tested rather than decrypted
    - Does not decrypt on a host outside any domain: Windows requests the key only on a
      domain member, so these blobs are listed as not tried

    Related Checks:
    - Get-LAPSConfiguration (Computer): Is LAPS deployed?
    - Get-LAPSPermissions (Rights): WHO has LAPS read rights per OU?

    .PARAMETER Identity
    Restricts the test to these computers (name, sAMAccountName, DN, SID or GUID; wildcards
    as Get-DomainComputer takes them). Without it every computer in the domain is tested.
    A name that matches no computer is reported as such.

    Takes the pipeline as well: strings, or objects with a distinguishedName - what every
    Get-Domain* function returns. The check runs once for everything piped in, not once per
    computer; distinguished names are queried in batches. An empty pipeline tests nothing -
    it does not fall back to the whole domain.

    .PARAMETER Domain
    Target domain (optional, uses current domain if not specified)

    .PARAMETER Server
    Domain Controller to query (optional, uses auto-discovery if not specified)

    .PARAMETER Credential
    PSCredential object for authentication (optional, uses current user if not specified)

    .EXAMPLE
    Get-LAPSCredentialAccess

    .EXAMPLE
    Get-LAPSCredentialAccess -Domain "contoso.com" -Credential (Get-Credential)

    .EXAMPLE
    Get-LAPSCredentialAccess -Identity "WS001", "SRV-FILE01"
    Tests two computers only, the same way the scan tests all of them.

    .EXAMPLE
    Get-DomainComputer -LDAPFilter "(operatingSystem=*Server*)" | Get-LAPSCredentialAccess
    Tests the servers only, in one section.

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

        # Last, so Domain, Server and Credential keep their positions. A piped computer binds
        # its distinguishedName: exact, and the form the check can query in batches.
        [Parameter(Mandatory=$false, ValueFromPipeline=$true, ValueFromPipelineByPropertyName=$true)]
        [Alias('DistinguishedName')]
        [ValidateNotNullOrEmpty()]
        [string[]]$Identity
    )

    begin {
        Write-Log "[Get-LAPSCredentialAccess] Starting check"

        # Filled by process{}, used once by end{}. Each name once, in the order given.
        $givenIdentities = New-Object System.Collections.Generic.List[string]
        $seenIdentity = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        $identityGiven = $false
    }

    process {
        # Collects and nothing else. Run from process{} the check would print its whole
        # section, and run every query, once per piped computer.
        if (-not $PSBoundParameters.ContainsKey('Identity')) { return }
        $identityGiven = $true
        foreach ($one in @($Identity)) {
            if ($seenIdentity.Add([string]$one)) { $givenIdentities.Add([string]$one) }
        }
    }

    end {
        try {
            # The connection parameters, and nothing else. -Identity is this check's own:
            # splatting @PSBoundParameters on would hand it to Ensure-LDAPConnection and
            # Get-LAPSSchemaPresence, which do not take it.
            $connectionParams = @{}
            foreach ($connectionKey in @('Domain', 'Server', 'Credential')) {
                if ($PSBoundParameters.ContainsKey($connectionKey)) {
                    $connectionParams[$connectionKey] = $PSBoundParameters[$connectionKey]
                }
            }

            if (-not (Ensure-LDAPConnection @connectionParams)) {
                return
            }

            Show-SubHeader "Testing LAPS password read access for current user..." -ObjectType "LAPSCredential"

            # ExpectingInput as well as the flag: an empty pipeline binds nothing, so the flag
            # alone cannot tell "@() | Get-LAPSCredentialAccess" from a call without
            # -Identity - and the difference is between testing nothing and testing the whole
            # domain. Measured on Windows PowerShell 5.1: process{} never runs, ExpectingInput
            # is still true.
            if (-not $identityGiven -and $PSCmdlet.MyInvocation.ExpectingInput) {
                Show-Line "No computer came down the pipeline - nothing was tested" -Class "Note"
                return
            }

            # One definition of "does this domain run LAPS", shared with
            # Get-LAPSConfiguration and Get-LAPSPermissions and cached for the session.
            $lapsSchema = Get-LAPSSchemaPresence @connectionParams
            $lapsLegacySchemaPresent = $lapsSchema.LegacyPresent
            $windowsLAPSSchemaPresent = $lapsSchema.NativePresent

            if (-not $lapsLegacySchemaPresent -and -not $windowsLAPSSchemaPresent) {
                Show-Line "No LAPS schema found" -Class "Note"
                return
            }

            $readableComputers = @()
            # By distinguished name: a computer can withhold its password in more than one
            # generation, and the line below counts computers.
            $withheldDNs = @{}
            # Computers whose blob names a group the bound account is in and still did not
            # open. Not withheld: the directory handed the password over to an account that
            # may open it, and what failed is the decryption on this machine.
            $decryptFailures = @()
            # Encrypted passwords the check could not test: the bound account's token groups
            # were unreadable, and without them nothing ties a blob to that account.
            $untestedEncryptedCount = 0
            # Blobs this account may open that were not tried: this host is in no domain, and
            # Windows requests the key only on a domain member.
            $offDomainCount = 0
            # The decryptor each blob that did not open names - parsed out of the blob, no
            # right needed. Collected per line below, so each line can say whom a path to its
            # passwords has to reach.
            $withheldDecryptors = @()
            # Both kinds above as computers, for the list under their line: the object, what
            # its blob parsed to, and why it was not decrypted here.
            $authorizedUnreadComputers = @()

            # -Identity narrows every query of this check to those computers; without it
            # each query runs once, domain-wide. A name gets a query of its own, ANDed with
            # the presence filter by Get-DomainObject. Distinguished names - what a piped
            # computer binds - go in batches, one OR filter per $dnBatchSize of them: a pipe of
            # a few hundred computers is otherwise three queries per computer. A computer two
            # identities match (wildcards) is kept once. $identityHits records which identity
            # found anything. A distinguished name with a wildcard keeps a query of its own:
            # in the OR filter its * would be escaped into a literal.
            # Assigned, not taken from an if-expression, whose output would go through the
            # pipeline and come back as something other than this array.
            $identityList = @($givenIdentities)
            $dnBatchSize = 50
            $dnKey = { param([string]$DN) ($DN -replace ',\s+', ',').ToLowerInvariant() }
            $dnFilter = {
                param([string[]]$DNs)
                '(|' + (@($DNs | ForEach-Object { "(distinguishedName=$(Escape-LDAPFilterDN -DistinguishedName $_))" }) -join '') + ')'
            }
            $dnToIdentity = @{}
            $queryScopes = @(@{})
            if ($identityGiven) {
                $queryScopes = @()
                $dnIdentities = @()
                foreach ($one in $identityList) {
                    if ($one -match '^CN=[^,]+,.*DC=' -and $one -notmatch '\*') {
                        $dnIdentities += $one
                        $dnToIdentity[(& $dnKey $one)] = $one
                    } else {
                        $queryScopes += @{ Identity = $one }
                    }
                }
                for ($batchStart = 0; $batchStart -lt $dnIdentities.Count; $batchStart += $dnBatchSize) {
                    $batchEnd = [Math]::Min($batchStart + $dnBatchSize, $dnIdentities.Count) - 1
                    $queryScopes += @{ DNs = @($dnIdentities[$batchStart..$batchEnd]) }
                }
            }
            $identityHits = @{}
            $getLAPSComputers = {
                param([string]$Filter, [switch]$AsRaw)
                $seenDN = @{}
                foreach ($scope in $queryScopes) {
                    $query = @{ LDAPFilter = $Filter }
                    if ($scope.ContainsKey('Identity')) { $query['Identity'] = $scope.Identity }
                    if ($scope.ContainsKey('DNs')) { $query['LDAPFilter'] = "(&$Filter$(& $dnFilter $scope.DNs))" }
                    if ($AsRaw) { $query['Raw'] = $true }
                    foreach ($found in @(Get-DomainComputer @query @connectionParams)) {
                        $foundDN = [string]$found.distinguishedName
                        if ($scope.ContainsKey('Identity')) { $identityHits[$scope.Identity] = $true }
                        if ($scope.ContainsKey('DNs') -and $foundDN) {
                            $hitKey = & $dnKey $foundDN
                            if ($dnToIdentity.ContainsKey($hitKey)) { $identityHits[$dnToIdentity[$hitKey]] = $true }
                        }
                        if ($foundDN) {
                            if ($seenDN.ContainsKey($foundDN)) { continue }
                            $seenDN[$foundDN] = $true
                        }
                        $found
                    }
                }
            }

            # The presence filter is ACL-gated, so a returned object is normally a readable
            # one. Trust it only as far as the value that actually arrives: an object without
            # the attribute is no readable password, and as a Finding it would tell the
            # operator they hold access they do not have.
            $hasValue = {
                param($Object, $Attribute)
                -not [string]::IsNullOrWhiteSpace([string]$Object.$Attribute)
            }

            # Test Legacy LAPS - query for readable ms-Mcs-AdmPwd
            if ($lapsLegacySchemaPresent) {
                Write-Log "[Get-LAPSCredentialAccess] Querying for readable Legacy LAPS passwords"
                $computersWithLegacy = @(& $getLAPSComputers -Filter '(ms-Mcs-AdmPwd=*)')
                foreach ($comp in $computersWithLegacy) {
                    if (& $hasValue $comp 'ms-Mcs-AdmPwd') {
                        $readableComputers += $comp
                    } else {
                        $withheldDNs[(& $dnKey ([string]$comp.distinguishedName))] = $true
                        Write-Log "[Get-LAPSCredentialAccess] Legacy LAPS attribute withheld for '$($comp.distinguishedName)'"
                    }
                }
            }

            # Test Windows LAPS plaintext - query for msLAPS-Password attribute in AD
            if ($windowsLAPSSchemaPresent) {
                Write-Log "[Get-LAPSCredentialAccess] Querying for readable Windows LAPS plaintext passwords"
                $computersWithPlaintext = @(& $getLAPSComputers -Filter '(msLAPS-Password=*)')
                foreach ($comp in $computersWithPlaintext) {
                    if (& $hasValue $comp 'msLAPS-Password') {
                        $readableComputers += $comp
                    } else {
                        $withheldDNs[(& $dnKey ([string]$comp.distinguishedName))] = $true
                        Write-Log "[Get-LAPSCredentialAccess] Windows LAPS attribute withheld for '$($comp.distinguishedName)'"
                    }
                }
            }

            # Test Windows LAPS encrypted - optimized approach:
            # 1. Get current user's token groups (once)
            # 2. Query all computers with ALL properties, -Raw (the blob stays bytes)
            # 3. Parse Target SID from each blob locally (<1ms)
            # 4. Check if Target SID is in our token groups (local check)
            # 5. For authorized: decrypt blob directly (no second LDAP query!)
            # A domain controller keeps no local administrator for LAPS; Windows LAPS backs up
            # its Directory Services Restore Mode password instead, always encrypted.
            $encryptedFilter = '(|(msLAPS-EncryptedPassword=*)(msLAPS-EncryptedDSRMPassword=*))'
            if ($windowsLAPSSchemaPresent) {
                Write-Log "[Get-LAPSCredentialAccess] Checking encrypted LAPS passwords (optimized)"

                # Step 1: Get current user's token groups (cached after first call)
                $myTokenGroups = Get-CurrentUserTokenGroups
                if ($myTokenGroups -and $myTokenGroups.Count -gt 0) {
                    Write-Log "[Get-LAPSCredentialAccess] Got $($myTokenGroups.Count) token groups for current user"

                    # Step 2: Query all computers with encrypted LAPS - ALL properties, -Raw: an
                    # ordinary query turns the blob into display text, and decrypting needs its bytes
                    $encryptedComputers = @(& $getLAPSComputers -Filter $encryptedFilter -AsRaw)

                    if (@($encryptedComputers).Count -gt 0) {
                        Write-Log "[Get-LAPSCredentialAccess] Found $($encryptedComputers.Count) computers with encrypted LAPS"

                        # On a host in a workgroup Windows asks no DC for the key, so a blob
                        # fails there whoever may open it. Measured with one blob and one
                        # authorized account: decrypted from a member of an unrelated domain,
                        # no connection at all from a workgroup host, decrypted from that host
                        # once it was joined. Each attempt also costs its time, for every
                        # computer this account may open. Asked once; $null (status
                        # unreadable) is not $false, so it decrypts.
                        $hostIsDomainMember = Test-adPEASHostDomainMember

                        # Step 3, 4 & 5: Parse Target SID, check authorization, decrypt if authorized
                        $authorizedCount = 0
                        foreach ($comp in $encryptedComputers) {
                            $readable = $false
                            # This account may open the blob and it did not come out:
                            # decryption failed, or was not tried outside a domain.
                            $authorizedUnread = $false
                            # Reset per computer: a blob that does not parse must not inherit
                            # the previous computer's decryptor.
                            $decryptorName = $null
                            $blobAttribute = if ($comp.'msLAPS-EncryptedPassword') { 'msLAPS-EncryptedPassword' } else { 'msLAPS-EncryptedDSRMPassword' }
                            $blob = $comp.$blobAttribute
                            if ($blob) {
                                # Parse metadata only (no decryption attempt) - very fast, <1ms
                                $lapsInfo = ConvertFrom-LAPSEncryptedPassword -Blob $blob
                                $decryptorName = Get-LAPSDecryptorName -Info $lapsInfo
                                if ($lapsInfo -and $lapsInfo.TargetSID) {
                                    if ($myTokenGroups -contains $lapsInfo.TargetSID) {
                                        $authorizedCount++
                                        $blobLength = 0
                                        try { $blobLength = ([byte[]]$blob).Length } catch { }
                                        if ($hostIsDomainMember -eq $false) {
                                            $authorizedUnread = $true
                                            $offDomainCount++
                                            $authorizedUnreadComputers += [PSCustomObject]@{
                                                Object     = $comp
                                                Info       = $lapsInfo
                                                BlobLength = $blobLength
                                                Attribute  = $blobAttribute
                                                Reason     = 'Not tried - this host is not domain-joined'
                                            }
                                            Write-Log "[Get-LAPSCredentialAccess] Decryptor group held, not decrypted outside a domain: '$($comp.distinguishedName)'"
                                        } else {
                                            $decryptionError = $null
                                            $readable = Resolve-LAPSEncryptedComputer -Computer $comp -DecryptionError ([ref]$decryptionError) -Attribute $blobAttribute
                                            if ($readable) {
                                                $readableComputers += $comp
                                            } else {
                                                # The token groups say this account may open
                                                # the blob; only the decryption on this host
                                                # failed. Not withheld: that line says "may not
                                                # read" to an account that may.
                                                $authorizedUnread = $true
                                                $decryptFailures += [PSCustomObject]@{
                                                    Computer  = [string]$comp.distinguishedName
                                                    Reason    = $decryptionError
                                                    Decryptor = $decryptorName
                                                }
                                                $failureText = if ($decryptionError) { $decryptionError } else { 'no reason given' }
                                                $authorizedUnreadComputers += [PSCustomObject]@{
                                                    Object     = $comp
                                                    Info       = $lapsInfo
                                                    BlobLength = $blobLength
                                                    Attribute  = $blobAttribute
                                                    Reason     = "Not decrypted here - $failureText"
                                                }
                                                Write-Log "[Get-LAPSCredentialAccess] Decryptor group held, decryption failed for '$($comp.distinguishedName)': $decryptionError"
                                            }
                                        }
                                    }
                                }
                            }
                            # Every one of these computers has a LAPS password stored; the
                            # ones left over are those this account cannot open. Counted, or a
                            # domain on encrypted LAPS where nothing decrypts would end on "No
                            # readable LAPS passwords found" with no word that passwords exist.
                            if (-not $readable -and -not $authorizedUnread) {
                                $withheldDNs[(& $dnKey ([string]$comp.distinguishedName))] = $true
                                if ($decryptorName) { $withheldDecryptors += $decryptorName }
                                Write-Log "[Get-LAPSCredentialAccess] Encrypted LAPS password not readable for '$($comp.distinguishedName)'"
                            }
                        }

                        Write-Log "[Get-LAPSCredentialAccess] User is authorized for $authorizedCount of $($encryptedComputers.Count) encrypted LAPS computers"
                    }
                } else {
                    # No token groups, so nothing says whether the bound account may open
                    # these blobs - and a decryption does not say it either. A blob can open
                    # without the bound account: measured, a session bound as a standard user
                    # (simple bind) decrypted a blob protected for a group that user is not
                    # in; the key came from the Windows user's own key cache, without asking
                    # a DC (measured). Windows requests a key with the logon session's
                    # credentials - the adPEAS ticket after a Kerberos bind, the logon's own
                    # after an NTLM bind.
                    #
                    # Decrypting anyway would report every blob that opens as a password the
                    # bound account can read - a Finding for an account that may read nothing.
                    Write-Log "[Get-LAPSCredentialAccess] No token groups - encrypted LAPS passwords not tested"
                    $untestedEncryptedCount += @(& $getLAPSComputers -Filter $encryptedFilter).Count
                }
            }

            # One card per computer. A computer can hand out its password through more than one
            # generation - during a migration from legacy LAPS, or with both Windows LAPS
            # attributes set - and every query returns the whole object. The later one is
            # kept: a decrypted object carries what the earlier queries returned, and the
            # password it opened.
            $readableByDN = [ordered]@{}
            foreach ($comp in $readableComputers) {
                $readableKey = & $dnKey ([string]$comp.distinguishedName)
                if (-not $readableKey) { $readableKey = "#$($readableByDN.Count)" }
                $readableByDN[$readableKey] = $comp
            }
            $readableComputers = @($readableByDN.Values)
            $withheldCount = $withheldDNs.Count

            # Whose read access this is: the verdict hangs on the principal, not on the read
            # succeeding. An audit with an administrative account - the normal case - reads
            # every LAPS-managed machine in the domain, and a Finding for each would bury the
            # one machine a helpdesk account can read. The BitLocker definition says the same
            # of its mechanism: "Read access is often legitimate (recovery and helpdesk
            # roles) and is not by itself a vulnerability". Test-IsPrivileged is what
            # Get-CredentialRoaming uses for the same distinction.
            $readerIsPrivileged = $false
            $readerName = $null
            if ($Script:LDAPContext.AuthenticatedUserSAM) { $readerName = [string]$Script:LDAPContext.AuthenticatedUserSAM }
            elseif ($Script:LDAPContext.AuthenticatedUserDN) { $readerName = [string]$Script:LDAPContext.AuthenticatedUserDN }
            if ($readerName) {
                try {
                    $readerIsPrivileged = ((Test-IsPrivileged -Identity $readerName).IsPrivileged -eq $true)
                } catch {
                    Write-Log "[Get-LAPSCredentialAccess] Privilege check failed for '$readerName': $_"
                }
            }

            # A name that matched nothing in any query is either no computer at all or a
            # computer with no LAPS password this account can see. Only the first deserves
            # a line of its own; the second is what the lines below already say.
            # Distinguished names are asked in their batches here too.
            $missingIdentities = @()
            if ($identityGiven) {
                foreach ($scope in $queryScopes) {
                    if ($scope.ContainsKey('DNs')) {
                        $unhit = @($scope.DNs | Where-Object { -not $identityHits.ContainsKey($_) })
                        if ($unhit.Count -eq 0) { continue }
                        $present = @{}
                        foreach ($found in @(Get-DomainComputer -LDAPFilter (& $dnFilter $unhit) -Properties 'distinguishedName' @connectionParams)) {
                            $presentKey = & $dnKey ([string]$found.distinguishedName)
                            if ($dnToIdentity.ContainsKey($presentKey)) { $present[$dnToIdentity[$presentKey]] = $true }
                        }
                        $missingIdentities += @($unhit | Where-Object { -not $present.ContainsKey($_) })
                    } else {
                        if ($identityHits.ContainsKey($scope.Identity)) { continue }
                        $existing = @(Get-DomainComputer -Identity $scope.Identity -Properties 'distinguishedName' @connectionParams)
                        if ($existing.Count -eq 0) { $missingIdentities += $scope.Identity }
                    }
                }
            }
            foreach ($missing in $missingIdentities) {
                Show-Line "No computer found for '$missing'" -Class "Note"
            }

            # Fine print first: computers whose LAPS password exists and did not arrive - a
            # different fact from "no LAPS in this domain", and it changes what the reader does
            # next. For the encrypted ones the blob names its decryptor without any right: the
            # principal a path to those passwords has to reach. Most frequent first; a legacy
            # or plaintext password names no one.
            if ($withheldCount -gt 0) {
                $withheldText = "$withheldCount computer(s) have a LAPS password stored that this account may not read"
                $decryptorCounts = @(@($withheldDecryptors) | Where-Object { $_ } | Group-Object | Sort-Object -Property Count -Descending |
                    ForEach-Object { "$($_.Name) ($($_.Count))" })
                if ($decryptorCounts.Count -gt 0) { $withheldText = "$withheldText - encrypted for $($decryptorCounts -join ', ')" }
                Show-Line $withheldText -Class "Note"
            }
            if ($untestedEncryptedCount -gt 0) {
                Show-Line "$untestedEncryptedCount computer(s) have an encrypted LAPS password that was not tested - this account's groups could not be read" -Class "Note"
            }

            # Output results
            if (@($readableComputers).Count -gt 0) {
                if ($readerIsPrivileged) {
                    # A hint, and the headline says why - not a finding to be explained away
                    # in the card after the reader has already counted it.
                    Show-Line "Found $(@($readableComputers).Count) computer(s) with readable LAPS password - expected for this account:" -Class "Hint"
                } else {
                    Show-Line "Found $(@($readableComputers).Count) computer(s) with readable LAPS password:" -Class "Finding"
                }
                $totalComputers = @($readableComputers).Count
                $currentIndex = 0
                foreach ($computer in $readableComputers) {
                    $currentIndex++
                    if ($totalComputers -gt $Script:ProgressThreshold) { Show-Progress -Activity "Checking LAPS credential access" -Current $currentIndex -Total $totalComputers -ObjectName $computer.name }
                    $computer | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'LAPSCredential' -Force
                    if ($readerIsPrivileged) {
                        # On the object, because the card is what a reader opens next and
                        # the row has to say the same thing as the line above it.
                        $computer | Add-Member -NotePropertyName 'lapsReadContext' -NotePropertyValue (
                            "Expected - the account this scan runs as is privileged ($readerName)") -Force
                        Show-Object $computer -Class Hint
                    } else {
                        Show-Object $computer -Class Finding
                    }
                }
                if ($totalComputers -gt $Script:ProgressThreshold) { Show-Progress -Activity "Checking LAPS credential access" -Completed }
            } elseif (@($decryptFailures).Count -gt 0) {
                # Not "no readable passwords": this account may read them, and only the
                # decryption on this machine failed. The lines below say what was tested.
                Write-Log "[Get-LAPSCredentialAccess] Nothing decrypted, $(@($decryptFailures).Count) failure(s) with the decryptor group held"
            } elseif ($offDomainCount -gt 0) {
                # As above: passwords this account may open, not tried on this host.
                Write-Log "[Get-LAPSCredentialAccess] Nothing decrypted, $offDomainCount blob(s) with the decryptor group held, host in no domain"
            } elseif (@($missingIdentities).Count -gt 0 -and @($missingIdentities).Count -eq $identityList.Count) {
                # None of the names is a computer, so nothing was tested at all.
                Write-Log "[Get-LAPSCredentialAccess] No given identity matches a computer"
            } elseif ($untestedEncryptedCount -gt 0) {
                # Encrypted passwords exist and were not tested, so the section cannot be
                # clean; the line below says why.
                Write-Log "[Get-LAPSCredentialAccess] Nothing readable, $untestedEncryptedCount encrypted password(s) not tested"
            } else {
                Show-Line "No readable LAPS passwords found" -Class "Secure"
            }

            # The passwords this account may decrypt that were not decrypted here - right
            # after the ones it read, so the findings stand together. Its token
            # groups hold the group the blob is encrypted for - the very thing the domain
            # controller checks before it hands out the key - so only the last step is
            # missing. Rated by the principal, as a password that was read is: a privileged
            # account is expected to hold them, any other one is the finding this check
            # exists for - as a note, a helpdesk account in the decryptor group, scanned from
            # a workgroup host, would come out clean.
            if (@($authorizedUnreadComputers).Count -gt 0) {
                $unreadCount = @($authorizedUnreadComputers).Count
                if ($readerIsPrivileged) {
                    Show-Line "$unreadCount computer(s) whose LAPS password this account may decrypt - not decrypted here, expected for this account:" -Class "Hint"
                } else {
                    Show-Line "$unreadCount computer(s) whose LAPS password this account may decrypt - not decrypted here:" -Class "Finding"
                }

                # Each computer, with the decryptor its blob names and why it was not opened
                # here: Windows' own code where it refused - no cause is guessed, and the bound
                # account is none, its groups already say it may open the blob - or, measured,
                # that the host is no domain member, where Windows does not request the key.
                foreach ($unread in $authorizedUnreadComputers) {
                    $computer = $unread.Object
                    Convert-LAPSRawComputer -Computer $computer -Except @($unread.Attribute)
                    $computer | Add-Member -NotePropertyName $unread.Attribute -NotePropertyValue (
                        Format-LAPSEncryptedValue -Info $unread.Info -Length $unread.BlobLength) -Force
                    $computer | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'LAPSCredential' -Force
                    $computer | Add-Member -NotePropertyName 'lapsDecryption' -NotePropertyValue $unread.Reason -Force
                    if ($readerIsPrivileged) {
                        $computer | Add-Member -NotePropertyName 'lapsReadContext' -NotePropertyValue (
                            "Expected - the account this scan runs as is privileged ($readerName)") -Force
                        Show-Object $computer -Class Hint
                    } else {
                        Show-Object $computer -Class Finding
                    }
                }
            }


        } catch {
            Write-Log "[Get-LAPSCredentialAccess] Error: $_" -Level Error
            Show-Line "Error during check - LAPS password access could not be evaluated: $(Format-adPEASError $_)" -Class Finding
        }
        Write-Log "[Get-LAPSCredentialAccess] Check completed"
    }
}

