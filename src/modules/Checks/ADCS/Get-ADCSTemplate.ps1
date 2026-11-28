function Test-EKUPresent {
    <#
    .SYNOPSIS
    Tests whether an extended key usage list names a specific OID.

    .DESCRIPTION
    The EKUs of a template arrive as a list that may carry friendly names beside the
    numbers - "Client Authentication (1.3.6.1.5.5.7.3.2)" - so the match has to be on the
    OID inside the text rather than on an equal string.

    What it must not do is match a longer OID that merely starts with the one asked about.
    1.3.6.1.5.5.7.3.2 is Client Authentication; 1.3.6.1.5.5.7.3.21 and .22 are the
    registered SSH client and server usages, and a plain substring test reads both of them
    as Client Authentication. Every enrollment-driven ESC in this check keys off that flag
    - ESC1, ESC2, ESC3-TARGET and ESC9 - so a template usable only for SSH must not raise
    one.

    The guard is a digit-or-dot boundary on both sides, which leaves the parenthesised form
    matching because '(' and ')' are neither.

    .PARAMETER Eku
    The extended key usages and application policies of the template, in any shape a join
    produces.

    .PARAMETER Oid
    The OID to look for, in dotted form.

    .OUTPUTS
    Boolean.

    .EXAMPLE
    Test-EKUPresent -Eku @('Client Authentication (1.3.6.1.5.5.7.3.2)') -Oid '1.3.6.1.5.5.7.3.2'
    True

    .EXAMPLE
    Test-EKUPresent -Eku @('1.3.6.1.5.5.7.3.21') -Oid '1.3.6.1.5.5.7.3.2'
    False
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory=$false, Position=0)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [object]$Eku,

        [Parameter(Mandatory=$true, Position=1)]
        [ValidateNotNullOrEmpty()]
        [string]$Oid
    )

    $text = (@($Eku) | Where-Object { $_ }) -join ' '
    if ([string]::IsNullOrWhiteSpace($text)) { return $false }

    $pattern = '(?<![\d.])' + [regex]::Escape($Oid) + '(?![\d.])'
    return [bool]($text -match $pattern)
}

function Get-ADCSTemplate {
    <#
    .SYNOPSIS
    Retrieves AD CS certificate templates with security-relevant analysis for vulnerability detection.

    .DESCRIPTION
    Wrapper around Get-CertificateTemplate (Core module) that adds security-focused computed properties for ESC vulnerability detection:
    - EnrolleeSuppliesSubject (ESC1)
    - ClientAuthentication (ESC1)
    - AnyPurpose (ESC2)
    - EnrollmentAgent (ESC3 condition 1)
    - EnrollmentAgentSignatureRequired (ESC3 condition 2)
    - NoSecurityExtension (ESC9)
    - ManagerApprovalRequired
    - ExportableKey
    - EnrollmentPrincipals

    .PARAMETER Identity
    Specific certificate template name (cn) to query. If not specified, returns all templates.

    .PARAMETER ShowAll
    Include disabled (unpublished) templates. By default only enabled templates are returned.

    .PARAMETER Domain
    Target domain (FQDN). If not specified, uses current domain from session.

    .PARAMETER Server
    Specific Domain Controller to query. If not specified, uses session server.

    .PARAMETER Credential
    PSCredential object for authentication. If not specified, uses session credentials.

    .PARAMETER ErrorAsMarker
    Hand a failure back as an object with _QueryError set instead of printing it.
    Get-ADCSVulnerabilities reads the templates under the CA card and reports a failure on
    the template card.

    .EXAMPLE
    Get-ADCSTemplate
    Returns all enabled certificate templates with security analysis.

    .EXAMPLE
    Get-ADCSTemplate -ShowAll
    Returns all templates (enabled and disabled).

    .NOTES
    Category: ADCS
    Author: Alexander Sturz (@_61106960_)
    #>

    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$false)]
        [string]$Identity,

        [Parameter(Mandatory=$false)]
        [switch]$ShowAll,

        [Parameter(Mandatory=$false)]
        [string]$Domain,

        [Parameter(Mandatory=$false)]
        [string]$Server,

        [Parameter(Mandatory=$false)]
        [System.Management.Automation.PSCredential]$Credential,

        [Parameter(Mandatory=$false)]
        [switch]$ErrorAsMarker
    )

    begin {
        Write-Log "[Get-ADCSTemplate] Starting certificate template enumeration via Get-CertificateTemplate"
    }

    process {
        try {
            # Ensure-LDAPConnection takes only Domain/Server/Credential
            $ConnectionParams = @{}
            if ($Domain) { $ConnectionParams['Domain'] = $Domain }
            if ($Server) { $ConnectionParams['Server'] = $Server }
            if ($Credential) { $ConnectionParams['Credential'] = $Credential }

            if (-not (Ensure-LDAPConnection @ConnectionParams)) {
                return
            }

        # Get-CertificateTemplate takes every parameter of this function but -ErrorAsMarker
        # and does the LDAP attribute conversion (pKIExpirationPeriod, flags, etc.)
        $templateParams = @{}
        foreach ($boundKey in $PSBoundParameters.Keys) {
            if ($boundKey -ne 'ErrorAsMarker') { $templateParams[$boundKey] = $PSBoundParameters[$boundKey] }
        }
        $templateResults = @(Get-CertificateTemplate @templateParams)

        $queryError = $templateResults | Where-Object { $_._QueryError -eq $true }
        if ($queryError) {
            Write-Log "[Get-ADCSTemplate] Get-CertificateTemplate returned error: $($queryError.ErrorMessage)"
            # Passed through so the caller can handle it
            return $queryError
        }

        # Nulls dropped too: without AD CS Get-CertificateTemplate returns $null, and
        # @($null) is a one-element array. An all-null placeholder has no EKU, which
        # reads as Any Purpose and Client Authentication.
        $templates = @($templateResults | Where-Object { $null -ne $_ -and $_._QueryError -ne $true })

        if (@($templates).Count -eq 0) {
            Write-Log "[Get-ADCSTemplate] No templates returned from Get-CertificateTemplate"
            return
        }

        Write-Log "[Get-ADCSTemplate] Processing $($templates.Count) template(s) for security analysis"

        $totalTemplates = @($templates).Count
        $currentIndex = 0
        foreach ($coreTemplate in $templates) {
            $currentIndex++
            if ($totalTemplates -gt $Script:ProgressThreshold) { Show-Progress -Activity "Analyzing certificate templates" -Current $currentIndex -Total $totalTemplates -ObjectName $coreTemplate.displayName }
            # Core already converted all values; this restructures them and adds computed
            # properties.
            $template = [PSCustomObject]@{
                Name = $coreTemplate.cn
                DisplayName = $coreTemplate.displayName
                DistinguishedName = $coreTemplate.distinguishedName

                # Which CAs have this template enabled
                PublishedOn = if ($coreTemplate.PublishedOn) { @($coreTemplate.PublishedOn) } else { @() }

                # Whether that list means anything: Get-CertificateTemplate falls back to
                # every template when the CA query fails. Carried through because the
                # analysis reads its templates from this function, not from Core.
                PublicationUnknown = [bool]$coreTemplate.PublicationUnknown

                # $null when the attribute did not arrive, not 1: version 1 is the worse
                # reading - ESC15 exists only for v1, and the ESC2 Any-Purpose gate is
                # stricter there.
                SchemaVersion = if ($null -ne $coreTemplate.'msPKI-Template-Schema-Version' -and
                                    ([string]$coreTemplate.'msPKI-Template-Schema-Version') -ne '') {
                    [int]$coreTemplate.'msPKI-Template-Schema-Version'
                } else { $null }

                # Core converts these to string arrays like @('ENROLLEE_SUPPLIES_SUBJECT')
                CertificateNameFlagDisplay = $coreTemplate.'msPKI-Certificate-Name-Flag'
                EnrollmentFlagDisplay = $coreTemplate.'msPKI-Enrollment-Flag'
                PrivateKeyFlagDisplay = $coreTemplate.'msPKI-Private-Key-Flag'

                # The plain "flags" attribute. ConvertFrom-LDAPAttribute has an arm for
                # each msPKI-*-Flag and none for this one, so it arrives as the raw LDAP
                # value.
                TemplateFlags = if ($coreTemplate.flags) { [int]$coreTemplate.flags } else { 0 }

                RASignatureCount = if ($coreTemplate.'msPKI-RA-Signature') {
                    [int]$coreTemplate.'msPKI-RA-Signature'
                } else { 0 }
                RAApplicationPolicies = if ($coreTemplate.'msPKI-RA-Application-Policies') {
                    @($coreTemplate.'msPKI-RA-Application-Policies')
                } else { @() }

                # A version 4 template keeps its key settings in that same attribute
                # (MS-CRTD syntax option 2). ConvertFrom-LDAPAttribute sets this only where
                # one of them is outdated, so the row exists only in that case - see
                # ConvertFrom-RAApplicationPolicy.
                TemplateKeySettings = $coreTemplate.TemplateKeySettings

                # May include friendly names like "Client Authentication (1.3.6.1.5.5.7.3.2)"
                ExtendedKeyUsage = if ($coreTemplate.pKIExtendedKeyUsage) {
                    @($coreTemplate.pKIExtendedKeyUsage)
                } else { @() }
                ApplicationPolicies = if ($coreTemplate.'msPKI-Certificate-Application-Policy') {
                    @($coreTemplate.'msPKI-Certificate-Application-Policy')
                } else { @() }

                MinimalKeySize = if ($coreTemplate.'msPKI-Minimal-Key-Size') {
                    [int]$coreTemplate.'msPKI-Minimal-Key-Size'
                } else { 0 }

                # Already converted by Core to "2 year(s)", "90 day(s)", etc.
                ValidityPeriod = if ($coreTemplate.pKIExpirationPeriod) {
                    $coreTemplate.pKIExpirationPeriod
                } else { "Unknown" }

                # Issuance policy OIDs, for ESC13
                CertificatePolicies = if ($coreTemplate.'msPKI-Certificate-Policy') {
                    @($coreTemplate.'msPKI-Certificate-Policy')
                } else { @() }

                SecurityDescriptor = $coreTemplate.nTSecurityDescriptor
            }

            # ===== Computed Security Properties =====
            $certNameFlags = $template.CertificateNameFlagDisplay
            $enrollFlags = $template.EnrollmentFlagDisplay
            $privKeyFlags = $template.PrivateKeyFlagDisplay

            # CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT
            $template | Add-Member -NotePropertyName 'EnrolleeSuppliesSubject' -NotePropertyValue (
                ($certNameFlags -contains 'ENROLLEE_SUPPLIES_SUBJECT') -or
                ($certNameFlags -match 'ENROLLEE_SUPPLIES_SUBJECT')
            )

            # CT_FLAG_NO_SECURITY_EXTENSION
            $template | Add-Member -NotePropertyName 'NoSecurityExtension' -NotePropertyValue (
                ($enrollFlags -contains 'NO_SECURITY_EXTENSION') -or
                ($enrollFlags -match 'NO_SECURITY_EXTENSION')
            )

            # Core may add friendly names, so match on OID
            $allEKUs = @($template.ExtendedKeyUsage) + @($template.ApplicationPolicies) | Where-Object { $_ } | Select-Object -Unique

            # Usable for Kerberos auth. These four OIDs are the authentication EKUs the ESC1
            # precondition names; ESC1, ESC2, ESC3-TARGET, ESC9 and ESC13 key off this flag.
            # PKINIT Client Authentication alone suffices for certificate logon where the
            # Microsoft-specific Smart Card Logon OID is not set.
            $template | Add-Member -NotePropertyName 'ClientAuthentication' -NotePropertyValue (
                (Test-EKUPresent -Eku $allEKUs -Oid '1.3.6.1.5.5.7.3.2') -or       # Client Authentication
                (Test-EKUPresent -Eku $allEKUs -Oid '1.3.6.1.4.1.311.20.2.2') -or # Smart Card Logon
                (Test-EKUPresent -Eku $allEKUs -Oid '1.3.6.1.5.2.3.4') -or          # PKINIT Client Authentication
                (Test-EKUPresent -Eku $allEKUs -Oid '2.5.29.37.0') -or                 # Any Purpose
                ($allEKUs.Count -eq 0)                                    # No EKUs = Any Purpose
            )

            $template | Add-Member -NotePropertyName 'AnyPurpose' -NotePropertyValue (
                (Test-EKUPresent -Eku $allEKUs -Oid '2.5.29.37.0') -or ($allEKUs.Count -eq 0)
            )

            # CT_FLAG_IS_CA, bit 0x80 of "flags" (MS-CRTD 2.4). A certificate issued from
            # such a template is a CA certificate: its holder signs certificates for
            # anybody - the SubCA case of ESC2.
            $template | Add-Member -NotePropertyName 'IsCA' -NotePropertyValue (
                ($template.TemplateFlags -band 0x80) -ne 0
            )

            # Certificate Request Agent EKU - ESC3 condition 1: the certificate issued FROM
            # this template co-signs requests on behalf of other principals.
            $template | Add-Member -NotePropertyName 'EnrollmentAgent' -NotePropertyValue (
                Test-EKUPresent -Eku $allEKUs -Oid '1.3.6.1.4.1.311.20.2.1'
            )

            # ESC3 condition 2, the inverse: this template is issued only when the request is
            # co-signed by a certificate carrying the Certificate Request Agent application
            # policy. The agent picks the subject, so a client-auth template of this kind is
            # a full impersonation primitive. RAApplicationPolicies carries friendly names,
            # so match on the OID.
            $template | Add-Member -NotePropertyName 'EnrollmentAgentSignatureRequired' -NotePropertyValue (
                ($template.RASignatureCount -ge 1) -and (Test-EKUPresent -Eku $template.RAApplicationPolicies -Oid '1.3.6.1.4.1.311.20.2.1')
            )

            # PEND_ALL_REQUESTS
            $template | Add-Member -NotePropertyName 'ManagerApprovalRequired' -NotePropertyValue (
                ($enrollFlags -contains 'PEND_ALL_REQUESTS') -or
                ($enrollFlags -match 'PEND_ALL_REQUESTS')
            )

            # CT_FLAG_EXPORTABLE_KEY
            $template | Add-Member -NotePropertyName 'ExportableKey' -NotePropertyValue (
                ($privKeyFlags -contains 'EXPORTABLE_KEY') -or
                ($privKeyFlags -match 'EXPORTABLE_KEY')
            )

            $enrollmentPrincipals = @()
            $enrollmentPrincipalSIDs = @()

            $sdACEs = if ($coreTemplate.nTSecurityDescriptor -and $coreTemplate.nTSecurityDescriptor.ACEs) {
                $coreTemplate.nTSecurityDescriptor.ACEs
            } else {
                @()
            }

            # Who may enrol, read in the order the access check reads the DACL: explicit
            # Denies first (a Deny written on the template wins over every Allow), then
            # explicit Allows, then the inherited ACEs in DACL order - the nearest parent's
            # first. An inherited Deny therefore does not stop an Allow written on the
            # template. The first ACE that decides for a trustee counts; which ACEs cover
            # enrollment at all - scope, inherit-only - says Get-TemplateEnrollmentRight.
            #
            # Only a Deny for the same trustee is acted on. One that reaches the principal
            # through a group would need the membership of every trustee, so it is reported
            # as its own row for the reader to apply.
            $enrollmentDenied = @()
            $explicitDenies = @()
            $explicitAllows = @()
            $inheritedEntries = @()
            foreach ($ace in @($sdACEs)) {
                if ($ace.Type -ne 'Allow' -and $ace.Type -ne 'Deny') { continue }
                $coveredRights = @(Get-TemplateEnrollmentRight -ACE $ace)
                if ($coveredRights.Count -eq 0) { continue }

                $entry = [PSCustomObject]@{ ACE = $ace; Rights = $coveredRights }
                if ($ace.IsInherited) {
                    $inheritedEntries += $entry
                } elseif ($ace.Type -eq 'Deny') {
                    $explicitDenies += $entry
                } else {
                    $explicitAllows += $entry
                }

                if ($ace.Type -ne 'Deny') { continue }

                $deniedRight = if ($coveredRights.Count -gt 1) {
                    'every right, enrollment included'
                } elseif ($coveredRights -contains 'Certificate-Enrollment') {
                    'Certificate-Enrollment'
                } else {
                    # Autoenrollment alone. It does not stop a manual request, so the
                    # trustee stays in the enrollment list and only the row is printed.
                    'Certificate-AutoEnrollment only, manual enrollment still allowed'
                }

                $deniedName = if ($ace.Name) { [string]$ace.Name } else { [string]$ace.SID }
                if (-not $deniedName) { continue }
                $deniedEntry = "${deniedName}: Deny on $deniedRight"
                if ($ace.IsInherited) { $deniedEntry += ' (inherited - an Allow written on the template overrides it)' }
                if ($enrollmentDenied -notcontains $deniedEntry) { $enrollmentDenied += $deniedEntry }
            }

            $decidedSIDs = @{}
            $decidedNames = @{}
            foreach ($entry in @($explicitDenies + $explicitAllows + $inheritedEntries)) {
                $ace = $entry.ACE
                $aceSID = [string]$ace.SID
                $aceName = [string]$ace.Name
                if ($aceSID -and $decidedSIDs.ContainsKey($aceSID)) { continue }
                if ($aceName -and $decidedNames.ContainsKey($aceName)) { continue }

                # Autoenrollment alone decides nothing about enrollment, either way: a Deny of
                # it leaves a manual request allowed, and an Allow of it lets nobody enrol -
                # autoenrollment needs Certificate-Enrollment as well.
                if ($entry.Rights -notcontains 'Certificate-Enrollment') { continue }

                if ($ace.Type -ne 'Deny' -and $aceName -and $enrollmentPrincipals -notcontains $aceName) {
                    $enrollmentPrincipals += $aceName
                    # Appended even without a SID: the consumer pairs the two lists by
                    # index, and a gap would judge every later principal against another
                    # one's SID. A $null makes the consumer fall back to the name.
                    $enrollmentPrincipalSIDs += $ace.SID
                }

                if ($aceSID) { $decidedSIDs[$aceSID] = $true }
                if ($aceName) { $decidedNames[$aceName] = $true }
            }
            $template | Add-Member -NotePropertyName 'EnrollmentPrincipals' -NotePropertyValue $enrollmentPrincipals
            $template | Add-Member -NotePropertyName 'EnrollmentPrincipalSIDs' -NotePropertyValue $enrollmentPrincipalSIDs

            # Shown, not only applied: a Deny that reaches a principal through a group is
            # not resolved here, so the reader judges the enrollment list with it.
            if (@($enrollmentDenied).Count -gt 0) {
                $template | Add-Member -NotePropertyName 'enrollmentDeniedPrincipals' -NotePropertyValue @($enrollmentDenied) -Force
            }

            # Whether the security descriptor was there to read - not the same as "no
            # principal holds Certificate-Enrollment". A template that withdraws
            # Read-Control from Authenticated Users arrives without nTSecurityDescriptor,
            # and the enrollment list then looks like that of a template nobody can enrol
            # from. Get-ADCSVulnerabilities tells the two apart.
            $template | Add-Member -NotePropertyName 'EnrollmentRightsRead' -NotePropertyValue (@($sdACEs).Count -gt 0)

            # Rights that modify the template itself (ESC4 context), for display
            $templateACL = @()
            $writeRights = @('GenericAll', 'GenericWrite', 'WriteDacl', 'WriteOwner')

            if (@($sdACEs).Count -gt 0) {
                $seenSIDs = @{}
                foreach ($ace in $sdACEs) {
                    if ($ace.Type -ne 'Allow') { continue }
                    if (-not $ace.SID) { continue }

                    # The same two readings as for enrollment: an inherit-only ACE does not
                    # apply to the template, and a scoped one grants its mask on the
                    # attribute or child class it names only - GenericAll scoped that way
                    # is no control over the template.
                    if (-not (Test-ACEAppliesToSelf -ACE $ace)) { continue }

                    $hasWriteRight = $false
                    $matchedRight = ""

                    if (-not $ace.ObjectType) {
                        foreach ($right in $writeRights) {
                            if ($ace.Rights -match $right) {
                                $hasWriteRight = $true
                                $matchedRight = $right
                                break
                            }
                        }
                    }

                    # WriteProperty on all properties (empty ObjectType = all properties)
                    if (-not $hasWriteRight -and $ace.Rights -match 'WriteProperty') {
                        if (-not $ace.ObjectType) {
                            $hasWriteRight = $true
                            $matchedRight = "WriteProperty"
                        }
                    }

                    if (-not $hasWriteRight) { continue }

                    $dedupeKey = "$($ace.SID)|$matchedRight"
                    if ($seenSIDs.ContainsKey($dedupeKey)) { continue }
                    $seenSIDs[$dedupeKey] = $true

                    $templateACL += [PSCustomObject]@{
                        Identity = if ($ace.Name) { $ace.Name } else { $ace.SID }
                        SID      = $ace.SID
                        Right    = $matchedRight
                    }
                }
            }

            # The owner holds WRITE_DAC implicitly
            if ($coreTemplate.nTSecurityDescriptor -and $coreTemplate.nTSecurityDescriptor.Owner) {
                $ownerSID  = $coreTemplate.nTSecurityDescriptor.Owner.SID
                $ownerName = $coreTemplate.nTSecurityDescriptor.Owner.Name
                if ($ownerSID -and -not ($templateACL | Where-Object { $_.SID -eq $ownerSID -and $_.Right -eq 'Owner' })) {
                    $templateACL += [PSCustomObject]@{
                        Identity = if ($ownerName) { $ownerName } else { $ownerSID }
                        SID      = $ownerSID
                        Right    = 'Owner'
                    }
                }
            }

            $template | Add-Member -NotePropertyName 'TemplateACL' -NotePropertyValue $templateACL

            Write-Output $template
        }
        if ($totalTemplates -gt $Script:ProgressThreshold) { Show-Progress -Activity "Analyzing certificate templates" -Completed }

        } catch {
            Write-Log "[Get-ADCSTemplate] Error: $_" -Level Error
            if ($ErrorAsMarker) {
                # The marker Get-CertificateTemplate hands back: the caller says it on its own
                # card, and must not judge the templates written before the error as if the
                # list were complete.
                Write-Output ([PSCustomObject]@{ _QueryError = $true; ErrorMessage = (Format-adPEASError $_) })
            } else {
                Show-Line "Error during check - certificate templates could not be evaluated: $(Format-adPEASError $_)" -Class Finding
            }
        }
    }

    end {
        Write-Log "[Get-ADCSTemplate] Enumeration complete"
    }
}
