function Get-ADCSVulnerabilities {
    <#
    .SYNOPSIS
    Detects Active Directory Certificate Services (AD CS) misconfigurations and vulnerabilities.

    .DESCRIPTION
    Enumerates AD CS certificate templates, Certificate Authorities, and PKI trust infrastructure to identify common security misconfigurations that could lead to privilege escalation.

    Checks for:
    - PKI Trust Infrastructure: Root CAs, NTAuth Store, AIA CAs
    - CA Certificate Security: Weak algorithms, short keys, expired certificates
    - ESC1: Client Authentication + Enrollee-Supplied Subject
    - ESC2: Any Purpose EKU, or the SubCA flag (CT_FLAG_IS_CA)
    - ESC3: Certificate Request Agent EKU (condition 1) and on-behalf-of target templates (condition 2)
    - ESC4: Dangerous Template Permissions
    - ESC5: Vulnerable PKI Container Permissions
    - ESC9: No Security Extension + Client Authentication
    - ESC13: Issuance Policy Linked to AD Group
    - ESC15: Schema v1 + Enrollee-Supplied Subject
    - Dangerous AD object permissions on Certificate Authorities

    .PARAMETER Domain
    Target domain (FQDN). If not specified, uses current domain from session.

    .PARAMETER Server
    Specific Domain Controller to query. If not specified, uses session server.

    .PARAMETER Credential
    PSCredential object for authentication. If not specified, uses session credentials.

    .PARAMETER IncludePrivileged
    Also lists the principals whose write rights on a template (ESC4) or on a PKI container
    (ESC5) are expected - the privileged groups and the defaults that hold them by design,
    an owner among them - as hints. A template whose writers are all of that kind is listed
    for them and is no ESC4. Without it they are left out. Who may enroll and the rights on
    the CA objects are judged the same either way.

    .PARAMETER OPSEC
    Connect to no CA server: web enrollment (the ESC8 surface) and its EPA are not probed,
    and each CA says so. Without it every active CA is logged on to over NTLM, up to four
    times per HTTPS endpoint, as the session's account.

    .EXAMPLE
    Get-ADCSVulnerabilities
    Performs AD CS security analysis using current session.

    .EXAMPLE
    Get-ADCSVulnerabilities -Domain "contoso.com" -Credential (Get-Credential)
    Performs AD CS security analysis with explicit credentials.

    .EXAMPLE
    Get-ADCSVulnerabilities -IncludePrivileged
    Performs AD CS security analysis and also lists the expected writers of templates and PKI containers.

    .NOTES
    Category: ADCS
    Author: Alexander Sturz (@_61106960_)
    Based on Certipy by @ly4k (https://github.com/ly4k/Certipy)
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
        [switch]$IncludePrivileged,

        [Parameter(Mandatory=$false)]
        [switch]$OPSEC
    )

    begin {
        # Which principals can enroll, as one of four states. "Truly privileged" is
        # Test-IsPrivileged Category 'Privileged' (not Operator, not BroadGroup); the SID
        # is used when available, the name otherwise.
        # An empty principal list does not mean "everyone can enroll": without a
        # Certificate-Enrollment ACE nobody can. It also comes from a hardened template
        # that withdraws Read-Control (nTSecurityDescriptor never arrives) or a failed SD
        # conversion - neither of which may open the enrollment-driven ESC conditions.
        #
        #   'Privileged'    - every principal that can enroll is truly privileged; the
        #                     enrollment-driven ESCs are not reachable
        #   'NonPrivileged' - at least one is not, which is the finding
        #   'NotEnrollable' - the descriptor was read and grants enrollment to nobody
        #   'Unknown'       - the descriptor could not be read, so this cannot be decided
        function Get-EnrollmentPrivilegeState {
            param(
                [string[]]$EnrollmentPrincipalSIDs,
                [string[]]$EnrollmentPrincipals,
                [bool]$EnrollmentRightsRead = $true,
                [hashtable]$CredParams = @{}
            )

            if (-not $EnrollmentPrincipals -or @($EnrollmentPrincipals).Count -eq 0) {
                if ($EnrollmentRightsRead) { return 'NotEnrollable' }
                return 'Unknown'
            }

            # The SID list runs parallel to the name list, index by index
            for ($i = 0; $i -lt $EnrollmentPrincipals.Count; $i++) {
                $principalName = $EnrollmentPrincipals[$i]
                $principalSID = if ($EnrollmentPrincipalSIDs -and $i -lt $EnrollmentPrincipalSIDs.Count) {
                    $EnrollmentPrincipalSIDs[$i]
                } else {
                    $null
                }

                $identity = if ($principalSID) { $principalSID } else { $principalName }

                Write-Log "[Get-EnrollmentPrivilegeState] Checking: $principalName (SID: $principalSID, using: $identity)"

                $result = Test-IsPrivileged -Identity $identity

                # Operators, BroadGroups, Standard and Unknown are not privileged for enrollment
                if ($result.Category -ne 'Privileged') {
                    Write-Log "[Get-EnrollmentPrivilegeState] Found non-privileged: $principalName (Category: $($result.Category), Reason: $($result.Reason))"
                    return 'NonPrivileged'
                }

                Write-Log "[Get-EnrollmentPrivilegeState] Privileged: $principalName (Category: $($result.Category))"
            }

            Write-Log "[Get-EnrollmentPrivilegeState] All enrollment principals are truly privileged"
            return 'Privileged'
        }
    }

    process {
        # Not $PSBoundParameters: IncludePrivileged and OPSEC are no parameters of
        # Ensure-LDAPConnection.
        # The same hashtable is passed on to the inner calls.
        $CredParams = @{}
        if ($PSBoundParameters.ContainsKey('Domain')) { $CredParams['Domain'] = $Domain }
        if ($PSBoundParameters.ContainsKey('Server')) { $CredParams['Server'] = $Server }
        if ($PSBoundParameters.ContainsKey('Credential')) { $CredParams['Credential'] = $Credential }

        if (-not (Ensure-LDAPConnection @CredParams)) {
            # Ensure-LDAPConnection has already shown the error
            return
        }

        try {
            # Read once for the NTAuth verdict (step 0) and the CA analysis (step 1).
            # $enterpriseCAs stays $null when the query failed, so an NTAuth row says Unknown
            # rather than "no Enterprise CA holds this certificate"; step 1 reports the failure.
            $caResults = @(Get-CertificateAuthority @CredParams)
            $enterpriseCAs = $null
            if (-not ($caResults | Where-Object { $_._QueryError -eq $true })) {
                $enterpriseCAs = @($caResults)
            }

            # Step 0: PKI trust infrastructure - Root CAs, the NTAuth store and the AIA CAs, a
            # section each, so each type titles its own card. A read that fails is said, not
            # left as an empty section.
            $configNC = $Script:LDAPContext.ConfigurationNamingContext
            Show-SubHeader "Checking trusted Root CAs..." -ObjectType "RootCA"

            # --- Root CAs (trusted root certificates in AD) ---
            try {
                $rootCASearchBase = "CN=Certification Authorities,CN=Public Key Services,CN=Services,$configNC"
                $rootCAs = @(Invoke-LDAPSearch -Filter "(objectClass=certificationAuthority)" -SearchBase $rootCASearchBase -Properties 'cn','distinguishedName','cACertificate' -Scope OneLevel)

                if (@($rootCAs).Count -gt 0) {
                    Show-Line "Found $(@($rootCAs).Count) trusted Root CA(s) in AD configuration:" -Class Note

                    foreach ($rootCA in $rootCAs) {
                        $rootCAName = if ($rootCA.cn -is [array]) { $rootCA.cn[0] } else { $rootCA.cn }
                        $rootCert = $rootCA.cACertificate
                        if ($rootCert -is [array]) { $rootCert = $rootCert[0] }

                        $rootCAObj = [PSCustomObject]@{
                            Name                   = $rootCAName
                            Subject                = if ($rootCert.SubjectFull) { $rootCert.SubjectFull } else { $rootCAName }
                            Issuer                 = if ($rootCert.IssuerFull) { $rootCert.IssuerFull } elseif ($rootCert.Issuer) { $rootCert.Issuer } else { $null }
                            SerialNumber           = if ($rootCert.SerialNumber) { $rootCert.SerialNumber } else { $null }
                            Thumbprint             = if ($rootCert.Thumbprint) { $rootCert.Thumbprint } else { "Unknown" }
                            Validity               = if ($rootCert.NotAfter) { "$(Format-adPEASTime $rootCert.NotBefore -Precision Minutes) to $(Format-adPEASTime $rootCert.NotAfter -Precision Minutes)" } else { "Unknown" }
                            Status                 = if ($rootCert.Status) { $rootCert.Status } else { "Unknown" }
                            SignatureAlgorithm     = if ($rootCert.SignatureAlgorithm) { $rootCert.SignatureAlgorithm } else { "Unknown" }
                            KeySize                = if ($rootCert.PublicKeyLength -and $rootCert.PublicKeyLength -gt 0) { "$($rootCert.PublicKeyLength) bit" } else { "Unknown" }
                            HasBasicConstraints    = if ($null -ne $rootCert.HasBasicConstraints) { $rootCert.HasBasicConstraints } else { $null }
                            CRLDistributionPoints  = if ($rootCert.CRLDistributionPoints -and @($rootCert.CRLDistributionPoints).Count -gt 0) { $rootCert.CRLDistributionPoints } else { $null }
                            OCSPURLs               = if ($rootCert.OCSPURLs -and @($rootCert.OCSPURLs).Count -gt 0) { $rootCert.OCSPURLs } else { $null }
                            AIAURLs                = if ($rootCert.AIAURLs -and @($rootCert.AIAURLs).Count -gt 0) { $rootCert.AIAURLs } else { $null }
                        }
                        $rootCAObj | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'RootCA' -Force
                        Show-Object $rootCAObj -Class Note
                    }
                } else {
                    Show-Line "No trusted Root CAs found in AD configuration" -Class Note
                }
            }
            catch {
                Write-Log "[Get-ADCSVulnerabilities] Error querying Root CAs: $_" -Level Warning
                Show-Line "The trusted Root CAs could not be read - not checked" -Class Note
            }

            # --- NTAuth Store (certificates trusted for domain authentication / PKINIT) ---
            Show-SubHeader "Checking the NTAuth store..." -ObjectType "NTAuthCertificate"
            try {
                $ntAuthSearchBase = "CN=Public Key Services,CN=Services,$configNC"
                $ntAuthResults = @(Invoke-LDAPSearch -Filter "(cn=NTAuthCertificates)" -SearchBase $ntAuthSearchBase -Properties 'cn','cACertificate' -Scope OneLevel)

                if (@($ntAuthResults).Count -gt 0) {
                    $ntAuthObj = $ntAuthResults[0]
                    $ntAuthCerts = $ntAuthObj.cACertificate

                    # cACertificate may be single object or array of objects
                    $certList = @()
                    if ($ntAuthCerts -is [array]) {
                        $certList = @($ntAuthCerts)
                    } elseif ($ntAuthCerts) {
                        $certList = @($ntAuthCerts)
                    }

                    if (@($certList).Count -gt 0) {
                        # Every issuer in this store may issue a certificate that logs on as
                        # any account. Judged per entry: does an Enterprise CA of this forest
                        # hold it (an Enterprise CA publishes its own certificate here, anything
                        # else was added by other means), has it expired, is the hash weak -
                        # rows of the entry, each with its trigger.
                        $ntAuthRows = @()
                        $ntAuthIssuers = @{}
                        $foreignCount = 0
                        $expiredCount = 0
                        $weakCount = 0
                        foreach ($ntCert in $certList) {
                            if ($ntCert -and $ntCert.Subject) {
                                # Extract CN from Subject for title display (e.g. "CN=Contoso-CA, DC=..." -> "Contoso-CA")
                                $ntCertSubject = if ($ntCert.SubjectFull) { $ntCert.SubjectFull } elseif ($ntCert.Subject) { $ntCert.Subject } else { "" }
                                $ntCertName = if ($ntCertSubject -match '^CN=([^,]+)') { $Matches[1] } else { "Unknown" }

                                $issuerVerdict = Get-NTAuthIssuerVerdict -Certificate $ntCert -EnterpriseCAs $enterpriseCAs

                                $ntAuthCertObj = [PSCustomObject]@{
                                    Name                   = $ntCertName
                                    Subject                = if ($ntCertSubject) { $ntCertSubject } else { "Unknown" }
                                    EnterpriseCA           = $issuerVerdict.Text
                                    Issuer                 = if ($ntCert.IssuerFull) { $ntCert.IssuerFull } elseif ($ntCert.Issuer) { $ntCert.Issuer } else { "Unknown" }
                                    SerialNumber           = if ($ntCert.SerialNumber) { $ntCert.SerialNumber } else { $null }
                                    Thumbprint             = if ($ntCert.Thumbprint) { $ntCert.Thumbprint } else { "Unknown" }
                                    Validity               = if ($ntCert.NotAfter) { "$(Format-adPEASTime $ntCert.NotBefore -Precision Minutes) to $(Format-adPEASTime $ntCert.NotAfter -Precision Minutes)" } else { "Unknown" }
                                    Status                 = if ($ntCert.Status) { $ntCert.Status } else { "Unknown" }
                                    SignatureAlgorithm     = if ($ntCert.SignatureAlgorithm) { $ntCert.SignatureAlgorithm } else { "Unknown" }
                                    KeySize                = if ($ntCert.PublicKeyLength -and $ntCert.PublicKeyLength -gt 0) { "$($ntCert.PublicKeyLength) bit" } else { "Unknown" }
                                    HasBasicConstraints    = if ($null -ne $ntCert.HasBasicConstraints) { $ntCert.HasBasicConstraints } else { $null }
                                    CRLDistributionPoints  = if ($ntCert.CRLDistributionPoints -and @($ntCert.CRLDistributionPoints).Count -gt 0) { $ntCert.CRLDistributionPoints } else { $null }
                                    OCSPURLs               = if ($ntCert.OCSPURLs -and @($ntCert.OCSPURLs).Count -gt 0) { $ntCert.OCSPURLs } else { $null }
                                    AIAURLs                = if ($ntCert.AIAURLs -and @($ntCert.AIAURLs).Count -gt 0) { $ntCert.AIAURLs } else { $null }
                                }
                                $ntAuthCertObj | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'NTAuthCertificate' -Force

                                # The same tests the CA's own certificate gets in step 1.
                                $isForeign = $issuerVerdict.Verdict -eq 'Foreign'
                                $isExpired = [string]$ntCert.Status -eq 'EXPIRED'
                                $isWeak    = [string]$ntCert.SignatureAlgorithm -match 'sha1|md5|md2'
                                if ($isForeign) { $foreignCount++ }
                                if ($isExpired) { $expiredCount++ }
                                if ($isWeak)    { $weakCount++ }

                                # Renewals keep the subject, so one CA is one issuer however
                                # many of its certificates the store holds.
                                if ($ntCertSubject) { $ntAuthIssuers[$ntCertSubject] = $true }

                                $rowClass = 'Note'
                                if ($isForeign -or $isExpired -or $isWeak) { $rowClass = 'Hint' }
                                $ntAuthRows += [PSCustomObject]@{ Object = $ntAuthCertObj; Class = $rowClass }
                            }
                        }

                        # Above the headline: no single entry says it.
                        if ($ntAuthIssuers.Count -gt 1) {
                            Show-Line ("$($ntAuthIssuers.Count) different CAs are trusted to issue a certificate that logs " +
                                       "on as any account - each one is a trust anchor for the whole forest") -Class Hint
                        }
                        $ntAuthClass = 'Note'
                        if (($foreignCount + $expiredCount + $weakCount) -gt 0) { $ntAuthClass = 'Hint' }
                        Show-Line "NTAuth Store contains $(@($certList).Count) certificate(s) trusted for domain authentication (PKINIT):" -Class $ntAuthClass

                        foreach ($ntAuthRow in $ntAuthRows) {
                            # Damped where the check rates the certificate a hint: the triggers on
                            # its expiry and signature rows would colour it red.
                            Show-Object $ntAuthRow.Object -Class $ntAuthRow.Class -Damped:($ntAuthRow.Class -eq 'Hint')
                        }
                    } else {
                        Show-Line "NTAuth Store exists but contains no certificates" -Class Hint
                    }
                } else {
                    Show-Line "No NTAuth Store found - PKINIT certificate authentication may not be configured" -Class Note
                }
            }
            catch {
                Write-Log "[Get-ADCSVulnerabilities] Error querying NTAuth Store: $_" -Level Warning
                Show-Line "The NTAuth store could not be read - not checked" -Class Note
            }

            # --- AIA CAs (Authority Information Access) ---
            Show-SubHeader "Checking AIA CAs..." -ObjectType "AIACA"
            try {
                $aiaSearchBase = "CN=AIA,CN=Public Key Services,CN=Services,$configNC"
                $aiaCAs = @(Invoke-LDAPSearch -Filter "(objectClass=certificationAuthority)" -SearchBase $aiaSearchBase -Properties 'cn','distinguishedName','cACertificate' -Scope OneLevel)

                if (@($aiaCAs).Count -gt 0) {
                    Show-Line "Found $(@($aiaCAs).Count) AIA (Authority Information Access) CA(s):" -Class Note
                    foreach ($aiaCA in $aiaCAs) {
                        $aiaCAName = if ($aiaCA.cn -is [array]) { $aiaCA.cn[0] } else { $aiaCA.cn }
                        $aiaCert = $aiaCA.cACertificate
                        if ($aiaCert -is [array]) { $aiaCert = $aiaCert[0] }

                        $aiaCAObj = [PSCustomObject]@{
                            Name                   = $aiaCAName
                            Subject                = if ($aiaCert -and $aiaCert.SubjectFull) { $aiaCert.SubjectFull } elseif ($aiaCert -and $aiaCert.Subject) { $aiaCert.Subject } else { $aiaCAName }
                            Issuer                 = if ($aiaCert -and $aiaCert.IssuerFull) { $aiaCert.IssuerFull } elseif ($aiaCert -and $aiaCert.Issuer) { $aiaCert.Issuer } else { "Unknown" }
                            SerialNumber           = if ($aiaCert -and $aiaCert.SerialNumber) { $aiaCert.SerialNumber } else { $null }
                            Thumbprint             = if ($aiaCert.Thumbprint) { $aiaCert.Thumbprint } else { "Unknown" }
                            Validity               = if ($aiaCert.NotAfter) { "$(Format-adPEASTime $aiaCert.NotBefore -Precision Minutes) to $(Format-adPEASTime $aiaCert.NotAfter -Precision Minutes)" } else { "Unknown" }
                            Status                 = if ($aiaCert.Status) { $aiaCert.Status } else { "Unknown" }
                            SignatureAlgorithm     = if ($aiaCert.SignatureAlgorithm) { $aiaCert.SignatureAlgorithm } else { "Unknown" }
                            KeySize                = if ($aiaCert.PublicKeyLength -and $aiaCert.PublicKeyLength -gt 0) { "$($aiaCert.PublicKeyLength) bit" } else { "Unknown" }
                            HasBasicConstraints    = if ($aiaCert -and $null -ne $aiaCert.HasBasicConstraints) { $aiaCert.HasBasicConstraints } else { $null }
                            CRLDistributionPoints  = if ($aiaCert -and $aiaCert.CRLDistributionPoints -and @($aiaCert.CRLDistributionPoints).Count -gt 0) { $aiaCert.CRLDistributionPoints } else { $null }
                            OCSPURLs               = if ($aiaCert -and $aiaCert.OCSPURLs -and @($aiaCert.OCSPURLs).Count -gt 0) { $aiaCert.OCSPURLs } else { $null }
                            AIAURLs                = if ($aiaCert -and $aiaCert.AIAURLs -and @($aiaCert.AIAURLs).Count -gt 0) { $aiaCert.AIAURLs } else { $null }
                        }
                        $aiaCAObj | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'AIACA' -Force
                        Show-Object $aiaCAObj -Class Note
                    }
                } else {
                    Show-Line "No AIA CA found in AD configuration" -Class Note
                }
            }
            catch {
                Write-Log "[Get-ADCSVulnerabilities] Error querying AIA CAs: $_" -Level Warning
                Show-Line "The AIA CAs could not be read - not checked" -Class Note
            }

            # Step 1: Enumerate Certificate Authorities (Infrastructure)
            Show-SubHeader "Searching for AD CS Infrastructure..." -ObjectType "CertificateAuthority"

            $queryError = $caResults | Where-Object { $_._QueryError -eq $true }
            if ($queryError) {
                Write-Log "[Get-ADCSVulnerabilities] CA query failed: $($queryError.ErrorMessage)"
                Show-Line "Error during check - no CA could be read, so templates and PKI permissions were not checked: $(@($queryError)[0].ErrorMessage)" -Class Finding
                return
            }

            # Filter out any error markers (should be none at this point)
            $cas = @($caResults | Where-Object { $_._QueryError -ne $true })

            if (@($cas).Count -eq 0) {
                Show-Line "No Certificate Authorities found - AD CS not deployed" -Class Note
                return
            }

            Show-Line "Found $($cas.Count) Certificate Authority(s):" -Class Hint

            $caVulnerabilityCount = 0

            foreach ($ca in $cas) {
                # ===== Web Enrollment Detection (ESC8 Infrastructure Check) =====
                # HTTP/HTTPS availability and authentication methods. This does not decide
                # ESC8 by itself (needs manual verification); it is information for the tester.
                $webEnrollmentResult = $null

                if ($ca.DNSHostName) {
                    $escapedDnsHostName = Escape-LDAPFilterValue -Value $ca.DNSHostName
                    $caComputer = @(Get-DomainComputer -LDAPFilter "(dNSHostName=$escapedDnsHostName)" @CredParams)[0]

                    # An inactive CA server gets no HTTP check
                    $skipHttpCheck = $false
                    if ($caComputer) {
                        $isInactive = $null -ne ($caComputer | Test-AccountActivity -IsInactive)
                        if ($isInactive) {
                            Write-Log "[Get-ADCSVulnerabilities] Skipping HTTP check for $($ca.DNSHostName) - CA server inactive"
                            $skipHttpCheck = $true
                        }
                    }
                    # No computer object (cross-domain) - still attempt HTTP check since we have the hostname

                    if (-not $skipHttpCheck -and -not $OPSEC) {
                        Write-Log "[Get-ADCSVulnerabilities] Checking web enrollment for $($ca.DNSHostName) (CA: $($ca.Name))..."

                        try {
                            # CAName for the CES URL: https://<hostname>/<CAName>_CES_<AuthType>/service.svc
                            # -UseSession: the EPA probe logs on as the session's account; the CA comes
                            # from the session's own AD, so the logon stays inside the scanned scope
                            $webEnrollmentResult = Invoke-HTTPRequest -ScanADCS -Uri $ca.DNSHostName -CAName $ca.Name -TestEPA -UseSession
                            if ($webEnrollmentResult.Success) {
                                Write-Log "[Get-ADCSVulnerabilities] Web enrollment check successful for $($ca.DNSHostName)"
                                if ($null -ne $webEnrollmentResult.EPAEnabled) {
                                    Write-Log "[Get-ADCSVulnerabilities] EPA detection: Enabled=$($webEnrollmentResult.EPAEnabled), Confidence=$($webEnrollmentResult.EPAConfidence)"
                                }
                            }
                        }
                        catch {
                            Write-Log "[Get-ADCSVulnerabilities] Web enrollment check failed: $_"
                        }
                    }
                }

                # ===== ESC7: not detectable via LDAP =====
                # ManageCA/ManageCertificates live in the CA's registry, not in AD; reading them
                # needs the CA server (ICertAdmin2). What LDAP shows is the ACL of the
                # pKIEnrollmentService object - write rights there change the CA's enrollment
                # configuration in AD, which is not the same as ManageCA.

                $dangerousACEs = @()
                $caACLUnread = $false
                try {
                    # Base search on the CA's own DN: Get-DomainObject searches the domain
                    # partition and finds nothing for a Configuration partition DN.
                    $caSDObj = @(Invoke-LDAPSearch -Filter "(objectClass=*)" -SearchBase $ca.DistinguishedName -Properties 'nTSecurityDescriptor' -Raw -Scope Base)[0]
                    $securityDescriptor = $null
                    if ($caSDObj -and $caSDObj.nTSecurityDescriptor) {
                        $securityDescriptor = New-Object System.DirectoryServices.ActiveDirectorySecurity
                        $securityDescriptor.SetSecurityDescriptorBinaryForm($caSDObj.nTSecurityDescriptor)
                    } else {
                        $caACLUnread = $true
                    }

                    if ($securityDescriptor) {
                        $dacl = $securityDescriptor.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])

                        foreach ($ace in $dacl) {
                            if ($ace.AccessControlType -ne 'Allow') { continue }

                            # As in the ESC4 block: an inherit-only ACE does not apply to the
                            # CA object, and an object ACE grants its mask only on what its
                            # GUID names, so a scoped GenericAll is no WriteDacl or WriteOwner.
                            if (-not (Test-ACEAppliesToSelf -ACE $ace)) { continue }
                            $caObjectTypeGuid = $ace.ObjectType
                            $caAceIsScoped = ($null -ne $caObjectTypeGuid -and $caObjectTypeGuid -ne [Guid]::Empty)

                            $aceSID = $ace.IdentityReference.Value

                            # ToString() cannot render the SDDL generic bits (see the ESC4
                            # block); a GENERIC_ALL ACE would match nothing.
                            $aceRights = ConvertTo-ExpandedADRightsName -Rights $ace.ActiveDirectoryRights

                            $hasDangerousRight = $false
                            $matchedRight = ""

                            if (-not $caAceIsScoped) {
                                foreach ($right in $Script:GenericDangerousRights) {
                                    if ($aceRights -match $right) {
                                        $hasDangerousRight = $true
                                        $matchedRight = $right
                                        break
                                    }
                                }
                            }

                            # WriteProperty: the attributes of a pKIEnrollmentService object are
                            # the CA's enrollment configuration. Whoever may write
                            # certificateTemplates publishes any template on this CA, one of
                            # their own included - the continuation of ESC4 and ESC5. The
                            # attribute is named on the row, so a harmless delegation can be
                            # judged. A scoped GenericAll or GenericWrite writes the attribute
                            # it names as well. Scoped to a child class it writes no attribute:
                            # a class GUID can never also name a property, while a GUID resolved
                            # as an extended right can (DNS-Host-Name-Attributes is both).
                            if (-not $hasDangerousRight -and $aceRights -match 'WriteProperty|GenericAll|GenericWrite') {
                                if (-not $caAceIsScoped) {
                                    $hasDangerousRight = $true
                                    $matchedRight = 'WriteProperty (All)'
                                } else {
                                    $caResolved = Resolve-ObjectTypeGUID -GUID $caObjectTypeGuid
                                    if (-not $caResolved -or $caResolved.Type -ne 'SchemaClass') {
                                        $hasDangerousRight = $true
                                        $matchedRight = if ($caResolved -and $caResolved.Name) {
                                            "WriteProperty ($($caResolved.Name))"
                                        } else {
                                            "WriteProperty ($caObjectTypeGuid)"
                                        }
                                    }
                                }
                            }

                            # ExtendedRights are not counted: 0e10c968-... is Certificate-Enrollment
                            # (not ManageCA), which most principals are expected to hold.

                            if (-not $hasDangerousRight) { continue }

                            $identityName = ConvertFrom-SID -SID $aceSID

                            $scopeResult = Test-IsExpectedInScope -Identity $aceSID -Scope 'ADCSEnroll' -ReturnDetails

                            if ($scopeResult.Severity -eq 'Expected') {
                                Write-Log "[Get-ADCSVulnerabilities] Expected identity $aceSID has $aceRights on CA $($ca.Name)"
                                continue
                            }

                            # Static SIDs, RID suffixes and recursive membership (Domain Controllers included)
                            $privCheck = Test-IsPrivileged -Identity $aceSID
                            if ($privCheck.IsPrivileged -eq $true) {
                                Write-Log "[Get-ADCSVulnerabilities] Privileged identity $identityName ($($privCheck.Category): $($privCheck.Reason)) has $aceRights on CA $($ca.Name) - expected"
                                continue
                            }

                            # The CA's computer account holds rights on its own AD object by design
                            if ($identityName -and $ca.DNSHostName) {
                                $caComputerName = ($ca.DNSHostName -split '\.')[0]
                                if ($identityName -match "\\$caComputerName`$" -or $identityName -eq "$caComputerName`$") {
                                    Write-Log "[Get-ADCSVulnerabilities] CA server $caComputerName has $aceRights on its own AD object - expected"
                                    continue
                                }
                            }

                            $dangerousACEs += [PSCustomObject]@{
                                Identity = $identityName
                                IdentitySID = $aceSID
                                Rights = $aceRights
                                DangerousRight = $matchedRight
                                Severity = $scopeResult.Severity
                            }
                        }

                        # The owner, which no ACE has to name and GetAccessRules does not
                        # return. It holds WriteDacl implicitly, and is expected where an ACE
                        # holder would be.
                        $caOwnerSID = ''
                        try {
                            $caOwnerSID = [string]$securityDescriptor.GetOwner([System.Security.Principal.SecurityIdentifier])
                        } catch {
                            Write-Log "[Get-ADCSVulnerabilities] Owner of CA $($ca.Name) could not be read: $_"
                        }
                        # An OWNER RIGHTS ACE that takes the DACL from the owner leaves it nothing.
                        if ($caOwnerSID -and -not (Test-OwnerCanWriteDacl -AccessRules @($securityDescriptor.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])))) {
                            Write-Log "[Get-ADCSVulnerabilities] Owner of CA $($ca.Name): an OWNER RIGHTS ACE takes its implicit rights - not reported"
                            $caOwnerSID = ''
                        }
                        if ($caOwnerSID) {
                            $ownerName = ConvertFrom-SID -SID $caOwnerSID
                            $ownerScope = Test-IsExpectedInScope -Identity $caOwnerSID -Scope 'ADCSEnroll' -ReturnDetails
                            $ownerIsCAHost = $false
                            if ($ownerName -and $ca.DNSHostName) {
                                $caHostName = ($ca.DNSHostName -split '\.')[0]
                                $ownerIsCAHost = ($ownerName -match "\\$caHostName`$" -or $ownerName -eq "$caHostName`$")
                            }
                            if ($ownerScope.Severity -ne 'Expected' -and -not $ownerIsCAHost -and
                                (Test-IsPrivileged -Identity $caOwnerSID).IsPrivileged -ne $true) {
                                $dangerousACEs += [PSCustomObject]@{
                                    Identity = $(if ($ownerName) { $ownerName } else { $caOwnerSID })
                                    IdentitySID = $caOwnerSID
                                    Rights = 'Owner'
                                    DangerousRight = 'Owner - holds WriteDacl implicitly'
                                    Severity = $ownerScope.Severity
                                }
                            }
                        }
                    }
                }
                catch {
                    Write-Log "[Get-ADCSVulnerabilities] CA AD object ACL check failed for '$($ca.Name)': $_"
                    $caACLUnread = $true
                }

                # ===== Display: CA info =====
                $hasDangerousADPermissions = @($dangerousACEs).Count -gt 0
                # On whichever object shows the CA below. A row of its own: every dangerousRights
                # value is a finding by default, and this one says nothing was read.
                $caACLUnreadText = 'Not read - the permissions of the CA object in the directory could not be read'
                if ($hasDangerousADPermissions) {
                    $caVulnerabilityCount++
                }

                if ($ca.DNSHostName) {
                    # Usually already read for the web enrollment check
                    if (-not $caComputer) {
                        $escapedDnsHostName2 = Escape-LDAPFilterValue -Value $ca.DNSHostName
                        $caComputer = @(Get-DomainComputer -LDAPFilter "(dNSHostName=$escapedDnsHostName2)" @CredParams)[0]
                    }

                    if ($caComputer) {
                        # pKIEnrollmentService.cn as its own attribute - 'displayName' would
                        # overwrite the computer's actual displayName.
                        $caComputer | Add-Member -NotePropertyName 'caName' -NotePropertyValue $ca.Name -Force

                        if ($hasDangerousADPermissions) {
                            $permissionStrings = $dangerousACEs | ForEach-Object { "$($_.Identity): $($_.DangerousRight)" }
                            $caComputer | Add-Member -NotePropertyName 'dangerousRights' -NotePropertyValue $permissionStrings -Force
                            # The dangerousRights row takes its colour from this property alone.
                            $caComputer | Add-Member -NotePropertyName 'dangerousRightsSeverity' -NotePropertyValue 'Finding' -Force
                        } elseif ($caACLUnread) {
                            $caComputer | Add-Member -NotePropertyName 'caObjectPermissions' -NotePropertyValue $caACLUnreadText -Force
                        }

                        if ($webEnrollmentResult -and $webEnrollmentResult.Success) {
                            $caComputer | Add-Member -NotePropertyName 'HttpAvailable' -NotePropertyValue $webEnrollmentResult.HttpAvailable -Force
                            $caComputer | Add-Member -NotePropertyName 'HttpsAvailable' -NotePropertyValue $webEnrollmentResult.HttpsAvailable -Force

                            $activeEndpoints = @()
                            $endpointAuthMethods = @{}

                            if ($webEnrollmentResult.Endpoints.CertSrv.Available) {
                                $activeEndpoints += "CertSrv"
                                if ($webEnrollmentResult.Endpoints.CertSrv.AuthMethods) {
                                    $endpointAuthMethods['CertSrv'] = $webEnrollmentResult.Endpoints.CertSrv.AuthMethods
                                }
                            }
                            if ($webEnrollmentResult.Endpoints.CES.Available) {
                                $activeEndpoints += "CES"
                                if ($webEnrollmentResult.Endpoints.CES.AuthMethods) {
                                    $endpointAuthMethods['CES'] = $webEnrollmentResult.Endpoints.CES.AuthMethods
                                }
                            }
                            if ($webEnrollmentResult.Endpoints.CEP.Available) {
                                $activeEndpoints += "CEP"
                                if ($webEnrollmentResult.Endpoints.CEP.AuthMethods) {
                                    $endpointAuthMethods['CEP'] = $webEnrollmentResult.Endpoints.CEP.AuthMethods
                                }
                            }
                            if ($webEnrollmentResult.Endpoints.NDES.Available) {
                                $activeEndpoints += "NDES"
                                if ($webEnrollmentResult.Endpoints.NDES.AuthMethods) {
                                    $endpointAuthMethods['NDES'] = $webEnrollmentResult.Endpoints.NDES.AuthMethods
                                }
                            }

                            if (@($activeEndpoints).Count -gt 0) {
                                # One line per endpoint and protocol (HTTP and HTTPS can both be
                                # available). ESC8 classification, as the triggers in
                                # adPEAS-FindingDefinitions.ps1 apply it:
                                # - any HTTP line           = Finding (unencrypted enrollment; ADCS_HTTP_AVAILABLE carries its own card)
                                #   unless it reads [EPA: Service binding] - then a Hint
                                # - HTTPS + NTLM + EPA off  = Finding (ESC8_WEB_ENROLLMENT)
                                # - HTTPS + NTLM + EPA on   = Secure
                                # - NTLM + Accept or Service binding = Hint (WEB_ENDPOINT_EPA_ACCEPT,
                                #   WEB_ENDPOINT_EPA_SERVICE_BINDING), not ESC8
                                # - HTTPS, no NTLM offered  = no ESC8 finding. EPA is tested only
                                #   where NTLM is offered, so a Negotiate-only endpoint (the
                                #   configuration Microsoft recommends) reads Untested, and the
                                #   finding trigger requires NTLM.
                                $endpointsWithAuth = @()

                                foreach ($ep in $activeEndpoints) {
                                    $authMethods = $endpointAuthMethods[$ep]
                                    $epData = $webEnrollmentResult.Endpoints.$ep

                                    # Each endpoint by ITS OWN transport, not the global protocol
                                    # flags: HTTPS-only CEP/CES must not drop out when CertSrv is
                                    # HTTP-only (and vice versa).
                                    if ($epData.AvailableHttp) {
                                        $epString = "$ep via HTTP"
                                        if ($authMethods) {
                                            $epString += " ($authMethods)"
                                        }
                                        # Plain HTTP has no channel to bind; only service binding
                                        # can protect it, probed on its own. The marker appears
                                        # only where that probe ran.
                                        if ($null -ne $epData.EPAHttpConfidence) {
                                            $httpEpaStatus = Get-EPAStatusLabel -EPAEnabled $epData.EPAHttpEnabled -EPAConfidence $epData.EPAHttpConfidence -EPAMode $epData.EPAHttpMode
                                            $epString += " [EPA: $httpEpaStatus]"
                                        }
                                        $endpointsWithAuth += $epString
                                    }

                                    if ($epData.AvailableHttps) {
                                        $epString = "$ep via HTTPS"
                                        if ($authMethods) {
                                            $epString += " ($authMethods)"
                                        }
                                        # Always a marker on HTTPS: "Untested" (no NTLM on offer,
                                        # so no probe) must not read like a disabled EPA.
                                        # "Undetermined" is a probe that could not tell.
                                        $epaStatus = Get-EPAStatusLabel -EPAEnabled $epData.EPAEnabled -EPAConfidence $epData.EPAConfidence -EPAMode $epData.EPAMode
                                        $epString += " [EPA: $epaStatus]"
                                        $endpointsWithAuth += $epString
                                    }
                                }
                                $caComputer | Add-Member -NotePropertyName 'WebEnrollmentEndpoints' -NotePropertyValue $endpointsWithAuth -Force
                            }

                            # Top-level EPA properties (first endpoint with NTLM), kept for compatibility
                            if ($null -ne $webEnrollmentResult.EPAEnabled) {
                                $caComputer | Add-Member -NotePropertyName 'EPAEnabled' -NotePropertyValue $webEnrollmentResult.EPAEnabled -Force
                                $caComputer | Add-Member -NotePropertyName 'EPAConfidence' -NotePropertyValue $webEnrollmentResult.EPAConfidence -Force
                            }
                        }

                        # ===== CA Certificate Analysis =====
                        $caCert = $ca.CACertificate
                        if ($caCert -and $caCert -isnot [string]) {
                            # Already converted by Invoke-LDAPSearch (Convert-CertificateToInfo);
                            # multi-valued: the first certificate
                            if ($caCert -is [array]) { $caCert = $caCert[0] }

                            if ($caCert.Subject) {
                                $caComputer | Add-Member -NotePropertyName 'CACertSubject' -NotePropertyValue $caCert.Subject -Force
                            }
                            if ($caCert.Thumbprint) {
                                $caComputer | Add-Member -NotePropertyName 'CACertThumbprint' -NotePropertyValue $caCert.Thumbprint -Force
                            }
                            if ($caCert.NotBefore -and $caCert.NotAfter) {
                                $caComputer | Add-Member -NotePropertyName 'CACertValidity' -NotePropertyValue "$(Format-adPEASTime $caCert.NotBefore -Precision Minutes) to $(Format-adPEASTime $caCert.NotAfter -Precision Minutes) ($($caCert.Status))" -Force
                            }
                            if ($caCert.SignatureAlgorithm) {
                                $caComputer | Add-Member -NotePropertyName 'CACertSignatureAlgorithm' -NotePropertyValue $caCert.SignatureAlgorithm -Force
                            }
                            if ($caCert.PublicKeyLength -and $caCert.PublicKeyLength -gt 0) {
                                $caComputer | Add-Member -NotePropertyName 'CACertKeySize' -NotePropertyValue "$($caCert.PublicKeyLength) bit" -Force
                            }

                            if ($caCert.SignatureAlgorithm -and $caCert.SignatureAlgorithm -match 'sha1|md5|md2') {
                                $caComputer | Add-Member -NotePropertyName 'CACertWeakSignature' -NotePropertyValue "Weak signature algorithm: $($caCert.SignatureAlgorithm)" -Force
                                $caVulnerabilityCount++
                                Write-Log "[Get-ADCSVulnerabilities] CA '$($ca.Name)' uses weak signature algorithm: $($caCert.SignatureAlgorithm)"
                            }

                            if ($caCert.PublicKeyLength -gt 0 -and $caCert.PublicKeyLength -lt 2048) {
                                $caComputer | Add-Member -NotePropertyName 'CACertShortKey' -NotePropertyValue "Insufficient key length: $($caCert.PublicKeyLength) bit (minimum 2048 recommended)" -Force
                                $caVulnerabilityCount++
                                Write-Log "[Get-ADCSVulnerabilities] CA '$($ca.Name)' uses short key: $($caCert.PublicKeyLength) bit"
                            }

                            if ($caCert.Status -eq 'EXPIRED') {
                                $caComputer | Add-Member -NotePropertyName 'CACertExpired' -NotePropertyValue "CA certificate expired on $(Format-adPEASTime $caCert.NotAfter -Precision Minutes)" -Force
                                $caVulnerabilityCount++
                                Write-Log "[Get-ADCSVulnerabilities] CA '$($ca.Name)' certificate is EXPIRED"
                            }
                        }

                        # Enrollment service data from the Configuration partition.
                        # certificateTemplates stays a list - rendered one value per line, not
                        # one comma-separated run a name is hard to find in - in the order the
                        # CA publishes them.
                        if ($ca.CertificateTemplates -and @($ca.CertificateTemplates).Count -gt 0) {
                            $caComputer | Add-Member -NotePropertyName 'certificateTemplates' -NotePropertyValue @($ca.CertificateTemplates) -Force
                        }
                        if ($ca.Modified) {
                            $caComputer | Add-Member -NotePropertyName 'CALastModified' -NotePropertyValue (Format-adPEASTime $ca.Modified) -Force
                        }

                        $caComputer | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'CertificateAuthority' -Force

                        Show-Object $caComputer -Class Hint
                    } else {
                        # CA computer not in this domain (e.g. a root-domain CA seen from a child
                        # domain): a synthetic object from the Configuration partition
                        Write-Log "[Get-ADCSVulnerabilities] CA computer '$($ca.DNSHostName)' not found in current domain - using Configuration Partition data"
                        # Assigned as a statement, not inside the literal below: an "if" used
                        # as an expression unrolls a one-element array to a scalar, and the
                        # attribute would change shape with the number of templates.
                        $syntheticTemplates = $null
                        if ($ca.CertificateTemplates) { $syntheticTemplates = @($ca.CertificateTemplates) }

                        $syntheticCA = [PSCustomObject]@{
                            dNSHostName          = $ca.DNSHostName
                            caName               = $ca.Name
                            caNote               = "CA server is not in the current domain partition - showing data from Configuration Partition only"
                            certificateTemplates = $syntheticTemplates
                            CALastModified       = if ($ca.Modified) { (Format-adPEASTime $ca.Modified) } else { $null }
                        }

                        if ($hasDangerousADPermissions) {
                            $permissionStrings = $dangerousACEs | ForEach-Object { "$($_.Identity): $($_.DangerousRight)" }
                            $syntheticCA | Add-Member -NotePropertyName 'dangerousRights' -NotePropertyValue $permissionStrings -Force
                            $syntheticCA | Add-Member -NotePropertyName 'dangerousRightsSeverity' -NotePropertyValue 'Finding' -Force
                        } elseif ($caACLUnread) {
                            $syntheticCA | Add-Member -NotePropertyName 'caObjectPermissions' -NotePropertyValue $caACLUnreadText -Force
                        }

                        # Same logic as the caComputer path above
                        if ($webEnrollmentResult -and $webEnrollmentResult.Success) {
                            $syntheticCA | Add-Member -NotePropertyName 'HttpAvailable' -NotePropertyValue $webEnrollmentResult.HttpAvailable -Force
                            $syntheticCA | Add-Member -NotePropertyName 'HttpsAvailable' -NotePropertyValue $webEnrollmentResult.HttpsAvailable -Force

                            $activeEndpoints = @()
                            $endpointAuthMethods = @{}
                            foreach ($epName in @('CertSrv', 'CES', 'CEP', 'NDES')) {
                                if ($webEnrollmentResult.Endpoints.$epName.Available) {
                                    $activeEndpoints += $epName
                                    if ($webEnrollmentResult.Endpoints.$epName.AuthMethods) {
                                        $endpointAuthMethods[$epName] = $webEnrollmentResult.Endpoints.$epName.AuthMethods
                                    }
                                }
                            }

                            if (@($activeEndpoints).Count -gt 0) {
                                $endpointsWithAuth = @()
                                foreach ($ep in $activeEndpoints) {
                                    $authMethods = $endpointAuthMethods[$ep]
                                    $epData = $webEnrollmentResult.Endpoints.$ep
                                    # Render each endpoint by its own transport (see caComputer path above).
                                    if ($epData.AvailableHttp) {
                                        $epString = "$ep via HTTP"
                                        if ($authMethods) { $epString += " ($authMethods)" }
                                        # Same HTTP marker as the caComputer path above.
                                        if ($null -ne $epData.EPAHttpConfidence) {
                                            $httpEpaStatus = Get-EPAStatusLabel -EPAEnabled $epData.EPAHttpEnabled -EPAConfidence $epData.EPAHttpConfidence -EPAMode $epData.EPAHttpMode
                                            $epString += " [EPA: $httpEpaStatus]"
                                        }
                                        $endpointsWithAuth += $epString
                                    }
                                    if ($epData.AvailableHttps) {
                                        $epString = "$ep via HTTPS"
                                        if ($authMethods) { $epString += " ($authMethods)" }
                                        # Same four EPA states as the caComputer path above.
                                        $epaStatus = Get-EPAStatusLabel -EPAEnabled $epData.EPAEnabled -EPAConfidence $epData.EPAConfidence -EPAMode $epData.EPAMode
                                        $epString += " [EPA: $epaStatus]"
                                        $endpointsWithAuth += $epString
                                    }
                                }
                                $syntheticCA | Add-Member -NotePropertyName 'WebEnrollmentEndpoints' -NotePropertyValue $endpointsWithAuth -Force
                            }

                            if ($null -ne $webEnrollmentResult.EPAEnabled) {
                                $syntheticCA | Add-Member -NotePropertyName 'EPAEnabled' -NotePropertyValue $webEnrollmentResult.EPAEnabled -Force
                                $syntheticCA | Add-Member -NotePropertyName 'EPAConfidence' -NotePropertyValue $webEnrollmentResult.EPAConfidence -Force
                            }
                        }

                        # CA Certificate Analysis (same as above)
                        $caCert = $ca.CACertificate
                        if ($caCert -and $caCert -isnot [string]) {
                            if ($caCert -is [array]) { $caCert = $caCert[0] }
                            if ($caCert.Subject) {
                                $syntheticCA | Add-Member -NotePropertyName 'CACertSubject' -NotePropertyValue $caCert.Subject -Force
                            }
                            if ($caCert.Thumbprint) {
                                $syntheticCA | Add-Member -NotePropertyName 'CACertThumbprint' -NotePropertyValue $caCert.Thumbprint -Force
                            }
                            if ($caCert.NotBefore -and $caCert.NotAfter) {
                                $syntheticCA | Add-Member -NotePropertyName 'CACertValidity' -NotePropertyValue "$(Format-adPEASTime $caCert.NotBefore -Precision Minutes) to $(Format-adPEASTime $caCert.NotAfter -Precision Minutes) ($($caCert.Status))" -Force
                            }
                            if ($caCert.SignatureAlgorithm) {
                                $syntheticCA | Add-Member -NotePropertyName 'CACertSignatureAlgorithm' -NotePropertyValue $caCert.SignatureAlgorithm -Force
                            }
                            if ($caCert.PublicKeyLength -and $caCert.PublicKeyLength -gt 0) {
                                $syntheticCA | Add-Member -NotePropertyName 'CACertKeySize' -NotePropertyValue "$($caCert.PublicKeyLength) bit" -Force
                            }
                            if ($caCert.SignatureAlgorithm -and $caCert.SignatureAlgorithm -match 'sha1|md5|md2') {
                                $syntheticCA | Add-Member -NotePropertyName 'CACertWeakSignature' -NotePropertyValue "Weak signature algorithm: $($caCert.SignatureAlgorithm)" -Force
                                $caVulnerabilityCount++
                            }
                            if ($caCert.PublicKeyLength -gt 0 -and $caCert.PublicKeyLength -lt 2048) {
                                $syntheticCA | Add-Member -NotePropertyName 'CACertShortKey' -NotePropertyValue "Insufficient key length: $($caCert.PublicKeyLength) bit (minimum 2048 recommended)" -Force
                                $caVulnerabilityCount++
                            }
                            if ($caCert.Status -eq 'EXPIRED') {
                                $syntheticCA | Add-Member -NotePropertyName 'CACertExpired' -NotePropertyValue "CA certificate expired on $(Format-adPEASTime $caCert.NotAfter -Precision Minutes)" -Force
                                $caVulnerabilityCount++
                            }
                        }

                        $syntheticCA | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'CertificateAuthority' -Force
                        Show-Object $syntheticCA -Class Hint
                    }

                    # The web enrollment attributes (the ESC8 surface) appear only when the probe
                    # reached the CA. A probe that ran and failed (blocked or filtered) is said
                    # explicitly, so a missing WebEnrollmentEndpoints row is not read as "no web
                    # enrollment". Skipped for inactivity stays silent - INACTIVE covers it.
                    if (-not $skipHttpCheck) {
                        if ($OPSEC) {
                            Show-WebEndpointNotProbed -Hostname $ca.DNSHostName -CheckLabel 'Web enrollment check'
                        } else {
                            Show-WebEndpointUnreachable -ProbeResult $webEnrollmentResult -Hostname $ca.DNSHostName -CheckLabel 'Web enrollment check'
                        }
                    }
                } else {
                    # No DNS host name to read the CA computer by: the CA as the enrollment
                    # object names it, with its permissions as rows.
                    $hostlessCA = [PSCustomObject]@{
                        caName = $ca.Name
                        caNote = "The enrollment object names no DNS host - showing data from the Configuration Partition only"
                    }
                    if ($hasDangerousADPermissions) {
                        $permissionStrings = $dangerousACEs | ForEach-Object { "$($_.Identity): $($_.DangerousRight)" }
                        $hostlessCA | Add-Member -NotePropertyName 'dangerousRights' -NotePropertyValue $permissionStrings -Force
                        $hostlessCA | Add-Member -NotePropertyName 'dangerousRightsSeverity' -NotePropertyValue 'Finding' -Force
                    } elseif ($caACLUnread) {
                        $hostlessCA | Add-Member -NotePropertyName 'caObjectPermissions' -NotePropertyValue $caACLUnreadText -Force
                    }
                    $hostlessCA | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'CertificateAuthority' -Force
                    Show-Object $hostlessCA -Class $(if ($hasDangerousADPermissions) { 'Finding' } else { 'Hint' })
                }
            }

            # Templates are read before the PKI object permissions but shown after them: ESC5
            # needs them for the issuance policies. Write access to a policy is one step to
            # ESC13 only where a logon template carries it, and the templates name who may
            # write their policy. Nothing prints here; the template section reports a failed query.
            $templateResults = @(Get-ADCSTemplate @CredParams -ErrorAsMarker)
            $templateQueryError = $templateResults | Where-Object { $_._QueryError -eq $true }
            $templates = @($templateResults | Where-Object { $_._QueryError -ne $true })

            # Pre-pass: enrollment privilege once per template (cached by DN for the main loop),
            # and which templates hand out enrollment agent certificates to non-privileged
            # principals. ESC3 needs both halves of the chain, which can come in any order, so
            # the answer must be known before the first template is judged.
            $enrollStateCache = @{}
            $agentTemplateNames = @()
            foreach ($preTemplate in $templates) {
                $preKey = [string]$preTemplate.DistinguishedName
                $preRightsRead = $true
                if ($null -ne $preTemplate.PSObject.Properties['EnrollmentRightsRead']) {
                    $preRightsRead = [bool]$preTemplate.EnrollmentRightsRead
                }
                $preState = Get-EnrollmentPrivilegeState -EnrollmentPrincipalSIDs $preTemplate.EnrollmentPrincipalSIDs -EnrollmentPrincipals $preTemplate.EnrollmentPrincipals -EnrollmentRightsRead $preRightsRead -CredParams $CredParams
                $enrollStateCache[$preKey] = $preState

                # The ESC3 chain needs a template that really does hand enrollment agent
                # certificates to someone unprivileged. 'Unknown' is not that, and
                # 'NotEnrollable' is the opposite of it. A certificate with the Any Purpose
                # EKU, or with none, co-signs as an agent as well (Certified Pre-Owned, ESC2).
                if (($preTemplate.EnrollmentAgent -or $preTemplate.AnyPurpose) -and $preState -eq 'NonPrivileged') {
                    $agentTemplateNames += $preTemplate.Name
                }
            }
            if (@($agentTemplateNames).Count -gt 0) {
                Write-Log "[Get-ADCSVulnerabilities] ESC3 chain: $(@($agentTemplateNames).Count) enrollment agent template(s) enrollable by non-privileged principals: $($agentTemplateNames -join ', ')"
            }

            # By policy OID, the templates a group link on that policy would take effect
            # through: published (the list holds published templates only), able to log on,
            # and open to unprivileged enrollment or not known to be closed. The same predicate
            # decides ESC13 on a template, so the policy row and the template row cannot disagree.
            $logonTemplatesByPolicy = @{}
            foreach ($candidate in $templates) {
                if (-not $candidate.ClientAuthentication) { continue }
                $candidateState = $enrollStateCache[[string]$candidate.DistinguishedName]
                if ($candidateState -eq 'Privileged' -or $candidateState -eq 'NotEnrollable') { continue }
                foreach ($candidatePolicy in @($candidate.CertificatePolicies)) {
                    $candidateKey = [string]$candidatePolicy
                    if (-not $candidateKey) { continue }
                    if (-not $logonTemplatesByPolicy.ContainsKey($candidateKey)) { $logonTemplatesByPolicy[$candidateKey] = @() }
                    $logonTemplatesByPolicy[$candidateKey] += [string]$candidate.Name
                }
            }

            # Filled by ESC5, read by the template loop: who may write which policy, by OID.
            $policyWritersByOID = @{}

            # --- ESC5: Vulnerable PKI Object Access Control ---
            # Write access to these containers creates or modifies templates (ESC1-4),
            # grants enrollment, or changes the NTAuth store.
            try {
                Show-SubHeader "Checking PKI container permissions..." -ObjectType "PKIContainer"
                # PKI objects that exist and whose permissions were not read.
                $unreadContainers = @()

                $pkiContainers = @(
                    @{
                        DN = "CN=Public Key Services,CN=Services,$configNC"
                        Name = "Public Key Services (Root)"
                        Description = "Root PKI container - controls entire PKI infrastructure"
                    },
                    @{
                        DN = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$configNC"
                        Name = "Certificate Templates Container"
                        Description = "Allows creating/modifying certificate templates"
                    },
                    @{
                        # Every certificationAuthority object here goes into the enterprise
                        # Trusted Root store of each domain member. Write access adds a root CA
                        # every machine of the forest trusts.
                        DN = "CN=Certification Authorities,CN=Public Key Services,CN=Services,$configNC"
                        Name = "Certification Authorities Container"
                        Description = "Controls the root CAs every domain member trusts"
                    },
                    @{
                        DN = "CN=Enrollment Services,CN=Public Key Services,CN=Services,$configNC"
                        Name = "Enrollment Services Container"
                        Description = "Controls certificate enrollment services"
                    },
                    @{
                        DN = "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,$configNC"
                        Name = "NTAuth Store Container"
                        Description = "Controls trusted CAs for Kerberos authentication"
                    },
                    @{
                        # Write access here lets an attacker publish their own CA certificate
                        # into the AIA chain, so a certificate they signed themselves validates.
                        # Named explicitly in the ESC5 precondition alongside NTAuthCertificates.
                        DN = "CN=AIA,CN=Public Key Services,CN=Services,$configNC"
                        Name = "AIA Container"
                        Description = "Controls the CA certificates published for chain building"
                    },
                    @{
                        # The revocation lists. Write access lets an attacker point the CDP at a
                        # location they control, or publish a CRL that revokes nothing, so a
                        # certificate that should have been withdrawn keeps validating.
                        DN = "CN=CDP,CN=Public Key Services,CN=Services,$configNC"
                        Name = "CDP Container"
                        Description = "Controls certificate revocation list distribution points"
                    },
                    @{
                        DN = "CN=OID,CN=Public Key Services,CN=Services,$configNC"
                        Name = "OID Container"
                        Description = "Controls issuance policies (ESC13-related)"
                    },
                    @{
                        # Key Recovery Agents. A KRA certificate recovers the archived
                        # private key of anybody whose template archives keys, so write
                        # access here weighs like AIA and CDP.
                        DN = "CN=KRA,CN=Public Key Services,CN=Services,$configNC"
                        Name = "KRA Container"
                        Description = "Controls the key recovery agents that can recover archived private keys"
                    }
                )

                # Each issuance policy on its own, beside the containers. Write access to one
                # lets its holder set msDS-OIDToGroupLink, and every certificate of a template
                # that carries the policy then logs on with the SID of the linked group (ESC13).
                # AD accepts any empty universal group there - Schema Admins and Enterprise Key
                # Admins are empty in many forests. The OID container's ACL does not show this:
                # an ACE on a single policy, an inherit-only ACE on the container, and a
                # policy's owner (by default its creator) all sit on the policy objects.
                #
                # flags 2 marks an issuance policy (1 = template OID, 3 = application policy;
                # measured, no published spec at hand). The selection does not rest on it
                # alone: an object with a group link counts too, and so does every OID a
                # template carries as issuance policy - where a single write is enough. One
                # level only: CN=OID itself is of the same class.
                try {
                    $templatePolicyOIDs = @()
                    foreach ($policyTemplate in $templates) {
                        foreach ($templatePolicyOID in @($policyTemplate.CertificatePolicies)) {
                            if ($templatePolicyOID) { $templatePolicyOIDs += [string]$templatePolicyOID }
                        }
                    }

                    $policySelectors = @('(flags=2)', '(msDS-OIDToGroupLink=*)')
                    foreach ($templatePolicyOID in @($templatePolicyOIDs | Select-Object -Unique)) {
                        $policySelectors += "(msPKI-Cert-Template-OID=$(Escape-LDAPFilterValue -Value $templatePolicyOID))"
                    }

                    $policyObjects = @(Invoke-LDAPSearch -Filter "(&(objectClass=msPKI-Enterprise-Oid)(|$($policySelectors -join '')))" `
                        -SearchBase "CN=OID,CN=Public Key Services,CN=Services,$configNC" -Scope OneLevel `
                        -Properties 'distinguishedName', 'displayName', 'cn', 'msPKI-Cert-Template-OID', 'nTSecurityDescriptor' -Raw)

                    foreach ($policyObject in $policyObjects) {
                        if (-not $policyObject -or -not $policyObject.distinguishedName) { continue }

                        $policyName = [string]$policyObject.displayName
                        if (-not $policyName) { $policyName = [string]$policyObject.cn }
                        if (-not $policyObject.nTSecurityDescriptor) {
                            $unreadContainers += "Issuance Policy '$policyName'"
                            continue
                        }
                        $policyOID = [string]$policyObject.'msPKI-Cert-Template-OID'

                        # Where a written link would take effect, said on the row. Without a
                        # template that logs on and is open to an unprivileged enrollee, the
                        # write is half of a path: the other half is write access to a
                        # template, which ESC4 reports on its own - so the row is a hint.
                        # Unread templates leave it undecided, and not downgraded.
                        $policyReach = ''
                        $policyReachable = $true
                        if ($templateQueryError) {
                            $policyReach = '[templates not read]'
                        } elseif ($policyOID -and $logonTemplatesByPolicy.ContainsKey($policyOID)) {
                            $policyReach = "[on template: $(@($logonTemplatesByPolicy[$policyOID]) -join ', ')]"
                        } else {
                            $policyReach = '[on no template an unprivileged account can log on with]'
                            $policyReachable = $false
                        }

                        $pkiContainers += @{
                            DN = [string]$policyObject.distinguishedName
                            Name = "Issuance Policy '$policyName'"
                            Description = "Write access links the policy to a group, which every certificate carrying it logs on with (ESC13)"
                            Descriptor = $policyObject.nTSecurityDescriptor
                            IssuancePolicy = $true
                            PolicyOID = $policyOID
                            Reach = $policyReach
                            Reachable = $policyReachable
                        }
                    }
                    Write-Log "[Get-ADCSVulnerabilities] ESC5: $(@($policyObjects).Count) issuance policy object(s) added to the permission check"
                }
                catch {
                    Write-Log "[Get-ADCSVulnerabilities] ESC5: Issuance policy objects could not be read: $_" -Level Warning
                    $unreadContainers += 'the issuance policies in CN=OID'
                }

                $allFindings = @()

                foreach ($container in $pkiContainers) {
                    Write-Log "[Get-ADCSVulnerabilities] ESC5: Checking $($container.Name)..."
                    $containerObj = $null

                    try {
                        # Configuration partition DNs need SearchBase configNC; -Raw returns
                        # nTSecurityDescriptor as byte[]. An issuance policy brought its
                        # descriptor along from the query above.
                        $containerDescriptor = $null
                        if ($container.Descriptor) {
                            $containerDescriptor = $container.Descriptor
                        } else {
                            $containerObj = @(Invoke-LDAPSearch -Filter "(distinguishedName=$($container.DN))" -SearchBase $configNC -Properties 'nTSecurityDescriptor' -Raw -Scope Subtree)[0]
                            if ($containerObj) { $containerDescriptor = $containerObj.nTSecurityDescriptor }
                        }
                        # An object that exists and brought no descriptor was not read; one the
                        # search did not find is absent, and an absent container grants nothing.
                        if (-not $containerDescriptor -and ($container.IssuancePolicy -or $containerObj)) {
                            $unreadContainers += [string]$container.Name
                        }

                        $containerACL = @()
                        if ($containerDescriptor) {
                            $secDescriptor = New-Object System.DirectoryServices.ActiveDirectorySecurity
                            $secDescriptor.SetSecurityDescriptorBinaryForm($containerDescriptor)
                            $dacl = $secDescriptor.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])

                            foreach ($ace in $dacl) {
                                $containerRights = ConvertTo-ExpandedADRightsName -Rights $ace.ActiveDirectoryRights

                                # What the ACE grants on the container itself. An
                                # inherit-only ACE grants nothing here - it exists for the
                                # objects below, which ESC4 reads on every template. An
                                # object ACE grants its mask only on what its GUID names
                                # (MS-DTYP 2.5.3.2): scoped to a child class it creates
                                # objects of that class, scoped to an attribute it writes
                                # that attribute, and in neither case is it GenericAll,
                                # WriteDacl or WriteOwner on the container. The row names
                                # the class or attribute.
                                if (-not (Test-ACEAppliesToSelf -ACE $ace)) {
                                    $containerRights = ''
                                } elseif ($null -ne $ace.ObjectType -and $ace.ObjectType -ne [Guid]::Empty) {
                                    $scopeResolved = Resolve-ObjectTypeGUID -GUID $ace.ObjectType
                                    $scopeName = if ($scopeResolved -and $scopeResolved.Name) { $scopeResolved.Name } else { [string]$ace.ObjectType }
                                    $scopeIsClass = ($scopeResolved -and $scopeResolved.Type -eq 'SchemaClass')
                                    $scopedRights = @()
                                    if ($container.IssuancePolicy) {
                                        # A policy is a leaf: nothing is created below it, and
                                        # of its attributes two decide which group a
                                        # certificate logs on with - the link itself, and the
                                        # OID the link is looked up by. Write access to its
                                        # display name or its description decides nothing.
                                        if ($containerRights -match 'GenericAll|GenericWrite|WriteProperty' -and
                                            $scopeName -in @('msDS-OIDToGroupLink', 'msPKI-Cert-Template-OID')) {
                                            $scopedRights += "WriteProperty ($scopeName)"
                                        }
                                    } else {
                                        if ($containerRights -match 'GenericAll|CreateChild' -and ($scopeIsClass -or -not $scopeResolved)) {
                                            $scopedRights += "CreateChild ($scopeName)"
                                        }
                                        if ($containerRights -match 'GenericAll|GenericWrite|WriteProperty' -and -not $scopeIsClass) {
                                            $scopedRights += "WriteProperty ($scopeName)"
                                        }
                                    }
                                    $containerRights = $scopedRights -join ', '
                                } elseif ($container.IssuancePolicy) {
                                    # CreateChild on a leaf creates nothing.
                                    $containerRights = (@($containerRights -split ',') | Where-Object { $_ -and $_ -ne 'CreateChild' }) -join ','
                                }

                                $containerACL += [PSCustomObject]@{
                                    AccessControlType = $ace.AccessControlType
                                    IdentityReference = $ace.IdentityReference
                                    ActiveDirectoryRights = $ace.ActiveDirectoryRights

                                    # The name the filter below matches on, carried on the
                                    # object so the finding prints the text the decision was
                                    # made on. Not ToString(): it cannot render the SDDL
                                    # generic bits, and a GENERIC_ALL ACE would not match.
                                    ExpandedRights = $containerRights
                                    IsInherited = [bool]$ace.IsInherited
                                }
                            }
                        }

                        if ($containerACL) {
                            # Beside the generic rights, CreateChild and WriteProperty are
                            # what ESC5 is: CreateChild on Certificate Templates publishes an
                            # attacker's own template, CreateChild on Enrollment Services
                            # registers a CA, WriteProperty on NTAuthCertificates adds a CA
                            # certificate the whole forest trusts for authentication.
                            $dangerousACEs = $containerACL | Where-Object {
                                $_.ExpandedRights -match 'GenericAll|WriteDacl|WriteOwner|GenericWrite|CreateChild|WriteProperty' -and
                                $_.AccessControlType -eq 'Allow'
                            }

                            if ($dangerousACEs) {
                                foreach ($ace in $dangerousACEs) {
                                    $aceSID = $ace.IdentityReference.Value
                                    $aceRights = $ace.ExpandedRights

                                    # An ACE a policy inherited from a container that it also
                                    # applies to is already on that container's row, with the
                                    # same right - repeated once per policy it would only
                                    # lengthen the row. An inherit-only ACE of the container
                                    # is not there, which is why the policies are read at all.
                                    if ($container.IssuancePolicy -and $ace.IsInherited -and
                                        @($allFindings | Where-Object { $_.SID -eq $aceSID -and $_.Rights -eq $aceRights -and -not $_.IssuancePolicy }).Count -gt 0) {
                                        Write-Log "[Get-ADCSVulnerabilities] ESC5: $aceSID holds $aceRights on $($container.Name) by inheritance, already reported on a container"
                                        continue
                                    }

                                    $severity = 'Finding'

                                    if (-not $IncludePrivileged) {
                                        $scopeResult = Test-IsExpectedInScope -Identity $aceSID -Scope 'PKIContainer' -ReturnDetails

                                        if ($scopeResult.Severity -eq 'Expected') {
                                            Write-Log "[Get-ADCSVulnerabilities] Expected identity $aceSID has $aceRights on $($container.Name)"
                                            continue
                                        }

                                        if ($scopeResult.Severity -eq 'Attention') {
                                            Write-Log "[Get-ADCSVulnerabilities] Privileged identity $aceSID has $aceRights on $($container.Name) - skipped (use -IncludePrivileged to include)"
                                            continue
                                        }

                                        $severity = $scopeResult.Severity
                                    } else {
                                        # -IncludePrivileged: Show ALL accounts, but mark privileged ones
                                        $scopeResult = Test-IsExpectedInScope -Identity $aceSID -Scope 'PKIContainer' -ReturnDetails
                                        $severity = $scopeResult.Severity
                                        Write-Log "[Get-ADCSVulnerabilities] IncludePrivileged: Including $aceSID with severity $severity"
                                    }

                                    # A policy no template that logs on carries: half a path.
                                    if ($container.IssuancePolicy -and -not $container.Reachable -and $severity -eq 'Finding') {
                                        $severity = 'Hint'
                                    }

                                    $allFindings += [PSCustomObject]@{
                                        SID = $aceSID
                                        Rights = $aceRights
                                        Severity = $severity
                                        ContainerName = $container.Name
                                        ContainerDescription = $container.Description
                                        IssuancePolicy = [bool]$container.IssuancePolicy
                                        PolicyOID = $container.PolicyOID
                                        Reach = $container.Reach
                                    }
                                }
                            }

                            # The owner, which no ACE has to name and GetAccessRules does not
                            # return. An owner holds WriteDacl implicitly: it grants itself
                            # whatever right it wants and takes the grant away afterwards.
                            $containerOwnerSID = ''
                            try {
                                $containerOwnerSID = [string]$secDescriptor.GetOwner([System.Security.Principal.SecurityIdentifier])
                            } catch {
                                Write-Log "[Get-ADCSVulnerabilities] ESC5: Owner of $($container.Name) could not be read: $_"
                            }
                            if ($containerOwnerSID -and -not (Test-OwnerCanWriteDacl -AccessRules @($secDescriptor.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])))) {
                                Write-Log "[Get-ADCSVulnerabilities] ESC5: Owner of $($container.Name): an OWNER RIGHTS ACE takes its implicit rights - not reported"
                                $containerOwnerSID = ''
                            }

                            if ($containerOwnerSID) {
                                $ownerScope = Test-IsExpectedInScope -Identity $containerOwnerSID -Scope 'PKIContainer' -ReturnDetails
                                $ownerExpected = ($ownerScope.Severity -eq 'Expected' -or $ownerScope.Severity -eq 'Attention')

                                if ($IncludePrivileged -or -not $ownerExpected) {
                                    $ownerSeverity = $ownerScope.Severity
                                    if ($container.IssuancePolicy -and -not $container.Reachable -and $ownerSeverity -eq 'Finding') {
                                        $ownerSeverity = 'Hint'
                                    }
                                    $allFindings += [PSCustomObject]@{
                                        SID = $containerOwnerSID
                                        Rights = 'Owner (may rewrite the DACL)'
                                        Severity = $ownerSeverity
                                        ContainerName = $container.Name
                                        ContainerDescription = $container.Description
                                        IssuancePolicy = [bool]$container.IssuancePolicy
                                        PolicyOID = $container.PolicyOID
                                        Reach = $container.Reach
                                    }
                                } else {
                                    Write-Log "[Get-ADCSVulnerabilities] ESC5: $($container.Name) is owned by $containerOwnerSID, which the PKIContainer scope expects"
                                }
                            }
                        }
                    }
                    catch {
                        Write-Log "[Get-ADCSVulnerabilities] Error checking $($container.Name): $_" -Level Warning
                        $unreadContainers += [string]$container.Name
                    }
                }

                $unreadContainers = @($unreadContainers | Select-Object -Unique)
                if (@($unreadContainers).Count -gt 0) {
                    Show-Line "The permissions of $(@($unreadContainers).Count) PKI object(s) could not be read - not checked: $(@($unreadContainers) -join ', ')" -Class Note
                }

                # ===== Output findings with full AD objects =====
                if (@($allFindings).Count -gt 0) {
                    # Counted as shown: one object per principal, whatever it holds on how many
                    # containers.
                    $principalCount = @($allFindings | Group-Object -Property SID).Count
                    $countText = if ($IncludePrivileged) { "$principalCount principal(s)" } else { "$principalCount non-privileged principal(s)" }
                    # Red unless no entry is a finding: a policy that no logon template carries,
                    # and with -IncludePrivileged an expected or privileged holder, are hints -
                    # the class their objects are shown with below.
                    $headlineClass = 'Finding'
                    if (@($allFindings | Where-Object { $_.Severity -eq 'Finding' }).Count -eq 0) {
                        $headlineClass = 'Hint'
                    }
                    Show-Line "Found $countText with dangerous PKI container permissions:" -Class $headlineClass

                    # Who may write which issuance policy, for the template rows. Only the
                    # unprivileged writers: a privileged one listed with -IncludePrivileged
                    # gains nothing it did not have.
                    foreach ($policyFinding in @($allFindings | Where-Object { $_.IssuancePolicy -and $_.PolicyOID -and $_.Severity -in @('Finding', 'Hint') })) {
                        $writerName = ConvertFrom-SID -SID $policyFinding.SID
                        if (-not $writerName) { $writerName = $policyFinding.SID }
                        $writerKey = [string]$policyFinding.PolicyOID
                        if (-not $policyWritersByOID.ContainsKey($writerKey)) { $policyWritersByOID[$writerKey] = @() }
                        $policyWritersByOID[$writerKey] += "$($policyFinding.ContainerName): $writerName ($($policyFinding.Rights))"
                    }

                    $groupedFindings = $allFindings | Group-Object -Property SID

                    foreach ($group in $groupedFindings) {
                        $sid = $group.Name
                        $findings = $group.Group
                        $allRights = @()
                        $allContainers = @()

                        foreach ($finding in $findings) {
                            $allRights += $finding.Rights
                            $containerLine = "$($finding.ContainerName) ($($finding.Rights))"
                            if ($finding.IssuancePolicy -and $finding.Reach) { $containerLine += " $($finding.Reach)" }
                            $allContainers += $containerLine
                        }

                        $allRights = $allRights | Select-Object -Unique

                        # The most severe of the principal's findings, not the first one listed:
                        # a hint for a policy nobody logs on with must not hide a finding on a
                        # container beside it.
                        $severity = ($findings | Select-Object -First 1).Severity
                        if (@($findings | Where-Object { $_.Severity -eq 'Finding' }).Count -gt 0) { $severity = 'Finding' }

                        $sidHex = ConvertTo-LDAPSIDHex -SID $sid
                        $adObject = $null

                        if ($sidHex) {
                            $adObject = @(Get-DomainObject -LDAPFilter "(objectSid=$sidHex)" @CredParams)[0]
                        }

                        if ($adObject) {
                            $adObject | Add-Member -NotePropertyName 'dangerousRights' -NotePropertyValue ($allRights -join ', ') -Force
                            $adObject | Add-Member -NotePropertyName 'dangerousRightsSeverity' -NotePropertyValue $severity -Force
                            $adObject | Add-Member -NotePropertyName 'pkiContainersAffected' -NotePropertyValue $allContainers -Force
                            $adObject | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'PKIContainer' -Force
                            # Damped: the trigger on pkiContainersAffected does not know the holder
                            # is expected here.
                            $holderDamped = ([string]$adObject.dangerousRightsSeverity -in @('Expected', 'Attention', 'Hint'))
                            Show-Object $adObject -Class $(if ($holderDamped) { 'Hint' } else { 'Finding' }) -Damped:$holderDamped
                        } else {
                            # Create synthetic object for unresolvable SIDs
                            $resolvedName = ConvertFrom-SID -SID $sid
                            $syntheticObject = [PSCustomObject]@{
                                sAMAccountName = $resolvedName
                                objectSid = $sid
                                objectClass = 'foreignSecurityPrincipal'
                                dangerousRights = $allRights -join ', '
                                dangerousRightsSeverity = $severity
                                pkiContainersAffected = $allContainers
                            }
                            $syntheticObject | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'PKIContainer' -Force
                            $holderDamped = ([string]$syntheticObject.dangerousRightsSeverity -in @('Expected', 'Attention', 'Hint'))
                            Show-Object $syntheticObject -Class $(if ($holderDamped) { 'Hint' } else { 'Finding' }) -Damped:$holderDamped
                        }
                    }
                } elseif (@($unreadContainers).Count -gt 0) {
                    Show-Line "PKI container permissions are restricted on the objects that could be read" -Class Note
                } else {
                    Show-Line "PKI container permissions are properly restricted" -Class Secure
                }
            }
            catch {
                Write-Log "[Get-ADCSVulnerabilities] Error during ESC5 check: $_" -Level Warning
                Show-Line "Error checking PKI container permissions" -Class Hint
            }

            # Step 2: Enumerate Certificate Templates (only enabled/published ones)
            # Read before ESC5, which needs them; reported here.
            Show-SubHeader "Searching for certificate templates..." -ObjectType "CertificateTemplate"

            if ($templateQueryError) {
                Write-Log "[Get-ADCSVulnerabilities] Template query failed: $($templateQueryError.ErrorMessage)"
                Show-Line "Error during check - certificate templates could not be evaluated: $(@($templateQueryError)[0].ErrorMessage)" -Class Finding
                return
            }

            if (@($templates).Count -eq 0) {
                Show-Line "No enabled certificate templates found" -Class Note
                return
            }

            $totalVulnerabilities = 0
            $interestingTemplates = @()
            # Templates whose enrollment rights or descriptor could not be read: named, and
            # the verdict below does not call them restricted.
            $unreadTemplateNames = @()

            # Issuance policy OID -> group link, read once for ESC13
            $oidToGroupLink = @{}
            try {
                $oidSearchBase = "CN=OID,CN=Public Key Services,CN=Services,$configNC"
                $oidObjects = @(Invoke-LDAPSearch -Filter "(objectClass=msPKI-Enterprise-Oid)" `
                                                  -SearchBase $oidSearchBase `
                                                  -Properties 'cn','displayName','msPKI-Cert-Template-OID','msDS-OIDToGroupLink' `
                                                  -Scope OneLevel)

                foreach ($oidObj in $oidObjects) {
                    $oid = $oidObj.'msPKI-Cert-Template-OID'
                    if (-not $oid) { continue }
                    if ($oid -is [array]) { $oid = $oid[0] }

                    $groupLinkDN = $oidObj.'msDS-OIDToGroupLink'
                    if (-not $groupLinkDN) { continue }
                    if ($groupLinkDN -is [array]) { $groupLinkDN = $groupLinkDN[0] }

                    $policyDisplayName = if ($oidObj.displayName) { $oidObj.displayName } else { $oidObj.cn }
                    if ($policyDisplayName -is [array]) { $policyDisplayName = $policyDisplayName[0] }

                    $oidToGroupLink[$oid] = @{
                        GroupLinkDN = $groupLinkDN
                        PolicyName  = $policyDisplayName
                    }
                }

                if ($oidToGroupLink.Count -gt 0) {
                    Write-Log "[Get-ADCSVulnerabilities] ESC13 cache: Found $($oidToGroupLink.Count) issuance policy OID(s) with group links"
                }
            }
            catch {
                Write-Log "[Get-ADCSVulnerabilities] ESC13: Error loading issuance policy cache: $_" -Level Warning
                Show-Line "The group links of the issuance policies could not be read - ESC13 not checked" -Class Note
            }

            # One line for the whole section when the publication gate could not be applied.
            # Without it the only trace is an empty PublishedOn row per template, which reads
            # as "published nowhere" rather than "not determined".
            if (@($templates | Where-Object { $_.PublicationUnknown }).Count -gt 0) {
                Show-Line "Which templates are published to a CA could not be determined - disabled templates may appear below" -Class "Note"
            }

            # Every template's security descriptor in one query: ESC4 needs the raw bytes,
            # and Get-ADCSTemplate returns only the converted form. The per-template read
            # below is the fallback for a template the prefetch did not cover.
            $templateDescriptors = @{}
            try {
                $templateContainerDN = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$configNC"
                $rawTemplates = @(Invoke-LDAPSearch -Filter '(objectClass=pKICertificateTemplate)' `
                    -SearchBase $templateContainerDN -Properties 'distinguishedName', 'nTSecurityDescriptor' -Raw)

                foreach ($rawTemplate in $rawTemplates) {
                    if ($rawTemplate.distinguishedName -and $rawTemplate.nTSecurityDescriptor) {
                        $templateDescriptors[[string]$rawTemplate.distinguishedName] = $rawTemplate.nTSecurityDescriptor
                    }
                }
                Write-Log "[Get-ADCSVulnerabilities] Prefetched $($templateDescriptors.Count) template security descriptor(s) in one query"
            }
            catch {
                Write-Log "[Get-ADCSVulnerabilities] Template descriptor prefetch failed, falling back to one read per template: $_" -Level Warning
            }

            # Step 3: Analyze Templates for Vulnerabilities (only enabled templates)
            $totalTemplates = @($templates).Count
            $currentIndex = 0
            $privilegedWriterOnlyCount = 0
            foreach ($template in $templates) {
                $currentIndex++
                if ($totalTemplates -gt $Script:ProgressThreshold) { Show-Progress -Activity "Analyzing templates for vulnerabilities" -Current $currentIndex -Total $totalTemplates -ObjectName $template.DisplayName }

                $templateVulns = @()
                $privilegedWriterACEs = @()

                $enrollmentState = $enrollStateCache[[string]$template.DistinguishedName]

                # The gate for the enrollment-driven ESCs (ESC4 is checked regardless). Two
                # states close it: every principal that can enroll is privileged, or none
                # holds the right at all. 'Unknown' does NOT close it - suppressing on unread
                # rights would report what was never checked as clean. It is reported,
                # damped, and says that the rights are unread.
                $allEnrollmentPrivileged = ($enrollmentState -eq 'Privileged' -or $enrollmentState -eq 'NotEnrollable')
                $enrollmentRightsUnknown = ($enrollmentState -eq 'Unknown')

                if ($enrollmentState -eq 'Privileged') {
                    Write-Log "[Get-ADCSVulnerabilities] Template '$($template.Name)': All enrollment principals are truly privileged - skipping ESC1/2/3/9/15"
                } elseif ($enrollmentState -eq 'NotEnrollable') {
                    Write-Log "[Get-ADCSVulnerabilities] Template '$($template.Name)': no principal holds Certificate-Enrollment - skipping ESC1/2/3/9/15"
                } elseif ($enrollmentRightsUnknown) {
                    Write-Log "[Get-ADCSVulnerabilities] Template '$($template.Name)': enrollment rights could not be read - ESC1/2/3/9/15 cannot be decided" -Level Warning
                    $unreadTemplateNames += [string]$template.Name
                }

                # Registration Authority barrier: a template that demands co-signatures cannot be
                # enrolled directly, so the enrollment-driven ESCs below are only reachable once an
                # enrollment agent certificate is in hand. This deliberately does NOT cover ESC4 -
                # write access to the template lets an attacker drop the requirement first.
                $requiresRASignature = $template.RASignatureCount -ge 1

                # ===== ESC1: Client Authentication + Enrollee-Supplied Subject =====
                if ($template.EnrolleeSuppliesSubject -and $template.ClientAuthentication -and -not $allEnrollmentPrivileged) {
                    $templateVulns += [PSCustomObject]@{
                        ESC = "ESC1"
                        Title = "Client Authentication + Enrollee-Supplied Subject"
                        Severity = "Critical"
                        Description = "Template allows enrollee to specify arbitrary subject (SAN) and supports client authentication. Attacker can impersonate any user/computer."
                        Remediation = "Remove 'Enrollee supplies subject' flag OR remove client authentication EKUs."
                        Reference = "https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc1"
                    }
                }

                # ===== ESC2: Any Purpose EKU or SubCA (CT_FLAG_IS_CA) =====
                if (($template.AnyPurpose -or $template.IsCA) -and -not $allEnrollmentPrivileged) {
                    # Schema v1 Any Purpose needs client auth to matter. A required RA
                    # co-signature does not suppress the finding: it is a barrier, not a fix,
                    # handled centrally by the ra_signature_gated trigger for ESC1/2/3/9/13/15.
                    $isDangerous = $false
                    if ($template.IsCA) {
                        # CT_FLAG_IS_CA depends on no EKU: the issued certificate signs other
                        # certificates. Gating it on ClientAuthentication like the Any Purpose
                        # branch would drop every V1 SubCA template, which is most of them.
                        $isDangerous = $true
                    } elseif ($template.SchemaVersion -eq 1) {
                        $isDangerous = [bool]$template.ClientAuthentication
                    } else {
                        $isDangerous = $true
                    }

                    if ($isDangerous) {
                        $templateVulns += [PSCustomObject]@{
                            ESC = "ESC2"
                            Title = $(if ($template.IsCA) { "SubCA Template (CT_FLAG_IS_CA)" } else { "Any Purpose EKU" })
                            Severity = "High"
                            Description = $(if ($template.IsCA) {
                                "Template issues CA certificates (CT_FLAG_IS_CA): the holder can sign certificates for any principal in the forest."
                            } else {
                                "Template can be used for any purpose including client authentication. Can be abused for privilege escalation."
                            })
                            Remediation = $(if ($template.IsCA) {
                                "Unpublish the template from every CA - clearing CT_FLAG_IS_CA is not a supported change on a V1 default template."
                            } else {
                                "Specify explicit EKUs instead of 'Any Purpose' (OID 2.5.29.37.0)."
                            })
                            Reference = "https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc2"
                        }
                    }
                }

                # ===== ESC3: Certificate Request Agent EKU =====
                if ($template.EnrollmentAgent -and -not $allEnrollmentPrivileged) {
                    $templateVulns += [PSCustomObject]@{
                        ESC = "ESC3"
                        Title = "Certificate Request Agent EKU"
                        Severity = "High"
                        Description = "Template has 'Certificate Request Agent' EKU (1.3.6.1.4.1.311.20.2.1). Attacker can request certificates on behalf of other users."
                        Remediation = "Remove 'Certificate Request Agent' EKU unless required for legitimate enrollment agents."
                        Reference = "https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc3"
                    }
                }

                # ===== ESC3 (condition 2): Enrollment Agent Target Template =====
                # The mirror image of condition 1: the template an agent certificate is spent on.
                # msPKI-RA-Signature >= 1 with a Certificate Request Agent application policy means
                # the CA issues it for whatever subject the co-signing agent names - with client
                # auth, a direct impersonation primitive for anyone holding an agent certificate.
                # Condition 1 cannot see it: the OID sits in msPKI-RA-Application-Policies here,
                # not in the template's own EKUs.
                # A schema version 1 template implements no issuance requirement, so it accepts
                # the request of any enrollment agent (Certified Pre-Owned, ESC3). That holds for
                # every one of them by design; one is a target only where an unprivileged
                # principal can obtain the agent certificate to spend on it.
                $agentChainReachable = @($agentTemplateNames).Count -gt 0
                $schemaV1Target = ($template.SchemaVersion -eq 1) -and $agentChainReachable
                if (($template.EnrollmentAgentSignatureRequired -or $schemaV1Target) -and $template.ClientAuthentication -and -not $allEnrollmentPrivileged) {
                    $chainNote = if ($agentChainReachable) {
                        "Enrollment agent certificates - Certificate Request Agent, Any Purpose or no EKU - are open to non-privileged enrollment on $($agentTemplateNames -join ', '), so the complete ESC3 chain is reachable without any pre-existing agent certificate."
                    } else {
                        "No template issuing enrollment agent certificates is enrollable by non-privileged principals, so abuse requires an existing, stolen or CA-issued enrollment agent certificate."
                    }
                    $targetReason = if ($template.EnrollmentAgentSignatureRequired) {
                        "Template requires $($template.RASignatureCount) enrollment agent co-signature(s) (msPKI-RA-Application-Policies contains 1.3.6.1.4.1.311.20.2.1)"
                    } else {
                        "Template is schema version 1, which implements no issuance requirement, so the CA accepts any enrollment agent's request,"
                    }

                    $templateVulns += [PSCustomObject]@{
                        ESC = "ESC3-TARGET"
                        Title = "Enrollment Agent Target Template (ESC3 on-behalf-of)"
                        Severity = if ($agentChainReachable) { "High" } else { "Medium" }
                        Description = "$targetReason and supports client authentication. An enrollment agent can request a certificate for any principal from this template. $chainNote"
                        Remediation = $(if ($template.EnrollmentAgentSignatureRequired) {
                            "Enable enrollment agent restrictions on the CA (certutil -setreg policy\EnableEnrollmentAgentRestrictions 1) and limit which templates and target principals each agent may use, OR require manager approval on this template."
                        } else {
                            "Remove non-privileged enrollment from the templates issuing enrollment agent certificates, OR enable enrollment agent restrictions on the CA, OR supersede this template with a schema version 2+ duplicate, which accepts an agent's request only where it requires the agent's co-signature."
                        })
                        Reference = "https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc3"
                    }
                }

                # ===== ESC4: Dangerous Template Permissions =====
                try {
                    # From the prefetch above; the fallback is a Base search on the template's
                    # own DN (Configuration partition), -Raw for the descriptor as byte[].
                    $rawDescriptor = $templateDescriptors[[string]$template.DistinguishedName]
                    if (-not $rawDescriptor) {
                        $templateSDObj = @(Invoke-LDAPSearch -Filter "(objectClass=*)" -SearchBase $template.DistinguishedName -Properties 'nTSecurityDescriptor' -Raw -Scope Base)[0]
                        if ($templateSDObj) { $rawDescriptor = $templateSDObj.nTSecurityDescriptor }
                    }
                    if (-not $rawDescriptor) { $unreadTemplateNames += [string]$template.Name }

                    $securityDescriptor = $null
                    if ($rawDescriptor) {
                        $securityDescriptor = New-Object System.DirectoryServices.ActiveDirectorySecurity
                        $securityDescriptor.SetSecurityDescriptorBinaryForm($rawDescriptor)
                    }

                    if ($securityDescriptor) {
                        # Inherited ACEs count: a grant that reaches the template from the
                        # Certificate Templates container is exactly as exploitable as one
                        # written on the template itself, and domains delegate at the container.
                        $dacl = $securityDescriptor.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])

                        $dangerousACEs = @()
                        # The blanket rights. WriteProperty is judged below, by the attribute
                        # it names.
                        $dangerousRights = @('GenericAll', 'GenericWrite', 'WriteDacl', 'WriteOwner')

                        foreach ($ace in $dacl) {
                            if ($ace.AccessControlType -ne 'Allow') { continue }

                            # An inherit-only ACE does not apply to the template - it
                            # exists to be passed down, and a template has no children.
                            if (-not (Test-ACEAppliesToSelf -ACE $ace)) { continue }

                            $aceSID = $ace.IdentityReference.Value

                            # ConvertTo-ExpandedADRightsName, not ToString(): the SDDL
                            # generic bits have no named value in the enum, so an ACE
                            # written as "(A;;GA;;;<sid>)" - the form impacket and Certipy
                            # write - renders as the bare number 268435456 and matches
                            # none of the names below.
                            $aceRights = ConvertTo-ExpandedADRightsName -Rights $ace.ActiveDirectoryRights

                            # An object ACE grants its mask on the node its GUID names and
                            # nowhere else (MS-DTYP 2.5.3.2). GenericAll scoped to an
                            # attribute writes that attribute; scoped to a child class it
                            # creates and deletes children of that class. Neither is
                            # WriteDacl or WriteOwner on the template.
                            $objectTypeGuid = $ace.ObjectType
                            $aceIsScoped = ($null -ne $objectTypeGuid -and $objectTypeGuid -ne [Guid]::Empty)

                            $hasDangerousRight = $false
                            $matchedRight = ""

                            if (-not $aceIsScoped) {
                                foreach ($right in $dangerousRights) {
                                    if ($aceRights -match $right) {
                                        $hasDangerousRight = $true
                                        $matchedRight = $right
                                        break
                                    }
                                }
                            }

                            # WriteProperty, on every property or on one of the six that are
                            # an ESC4 path by themselves: a write to msPKI-Certificate-Name-Flag
                            # alone sets ENROLLEE_SUPPLIES_SUBJECT, to msPKI-Enrollment-Flag
                            # drops manager approval, to nTSecurityDescriptor grants
                            # enrollment - each one modification away from ESC1.
                            # A scoped GenericAll or GenericWrite carries the WriteProperty
                            # bit, so it writes the attribute it names as well.
                            if (-not $hasDangerousRight -and $aceRights -match 'WriteProperty|GenericAll|GenericWrite') {
                                # Empty GUID or all-zeros means "all properties" = dangerous
                                if (-not $aceIsScoped) {
                                    $hasDangerousRight = $true
                                    $matchedRight = "WriteProperty (All)"
                                } else {
                                    $resolved = Resolve-ObjectTypeGUID -GUID $objectTypeGuid
                                    if ($resolved -and $resolved.Name -in $Script:ESC4TemplateAttributes) {
                                        $hasDangerousRight = $true
                                        $matchedRight = "WriteProperty ($($resolved.Name))"
                                    }
                                }
                            }

                            if (-not $hasDangerousRight) { continue }

                            $identityName = ConvertFrom-SID -SID $aceSID

                            $severity = 'Finding'

                            if (-not $IncludePrivileged) {
                                # ADCSTemplateWrite, not ADCSEnroll: ADCSEnroll parks
                                # Authenticated Users in AttentionBroadGroups because enrolling
                                # is what that group is there for, and the skip below would
                                # drop Authenticated Users holding GenericAll or WriteDacl -
                                # ESC4 in its worst form. Writing a template is nobody's
                                # normal state.
                                $scopeResult = Test-IsExpectedInScope -Identity $aceSID -Scope 'ADCSTemplateWrite' -ReturnDetails

                                # Skip Expected (direct match like Domain Admins group)
                                if ($scopeResult.Severity -eq 'Expected') {
                                    Write-Log "[Get-ADCSVulnerabilities] Expected identity $aceSID has $aceRights on template $($template.Name)"
                                    continue
                                }

                                # Skip Attention (member of privileged group)
                                if ($scopeResult.Severity -eq 'Attention') {
                                    Write-Log "[Get-ADCSVulnerabilities] Privileged identity $aceSID (member of admin group) has $aceRights on template $($template.Name) - skipped (use -IncludePrivileged to include)"
                                    continue
                                }

                                $severity = $scopeResult.Severity
                            } else {
                                # -IncludePrivileged: all accounts; Expected or Attention show
                                # yellow (Hint), Finding red
                                $scopeResult = Test-IsExpectedInScope -Identity $aceSID -Scope 'ADCSTemplateWrite' -ReturnDetails
                                $severity = $scopeResult.Severity
                                Write-Log "[Get-ADCSVulnerabilities] IncludePrivileged: Including $identityName ($aceSID) with severity $severity"
                            }

                            $dangerousACEs += [PSCustomObject]@{
                                Identity = $identityName
                                IdentitySID = $aceSID
                                Rights = $aceRights
                                DangerousRight = $matchedRight
                                Severity = $severity
                            }
                        }

                        # The owner, as on the PKI containers: it may rewrite the DACL and
                        # grant itself every right above. GetAccessRules does not return it,
                        # and only a finding or non-privileged enrollment makes a template
                        # "interesting" - without this row, a privileged-only template with
                        # an unprivileged owner would not be displayed at all.
                        $templateOwnerSID = ''
                        try {
                            $templateOwnerSID = [string]$securityDescriptor.GetOwner([System.Security.Principal.SecurityIdentifier])
                        } catch {
                            Write-Log "[Get-ADCSVulnerabilities] ESC4: Owner of template '$($template.Name)' could not be read: $_"
                        }
                        if ($templateOwnerSID -and -not (Test-OwnerCanWriteDacl -AccessRules @($securityDescriptor.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])))) {
                            Write-Log "[Get-ADCSVulnerabilities] ESC4: Owner of template '$($template.Name)': an OWNER RIGHTS ACE takes its implicit rights - not reported"
                            $templateOwnerSID = ''
                        }

                        if ($templateOwnerSID) {
                            $ownerScope = Test-IsExpectedInScope -Identity $templateOwnerSID -Scope 'ADCSTemplateWrite' -ReturnDetails
                            $ownerExpected = ($ownerScope.Severity -eq 'Expected' -or $ownerScope.Severity -eq 'Attention')

                            if ($IncludePrivileged -or -not $ownerExpected) {
                                $dangerousACEs += [PSCustomObject]@{
                                    Identity = (ConvertFrom-SID -SID $templateOwnerSID)
                                    IdentitySID = $templateOwnerSID
                                    Rights = 'Owner'
                                    DangerousRight = 'Owner (may rewrite the DACL)'
                                    Severity = $ownerScope.Severity
                                }
                            } else {
                                Write-Log "[Get-ADCSVulnerabilities] ESC4: Template '$($template.Name)' is owned by $templateOwnerSID, which the ADCSTemplateWrite scope expects"
                            }
                        }

                        # Only a writer the scope does not expect makes ESC4. The expected and
                        # privileged ones -IncludePrivileged keeps are listed beside them, as
                        # hints; on their own they are no ESC4, which would lift the template
                        # to a finding and switch off the damping of its other ESC rows.
                        $unexpectedACEs = @($dangerousACEs | Where-Object { $_.Severity -notin @('Expected', 'Attention') })
                        if (@($unexpectedACEs).Count -eq 0) {
                            $privilegedWriterACEs = @($dangerousACEs)
                        } else {
                            # Unique: the owner of a template usually holds an ACE on it as
                            # well, and the same name twice in one line reads as a defect.
                            $identities = ($unexpectedACEs | ForEach-Object { $_.Identity } | Select-Object -Unique) -join ', '
                            $templateVulns += [PSCustomObject]@{
                                ESC = "ESC4"
                                Title = "Dangerous Template Permissions"
                                Severity = "Critical"
                                Description = "Non-privileged accounts have modify permissions on this template: $identities. Attackers can modify template settings to enable ESC1-3 vulnerabilities."
                                Remediation = "Remove write permissions for non-privileged accounts. Only Domain Admins and Enterprise Admins should modify templates."
                                Reference = "https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc4"
                                DangerousACEs = $dangerousACEs
                            }

                            Write-Log "[Get-ADCSVulnerabilities] ESC4: Template '$($template.Name)' has dangerous permissions for: $identities"
                        }
                    }
                }
                catch {
                    Write-Log "[Get-ADCSVulnerabilities] ESC4 check failed for template '$($template.Name)': $_"
                    $unreadTemplateNames += [string]$template.Name
                }

                # ===== ESC9: No Security Extension + Client Auth =====
                if ($template.NoSecurityExtension -and $template.ClientAuthentication -and -not $allEnrollmentPrivileged) {
                    $templateVulns += [PSCustomObject]@{
                        ESC = "ESC9"
                        Title = "No Security Extension + Client Authentication"
                        Severity = "Medium"
                        Description = "Template has NO_SECURITY_EXTENSION flag and supports client authentication, so the certificates it issues carry no SID extension and map by UPN alone. Domain controllers with the updates since September 2025 always require the SID mapping for Kerberos; the path stays open on one without them, and over Schannel where CertificateMappingMethods includes UPN mapping (0x4)."
                        Remediation = "Remove NO_SECURITY_EXTENSION flag OR remove client authentication EKUs, keep the domain controllers on current updates, and remove UPN mapping (0x4) from CertificateMappingMethods."
                        Reference = "https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc9"
                    }
                }

                # ===== ESC13: Issuance Policy Linked to Group =====
                # Only on a template whose certificate can log on: the group SID reaches a
                # ticket through a PKINIT logon with the certificate, and the KDC takes a
                # certificate for that only with one of the authentication EKUs
                # ClientAuthentication stands for. Measured with the same linked policy: a
                # Client Authentication certificate logs on with the linked group's SID in
                # its token, a Server Authentication one is refused with
                # KDC_ERR_INCONSISTENT_KEY_PURPOSE (77).
                if (-not $allEnrollmentPrivileged -and $template.ClientAuthentication -and $oidToGroupLink.Count -gt 0 -and @($template.CertificatePolicies).Count -gt 0) {
                    $linkedPolicies = @()
                    $anyPrivilegedGroupLink = $false
                    $anyUnassessedGroupLink = $false

                    foreach ($policyOID in @($template.CertificatePolicies)) {
                        if ($oidToGroupLink.ContainsKey($policyOID)) {
                            $linkInfo = $oidToGroupLink[$policyOID]

                            # Resolve the group and ask what it is worth: a link to Domain
                            # Admins and one to a distribution group are not the same finding.
                            #
                            # Escape-LDAPFilterDN rather than Escape-LDAPFilterValue: a DN
                            # from the directory is already RFC 4514 escaped, and escaping
                            # its backslashes a second time produces a filter that matches
                            # nothing.
                            $groupName = $linkInfo.GroupLinkDN
                            $groupPrivileged = $null
                            $groupReason = ''
                            $groupUnreadReason = 'the group could not be read'
                            try {
                                $escapedDN = Escape-LDAPFilterDN -DistinguishedName $linkInfo.GroupLinkDN
                                $groupObj = @(Get-DomainObject -LDAPFilter "(distinguishedName=$escapedDN)" @CredParams)[0]

                                # A link may only name a universal group, and a universal
                                # group can live in any domain of the forest - the policies
                                # sit in the Configuration partition, which every domain
                                # shares. A group the scanned domain does not hold is asked
                                # of the Global Catalog, which holds every universal group
                                # with its SID; otherwise a child domain scan would read a
                                # link to the forest root's Schema Admins as "not assessed".
                                if (-not $groupObj) {
                                    $scannedDomainDN = [string]$Script:LDAPContext.DomainDN
                                    $linkDN = [string]$linkInfo.GroupLinkDN
                                    # The domain of a DN is its DC components; a suffix match
                                    # would take a child domain's group for one of the forest root.
                                    $linkDomainDN = (@($linkDN -split '(?<!\\),' | Where-Object { $_ -match '^DC=' }) -join ',')
                                    if ($scannedDomainDN -and $linkDomainDN -ine $scannedDomainDN) {
                                        $groupUnreadReason = 'the group is in another domain and the Global Catalog did not return it'
                                        $gcConnection = Get-GCConnection
                                        if ($gcConnection) {
                                            $groupObj = @(Invoke-LDAPSearch -LdapConnection $gcConnection -SearchBase $linkDN -Scope Base `
                                                -Filter '(objectClass=group)' -Properties 'sAMAccountName', 'name', 'objectSid', 'distinguishedName')[0]
                                        }
                                    }
                                }

                                if ($groupObj) {
                                    $groupName = if ($groupObj.sAMAccountName) { $groupObj.sAMAccountName } else { $groupObj.name }

                                    # By SID, as every identity question in adPEAS is: a
                                    # group name depends on the installation language.
                                    $groupSID = [string]$groupObj.objectSid
                                    if ($groupSID) {
                                        $groupVerdict = Test-IsPrivileged -Identity $groupSID
                                        if ($groupVerdict) {
                                            $groupPrivileged = ($groupVerdict.IsPrivileged -eq $true)
                                            $groupReason = [string]$groupVerdict.Reason
                                        }
                                    }
                                }
                            }
                            catch {
                                Write-Log "[Get-ADCSVulnerabilities] ESC13: Error resolving group '$($linkInfo.GroupLinkDN)': $_" -Level Debug
                            }

                            $verdictText = "privilege not assessed - $groupUnreadReason"
                            if ($groupPrivileged -eq $true) {
                                $verdictText = if ($groupReason) { "privileged: $groupReason" } else { 'privileged' }
                                $anyPrivilegedGroupLink = $true
                            } elseif ($groupPrivileged -eq $false) {
                                $verdictText = 'not a privileged group'
                            } else {
                                $anyUnassessedGroupLink = $true
                            }

                            $linkedPolicies += "$($linkInfo.PolicyName) (OID: $policyOID) -> $groupName [$verdictText]"
                            Write-Log "[Get-ADCSVulnerabilities] ESC13: Template '$($template.Name)' - Policy '$($linkInfo.PolicyName)' linked to group '$groupName'"
                        }
                    }

                    if (@($linkedPolicies).Count -gt 0) {
                        $templateVulns += [PSCustomObject]@{
                            ESC = "ESC13"
                            Title = "Issuance Policy Linked to Group"
                            Severity = "High"
                            Description = "Template carries issuance policy OID(s) linked to AD groups via msDS-OIDToGroupLink. A PKINIT logon with its certificate puts the linked group's SID in the ticket."
                            Remediation = "Remove msDS-OIDToGroupLink from the issuance policy OID, OR remove the policy from the template's msPKI-Certificate-Policy, OR restrict enrollment to privileged users."
                            Reference = "https://specterops.io/blog/2024/02/14/adcs-esc13-abuse-technique/"
                        }

                        $template | Add-Member -NotePropertyName 'IssuancePolicyGroupLinks' -NotePropertyValue $linkedPolicies -Force

                        # The verdict in machine-readable form, for the trigger that damps the
                        # colour when enrollment buys membership in a group that is worth
                        # nothing. The finding stays either way: the link is still a membership
                        # nobody applied for.
                        # $true for a link to a privileged group, $false when every linked group
                        # was judged and none is, $null when a group could not be judged. Only
                        # $false damps - a link nobody could assess is not known to be harmless.
                        $linkWorth = $false
                        if ($anyPrivilegedGroupLink) {
                            $linkWorth = $true
                        } elseif ($anyUnassessedGroupLink) {
                            $linkWorth = $null
                        }
                        $template | Add-Member -NotePropertyName 'issuancePolicyGroupPrivileged' -NotePropertyValue $linkWorth -Force
                    }
                }

                # ===== ESC13, one step earlier: the policy is writable =====
                # A policy of this template that an unprivileged account may write is a link
                # waiting to be set: the writer points it at an empty universal group, and every
                # logon with a certificate of this template carries that group's SID from then
                # on. ESC5 found the writers on the policy objects; naming them here shows the
                # path from both ends. Same gate as the linked case above.
                if (-not $allEnrollmentPrivileged -and $template.ClientAuthentication -and $policyWritersByOID.Count -gt 0) {
                    $writerRows = @()
                    foreach ($policyOID in @($template.CertificatePolicies)) {
                        if ($policyWritersByOID.ContainsKey([string]$policyOID)) {
                            $writerRows += @($policyWritersByOID[[string]$policyOID])
                        }
                    }

                    if ($writerRows.Count -gt 0) {
                        $template | Add-Member -NotePropertyName 'IssuancePolicyWriters' -NotePropertyValue $writerRows -Force
                        $templateVulns += [PSCustomObject]@{
                            ESC = "ESC13"
                            Title = "Issuance Policy Writable by Non-Privileged Principals"
                            Severity = "High"
                            Description = "An unprivileged principal may write an issuance policy this template carries, and so link it to a group via msDS-OIDToGroupLink. A PKINIT logon with a certificate of this template then puts that group's SID in the ticket."
                            Remediation = "Remove the write access from the issuance policy object, OR remove the policy from the template's msPKI-Certificate-Policy, OR restrict enrollment to privileged users."
                            Reference = "https://specterops.io/blog/2024/02/14/adcs-esc13-abuse-technique/"
                        }
                        Write-Log "[Get-ADCSVulnerabilities] ESC13: Template '$($template.Name)' carries an issuance policy unprivileged principals may write"
                    }
                }

                # ===== ESC15: Schema v1 + Enrollee-Supplied Subject =====
                if ($template.EnrolleeSuppliesSubject -and $template.SchemaVersion -eq 1 -and -not $allEnrollmentPrivileged) {
                    $templateVulns += [PSCustomObject]@{
                        ESC = "ESC15"
                        Title = "Schema v1 + Enrollee-Supplied Subject"
                        Severity = "Medium"
                        Description = "Template lets the enrollee specify the subject and uses schema version 1; a CA that is not on current updates also takes Application Policies out of the request."
                        Remediation = "Upgrade template to schema version 2+ OR remove 'Enrollee supplies subject' flag."
                        Reference = "https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc15"
                    }
                }

                # Whether an enrollment agent certificate is obtainable in this domain, for the
                # ra_signature_gated trigger only. Not displayed: every candidate is its own ESC3
                # finding. With an agent certificate freely obtainable, the co-signature
                # requirement is a formality and the enrollment-driven ESCs keep full severity.
                if ($requiresRASignature) {
                    $template | Add-Member -NotePropertyName 'EnrollmentAgentChainReachable' -NotePropertyValue (@($agentTemplateNames).Count -gt 0) -Force
                }

                # A template is shown for an ESC finding or for non-privileged enrollment
                # (interesting for enumeration)
                $hasVulnerabilities = @($templateVulns).Count -gt 0
                # An actual principal, never inferred from an empty list
                $hasNonPrivilegedEnrollment = ($enrollmentState -eq 'NonPrivileged') -and @($template.EnrollmentPrincipals).Count -gt 0
                $hasPrivilegedWriters = @($privilegedWriterACEs).Count -gt 0

                if ($hasVulnerabilities -or $hasNonPrivilegedEnrollment -or $hasPrivilegedWriters) {
                    if (-not $hasVulnerabilities -and -not $hasNonPrivilegedEnrollment) { $privilegedWriterOnlyCount++ }
                    if ($hasPrivilegedWriters) {
                        $template | Add-Member -NotePropertyName 'DangerousACEs' -NotePropertyValue $privilegedWriterACEs -Force
                    }
                    if ($hasVulnerabilities) {
                        $totalVulnerabilities++

                        $escList = $templateVulns | ForEach-Object { $_.ESC }
                        $allESCs = ($escList | Sort-Object -Unique) -join ", "
                        $esc4Vuln = $templateVulns | Where-Object { $_.ESC -eq "ESC4" } | Select-Object -First 1

                        $template | Add-Member -NotePropertyName 'Vulnerabilities' -NotePropertyValue $allESCs -Force

                        # Said out loud rather than left to be inferred from a missing
                        # EnrollmentPrincipals row. Every ESC rests on somebody unprivileged
                        # being able to enroll, which could not be established here - so the
                        # finding stands with its reason, and a trigger on this attribute
                        # damps the colour.
                        if ($enrollmentRightsUnknown) {
                            $template | Add-Member -NotePropertyName 'escEnrollmentRightsUnread' -NotePropertyValue (
                                'The enrollment rights of this template could not be read, so whether an unprivileged principal can enroll is undecided. A template that withdraws Read-Control arrives without a security descriptor. The conditions below are the template''s own settings and hold regardless; what is missing is who could use them.'
                            ) -Force
                        }
                        # The two readings this template could not be given, each on its own
                        # row. Both are severity-only triggers: they say what was not decided
                        # without claiming a card of their own.
                        if ($template.PublicationUnknown) {
                            $template | Add-Member -NotePropertyName 'escPublicationUnread' -NotePropertyValue (
                                'Whether this template is published to a CA could not be determined, because the enrollment service query failed or returned nothing. A template published on no CA cannot be enrolled from at all, so the conditions below may describe a disabled template.'
                            ) -Force
                        }
                        if ($null -eq $template.SchemaVersion) {
                            $template | Add-Member -NotePropertyName 'escSchemaVersionUnread' -NotePropertyValue (
                                'The schema version of this template could not be read, so the verdicts that depend on it were not reached: ESC15, and an ESC3 target that requires no co-signature, apply to version 1 only, and the Any Purpose gate is stricter for version 1 than for later ones.'
                            ) -Force
                        }
                        if ($esc4Vuln -and $esc4Vuln.DangerousACEs) {
                            $template | Add-Member -NotePropertyName 'DangerousACEs' -NotePropertyValue $esc4Vuln.DangerousACEs -Force
                        }
                    }

                    $interestingTemplates += $template
                }
            }
            if ($totalTemplates -gt $Script:ProgressThreshold) { Show-Progress -Activity "Analyzing templates for vulnerabilities" -Completed }

            $interestingCount = @($interestingTemplates).Count
            $unreadTemplateNames = @($unreadTemplateNames | Select-Object -Unique)
            if (@($unreadTemplateNames).Count -gt 0) {
                Show-Line "The rights of $(@($unreadTemplateNames).Count) template(s) could not be read in full - not checked: $(@($unreadTemplateNames) -join ', ')" -Class Note
            }

            if ($interestingCount -gt 0) {
                # A template takes the class of its ESC row, which the definitions damp where
                # manager approval or a registration authority stands in the way
                # (Get-TemplateESCRowSeverity). Damped then as a whole: the rows that describe
                # the condition - the subject the enrollee supplies, who may enroll - are as
                # gated as the ESC row. One listed for its non-privileged enrollment alone is a
                # hint. The headline takes the heaviest of them.
                $templateEntries = @(foreach ($tmpl in $interestingTemplates) {
                    $tmpl | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'CertificateTemplate' -Force
                    $templateClass = 'Hint'
                    $templateDamped = $false
                    if ($tmpl.PSObject.Properties['Vulnerabilities']) {
                        $templateClass = [string](Get-TemplateESCRowSeverity -Template $tmpl)
                        if ($templateClass -notin @('Finding', 'Hint')) { $templateClass = 'Finding' }
                        $templateDamped = ($templateClass -eq 'Hint')
                    }
                    [PSCustomObject]@{ Object = $tmpl; Class = $templateClass; Damped = $templateDamped }
                })
                $templateListClass = Get-ObjectListClass -Entry $templateEntries

                # Counted apart: a template listed for its non-privileged enrollment alone, or
                # with -IncludePrivileged for its privileged writers alone, is no finding.
                $enrollmentOnlyCount = $interestingCount - $totalVulnerabilities - $privilegedWriterOnlyCount
                $headlineParts = @()
                if ($totalVulnerabilities -gt 0) { $headlineParts += "$totalVulnerabilities of $($templates.Count) templates with findings" }
                if ($enrollmentOnlyCount -gt 0) { $headlineParts += "$enrollmentOnlyCount$(if ($headlineParts) { ' more' } else { " of $($templates.Count) templates" }) with non-privileged enrollment" }
                if ($privilegedWriterOnlyCount -gt 0) { $headlineParts += "$privilegedWriterOnlyCount$(if ($headlineParts) { ' more' } else { " of $($templates.Count) templates" }) with privileged writers only" }
                Show-Line "Found $($headlineParts -join ', ')" -Class $templateListClass

                foreach ($templateEntry in $templateEntries) {
                    Show-Object $templateEntry.Object -Class $templateEntry.Class -Damped:$templateEntry.Damped
                }
            } elseif (@($unreadTemplateNames).Count -gt 0) {
                Show-Line "No findings in the $($templates.Count - @($unreadTemplateNames).Count) template(s) whose rights could be read" -Class Note
            } else {
                # The templates' own verdict, whatever the CA section found: it has a header
                # of its own, which is empty otherwise.
                Show-Line "No findings in $($templates.Count) analyzed template(s) - all enrollment restricted to privileged users" -Class Secure
            }

        }
        catch {
            Write-Log "[Get-ADCSVulnerabilities] Error: $_" -Level Error
            Show-Line "Error during check - certificate services vulnerabilities could not be evaluated: $(Format-adPEASError $_)" -Class Finding
        }
    }

    end {
        Write-Log "[Get-ADCSVulnerabilities] AD CS vulnerability scan complete"
    }
}

<#
.SYNOPSIS
    Says which Enterprise CA of this forest an NTAuth certificate belongs to, if any.

.DESCRIPTION
    Every issuer in the NTAuth store may issue a certificate that logs on as any account of
    the forest. An Enterprise CA publishes its own certificate there when it is installed
    (Microsoft: "Windows Enterprise domain joined CAs automatically publish their own CA
    certificates to the NTAuth store"), so an entry that matches one is accounted for. An
    entry that matches none was added some other way: a third-party or standalone CA
    imported by hand - required for a smart card PKI run outside the forest - or the
    leftover of a CA that was removed, whose key may still exist.

    Matched by thumbprint against every certificate the Enterprise CA objects carry. An entry
    whose subject is that of an Enterprise CA while its thumbprint is not is an earlier
    certificate of that CA, renewed since: certificates issued under the old key still chain
    to it, so it is accounted for as well.

.PARAMETER Certificate
    The NTAuth certificate as Invoke-LDAPSearch parses it (Thumbprint, SubjectFull, Subject).

.PARAMETER EnterpriseCAs
    The Get-CertificateAuthority results, or $null when they could not be read - which is
    said as Unknown, never as "no Enterprise CA holds it".

.OUTPUTS
    [PSCustomObject] with Verdict (Enterprise, Renewed, Foreign or Unknown) and Text, the
    value of the EnterpriseCA row.
#>
function Get-NTAuthIssuerVerdict {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory=$true)]
        $Certificate,

        [Parameter(Mandatory=$false)]
        [AllowNull()]
        $EnterpriseCAs
    )

    if ($null -eq $EnterpriseCAs) {
        return [PSCustomObject]@{ Verdict = 'Unknown'; Text = 'Unknown - the Enterprise CAs of this forest could not be read' }
    }

    $thumbprint = [string]$Certificate.Thumbprint
    $subject = [string]$Certificate.SubjectFull
    if (-not $subject) { $subject = [string]$Certificate.Subject }

    $renewedOf = $null
    foreach ($ca in @($EnterpriseCAs)) {
        if (-not $ca) { continue }
        # A CA object can carry more than one certificate. A value that failed to parse
        # arrives as a string, which has neither property below and so matches nothing.
        foreach ($caCert in @($ca.CACertificate)) {
            if (-not $caCert) { continue }

            if ($thumbprint -and [string]::Equals([string]$caCert.Thumbprint, $thumbprint, [System.StringComparison]::OrdinalIgnoreCase)) {
                return [PSCustomObject]@{ Verdict = 'Enterprise'; Text = "Yes - the certificate of the Enterprise CA '$($ca.Name)'" }
            }

            $caSubject = [string]$caCert.SubjectFull
            if (-not $caSubject) { $caSubject = [string]$caCert.Subject }
            if ($subject -and [string]::Equals($caSubject, $subject, [System.StringComparison]::OrdinalIgnoreCase)) {
                $renewedOf = $ca.Name
            }
        }
    }

    if ($renewedOf) {
        return [PSCustomObject]@{ Verdict = 'Renewed'; Text = "Yes - an earlier certificate of the Enterprise CA '$renewedOf', renewed since" }
    }

    return [PSCustomObject]@{
        Verdict = 'Foreign'
        Text    = 'No - no Enterprise CA of this forest holds this certificate: a third-party, standalone or removed CA, trusted to issue a logon certificate for any account'
    }
}


