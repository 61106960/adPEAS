<#
.SYNOPSIS
    The pwdHistoryLength row, for the domain policy and a fine-grained one alike.

.DESCRIPTION
    How many previous passwords may not be set again, 0 to 24. Microsoft's default domain
    policy remembers 24, the maximum, which is also the best practice ("Enforce password
    history"); 0 lets a user set the password a reset replaced at once. A value between
    the two is said as what it is, without a verdict.

.PARAMETER Value
    The number of remembered passwords, or $null when it could not be read.
#>
function Format-PasswordHistoryLength {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory=$false)]
        [AllowNull()]
        $Value
    )

    if ($null -eq $Value) { return 'Unknown - the value could not be read' }
    if ([int]$Value -eq 0) { return 'Disabled - a password can be set again right away' }
    if ([int]$Value -lt 24) { return "$Value passwords remembered - fewer than the 24 Microsoft sets by default" }
    return "$Value passwords remembered"
}

<#
.SYNOPSIS
    The minPwdAge and maxPwdAge rows, for the domain policy and a fine-grained one alike.

.DESCRIPTION
    Only a length of zero (or the never sentinel, which arrives as $null) is "none". The
    days are not rounded: [Math]::Round rounds half to even, so a fine-grained policy
    whose passwords expire every 12 hours would read "Disabled (Never expires)", and 1.5
    and 2.5 days would both read "2 days". A part of a day stays visible, and a length
    under a day is given in hours or minutes.

.PARAMETER Span
    The interval as ConvertFrom-ADInterval returns it. The caller has already decided that
    the attribute was read.

.PARAMETER ZeroText
    What a length of zero means for this setting.
#>
function Format-PasswordAge {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory=$false)]
        [AllowNull()]
        $Span,

        [Parameter(Mandatory=$true)]
        [string]$ZeroText
    )

    if ($null -eq $Span -or $Span.Ticks -eq 0) { return $ZeroText }

    $inv = [System.Globalization.CultureInfo]::InvariantCulture
    if ($Span.TotalDays -ge 1) { return "$($Span.TotalDays.ToString('0.##', $inv)) days" }
    if ($Span.TotalHours -ge 1) { return "$($Span.TotalHours.ToString('0.##', $inv)) hours" }
    return "$($Span.TotalMinutes.ToString('0.##', $inv)) minutes"
}

<#
.SYNOPSIS
    The class of a password policy card: its own verdict, lifted to the worst colour its
    rows get.

.DESCRIPTION
    The card says what its rows say (user decision). A row the finding triggers colour
    yellow or red lifts the card to that class; a green row lowers nothing. The object
    carries its _adPEASObjectType already, since some triggers ask for it.

.PARAMETER Object
    The policy object as it is shown.

.PARAMETER Class
    The class the check's own rules give the policy.

.OUTPUTS
    String: Finding, Hint, or the class handed in.
#>
function Get-PasswordPolicyCardClass {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory=$true)]
        $Object,

        [Parameter(Mandatory=$true)]
        [string]$Class
    )

    $rank = @{ 'Finding' = 4; 'Hint' = 3; 'Note' = 2; 'Secure' = 1 }
    $worst = $Class
    foreach ($property in $Object.PSObject.Properties) {
        if ($property.Name -like '_*') { continue }
        foreach ($value in @($property.Value)) {
            $rowClass = [string](Get-TriggerMatch -Name $property.Name -Value $value -SourceObject $Object).Severity
            if ($rowClass -in @('Finding', 'Hint') -and [int]$rank[$rowClass] -gt [int]$rank[$worst]) { $worst = $rowClass }
        }
    }
    return $worst
}

<#
.SYNOPSIS
    What a msDS-PSOAppliesTo target is, where a policy does not apply to it.

.DESCRIPTION
    msDS-PSOAppliesTo takes any DN, but a policy applies only to the users it names and to
    the members of the global security groups it names, nested global groups included. A
    universal or domain local group, a distribution group, a computer, an OU or a
    container is accepted and changes no msDS-ResultantPSO - of its members, or of a
    computer named directly (measured).

.PARAMETER Object
    The target with objectClass and groupType, as Get-DomainObject returns it, or $null.

.OUTPUTS
    $null where the policy applies or the target was not read, else what the target is,
    for example 'universal security group'.
#>
function Get-PSOTargetIgnoredKind {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory=$true)]
        [AllowNull()]
        $Object
    )

    if ($null -eq $Object) { return $null }
    $classes = @(@($Object.objectClass) | ForEach-Object { [string]$_ } | Where-Object { $_ })

    # computer derives from user, and inetOrgPerson from user too.
    if ($classes -contains 'computer') { return 'computer' }
    if ($classes -contains 'user') { return $null }

    if ($classes -contains 'group') {
        # Converted to "Global Security Group" and its siblings, or raw where the
        # conversion did not run.
        $groupType = [string]@($Object.groupType)[0]
        $rawGroupType = 0L
        if ([Int64]::TryParse($groupType, [ref]$rawGroupType)) {
            if (($rawGroupType -band 0x2L) -and ($rawGroupType -band 0x80000000L)) { return $null }
            $scope = if ($rawGroupType -band 0x2L) { 'global' } elseif ($rawGroupType -band 0x4L) { 'domain local' } elseif ($rawGroupType -band 0x8L) { 'universal' } else { 'unknown scope' }
            $kind = if ($rawGroupType -band 0x80000000L) { 'security' } else { 'distribution' }
            return "$scope $kind group"
        }
        if ([string]::IsNullOrWhiteSpace($groupType) -or $groupType -eq 'Global Security Group') { return $null }
        return $groupType.ToLowerInvariant()
    }

    if ($classes -contains 'organizationalUnit') { return 'OU' }
    return ($classes | Select-Object -Last 1)
}

<#
.SYNOPSIS
    Reads objectClass and groupType of the msDS-PSOAppliesTo targets, keyed by DN.

.DESCRIPTION
    One search per 50 targets, matching on distinguishedName. A target that does not come
    back - not readable to this account, or outside the domain - is missing from the map,
    and Get-PSOTargetIgnoredKind makes no claim about it.

.PARAMETER TargetDN
    The DNs from msDS-PSOAppliesTo of every policy.

.PARAMETER ConnectionParams
    Domain, Server and Credential for Get-DomainObject, where the check was given them.

.OUTPUTS
    Hashtable: DN -> the object as Get-DomainObject returns it.
#>
function Get-PSOTargetObjectMap {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory=$true)]
        [AllowEmptyCollection()]
        [string[]]$TargetDN,

        [Parameter(Mandatory=$false)]
        [hashtable]$ConnectionParams = @{}
    )

    # A PowerShell hashtable compares string keys without case, as the directory compares DNs.
    $targetObjects = @{}
    $uniqueDNs = @($TargetDN | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Sort-Object -Unique)
    for ($batchStart = 0; $batchStart -lt $uniqueDNs.Count; $batchStart += 50) {
        $batchEnd = [Math]::Min($batchStart + 49, $uniqueDNs.Count - 1)
        $clauses = foreach ($dn in $uniqueDNs[$batchStart..$batchEnd]) { "(distinguishedName=$(Escape-LDAPFilterDN -DistinguishedName $dn))" }
        # Read for the verdict on the policy only and never shown as objects of their own,
        # so the property list is allowed here.
        foreach ($targetObject in @(Get-DomainObject -LDAPFilter "(|$(@($clauses) -join ''))" -Properties 'distinguishedName', 'objectClass', 'groupType' @ConnectionParams)) {
            if ($targetObject -and $targetObject.distinguishedName) { $targetObjects[[string]$targetObject.distinguishedName] = $targetObject }
        }
    }
    return $targetObjects
}

<#
.SYNOPSIS
    The Fine-Grained Password Policies an account outside Domain Admins can find: by name
    in the Password Settings Container, and through the users and groups they are
    assigned to.

.DESCRIPTION
    By default only Domain Admins and SYSTEM may read a policy (Microsoft, "AD DS:
    Fine-Grained Password Policies"). Its name is visible all the same: a one-level search
    below the Password Settings Container returns the DN of every policy in it. Measured
    in a lab domain as a domain user: all three policies, the one assigned to nobody
    included, came back without a single attribute. The search has to match on
    (objectClass=*), which the directory answers without reading objectClass; a lookup of
    the container itself by its DN returns nothing, since distinguishedName is not
    readable either.

    The assignment is stored at the other end too: msDS-PSOApplied, the back link of
    msDS-PSOAppliesTo, holds the DN of the policy on every object the policy names - also
    on a universal group or a computer it does not apply to (measured), which
    Get-PSOTargetIgnoredKind tells apart. It belongs to no property set, so it needs Read
    all properties on that object - which Pre-Windows 2000 Compatible Access holds on
    every user and group, and Authenticated Users is a member of it by default. The
    scanning account's own msDS-ResultantPSO, the policy that wins for it, is readable to
    the account itself; it is constructed, so it has to be asked for by name.

    All three carry a DN and nothing more: the name of a policy and whom it is assigned
    to, never its settings or its precedence. An assignment on an object this account may
    not read stays invisible, and so does a policy where the container cannot be listed.

.PARAMETER DomainDN
    The DN of the domain searched.

.PARAMETER ThisAccountDN
    The DN of the scanning account, or empty. Read only when it lies in DomainDN - the
    resultant policy of an account from another domain is not one of this domain's.

.PARAMETER ConnectionParams
    Domain, Server and Credential for Get-DomainObject, where the check was given them.

.OUTPUTS
    One PSCustomObject per policy, sorted by name: DistinguishedName, Name, Targets (the
    DNs of the users and global security groups it was found on), NotAppliedTargets (the
    other objects it was found on, each with DistinguishedName and Kind),
    InEffectForThisAccount and Listed (whether the listing of the container returned it).
#>
function Get-PSOAssignment {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory=$true)]
        [string]$DomainDN,

        [Parameter(Mandatory=$false)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$ThisAccountDN,

        [Parameter(Mandatory=$false)]
        [hashtable]$ConnectionParams = @{}
    )

    # Keyed by the policy DN; a PowerShell hashtable compares string keys without case,
    # as the directory compares DNs.
    $policies = @{}
    function Add-PSOEntry {
        param([string]$PolicyDN)
        if (-not $policies.ContainsKey($PolicyDN)) {
            $parsedDN = Split-LDAPDN -DistinguishedName $PolicyDN
            $policyName = if ($parsedDN -and $parsedDN.RDNValue) { $parsedDN.RDNValue } else { $PolicyDN }
            $policies[$PolicyDN] = [PSCustomObject]@{
                DistinguishedName      = $PolicyDN
                Name                   = $policyName
                Targets                = @()
                NotAppliedTargets      = @()
                InEffectForThisAccount = $false
                Listed                 = $false
            }
        }
        return $policies[$PolicyDN]
    }

    # Only the DNs of the direct children: the container holds nothing but policies, and
    # the base entry is the container itself.
    $psoContainerDN = "CN=Password Settings Container,CN=System,$DomainDN"
    $listedPolicies = @(Get-DomainObject -LDAPFilter '(objectClass=*)' -SearchBase $psoContainerDN -Scope OneLevel -Properties 'distinguishedName' @ConnectionParams)
    foreach ($listedPolicy in $listedPolicies) {
        $listedDN = if ($listedPolicy) { [string]$listedPolicy.distinguishedName } else { '' }
        if (-not $listedDN.EndsWith(",$psoContainerDN", [System.StringComparison]::OrdinalIgnoreCase)) { continue }
        (Add-PSOEntry -PolicyDN $listedDN).Listed = $true
    }

    # The users and groups are read for this lookup only and never shown as objects of
    # their own, so the property list is allowed here.
    $assignedObjects = @(Get-DomainObject -LDAPFilter '(msDS-PSOApplied=*)' -Properties 'distinguishedName', 'msDS-PSOApplied', 'objectClass', 'groupType' @ConnectionParams)
    foreach ($assignedObject in $assignedObjects) {
        $ignoredKind = Get-PSOTargetIgnoredKind -Object $assignedObject
        # A $null answer arrives here as one $null element, and a $null value list as one
        # $null value; neither names a policy.
        foreach ($policyDN in @($assignedObject.'msDS-PSOApplied')) {
            if ([string]::IsNullOrWhiteSpace([string]$policyDN)) { continue }
            $entry = Add-PSOEntry -PolicyDN "$policyDN"
            if ($ignoredKind) {
                $entry.NotAppliedTargets = @($entry.NotAppliedTargets) + @([PSCustomObject]@{ DistinguishedName = "$($assignedObject.distinguishedName)"; Kind = $ignoredKind })
            } else {
                $entry.Targets = @($entry.Targets) + @("$($assignedObject.distinguishedName)")
            }
        }
    }

    if ($ThisAccountDN -and $ThisAccountDN.EndsWith(",$DomainDN", [System.StringComparison]::OrdinalIgnoreCase)) {
        $thisAccount = @(Get-DomainObject -Identity $ThisAccountDN -Properties 'distinguishedName', 'msDS-ResultantPSO' @ConnectionParams)[0]
        $resultantDN = if ($thisAccount) { [string]$thisAccount.'msDS-ResultantPSO' } else { '' }
        if (-not [string]::IsNullOrWhiteSpace($resultantDN)) {
            (Add-PSOEntry -PolicyDN $resultantDN).InEffectForThisAccount = $true
        }
    }

    return @($policies.Values | Sort-Object -Property Name)
}

function Get-DomainPasswordPolicy {
    <#
    .SYNOPSIS
    Analyzes domain password policy configuration.

    .DESCRIPTION
    Evaluates both domain-level and Fine-Grained Password Policies (FGPP/PSO) for security weaknesses:

    Collects:
    - Domain Default Policy: minimum length, complexity, minimum and maximum age, password
      history, reversible encryption, lockout threshold, duration and observation window,
      and the pwdProperties flags that have no row of their own
    - Fine-Grained Password Policies (FGPP): the same settings from each policy, its
      precedence, and whom it applies to

    .PARAMETER Domain
    Target domain (optional, uses current domain if not specified)

    .PARAMETER Server
    Domain Controller to query (optional, uses auto-discovery if not specified)

    .PARAMETER Credential
    PSCredential object for authentication (optional, uses current user if not specified)

    .EXAMPLE
    Get-DomainPasswordPolicy

    .EXAMPLE
    Get-DomainPasswordPolicy -Domain "contoso.com" -Credential (Get-Credential)

    .NOTES
    Category: Domain
    Author: Alexander Sturz (@_61106960_)
    #>

    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$false)]
        [string]$Domain,

        [Parameter(Mandatory=$false)]
        [string]$Server,

        [Parameter(Mandatory=$false)]
        [System.Management.Automation.PSCredential]$Credential
    )

    begin {
        Write-Log "[Get-DomainPasswordPolicy] Starting check"
    }

    process {
        try {
            if (-not (Ensure-LDAPConnection @PSBoundParameters)) {
                return
            }

            Show-SubHeader "Analyzing password policy..." -ObjectType "DomainPasswordPolicy"

            $domainDN = $Script:LDAPContext.DomainDN

            # Query domain object for password policy attributes
            $domainPolicyResults = Get-DomainObject -Identity $domainDN @PSBoundParameters

            if (-not $domainPolicyResults) {
                # Said on the card; the fine-grained policies below are read all the same.
                Write-Log "[Get-DomainPasswordPolicy] Could not retrieve domain password policy from $domainDN" -Level Warning
                Show-Line "The domain object could not be read - the domain password policy is unknown" -Class Note
            } else {
                # Get-DomainObject may return single object or array - normalize to single object
                $domainPolicy = if ($domainPolicyResults -is [array]) { $domainPolicyResults[0] } else { $domainPolicyResults }

                # NOTE: The interval attributes (minPwdAge, maxPwdAge, lockoutDuration,
                # lockOutObservationWindow) arrive as the RAW negative 100-nanosecond interval
                # string (e.g. "-18000000000"), NOT pre-formatted: ConvertFrom-LDAPAttribute's
                # FileTime branch claims those attribute names, [DateTime]::FromFileTime()
                # throws on a negative delta, and the raw value falls through. That is
                # deliberate - the BloodHound export needs the raw number - so converting them
                # is this module's job. ConvertFrom-ADInterval does the arithmetic (and knows
                # the Int64.MinValue "never" sentinel, which must be recognised before
                # dividing or it yields a nonsensical value like 15372286728 minutes);
                # what a duration means for the policy is decided here.
                # - minPwdLength, lockoutThreshold: integer as string (e.g., "7")
                # - pwdProperties: flag array (e.g., @("DOMAIN_PASSWORD_COMPLEX", ...))

                # Whether the attribute arrived at all, kept apart from its value: as 0 an
                # unreadable minPwdLength would render "Disabled", which the lt_8 predicate
                # reads as the worst possible policy.
                $rawMinPwdLength = $domainPolicy.minPwdLength
                $hasMinPwdLength = ($null -ne $rawMinPwdLength) -and
                                   (-not [string]::IsNullOrWhiteSpace([string]$rawMinPwdLength))
                $minPwdLength = 0
                if ($hasMinPwdLength) {
                    try { $minPwdLength = [int]$rawMinPwdLength } catch { $hasMinPwdLength = $false }
                }

                # minPwdAge / maxPwdAge in days, not rounded (Format-PasswordAge). ConvertFrom-ADInterval answers $null
                # for three different things - an unreadable value, an absent one, and the
                # Int64.MinValue "never" sentinel - so the raw attribute decides whether
                # anything was read, and the TimeSpan decides what it said.
                $rawMinPwdAge = $domainPolicy.minPwdAge
                $hasMinPwdAge = ($null -ne $rawMinPwdAge) -and
                                (-not [string]::IsNullOrWhiteSpace([string]$rawMinPwdAge))
                $minPwdAgeSpan = ConvertFrom-ADInterval -Value $rawMinPwdAge
                $minPwdAge = if ($minPwdAgeSpan) { $minPwdAgeSpan.TotalDays } else { 0 }

                $rawMaxPwdAge = $domainPolicy.maxPwdAge
                $hasMaxPwdAge = ($null -ne $rawMaxPwdAge) -and
                                (-not [string]::IsNullOrWhiteSpace([string]$rawMaxPwdAge))
                $maxPwdAgeSpan = ConvertFrom-ADInterval -Value $rawMaxPwdAge
                $maxPwdAge = if ($maxPwdAgeSpan) { $maxPwdAgeSpan.TotalDays } else { 0 }

                # The same split for the lockout threshold: its 0 carries the no_lockout
                # verdict. "Not set" is a read value and means 0.
                $rawLockoutThreshold = $domainPolicy.lockoutThreshold
                $hasLockoutThreshold = ($null -ne $rawLockoutThreshold) -and
                                       (-not [string]::IsNullOrWhiteSpace([string]$rawLockoutThreshold))
                $lockoutThreshold = 0
                if ($hasLockoutThreshold -and [string]$rawLockoutThreshold -notmatch 'Not set') {
                    try { $lockoutThreshold = [int]$rawLockoutThreshold } catch { $hasLockoutThreshold = $false }
                }

                # Three states. ConvertFrom-ADInterval answers [TimeSpan]::Zero for a configured
                # 0 and $null for an unreadable value, an absent one, and the Int64.MinValue
                # "never" sentinel. 0 and the sentinel mean the same thing: the account stays
                # locked until somebody unlocks it. What separates them from "not readable" is
                # whether the attribute arrived at all, and "Forever (manual unlock)", which the
                # trigger reads as Secure, needs a lockout to exist in the first place.
                $rawLockoutDuration = $domainPolicy.lockoutDuration
                $hasLockoutDuration = ($null -ne $rawLockoutDuration) -and
                                      (-not [string]::IsNullOrWhiteSpace([string]$rawLockoutDuration))
                $lockoutDurationSpan = ConvertFrom-ADInterval -Value $rawLockoutDuration
                $lockoutDuration = if ($lockoutDurationSpan) { $lockoutDurationSpan.TotalMinutes } else { 0 }

                $lockoutDurationText = 'Unknown - the value could not be read'
                if ($hasLockoutDuration) {
                    if ($lockoutDuration -gt 0) {
                        $lockoutDurationText = "$lockoutDuration minutes"
                    } elseif (-not $hasLockoutThreshold) {
                        # Whether there is a lockout to stay in is the threshold's to say.
                        $lockoutDurationText = 'Until manually unlocked - the lockout threshold could not be read'
                    } elseif ($lockoutThreshold -eq 0) {
                        $lockoutDurationText = 'N/A - no lockout is configured'
                    } else {
                        $lockoutDurationText = 'Forever (manual unlock)'
                    }
                }

                # lockoutWindow in minutes; 0 is displayed as "N/A".
                $lockoutWindowSpan = ConvertFrom-ADInterval -Value $domainPolicy.lockOutObservationWindow
                $lockoutWindow = if ($lockoutWindowSpan) { $lockoutWindowSpan.TotalMinutes } else { 0 }

                # pwdHistoryLength: how many previous passwords may not be set again, 0 to 24.
                # 0 lets a user set the password a reset replaced at once; Microsoft's default
                # domain policy remembers 24, the maximum, and that is also the best practice
                # ("Enforce password history").
                $rawPwdHistoryLength = $domainPolicy.pwdHistoryLength
                $hasPwdHistoryLength = ($null -ne $rawPwdHistoryLength) -and
                                       (-not [string]::IsNullOrWhiteSpace([string]$rawPwdHistoryLength))
                $pwdHistoryLength = 0
                if ($hasPwdHistoryLength) {
                    try { $pwdHistoryLength = [int]$rawPwdHistoryLength } catch { $hasPwdHistoryLength = $false }
                }

                # Password Properties - Invoke-LDAPSearch returns a flag array (e.g.,
                # @("DOMAIN_PASSWORD_COMPLEX")), the raw integer is the fallback; both are
                # read through the table below, by name or by bit.
                #
                # All six flags, by name and bit. The texts follow MS-SAMR (Domain Fields,
                # PasswordProperties), which calls three of them reserved, with no effect on the
                # password policy. DOMAIN_LOCKOUT_ADMINS is one of the three, but what it changes
                # is the lockout, not the password policy: DOMAIN_PASSWORD_INFORMATION (ntsecapi.h)
                # documents it as letting network logons lock out the built-in Administrator, who
                # is exempt without it. Two flags carry a verdict below; the rest are shown as
                # they are. The exemption, the state every domain ships in, has no row: it
                # is not a setting a GPO is documented to change for the domain.
                $pwdPropertyFlags = @(
                    @{ Name = 'DOMAIN_PASSWORD_COMPLEX';         Bit = 1;  Text = 'complexity required' }
                    @{ Name = 'DOMAIN_PASSWORD_NO_ANON_CHANGE';  Bit = 2;  Text = 'reserved - MS-SAMR gives it no effect on the password policy' }
                    @{ Name = 'DOMAIN_PASSWORD_NO_CLEAR_CHANGE'; Bit = 4;  Text = 'password change methods that hand the DC the cleartext password are refused' }
                    @{ Name = 'DOMAIN_LOCKOUT_ADMINS';           Bit = 8;  Text = 'the built-in Administrator can be locked out from network logons' }
                    @{ Name = 'DOMAIN_PASSWORD_STORE_CLEARTEXT'; Bit = 16; Text = 'passwords are stored with reversible encryption' }
                    @{ Name = 'DOMAIN_REFUSE_PASSWORD_CHANGE';   Bit = 32; Text = 'reserved - MS-SAMR gives it no effect on the password policy' }
                )

                # The read/unread split once more: complexity and reversible encryption come
                # from here, and as 0 an absent or unparseable attribute would be a
                # no_complexity finding.
                $pwdPropsValue = $domainPolicy.pwdProperties
                $hasPwdProperties = ($null -ne $pwdPropsValue) -and
                                    (-not [string]::IsNullOrWhiteSpace([string]$pwdPropsValue))
                $pwdPropsSet = @()
                if ($hasPwdProperties) {
                    if ($pwdPropsValue -is [array] -or ($pwdPropsValue -is [string] -and $pwdPropsValue -match 'DOMAIN_|^NONE$')) {
                        # Pre-converted flag names from Invoke-LDAPSearch; it writes NONE for 0
                        $pwdPropsArray = @($pwdPropsValue)
                        $pwdPropsSet = @($pwdPropertyFlags | Where-Object { $pwdPropsArray -contains $_.Name })
                    } else {
                        # Raw integer value (fallback)
                        try {
                            $pwdPropsInt = [int]$pwdPropsValue
                            $pwdPropsSet = @($pwdPropertyFlags | Where-Object { ($pwdPropsInt -band $_.Bit) -ne 0 })
                        } catch {
                            $hasPwdProperties = $false
                        }
                    }
                }
                $pwdPropsNames        = @($pwdPropsSet | ForEach-Object { $_.Name })
                $complexityEnabled    = $pwdPropsNames -contains 'DOMAIN_PASSWORD_COMPLEX'
                $reversibleEncryption = $pwdPropsNames -contains 'DOMAIN_PASSWORD_STORE_CLEARTEXT'

                # "Unknown" where the attribute never arrived. It is not a hedge: these settings
                # have verdicts attached to them, and an unreadable value would otherwise be
                # reported as the verdict for its numeric zero - "Disabled" for the length,
                # which is the worst state the policy has.
                $passwordPolicyObj = [PSCustomObject]@{
                    minPwdLength = if (-not $hasMinPwdLength) { "Unknown - the value could not be read" }
                                   elseif ($minPwdLength -eq 0) { "Disabled" } else { "$minPwdLength characters" }
                    minPwdAge = if (-not $hasMinPwdAge) { "Unknown - the value could not be read" }
                                else { Format-PasswordAge -Span $minPwdAgeSpan -ZeroText 'Disabled' }
                    maxPwdAge = if (-not $hasMaxPwdAge) { "Unknown - the value could not be read" }
                                else { Format-PasswordAge -Span $maxPwdAgeSpan -ZeroText 'Disabled (Never expires)' }
                    passwordComplexity = if (-not $hasPwdProperties) { "Unknown - the value could not be read" }
                                         elseif ($complexityEnabled) { "Enabled" } else { "Disabled" }
                    reversibleEncryption = if (-not $hasPwdProperties) { "Unknown - the value could not be read" }
                                           elseif ($reversibleEncryption) { "Enabled" } else { "Disabled" }
                    lockoutThreshold = if (-not $hasLockoutThreshold) { "Unknown - the value could not be read" }
                                       elseif ($lockoutThreshold -eq 0) { "Disabled" } else { "After $lockoutThreshold failed attempts" }
                    lockoutDuration = $lockoutDurationText
                    lockoutObservationWindow = if ($lockoutWindow -gt 0) { "$lockoutWindow minutes" } else { "N/A" }
                    pwdHistoryLength = Format-PasswordHistoryLength -Value $(if ($hasPwdHistoryLength) { $pwdHistoryLength } else { $null })
                }

                # The flags that have no row of their own, named and read out, so no bit of the
                # attribute is lost; complexity and reversible encryption are rows above. With
                # none of the others set there is no row. Only where the attribute arrived; an
                # absent one says nothing about any flag.
                if ($hasPwdProperties) {
                    $pwdPropsOwnRow = @('DOMAIN_PASSWORD_COMPLEX', 'DOMAIN_PASSWORD_STORE_CLEARTEXT')
                    $pwdPropsDisplay = @($pwdPropsSet | Where-Object { $pwdPropsOwnRow -notcontains $_.Name } |
                        ForEach-Object { "$($_.Name) - $($_.Text)" })
                    if ($pwdPropsDisplay.Count -gt 0) {
                        $passwordPolicyObj | Add-Member -NotePropertyName 'passwordProperties' -NotePropertyValue $pwdPropsDisplay -Force
                    }
                }

                # Finding: short password (<8), no complexity, reversible encryption, no lockout
                # Hint: 8-13 chars, lockout threshold above 10, passwords never expire, no history
                # Note: a value that carries a verdict could not be read
                # Secure: none of these
                # A row the triggers colour lifts the card besides - see Get-PasswordPolicyCardClass.
                $policyWeaknesses = @()

                # Critical weaknesses (Finding), only on values that were read: an unreadable
                # minimum length is not a short one.
                if ($hasMinPwdLength -and $minPwdLength -lt 8) { $policyWeaknesses += "short_password" }
                if ($hasPwdProperties -and -not $complexityEnabled) { $policyWeaknesses += "no_complexity" }
                if ($reversibleEncryption) { $policyWeaknesses += "reversible_encryption" }

                # A threshold of 0 disables account lockout outright: an attacker may guess
                # without limit against every account in the domain, which is the precondition
                # that makes password spraying work. That is not a moderate weakness - it ranks
                # with a short minimum length, not below it.
                if ($hasLockoutThreshold -and $lockoutThreshold -eq 0) { $policyWeaknesses += "no_lockout" }

                # Check for moderate weaknesses (Hint)
                $moderateWeaknesses = @()
                if ($hasMinPwdLength -and $minPwdLength -ge 8 -and $minPwdLength -lt 14) { $moderateWeaknesses += "moderate_password_length" }
                if ($lockoutThreshold -gt 10) { $moderateWeaknesses += "high_lockout_threshold" }
                # Same rule: the sentinel and a configured 0 both mean "never expires", and
                # an attribute that did not arrive means nothing at all.
                if ($hasMaxPwdAge -and $maxPwdAge -eq 0) { $moderateWeaknesses += "password_never_expires" }
                if ($hasPwdHistoryLength -and $pwdHistoryLength -eq 0) { $moderateWeaknesses += "password_history_disabled" }

                # Nothing weak among the values that were read is not a secure policy while a
                # value that carries a verdict could not be read: Secure would vouch for a
                # setting nobody has seen. Unknown, not clean - Note, the class the other checks
                # give a result they could not complete.
                $unreadVerdictValues = @()
                if (-not $hasMinPwdLength)     { $unreadVerdictValues += 'minPwdLength' }
                if (-not $hasMaxPwdAge)        { $unreadVerdictValues += 'maxPwdAge' }
                if (-not $hasPwdProperties)    { $unreadVerdictValues += 'pwdProperties' }
                if (-not $hasLockoutThreshold) { $unreadVerdictValues += 'lockoutThreshold' }
                if (-not $hasPwdHistoryLength) { $unreadVerdictValues += 'pwdHistoryLength' }

                $policySeverity = if (@($policyWeaknesses).Count -gt 0) {
                    "Finding"
                } elseif (@($moderateWeaknesses).Count -gt 0) {
                    "Hint"
                } elseif (@($unreadVerdictValues).Count -gt 0) {
                    "Note"
                } else {
                    "Secure"
                }

                $passwordPolicyObj | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'DomainPasswordPolicy' -Force
                $policySeverity = Get-PasswordPolicyCardClass -Object $passwordPolicyObj -Class $policySeverity
                Show-Line "Found password policy:" -Class $policySeverity
                Show-Object $passwordPolicyObj -Class $policySeverity
            }

            # ===== Fine-Grained Password Policies (FGPP/PSO) Analysis =====
            Show-SubHeader "Checking for Fine-Grained Password Policies (FGPP)..." -ObjectType "FineGrainedPasswordPolicy"

            # DomainFunctionality might be a string or integer, ensure proper conversion
            $domainFunctionalLevel = 0
            if ($Script:LDAPContext.DomainFunctionality) {
                $dflValue = $Script:LDAPContext.DomainFunctionality
                if ($dflValue -is [int] -or $dflValue -is [long]) {
                    $domainFunctionalLevel = [int]$dflValue
                }
                elseif ($dflValue -is [string]) {
                    $parsed = 0
                    if ([int]::TryParse($dflValue, [ref]$parsed)) {
                        $domainFunctionalLevel = $parsed
                    }
                }
            }
            Write-Log "[Get-DomainPasswordPolicy] Domain Functional Level: $domainFunctionalLevel"

            if ($domainFunctionalLevel -ge 3) {
                $psoContainerDN = "CN=Password Settings Container,CN=System,$domainDN"

                # First check if Password Settings Container exists
                $psoContainerExists = $false
                try {
                    # Use Get-DomainObject to check container existence (no custom SearchBase issues)
                    $containerCheck = Get-DomainObject -Identity $psoContainerDN @PSBoundParameters -ErrorAction SilentlyContinue
                    if ($containerCheck) {
                        $psoContainerExists = $true
                        Write-Log "[Get-DomainPasswordPolicy] Password Settings Container exists"
                    } else {
                        Write-Log "[Get-DomainPasswordPolicy] Password Settings Container not returned - not visible to this account"
                    }
                } catch {
                    Write-Log "[Get-DomainPasswordPolicy] Password Settings Container not returned (error: $_)"
                }

                # Whether the policies themselves came back. Where they did not, they are
                # looked for where they are assigned, below.
                $psosListed = $false

                if ($psoContainerExists) {
                    try {
                        $psos = Get-DomainObject -LDAPFilter "(objectClass=msDS-PasswordSettings)" -SearchBase $psoContainerDN @PSBoundParameters

                    if (@($psos).Count -gt 0) {

                        # Every setting read below is a mandatory attribute of
                        # msDS-PasswordSettings (adschema: systemMustContain), so a policy
                        # without one was not read - it was not configured as 0. And by its
                        # default security descriptor only Domain Admins and SYSTEM may read a
                        # policy at all, which makes the absent value the normal case for any
                        # other account.
                        #
                        # Returns $null where the value did not arrive or does not parse,
                        # rather than throw out of [int] and take the whole section with it.
                        # A typed $true or $false reads as the same TRUE or FALSE.
                        function Read-PSOSetting {
                            param($Value, [switch]$Boolean)
                            if ($Boolean) {
                                if ([string]$Value -eq 'TRUE') { return $true }
                                if ([string]$Value -eq 'FALSE') { return $false }
                                return $null
                            }
                            $parsedValue = 0
                            if ([int]::TryParse([string]$Value, [ref]$parsedValue)) { return $parsedValue }
                            return $null
                        }

                        # The four interval settings hold the same negative 100-nanosecond
                        # intervals as maxPwdAge and its siblings on the domain, and arrive
                        # raw for the same reason. $null where the value did not arrive or is
                        # no number; [TimeSpan]::Zero for 0 and for the Int64.MinValue
                        # "never" sentinel, which ConvertFrom-ADInterval answers with $null -
                        # both mean no limit for an age, and until unlocked for a lockout.
                        function Read-PSOInterval {
                            param($Value)
                            if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) { return $null }
                            $span = ConvertFrom-ADInterval -Value $Value
                            if ($null -ne $span) { return $span }
                            $ticks = 0L
                            if ([Int64]::TryParse(([string]$Value).Trim(), [ref]$ticks)) { return [TimeSpan]::Zero }
                            return $null
                        }

                        # What each target is: a policy applies only to the users and the
                        # global security groups it names.
                        $psoTargetObjects = @{}
                        $psoTargetDNs = @(foreach ($listedPSO in $psos) { foreach ($targetValue in @($listedPSO.'msDS-PSOAppliesTo')) { if ($targetValue) { [string]$targetValue } } })
                        if ($psoTargetDNs.Count -gt 0) {
                            $psoTargetConnection = @{}
                            if ($PSBoundParameters.ContainsKey('Domain')) { $psoTargetConnection['Domain'] = $Domain }
                            if ($PSBoundParameters.ContainsKey('Server')) { $psoTargetConnection['Server'] = $Server }
                            if ($PSBoundParameters.ContainsKey('Credential')) { $psoTargetConnection['Credential'] = $Credential }
                            try {
                                $psoTargetObjects = Get-PSOTargetObjectMap -TargetDN $psoTargetDNs -ConnectionParams $psoTargetConnection
                            } catch {
                                Write-Log "[Get-DomainPasswordPolicy] The PSO targets could not be read: $_"
                            }
                        }

                        $unknownValue = 'Unknown - the value could not be read'
                        $psoReadings = @()
                        $psoObjects = @()
                        $psoEntries = @()

                        foreach ($pso in $psos) {
                            $psoName = $pso.name
                            $precedence           = Read-PSOSetting $pso.'msDS-PasswordSettingsPrecedence'
                            $minLength            = Read-PSOSetting $pso.'msDS-MinimumPasswordLength'
                            $complexityEnabled    = Read-PSOSetting $pso.'msDS-PasswordComplexityEnabled' -Boolean
                            $reversibleEncryption = Read-PSOSetting $pso.'msDS-PasswordReversibleEncryptionEnabled' -Boolean
                            $lockoutThresholdPSO  = Read-PSOSetting $pso.'msDS-LockoutThreshold'
                            $historyPSO          = Read-PSOSetting $pso.'msDS-PasswordHistoryLength'
                            $maxAgePSO            = Read-PSOInterval $pso.'msDS-MaximumPasswordAge'
                            $minAgePSO            = Read-PSOInterval $pso.'msDS-MinimumPasswordAge'
                            $lockoutDurationPSO   = Read-PSOInterval $pso.'msDS-LockoutDuration'
                            $lockoutWindowPSO     = Read-PSOInterval $pso.'msDS-LockoutObservationWindow'
                            $appliesTo = @(@(if ($pso.'msDS-PSOAppliesTo') { $pso.'msDS-PSOAppliesTo' } else { @() }) | Where-Object { $_ })

                            # Named, but of a type the policy does not apply to. A target that
                            # was not read counts as one it applies to.
                            $appliedTargets = @()
                            $notAppliedNames = @()
                            foreach ($targetDN in $appliesTo) {
                                $ignoredKind = Get-PSOTargetIgnoredKind -Object $psoTargetObjects["$targetDN"]
                                if ($ignoredKind) {
                                    $parsedIgnored = Split-LDAPDN -DistinguishedName "$targetDN"
                                    $ignoredName = if ($parsedIgnored -and $parsedIgnored.RDNValue) { $parsedIgnored.RDNValue } else { "$targetDN" }
                                    $notAppliedNames += "$ignoredName ($ignoredKind)"
                                } else {
                                    $appliedTargets += $targetDN
                                }
                            }

                            # Not one mandatory value arrived: the policy was not read at all,
                            # and then an empty msDS-PSOAppliesTo says nothing either.
                            $psoRead = ($null -ne $precedence) -or ($null -ne $minLength) -or ($null -ne $complexityEnabled) -or
                                       ($null -ne $reversibleEncryption) -or ($null -ne $lockoutThresholdPSO) -or
                                       ($null -ne $historyPSO) -or ($null -ne $maxAgePSO) -or ($null -ne $minAgePSO) -or
                                       ($null -ne $lockoutDurationPSO) -or ($null -ne $lockoutWindowPSO)

                            # A weakness only from a value that was read - and a policy is only
                            # clean when every value a verdict hangs on was. $null is neither
                            # true nor equal to 0, so only the length and the complexity need
                            # the guard: $null is less than 8, and -not $null is true.
                            $psoWeak = $reversibleEncryption -or
                                       (($null -ne $minLength) -and $minLength -lt 8) -or
                                       (($null -ne $complexityEnabled) -and -not $complexityEnabled) -or
                                       ($lockoutThresholdPSO -eq 0)
                            $psoVerdictsRead = ($null -ne $minLength) -and ($null -ne $complexityEnabled) -and
                                               ($null -ne $reversibleEncryption) -and ($null -ne $lockoutThresholdPSO)

                            # A policy assigned to nobody applies to nobody, like an unlinked
                            # GPO, so the unassigned ones are named separately instead of
                            # judged, and so are the ones that could not be read: not assessed
                            # is not the same as clean.
                            $psoState = if (-not $psoRead) {
                                'Unread'
                            } elseif (@($appliesTo).Count -eq 0) {
                                'Unassigned'
                            } elseif (@($appliedTargets).Count -eq 0) {
                                'NotApplied'
                            } elseif ($psoWeak) {
                                'Weak'
                            } elseif (-not $psoVerdictsRead) {
                                'Unread'
                            } else {
                                'Clean'
                            }
                            $psoReadings += [PSCustomObject]@{ Name = "$psoName"; State = $psoState }

                            # Who the policy applies to, by name, and whether any of them
                            # is privileged: "a weak policy applies to Domain Admins" is the
                            # reason to look at PSOs at all, and a count cannot be acted on.
                            $appliesToNames = @()
                            $appliesToPrivileged = @()
                            foreach ($targetDN in $appliedTargets) {
                                $parsedTarget = Split-LDAPDN -DistinguishedName "$targetDN"
                                $targetName = if ($parsedTarget -and $parsedTarget.RDNValue) { $parsedTarget.RDNValue } else { "$targetDN" }
                                $appliesToNames += $targetName

                                $psoTargetPriv = Test-IsPrivileged -Identity "$targetDN" -IncludeOperators
                                if ($psoTargetPriv.IsPrivileged) { $appliesToPrivileged += $targetName }
                            }

                            $psoObj =[PSCustomObject]@{
                                psoName = $psoName
                                precedence = if ($null -eq $precedence) { $unknownValue } else { $precedence }
                                minPwdLength = if ($null -eq $minLength) { $unknownValue }
                                               elseif ($minLength -eq 0) { "Disabled" } else { "$minLength characters" }
                                passwordComplexity = if ($null -eq $complexityEnabled) { $unknownValue }
                                                     elseif ($complexityEnabled) { "Enabled" } else { "Disabled" }
                                reversibleEncryption = if ($null -eq $reversibleEncryption) { $unknownValue }
                                                       elseif ($reversibleEncryption) { "Enabled" } else { "Disabled" }
                                lockoutThreshold = if ($null -eq $lockoutThresholdPSO) { $unknownValue }
                                                   elseif ($lockoutThresholdPSO -eq 0) { "Disabled" } else { "After $lockoutThresholdPSO failed attempts" }
                                # The rows and their texts are the domain policy's, so its
                                # triggers judge a policy and the domain alike.
                                minPwdAge = if ($null -eq $minAgePSO) { $unknownValue }
                                            else { Format-PasswordAge -Span $minAgePSO -ZeroText 'Disabled' }
                                maxPwdAge = if ($null -eq $maxAgePSO) { $unknownValue }
                                            else { Format-PasswordAge -Span $maxAgePSO -ZeroText 'Disabled (Never expires)' }
                                pwdHistoryLength = Format-PasswordHistoryLength -Value $historyPSO
                                lockoutDuration = if ($null -eq $lockoutDurationPSO) { $unknownValue }
                                                  elseif ($lockoutDurationPSO.TotalMinutes -gt 0) { "$($lockoutDurationPSO.TotalMinutes) minutes" }
                                                  elseif ($null -eq $lockoutThresholdPSO) { 'Until manually unlocked - the lockout threshold could not be read' }
                                                  elseif ($lockoutThresholdPSO -eq 0) { 'N/A - no lockout is configured' }
                                                  else { 'Forever (manual unlock)' }
                                lockoutObservationWindow = if ($null -eq $lockoutWindowPSO) { $unknownValue }
                                                           elseif ($lockoutWindowPSO.TotalMinutes -gt 0) { "$($lockoutWindowPSO.TotalMinutes) minutes" } else { "N/A" }
                                appliesTo = if (@($appliesToNames).Count -gt 0) {
                                    (@($appliesToNames) -join ', ')
                                } elseif (-not $psoRead) {
                                    'Unknown - the policy could not be read'
                                } elseif (@($notAppliedNames).Count -gt 0) {
                                    'Nobody - assigned only to objects a policy does not apply to'
                                } else {
                                    'Nobody - this policy is assigned to no user and no group'
                                }
                            }
                            if (@($notAppliedNames).Count -gt 0) {
                                $psoObj | Add-Member -NotePropertyName 'notAppliedTo' -NotePropertyValue (@($notAppliedNames) -join ', ') -Force
                            }

                            # The PRIVILEGED prefix is what the WEAK_FGPP trigger answers, so it
                            # is written for a weak policy only: a strong policy for Domain
                            # Admins is what Microsoft recommends.
                            if (@($appliesToPrivileged).Count -gt 0) {
                                $privilegedTargets = @($appliesToPrivileged) -join ', '
                                if ($psoState -eq 'Weak') { $privilegedTargets = 'PRIVILEGED - ' + $privilegedTargets }
                                $psoObj | Add-Member -NotePropertyName 'appliesToPrivileged' -NotePropertyValue $privilegedTargets -Force
                            }

                            # Named and not assessed, so its rows carry no verdict either:
                            # Get-TriggerMatch leaves an object with this context uncoloured.
                            if ($psoState -in @('Unassigned', 'NotApplied')) {
                                $psoObj | Add-Member -NotePropertyName '_adPEASContext' -NotePropertyValue 'NotAssessed' -Force
                            }

                            $psoObj | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'FineGrainedPasswordPolicy' -Force
                            $psoObjects += $psoObj

                            # A clean policy whose rows a trigger colours yellow is a hint, not
                            # properly configured (user decision); one not assessed is a note.
                            $psoClass = switch ($psoState) {
                                'Weak'  { 'Finding' }
                                'Clean' { Get-PasswordPolicyCardClass -Object $psoObj -Class 'Secure' }
                                default { 'Note' }
                            }
                            $psoReadings[-1] | Add-Member -NotePropertyName 'Class' -NotePropertyValue $psoClass -Force
                            $psoEntries += [PSCustomObject]@{ Object = $psoObj; Class = $psoClass }
                        }

                        $weakPSONames       = @($psoReadings | Where-Object { $_.State -eq 'Weak' } | ForEach-Object { $_.Name })
                        $cleanPSONames      = @($psoReadings | Where-Object { $_.State -eq 'Clean' } | ForEach-Object { $_.Name })
                        $reviewPSONames     = @($psoReadings | Where-Object { $_.State -eq 'Clean' -and $_.Class -ne 'Secure' } | ForEach-Object { $_.Name })
                        $unreadPSONames     = @($psoReadings | Where-Object { $_.State -eq 'Unread' } | ForEach-Object { $_.Name })
                        $unassignedPSONames = @($psoReadings | Where-Object { $_.State -eq 'Unassigned' } | ForEach-Object { $_.Name })
                        $notAppliedPSONames = @($psoReadings | Where-Object { $_.State -eq 'NotApplied' } | ForEach-Object { $_.Name })

                        # What was not assessed is the fine print, and the verdict is the line
                        # that heads the policies.
                        if ($unreadPSONames.Count -gt 0) {
                            Show-Line "Could not be read in full, and therefore not assessed: $($unreadPSONames -join ', ')" -Class Note
                        }
                        if ($unassignedPSONames.Count -gt 0) {
                            Show-Line "Assigned to no user and no group, and therefore not assessed: $($unassignedPSONames -join ', ')" -Class Note
                        }
                        if ($notAppliedPSONames.Count -gt 0) {
                            Show-Line "Assigned only to objects a policy does not apply to, and therefore not assessed: $($notAppliedPSONames -join ', ')" -Class Note
                        }

                        $psoCountText = "Found $($psoObjects.Count) Fine-Grained Password Polic$(if($psoObjects.Count -eq 1){'y'}else{'ies'})"
                        if ($weakPSONames.Count -gt 0) {
                            # Named, not counted: which policy is weak is the whole answer,
                            # and the line carries the write-up for the HTML report.
                            Show-Line "$psoCountText, $($weakPSONames.Count) with a weakness ($($weakPSONames -join ', ')):" -Class Finding -FindingId 'WEAK_FGPP'
                        } elseif ($reviewPSONames.Count -gt 0) {
                            Show-Line "$psoCountText, $($reviewPSONames.Count) with a setting to review ($($reviewPSONames -join ', ')):" -Class Hint
                        } elseif ($cleanPSONames.Count -gt 0 -and $unreadPSONames.Count -eq 0) {
                            Show-Line "$psoCountText, properly configured:" -Class Secure
                        } elseif ($cleanPSONames.Count -gt 0) {
                            Show-Line "$psoCountText, no weakness in those that could be read:" -Class Note
                        } else {
                            # None assessed: a note, as the policies below it.
                            Show-Line "${psoCountText}:" -Class Note
                        }
                        foreach ($psoEntry in $psoEntries) { Show-Object $psoEntry.Object -Class $psoEntry.Class }
                        $psosListed = $true
                    }
                    } catch {
                        # Fine print above what the lookup by assignment below finds.
                        Write-Log "[Get-DomainPasswordPolicy] FGPP enumeration failed: $_" -Level Error
                        Show-Line "The Fine-Grained Password Policies could not be read: $(Format-adPEASError $_)" -Class Note
                    }
                }

                # No policy came back - and that is what any account outside Domain Admins
                # gets, whatever the domain holds: by default Authenticated Users may not
                # read a policy (Microsoft, "AD DS: Fine-Grained Password Policies").
                #
                # The names of the policies are in the listing of the container, who a
                # policy is assigned to is written on the assigned users and groups, and the
                # policy in force for this account on the account. That gives the names and
                # the direct targets, never the settings.
                if (-not $psosListed) {
                    $connectionParams = @{}
                    if ($PSBoundParameters.ContainsKey('Domain')) { $connectionParams['Domain'] = $Domain }
                    if ($PSBoundParameters.ContainsKey('Server')) { $connectionParams['Server'] = $Server }
                    if ($PSBoundParameters.ContainsKey('Credential')) { $connectionParams['Credential'] = $Credential }

                    $assignedPSOs = $null
                    try {
                        $assignedPSOs = @(Get-PSOAssignment -DomainDN $domainDN -ThisAccountDN ([string]$Script:LDAPContext.AuthenticatedUserDN) -ConnectionParams $connectionParams)
                    } catch {
                        Write-Log "[Get-DomainPasswordPolicy] PSO assignment lookup failed: $_" -Level Error
                        Show-Line "The Fine-Grained Password Policies could not be looked up by assignment - not checked: $(Format-adPEASError $_)" -Class Note
                    }

                    if ($null -ne $assignedPSOs -and $assignedPSOs.Count -gt 0) {
                        # How they were found: the listing of the container gives every
                        # name, the assignments only the policies that are assigned.
                        $foundBy = if (@($assignedPSOs | Where-Object { $_.Listed }).Count -gt 0) { 'by name and assignment' } else { 'by assignment' }
                        Show-Line "Found $($assignedPSOs.Count) Fine-Grained Password Polic$(if($assignedPSOs.Count -eq 1){'y'}else{'ies'}) $($foundBy):" -Class Hint

                        foreach ($assignedPSO in $assignedPSOs) {
                            $targetNames = @()
                            $privilegedTargetNames = @()
                            foreach ($targetDN in @($assignedPSO.Targets)) {
                                $parsedTarget = Split-LDAPDN -DistinguishedName "$targetDN"
                                $targetName = if ($parsedTarget -and $parsedTarget.RDNValue) { $parsedTarget.RDNValue } else { "$targetDN" }
                                $targetNames += $targetName

                                $assignedTargetPriv = Test-IsPrivileged -Identity "$targetDN" -IncludeOperators
                                if ($assignedTargetPriv.IsPrivileged) { $privilegedTargetNames += $targetName }
                            }

                            # Short rows: what the settings are is not known, and the card says
                            # why. Without the settings rows there is no verdict to draw, so a
                            # privileged target is named without the PRIVILEGED prefix that
                            # makes a weak policy a finding.
                            #
                            # No target: assigned to nobody, or only to users and groups this
                            # account may not read - the two look the same from here.
                            $notAppliedAssigned = @(@($assignedPSO.NotAppliedTargets) | Where-Object { $_ } | ForEach-Object {
                                $parsedIgnored = Split-LDAPDN -DistinguishedName "$($_.DistinguishedName)"
                                $ignoredName = if ($parsedIgnored -and $parsedIgnored.RDNValue) { $parsedIgnored.RDNValue } else { "$($_.DistinguishedName)" }
                                "$ignoredName ($($_.Kind))"
                            })
                            $assignedObj = [PSCustomObject]@{
                                psoName   = $assignedPSO.Name
                                settings  = 'Unknown (readable by Domain Admins only)'
                                appliesTo = if ($targetNames.Count -gt 0) { $targetNames -join ', ' }
                                            elseif ($notAppliedAssigned.Count -gt 0) { 'Nobody - assigned only to objects a policy does not apply to' }
                                            else { 'Unknown - assigned to no user or group this account can read' }
                            }
                            if ($notAppliedAssigned.Count -gt 0) {
                                $assignedObj | Add-Member -NotePropertyName 'notAppliedTo' -NotePropertyValue ($notAppliedAssigned -join ', ') -Force
                            }
                            if ($privilegedTargetNames.Count -gt 0) {
                                $assignedObj | Add-Member -NotePropertyName 'appliesToPrivileged' -NotePropertyValue ($privilegedTargetNames -join ', ') -Force
                            }
                            if ($assignedPSO.InEffectForThisAccount) {
                                $assignedObj | Add-Member -NotePropertyName 'inEffectForThisAccount' -NotePropertyValue 'Yes' -Force
                            }

                            $assignedObj | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'FineGrainedPasswordPolicy' -Force
                            Show-Object $assignedObj -Class Hint
                        }
                    } elseif ($null -ne $assignedPSOs) {
                        # Not "none configured": where the container cannot be listed, a
                        # policy assigned only to objects this account may not read is not
                        # found either.
                        Show-Line "No Fine-Grained Password Policy found by name or by assignment" -Class Note
                    }
                }
            } else {
                Show-Line "Fine-Grained Password Policies not available (requires Domain Functional Level 2008+)" -Class Note
            }

        } catch {
            Write-Log "[Get-DomainPasswordPolicy] Error: $_" -Level Error
            Show-Line "Error during check - the password policy could not be evaluated: $(Format-adPEASError $_)" -Class Finding
        }
    }

    end {
        Write-Log "[Get-DomainPasswordPolicy] Check completed"
    }
}
