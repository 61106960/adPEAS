function Test-GPOCoversDomainControllers {
    <#
    .SYNOPSIS
    Decides whether a set of GPO links reaches the domain controllers.

    .DESCRIPTION
    LDAP signing and channel binding are settings on the DCs themselves, so a GPO that
    configures them only matters if it actually applies to a DC. A domain-wide link does,
    and so does a link at or above the OU each DC sits in - which is where the Default
    Domain Controllers Policy lives, and where an admin hardening LDAP normally puts it.

    .PARAMETER ActiveLink
    The links of one GPO, already filtered to the enabled ones.

    .PARAMETER DomainController
    The domain controller objects, used for their distinguishedName.

    .OUTPUTS
    Boolean.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory=$false)]
        [AllowNull()]
        [object[]]$ActiveLink,

        [Parameter(Mandatory=$false)]
        [AllowNull()]
        [object[]]$DomainController
    )

    $links = @($ActiveLink | Where-Object { $_ })
    if ($links.Count -eq 0) { return $false }

    if ($null -ne ($links | Where-Object { $_.Scope -eq "Domain" })) { return $true }

    foreach ($dc in @($DomainController | Where-Object { $_ })) {
        if ("$($dc.distinguishedName)" -notmatch '^CN=[^,]+,(.+)$') { continue }
        $dcParentDN = $Matches[1]
        foreach ($link in $links) {
            $linkDN = "$($link.DistinguishedName)"
            if ($linkDN.Length -eq 0) { continue }

            # The link DN is an ancestor of the DC's parent OU when it is a suffix of it,
            # and the comma keeps the suffix on an RDN boundary.
            #
            # EndsWith rather than -like on purpose: -like reads [ and ] as a character
            # class, and an OU named "[Tier 0] Domain Controllers" is an ordinary way to
            # name one. The pattern would match nothing and the GPO that hardens the
            # domain controllers would be reported as not reaching them.
            $cmp = [System.StringComparison]::OrdinalIgnoreCase
            if ($dcParentDN.Equals($linkDN, $cmp) -or $dcParentDN.EndsWith(',' + $linkDN, $cmp)) {
                return $true
            }
        }
    }

    return $false
}

function Show-DCPolicySettingSection {
    <#
    .SYNOPSIS
    Reports the policies that set one group of domain controller settings, and the values
    in force on the domain controllers.

    .DESCRIPTION
    The part of Get-LDAPConfiguration after the SYSVOL scan, run once per group of
    settings - LDAP signing and channel binding, and the two null session settings. Ranks
    each policy in the contest for the domain controllers, says per policy which of its
    values are in force, holds back the policies that reach no machine, lists the rest and
    closes with the values in force, value by value, and the policy each comes from.

    .PARAMETER Finding
    The policies that set at least one of the settings, as the scan enriched them.

    .PARAMETER Setting
    The settings, @{ Property; Label } each, in the order the posture shows them.

    .PARAMETER ValueClass
    One scriptblock per setting property, mapping a value in force to its class; the
    posture takes the worst of them.

    .PARAMETER PostureHeader
    Shows the sub-header of the posture's card, with the posture's object type.

    .PARAMETER NotConfiguredNote
    A note above the posture, shown when one of its values is Not Configured: what the domain
    controllers do then.

    .PARAMETER FileFilter
    The policy files the settings are read from, for Show-SYSVOLCoverageNote.

    .OUTPUTS
    None. Writes the section through Show-Line and Show-Object.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$false)]
        [AllowNull()]
        [object[]]$Finding,

        [Parameter(Mandatory=$true)]
        [hashtable[]]$Setting,

        [Parameter(Mandatory=$false)]
        [AllowNull()]
        $GPOStatusMap,

        [Parameter(Mandatory=$false)]
        [switch]$IncludeInactive,

        [Parameter(Mandatory=$true)]
        [string]$ObjectType,

        [Parameter(Mandatory=$true)]
        [string]$PostureObjectType,

        [Parameter(Mandatory=$true)]
        [string]$FoundText,

        [Parameter(Mandatory=$true)]
        [string]$NoneActiveText,

        [Parameter(Mandatory=$true)]
        [string]$NoneFoundText,

        [Parameter(Mandatory=$true)]
        [string]$NoneClass,

        [Parameter(Mandatory=$true)]
        [hashtable]$ValueClass,

        [Parameter(Mandatory=$true)]
        [scriptblock]$PostureHeader,

        [Parameter(Mandatory=$false)]
        [string]$NotConfiguredNote,

        [Parameter(Mandatory=$true)]
        [string[]]$FileFilter
    )

    # On every path, the one without a single policy included: a folder, a file or a
    # redirected policy that was not read can set any of these values on the domain
    # controllers.
    $coverageIncomplete = [bool](Show-SYSVOLCoverageNote -FileFilter $FileFilter)

    $findings = @($Finding | Where-Object { $_ })
    if ($findings.Count -eq 0) {
        Show-Line $NoneFoundText -Class $NoneClass
        return
    }

    $gpoLinkage = Get-GPOLinkage

    # Where each policy sits in the contest for the domain controllers, and how it ranks
    # there - see Get-GPODCPrecedence for the five scopes, including why Unknown and
    # NotLinked have to stay apart.
    foreach ($gpoFinding in $findings) {
        $guid = $gpoFinding.Name.ToUpper()
        $linksEff = $null
        if ($null -ne $gpoLinkage) {
            $linksEff = @()
            if ($gpoLinkage.ContainsKey($guid)) { $linksEff = @($gpoLinkage[$guid]) }
        }
        $precedence = Get-GPODCPrecedence -Link $linksEff

        $gpoFinding | Add-Member -NotePropertyName '_PrecedenceScope' -NotePropertyValue $precedence.Scope -Force
        $gpoFinding | Add-Member -NotePropertyName '_PrecedenceRank' -NotePropertyValue $precedence.Rank -Force
        $gpoFinding | Add-Member -NotePropertyName '_PrecedenceOrder' -NotePropertyValue $precedence.Order -Force
        $gpoFinding | Add-Member -NotePropertyName '_HasAnyLink' -NotePropertyValue $precedence.HasAnyLink -Force
        $gpoFinding | Add-Member -NotePropertyName '_IsEffective' -NotePropertyValue $false -Force
    }

    # Precedence is per setting, not per policy: a Default Domain Policy that alone sets
    # channel binding is in force for it beside a Domain Controllers policy that only sets
    # LDAP signing. Each value comes from the highest-ranked policy that sets it.
    $settingWinners = Resolve-GPOSettingPrecedence -Finding $findings -Setting $Setting -GPOStatusMap $GPOStatusMap

    # The verdict goes out as a sentence. In the contest it names which of the policy's
    # settings are in force and who overrides the rest; elsewhere it keeps the wording that
    # tells "applies on its OUs", "linked nowhere" and "every link disabled" apart. A
    # policy that reaches no machine is never in force, however its settings read.
    foreach ($gpoFinding in $findings) {
        if ($gpoFinding._PrecedenceScope -in @('DomainControllers', 'Domain', 'Site')) {
            $winsSomething = @($Setting | Where-Object {
                [object]::ReferenceEquals($settingWinners[$_.Property], $gpoFinding)
            }).Count -gt 0
            $gpoFinding._IsEffective = $winsSomething
            $effectiveText = Get-GPOSettingPrecedenceText -Finding $gpoFinding -Setting $Setting -Winner $settingWinners
        } else {
            $gpoFinding._IsEffective = ($gpoFinding._PrecedenceScope -in @('OtherOU', 'Blocked'))
            $effectiveText = Get-GPOEffectiveSettingText -Scope $gpoFinding._PrecedenceScope `
                -IsEffective $gpoFinding._IsEffective -HasAnyLink $gpoFinding._HasAnyLink
        }
        $gpoFinding | Add-Member -NotePropertyName 'EffectiveSetting' -NotePropertyValue $effectiveText -Force
    }

    # A setting in a policy that is not linked or not enabled reaches no domain controller.
    # Held back rather than dropped - see Show-GPOInactiveSummary. GuidProperty is Name,
    # because that is what a GPO's GUID is called in the directory.
    #
    # The reach predicate overlaps with EffectiveSetting above and does not replace it:
    # that one says which policy wins the precedence contest, this one whether the policy
    # applies at all. A policy can reach the DCs and still lose to another.
    $split = Split-GPOFindingByReach -Finding $findings -GPOStatusMap $GPOStatusMap `
        -GPOLinkage $gpoLinkage -Scope 'Machine' -GuidProperty 'Name'

    $shown = if ($IncludeInactive) { @($findings) } else { @($split.Active) }

    # The count of the held-back policies first, as fine print, then the headline and the
    # active ones, then the held-back policies by name.
    Show-GPOInactiveSummary -Unlinked $split.Unlinked -Disabled $split.Disabled `
        -Dormant $split.Dormant -Listed:$IncludeInactive

    if (@($shown).Count -gt 0) {
        Show-Line "Found $FoundText in $(@($shown).Count) GPO(s):" -Class Hint
    } else {
        # Every policy that sets it is dormant, which leaves the DCs on whatever the OS
        # defaults to - the same as setting nothing.
        Show-Line $NoneActiveText -Class $NoneClass
    }

    foreach ($gpoFinding in $shown) {
        $gpoFinding | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue $ObjectType -Force

        if (@($split.Inactive) -contains $gpoFinding) {
            Show-Object $gpoFinding -Class Note
        } else {
            Show-Object $gpoFinding -Class Hint
        }
    }
    # The dormant policies by name, after the ones that apply - see Show-GPOInactiveGroups.
    Show-GPOInactiveGroups -Dormant $split.Dormant -Listed:$IncludeInactive

    # What is in force on the domain controllers, value by value, and which policy each
    # comes from - the question a reader otherwise works out by hand from the rows above.
    # Not without the linkage: every policy is then Unknown, nobody enters the contest, and
    # "Not Configured" across the board would be a claim the failed lookup cannot support.
    if ($null -ne $gpoLinkage) {
        $postureValues = [ordered]@{}
        foreach ($entry in $Setting) {
            $winner = $settingWinners[$entry.Property]
            $postureValues[$entry.Property] = if ($winner) { $winner.($entry.Property) } else { 'Not Configured' }
        }
        $postureValues['decidedBy'] = Get-GPOSettingPostureSource -Setting $Setting -Winner $settingWinners
        $posture = [PSCustomObject]$postureValues
        $posture | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue $PostureObjectType -Force

        # The class of the worst value in force, on the scale the value triggers use.
        $postureClasses = @(foreach ($entry in $Setting) {
            & $ValueClass[$entry.Property] $posture.($entry.Property)
        })
        $postureClass = 'Secure'
        foreach ($candidate in @('Finding', 'Hint', 'Note')) {
            if ($postureClasses -contains $candidate) { $postureClass = $candidate; break }
        }
        # The precedence ran over the policies that were read; one left out may outrank them.
        if ($coverageIncomplete -and $postureClass -eq 'Secure') { $postureClass = 'Note' }

        # A card of its own, so its type's title and help are the ones shown.
        & $PostureHeader
        if ($coverageIncomplete) {
            Show-Line "Not every GPO could be read (see above) - one left out may override the values below" -Class Note
        }
        if ($NotConfiguredNote -and @($Setting | Where-Object { [string]$posture.($_.Property) -eq 'Not Configured' }).Count -gt 0) {
            Show-Line $NotConfiguredNote -Class Note
        }
        Show-Line "In force on the domain controllers, by policy precedence:" -Class $postureClass
        Show-Object $posture -Class $postureClass
    }
}

function Get-LDAPConfiguration {
    <#
    .SYNOPSIS
    Checks LDAP Security Configuration (Signing + Channel Binding) and the forest-wide
    switches in dsHeuristics.

    .DESCRIPTION
    Analyzes LDAP security configuration on Domain Controllers:

    1. LDAP Signing: Protects against LDAP Relay attacks
       - None (1, or 0): Insecure. 1 is what Group Policy writes for "None"
         (sceregvl.inf); a domain controller knows no negotiated middle level
       - Required (2): Secure

    2. LDAP Channel Binding: Protection against Man-in-the-Middle
       - Never (0): Insecure
       - When Supported (1): Partially Secure
       - Always (2): Secure

    3. dsHeuristics on CN=Directory Service, which no GPO governs - the characters that
       switch a protection off for every domain controller of the forest:
       - 7: anonymous LDAP operations beyond rootDSE
       - 8: anonymous calls to the NSPI address book interface
       - 16: operator groups excluded from AdminSDHolder protection
       - 21: UPN and SPN uniqueness checks
       - 28: authorization of each attribute when a non-admin adds a computer object
       - 29: the implicit owner rights of a non-admin on a computer object
       - 31: the encrypted connection Windows Server 2025 requires for confidential attributes

    4. The two null session settings Group Policy deploys to the domain controllers, in a
       section of their own - they are SMB and RPC controls, not LDAP:
       - RestrictAnonymous: anonymous enumeration of SAM accounts and shares
       - LSAAnonymousNameLookup: anonymous SID/name translation

    .PARAMETER Domain
    Target domain (optional, uses current domain if not specified)

    .PARAMETER Server
    Domain Controller to query (optional, uses auto-discovery if not specified)

    .PARAMETER Credential
    PSCredential object for authentication (optional, uses current user if not specified)

    .PARAMETER IncludeInactive
    Also lists the findings on policies that are not linked or not enabled, as notes.
    Without it they are counted and the policies named.

    .EXAMPLE
    Get-LDAPConfiguration

    .EXAMPLE
    Get-LDAPConfiguration -Domain "contoso.com" -Credential (Get-Credential)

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
        [System.Management.Automation.PSCredential]$Credential,

        [Parameter(Mandatory=$false)]
        [switch]$IncludeInactive
    )

    begin {
        Write-Log "[Get-LDAPConfiguration] Starting check"
    }

    process {
        try {
            # Not $PSBoundParameters: no callee below has an -IncludeInactive parameter,
            # and splatting it fails to bind - a terminating error before any output.
            $connectionParams = @{}
            if ($Domain)     { $connectionParams['Domain']     = $Domain }
            if ($Server)     { $connectionParams['Server']     = $Server }
            if ($Credential) { $connectionParams['Credential'] = $Credential }

            if (-not (Ensure-LDAPConnection @connectionParams)) {
                return
            }

            # ===== The switches in dsHeuristics, read where they are actually configured =====
            #
            # dsHeuristics on CN=Directory Service is one string for the whole forest, one
            # heuristic per character, and no GPO governs any of them. ConvertFrom-DSHeuristics
            # reads the ones that switch a protection off: character 7 lets an anonymous
            # client do more than read rootDSE, 8 lets it call the NSPI address book, 16 takes
            # operator groups out of AdminSDHolder protection, 21 stops the domain controllers
            # checking UPN and SPN values for uniqueness, 28 and 29 decide whether they enforce
            # their checks on computer objects a non-admin adds or owns, and 31 lifts the
            # encryption Windows Server 2025 requires for confidential attributes.
            #
            # Anonymous LDAP is answered here, not from the two GPO null session settings,
            # which govern SMB - see the note at the GPO loop below.
            Show-SubHeader "Checking the directory service heuristics (dsHeuristics)..." -ObjectType "DSHeuristics"

            $unreadHeuristics = "anonymous LDAP and NSPI access, the AdminSDHolder protection of the operator groups, the UPN and SPN uniqueness checks, the checks on computer objects and the encryption of confidential attributes"
            $configDN = $Script:LDAPContext.ConfigurationNamingContext
            if ($configDN) {
                $dirServiceDN = "CN=Directory Service,CN=Windows NT,CN=Services,$configDN"
                try {
                    $dirService = @(Get-DomainObject -Identity $dirServiceDN -Properties 'dSHeuristics' @connectionParams)[0]
                    $dsHeuristics = if ($dirService) { [string]$dirService.dSHeuristics } else { '' }

                    if (-not $dirService) {
                        Show-Line "The Directory Service object could not be read - dsHeuristics, which decides $unreadHeuristics, is unknown" -Class Note
                    } else {
                        # One object with a row per heuristic, set or not - an unset
                        # attribute is the default: the secure value of every heuristic read
                        # here but characters 28 and 29, whose default only audits. The values
                        # carry the colour, and the card of the type says which character each
                        # row reads.
                        $heuristics = ConvertFrom-DSHeuristics -Value $dsHeuristics
                        $excludedNames = @($heuristics.AdminSDExcludedGroups | ForEach-Object { $_.Name })
                        $unchecked = @($heuristics.UncheckedUniqueness)
                        $unencrypted = @($heuristics.UnencryptedConfidential)
                        $computerChecks = @($heuristics.AddAuthorization, $heuristics.OwnerRightsBlocking)
                        $hasFinding = $heuristics.AnonymousLDAP -or $heuristics.AnonymousNSPI -or
                                      ($excludedNames.Count -gt 0) -or ($unchecked.Count -gt 0) -or
                                      ($computerChecks -contains 2)
                        $hasHint = ($computerChecks -contains 0) -or ($unencrypted.Count -gt 0)
                        $hasUnknown = ($null -eq $heuristics.AdminSDExMask) -or ($null -eq $heuristics.UniquenessMask) -or
                                      ($computerChecks -contains 3) -or ($null -eq $heuristics.ConfidentialMask)

                        # 1 enforces, 0 only audits, 2 neither checks nor logs (KB5008383).
                        $computerCheckText = {
                            param([int]$Level, [string]$Position)
                            switch ($Level) {
                                1 { 'Enforced' }
                                0 { 'Audit only' }
                                2 { 'Disabled' }
                                default { "Unknown - character $Position is '$Level', not documented" }
                            }
                        }

                        $heuristicsObj = [PSCustomObject]@{
                            dSHeuristics            = if ([string]::IsNullOrWhiteSpace($dsHeuristics)) { 'Not set' } else { $dsHeuristics }
                            anonymousLDAPAccess     = if ($heuristics.AnonymousLDAP) { 'ENABLED - Security Risk!' } else { 'Restricted' }
                            anonymousNSPIAccess     = if ($heuristics.AnonymousNSPI) { 'ENABLED' } else { 'Restricted' }
                            adminSDHolderExclusion  = if ($null -eq $heuristics.AdminSDExMask) {
                                "Unknown - character 16 is '$($heuristics.AdminSDExMaskCharacter)', not a hex digit"
                            } elseif ($excludedNames.Count -gt 0) {
                                "$($excludedNames -join ', ') - not protected by AdminSDHolder"
                            } else {
                                'None'
                            }
                            principalNameUniqueness = if ($null -eq $heuristics.UniquenessMask) {
                                "Unknown - character 21 is '$($heuristics.UniquenessCharacter)', outside 0 to 7"
                            } elseif ($unchecked.Count -gt 0) {
                                "Not checked: $($unchecked -join ', ')"
                            } else {
                                'Checked'
                            }
                            addAttributeAuthorization       = & $computerCheckText $heuristics.AddAuthorization '28'
                            ownerRightsBlocking             = & $computerCheckText $heuristics.OwnerRightsBlocking '29'
                            confidentialAttributeEncryption = if ($null -eq $heuristics.ConfidentialMask) {
                                "Unknown - character 31 is '$($heuristics.ConfidentialCharacter)', outside 0 to 7"
                            } elseif ($unencrypted.Count -gt 0) {
                                "Not required: $($unencrypted -join ', ')"
                            } else {
                                'Required'
                            }
                        }
                        $heuristicsObj | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'DSHeuristics' -Force
                        $objectClass = if ($hasFinding) { 'Finding' } elseif ($hasHint) { 'Hint' } elseif ($hasUnknown) { 'Note' } else { 'Secure' }
                        Show-Line "Found directory service heuristics:" -Class $objectClass
                        Show-Object $heuristicsObj -Class $objectClass
                    }
                } catch {
                    Write-Log "[Get-LDAPConfiguration] Could not read dsHeuristics: $_" -Level Warning
                    Show-Line "The Directory Service object could not be read - dsHeuristics, which decides $unreadHeuristics, is unknown" -Class Note
                }
            } else {
                Show-Line "The configuration partition is unknown - dsHeuristics, which decides $unreadHeuristics, could not be read" -Class Note
            }

            Show-SubHeader "Analyzing LDAP Signing/Channel Binding via GPO (SYSVOL)..." -ObjectType "LDAPConfigGPO"

            $domainFQDN = $Script:LDAPContext.Domain
            $dcServer = $Script:LDAPContext.Server

            # The null session section reads the same GPOs, so where they are not read its
            # card says so too.
            $showNullSessionHeader = { Show-SubHeader "Analyzing null session settings via GPO (SYSVOL)..." -ObjectType "NullSessionGPO" }

            $allGPOs = Get-DomainGPO @connectionParams

            if (-not $allGPOs) {
                Show-Line "No GPOs found" -Class Hint
                & $showNullSessionHeader
                Show-Line "No GPOs found" -Class Hint
                return
            }

            # Indexed once for the whole check: every finding below reports the state of its
            # policy as GPOStatus, the way the other GPO checks do.
            $gpoStatusMap = Get-GPOStatusMap -GPO $allGPOs

            # -DomainController rather than the SERVER_TRUST_ACCOUNT bit written out: an
            # RODC does not carry that bit and answers LDAP just the same.
            $domainControllers = @(Get-DomainComputer -DomainController @connectionParams)

            $dcCount = $domainControllers.Count

            # Use Invoke-SMBAccess for SYSVOL access (handles SimpleBind credentials)
            $Script:gpoFindings = @()
            $Script:nullSessionFindings = @()
            $Script:sysvolAccessible = $false

            Invoke-SMBAccess -Description "Scanning SYSVOL for LDAP configuration GPOs" -ScriptBlock {
                $sysvolPath = "\\$dcServer\SYSVOL\$domainFQDN\Policies"

                if (-not (Test-Path $sysvolPath)) {
                    Write-Log "[Get-LDAPConfiguration] SYSVOL path not accessible: $sysvolPath"
                    return
                }

                $Script:sysvolAccessible = $true

                # Iterate the cached SYSVOL listing instead of probing a constructed path per GPO:
                # most GPOs have no GptTmpl.inf, so per-GPO probing costs one SMB round-trip each
                # for a file that usually does not exist.
                $gptTmplFiles = @(Get-CachedSYSVOLFiles -Filter "GptTmpl.inf")

                # GPO GUID -> GPO object, to resolve the file back to its GPO
                $gpoByGuid = @{}
                foreach ($g in $allGPOs) {
                    if ($g.Name) { $gpoByGuid[$g.Name.ToUpper()] = $g }
                }

                # ----- The values Group Policy delivers through Registry.pol -----
                #
                # Both values have a Security Option, which writes GptTmpl.inf: "Domain
                # controller: LDAP server signing requirements" and, since the March 2020
                # updates, "... LDAP server channel binding token requirements". But they sit
                # in a plain registry key, and a hardening baseline from a third-party tool
                # deploys them as a registry policy like any other value. Read from
                # GptTmpl.inf alone, exactly the hardened domains would be reported as
                # vulnerable.
                $ldapRegPolValueNames = @('LdapEnforceChannelBinding', 'LDAPServerIntegrity')
                $regPolValuesByGpo = @{}
                foreach ($polFile in @(Get-CachedSYSVOLFiles -Filter "Registry.pol")) {
                    $polGuid = Get-GPOFileGUID -File $polFile
                    if (-not $polGuid) { continue }
                    $polGuid = $polGuid.ToUpper()

                    # Machine\Registry.pol only. The value lives under HKLM and a user-side
                    # policy cannot set it.
                    if ((Get-GPORelativePath -Path $polFile.FullName) -notmatch '^Machine\\') { continue }

                    try {
                        foreach ($record in @(Parse-PRegRecords -PolFilePath $polFile.FullName -Hive 'HKLM')) {
                            if ("$($record.ValueName)" -notin $ldapRegPolValueNames) { continue }
                            if ("$($record.Key)" -notmatch 'Services\\NTDS\\Parameters$') { continue }
                            # REG_DWORD (4) only - both values are numbers, and anything
                            # else written under these names is not the setting
                            if ($record.Type -ne 4) { continue }
                            if ($null -eq $record.ValueInt) { continue }

                            if (-not $regPolValuesByGpo.ContainsKey($polGuid)) {
                                $regPolValuesByGpo[$polGuid] = @{}
                            }
                            # Keyed by the documented value name, not by the shape it is
                            # read in: the two merge points below ask for one of them.
                            $regPolValuesByGpo[$polGuid]["$($record.ValueName)"] = [int]$record.ValueInt
                            Write-Log "[Get-LDAPConfiguration] $($record.ValueName) = $($record.ValueInt) from Registry.pol of $polGuid"
                        }
                    } catch {
                        Write-Log "[Get-LDAPConfiguration] Could not read $($polFile.FullName): $($_.Exception.Message)"
                    }
                }

                # Parse GPOs for LDAP Security settings
                $totalGPOs = $gptTmplFiles.Count
                $currentGPOIndex = 0
                foreach ($file in $gptTmplFiles) {
                    $fileGuid = Get-GPOFileGUID -File $file
                    if (-not $fileGuid) { continue }
                    $gpo = $gpoByGuid[$fileGuid.ToUpper()]
                    if (-not $gpo) { continue }

                    $currentGPOIndex++
                    if ($totalGPOs -gt $Script:ProgressThreshold) {
                        Show-Progress -Activity "Scanning LDAP configuration GPO settings" -Current $currentGPOIndex -Total $totalGPOs -ObjectName $gpo.DisplayName
                    }

                    $content = Get-CachedSYSVOLContent -Path $file.FullName
                    if ($content) {
                        $ldapSigningValue = $null
                        $ldapChannelBindingValue = $null
                        $restrictAnonymous = $null
                        $lsaAnonymousNameLookup = $null

                        # Get-GptTmplRegistrySection ends the section at the next line
                        # beginning with '[', not at the next '[' character: the section is
                        # sorted by key, and a logon banner containing a bracket sits under
                        # MACHINE\Software\..., before the three MACHINE\System\... values
                        # read below.
                        $registrySection = Get-GptTmplRegistrySection -Content $content
                        if ($registrySection) {

                            # GptTmpl.inf format: MACHINE\...\LDAPServerIntegrity=4,<value> (4 = REG_DWORD)
                            #
                            # The value name is anchored with \s*=\s* instead of .*?=.*? on purpose.
                            # The loose form also matches a LONGER value name sharing the same prefix:
                            # 'RestrictAnonymous' matches 'RestrictAnonymousSAM=4,1', and that line
                            # comes first in a normal DC baseline.
                            if ($registrySection -match 'MACHINE\\System\\CurrentControlSet\\Services\\NTDS\\Parameters\\LDAPServerIntegrity\s*=\s*4\s*,\s*(\d+)') {
                                $ldapSigningValue = [int]$Matches[1]
                            }
                            if ($registrySection -match 'MACHINE\\System\\CurrentControlSet\\Services\\NTDS\\Parameters\\LdapEnforceChannelBinding\s*=\s*4\s*,\s*(\d+)') {
                                $ldapChannelBindingValue = [int]$Matches[1]
                            }
                            if ($registrySection -match 'MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\RestrictAnonymous\s*=\s*4\s*,\s*(\d+)') {
                                $restrictAnonymous = [int]$Matches[1]
                            }
                        }

                        # The same GPO's Registry.pol values (see above). Consumed here so the
                        # pass after the loop does not report the same GPO a second time.
                        #
                        # GptTmpl.inf wins where a GPO somehow carries both: a GPO setting
                        # one value twice is a question about that GPO, not about the reading.
                        $gpoGuidKey = ([string]$gpo.Name).ToUpper()
                        if ($regPolValuesByGpo.ContainsKey($gpoGuidKey)) {
                            $regPolValues = $regPolValuesByGpo[$gpoGuidKey]
                            if ($null -eq $ldapChannelBindingValue -and $regPolValues.ContainsKey('LdapEnforceChannelBinding')) {
                                $ldapChannelBindingValue = $regPolValues['LdapEnforceChannelBinding']
                            }
                            if ($null -eq $ldapSigningValue -and $regPolValues.ContainsKey('LDAPServerIntegrity')) {
                                $ldapSigningValue = $regPolValues['LDAPServerIntegrity']
                            }
                            $regPolValuesByGpo.Remove($gpoGuidKey)
                        }

                        # [System Access] holds NewAdministratorName and NewGuestName ahead
                        # of LSAAnonymousNameLookup, so a bracket in a renamed account must
                        # not end the section.
                        $systemAccessSection = Get-GptTmplSection -Content $content -Name 'System Access'
                        if ($systemAccessSection -match 'LSAAnonymousNameLookup\s*=\s*(\d+)') {
                            $lsaAnonymousNameLookup = [int]$Matches[1]
                        }

                        # Two groups of settings, two sections: a policy that sets only a null
                        # session value is no LDAP configuration GPO, and must not decide the
                        # LDAP posture's decidedBy row.
                        $ldapConfigured = ($null -ne $ldapSigningValue -or $null -ne $ldapChannelBindingValue)
                        $nullSessionConfigured = ($null -ne $restrictAnonymous -or $null -ne $lsaAnonymousNameLookup)
                        if ($ldapConfigured -or $nullSessionConfigured) {

                            $signingLevel = if ($null -ne $ldapSigningValue) {
                                # sceregvl.inf: 1 = None, 2 = Require signing. 0 is not offered by
                                # the editor and requires nothing either.
                                switch ($ldapSigningValue) {
                                    0 { "None" }
                                    1 { "None" }
                                    2 { "Required" }
                                    default { "Unknown" }
                                }
                            } else { "Not Configured" }

                            $channelBindingLevel = if ($null -ne $ldapChannelBindingValue) {
                                switch ($ldapChannelBindingValue) {
                                    0 { "Never" }
                                    1 { "When Supported" }
                                    2 { "Always" }
                                    default { "Unknown" }
                                }
                            } else { "Not Configured" }

                            # Two settings, two statements, and neither of them is about
                            # LDAP. RestrictAnonymous is "Network access: Do not allow
                            # anonymous enumeration of SAM accounts and shares" and
                            # LSAAnonymousNameLookup is "Network access: Allow anonymous
                            # SID/Name translation" - both null-session controls over SMB.
                            # RestrictAnonymous=0 is the OS default and appears in
                            # baselines; it opens no anonymous LDAP path.
                            #
                            # What actually governs anonymous LDAP is dsHeuristics, read
                            # above at forest level, and Get-DomainInformation runs the real
                            # anonymous bind test. The two are reported in a section of
                            # their own.
                            $samEnumerationStatus = "Not Configured"
                            if ($null -ne $restrictAnonymous) {
                                $samEnumerationStatus = if ($restrictAnonymous -eq 0) { "Allowed" } else { "Restricted" }
                            }

                            $sidNameTranslationStatus = "Not Configured"
                            if ($null -ne $lsaAnonymousNameLookup) {
                                $sidNameTranslationStatus = if ($lsaAnonymousNameLookup -eq 1) { "Allowed" } else { "Restricted" }
                            }

                            $gpoLinkage = Get-GPOLinkage
                            # Normalize GUID to uppercase for hashtable lookup (Get-GPOLinkage uses uppercase keys)
                            $gpoNameUpper = $gpo.Name.ToUpper()

                            # Three-valued. A bare $gpoLinkage[$key] answers $null both when
                            # the map could not be built and when the map is fine but holds no
                            # entry for this GPO - and those two have to be reported as
                            # opposites: the second means "linked nowhere", which is knowledge.
                            # On a $null map the bare index also emits a "Cannot index into a
                            # null array" error record into the host.
                            $links = $null
                            if ($null -ne $gpoLinkage) {
                                $links = @()
                                if ($gpoLinkage.ContainsKey($gpoNameUpper)) {
                                    $links = @($gpoLinkage[$gpoNameUpper])
                                }
                            }
                            $activeLinks = @()
                            $coversDCs = $false

                            if ($links) {
                                $activeLinks = @($links | Where-Object { $_.LinkStatus -ne "Disabled" })
                                $coversDCs = Test-GPOCoversDomainControllers -ActiveLink $activeLinks -DomainController $domainControllers
                            }


                            # Where the policy applies. The full link records, disabled ones
                            # included - the LinkedOUs transformer marks those and renders an
                            # empty list as "Not linked".
                            # Only the unresolved case needs a string: "Not linked" would be a
                            # claim the failed lookup cannot support. Plain assignment, then an
                            # override - an "if" whose branch yields @() writes nothing to the
                            # output stream and would land the variable as $null.
                            $linkedOUsDisplay = $links
                            if ($null -eq $links) {
                                $linkedOUsDisplay = 'Unknown - linkage could not be resolved'
                            }

                            $gpoStatus = Get-GPOEffectiveStatus -StatusEntry $gpoStatusMap[$gpoNameUpper] `
                                -Scope 'Machine' -Link $links

                            if ($ldapConfigured) {
                                # Enrich the native GPO object with LDAP security attributes
                                $gpo | Add-Member -NotePropertyName "LDAPSigning" -NotePropertyValue $signingLevel -Force
                                $gpo | Add-Member -NotePropertyName "ChannelBinding" -NotePropertyValue $channelBindingLevel -Force
                                $gpo | Add-Member -NotePropertyName "CoversDCs" -NotePropertyValue $coversDCs -Force
                                $gpo | Add-Member -NotePropertyName "LinkedOUs" -NotePropertyValue $linkedOUsDisplay -Force
                                if ($gpoStatus) {
                                    $gpo | Add-Member -NotePropertyName "GPOStatus" -NotePropertyValue $gpoStatus -Force
                                }
                                $Script:gpoFindings += $gpo
                            }

                            if ($nullSessionConfigured) {
                                # An object of its own rather than the native GPO object: a
                                # policy can set values of both groups, and each section ranks
                                # it and writes its own EffectiveSetting.
                                $nullSessionGpo = [PSCustomObject]@{
                                    displayName                 = $gpo.DisplayName
                                    Name                        = $gpo.Name
                                    distinguishedName           = $gpo.distinguishedName
                                    gPCFileSysPath              = $gpo.gPCFileSysPath
                                    anonymousSamEnumeration     = $samEnumerationStatus
                                    anonymousSidNameTranslation = $sidNameTranslationStatus
                                    CoversDCs                   = $coversDCs
                                    LinkedOUs                   = $linkedOUsDisplay
                                }
                                if ($gpoStatus) {
                                    $nullSessionGpo | Add-Member -NotePropertyName "GPOStatus" -NotePropertyValue $gpoStatus -Force
                                }
                                $Script:nullSessionFindings += $nullSessionGpo
                            }
                        }
                    }
                }
                if ($totalGPOs -gt $Script:ProgressThreshold) {
                    Show-Progress -Activity "Scanning LDAP configuration GPO settings" -Completed
                }

                # Whatever is left in the map belongs to a GPO that sets these values in
                # Registry.pol and has no GptTmpl.inf at all - a perfectly ordinary way to
                # deploy them, and one the loop above never reaches because it walks
                # GptTmpl.inf files. Without this the value would be found and then dropped.
                foreach ($leftoverGuid in @($regPolValuesByGpo.Keys)) {
                    $gpo = $gpoByGuid[$leftoverGuid]
                    if (-not $gpo) { continue }

                    $leftoverValues = $regPolValuesByGpo[$leftoverGuid]

                    $channelBindingLevel = "Not Configured"
                    if ($leftoverValues.ContainsKey('LdapEnforceChannelBinding')) {
                        $channelBindingLevel = switch ($leftoverValues['LdapEnforceChannelBinding']) {
                            0 { "Never" }
                            1 { "When Supported" }
                            2 { "Always" }
                            default { "Unknown" }
                        }
                    }

                    # The same decode the GptTmpl.inf loop uses, so one setting reads the
                    # same way whichever file it arrived in.
                    $signingLevel = "Not Configured"
                    if ($leftoverValues.ContainsKey('LDAPServerIntegrity')) {
                        $signingLevel = switch ($leftoverValues['LDAPServerIntegrity']) {
                            0 { "None" }
                            1 { "None" }
                            2 { "Required" }
                            default { "Unknown" }
                        }
                    }

                    # Three-valued, same as the GptTmpl.inf loop: $null for an unresolved map,
                    # @() for a resolved one that holds no entry for this GPO.
                    $links = $null
                    $gpoLinkage = Get-GPOLinkage
                    if ($null -ne $gpoLinkage) {
                        $links = @()
                        if ($gpoLinkage.ContainsKey($leftoverGuid)) {
                            $links = @($gpoLinkage[$leftoverGuid])
                        }
                    }
                    $activeLinks = @($links | Where-Object { $_ -and $_.LinkStatus -ne "Disabled" })

                    $gpo | Add-Member -NotePropertyName "LDAPSigning" -NotePropertyValue $signingLevel -Force
                    $gpo | Add-Member -NotePropertyName "ChannelBinding" -NotePropertyValue $channelBindingLevel -Force
                    # Same rule as the GptTmpl.inf loop: a link at or above the DC's own OU
                    # reaches it, which is where a policy hardening LDAP normally sits.
                    $gpo | Add-Member -NotePropertyName "CoversDCs" -NotePropertyValue (
                        Test-GPOCoversDomainControllers -ActiveLink $activeLinks -DomainController $domainControllers) -Force

                    $linkedOUsDisplay = $links
                    if ($null -eq $links) {
                        $linkedOUsDisplay = 'Unknown - linkage could not be resolved'
                    }
                    $gpo | Add-Member -NotePropertyName "LinkedOUs" -NotePropertyValue $linkedOUsDisplay -Force

                    $gpoStatus = Get-GPOEffectiveStatus -StatusEntry $gpoStatusMap[$leftoverGuid] `
                        -Scope 'Machine' -Link $links
                    if ($gpoStatus) {
                        $gpo | Add-Member -NotePropertyName "GPOStatus" -NotePropertyValue $gpoStatus -Force
                    }

                    $Script:gpoFindings += $gpo
                }
            }

            # Copy findings from script scope
            $gpoFindings = $Script:gpoFindings
            $Script:gpoFindings = $null
            $nullSessionFindings = $Script:nullSessionFindings
            $Script:nullSessionFindings = $null
            $sysvolAccessible = $Script:sysvolAccessible
            $Script:sysvolAccessible = $null

            if (-not $sysvolAccessible) {
                if ((Test-SysvolAccessible) -eq $false) {
                    Show-Line "Skipped - SYSVOL not accessible" -Class Hint
                    & $showNullSessionHeader
                    Show-Line "Skipped - SYSVOL not accessible" -Class Hint
                } else {
                    Show-Line "SYSVOL access failed - the GPO configuration for LDAP Security was not analyzed" -Class Finding
                    & $showNullSessionHeader
                    Show-Line "SYSVOL access failed - the null session settings in the GPOs were not analyzed" -Class Note
                }
                return
            }

            # LDAP signing and channel binding. A setting no policy sets leaves the domain
            # controllers on the OS default, which before Windows Server 2025 requires
            # neither: a finding, as an explicit None or Never is - whether or not another
            # policy sets it on other OUs (user decision). The registry of the domain
            # controllers is not read.
            $ldapSection = @{
                Setting           = @(
                    @{ Property = 'LDAPSigning';    Label = 'LDAP signing' }
                    @{ Property = 'ChannelBinding'; Label = 'channel binding' }
                )
                ObjectType        = 'LDAPConfigGPO'
                PostureObjectType = 'EffectiveLDAPConfig'
                FoundText         = 'LDAP security configuration'
                NoneActiveText    = "No GPO in force sets LDAP signing or channel binding - the $dcCount DC(s) keep the OS default (before Server 2025: not required)"
                NoneFoundText     = "No GPO sets LDAP signing or channel binding - the $dcCount DC(s) keep the OS default (before Server 2025: not required)"
                NotConfiguredNote = "Not Configured: no policy sets it, so the DCs keep the OS default - before Server 2025 not required, unless in their registry"
                NoneClass         = 'Finding'
                ValueClass        = @{
                    LDAPSigning    = { param($Value) switch ($Value) { 'Required' { 'Secure' } default { 'Finding' } } }
                    ChannelBinding = { param($Value) switch ($Value) { 'Always' { 'Secure' } 'When Supported' { 'Hint' } default { 'Finding' } } }
                }
                PostureHeader     = { Show-SubHeader "Checking which LDAP signing and channel binding values are in force on the domain controllers..." -ObjectType "EffectiveLDAPConfig" }
                FileFilter        = @('GptTmpl.inf', 'Registry.pol')
            }
            Show-DCPolicySettingSection -Finding $gpoFindings -GPOStatusMap $gpoStatusMap -IncludeInactive:$IncludeInactive @ldapSection

            # The two null session settings, from the same scan, in a section of their own:
            # they are SMB and RPC controls, not LDAP. Unset, each leaves the domain
            # controllers on the OS default, which this check does not judge.
            & $showNullSessionHeader
            $nullSessionClass = { param($Value) switch ($Value) { 'Allowed' { 'Hint' } 'Restricted' { 'Secure' } default { 'Note' } } }
            $nullSessionSection = @{
                Setting           = @(
                    @{ Property = 'anonymousSamEnumeration';     Label = 'anonymous SAM enumeration' }
                    @{ Property = 'anonymousSidNameTranslation'; Label = 'anonymous SID/name translation' }
                )
                ObjectType        = 'NullSessionGPO'
                PostureObjectType = 'EffectiveNullSession'
                FoundText         = 'null session configuration'
                NoneActiveText    = 'No null session setting is deployed by a policy that is linked and enabled - the domain controllers keep the OS defaults'
                NoneFoundText     = 'No null session setting found in any GPO - the domain controllers keep the OS defaults'
                NoneClass         = 'Note'
                ValueClass        = @{
                    anonymousSamEnumeration     = $nullSessionClass
                    anonymousSidNameTranslation = $nullSessionClass
                }
                PostureHeader     = { Show-SubHeader "Checking which null session values are in force on the domain controllers..." -ObjectType "EffectiveNullSession" }
                FileFilter        = @('GptTmpl.inf')
            }
            Show-DCPolicySettingSection -Finding $nullSessionFindings -GPOStatusMap $gpoStatusMap -IncludeInactive:$IncludeInactive @nullSessionSection

        } catch {
            Write-Log "[Get-LDAPConfiguration] Error: $_" -Level Error
            Show-Line "Error during check - the LDAP signing and channel binding configuration could not be evaluated: $(Format-adPEASError $_)" -Class Finding
        }
    }

    end {
        Write-Log "[Get-LDAPConfiguration] Check completed"
    }
}
