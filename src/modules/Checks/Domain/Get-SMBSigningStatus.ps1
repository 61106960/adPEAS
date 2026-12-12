function Get-SMBSigningStatus {
    <#
    .SYNOPSIS
    Checks SMB Signing configuration status via GPO analysis.

    .DESCRIPTION
    Reads the four SMB signing values out of every GPO in SYSVOL - from GptTmpl.inf and from
    Registry.pol - and works out which policy reaches a machine: its links, their status, the
    GPO status, and per scope which link wins. SMB signing is what makes an NTLM relay to SMB
    fail.

    It asks no computer object anything, and there is no coverage figure here. Which machines
    a policy covers is answered from the links.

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
    Get-SMBSigningStatus

    .EXAMPLE
    Get-SMBSigningStatus -Domain "contoso.com" -Credential (Get-Credential)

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
        Write-Log "[Get-SMBSigningStatus] Starting check"
    }

    process {
        try {
            # Connection parameters only: -IncludeInactive belongs to this check, and a
            # callee without a parameter by that name fails to bind it.
            $connectionParams = @{}
            if ($Domain)     { $connectionParams['Domain']     = $Domain }
            if ($Server)     { $connectionParams['Server']     = $Server }
            if ($Credential) { $connectionParams['Credential'] = $Credential }

            # Ensure LDAP connection (displays error if needed)
            if (-not (Ensure-LDAPConnection @connectionParams)) {
                return
            }

            Show-SubHeader "Analyzing SMB Signing configuration via GPO (SYSVOL)..." -ObjectType "SMBSigning"

            $domainFQDN = $Script:LDAPContext.Domain
            $dcServer = $Script:LDAPContext.Server

            $allGPOs = Get-DomainGPO @connectionParams

            if (-not $allGPOs -or @($allGPOs).Count -eq 0) {
                Show-Line "No GPOs found" -Class Note
                return
            }

            # Indexed once for the whole check: every finding below reports the state of its
            # policy as GPOStatus, the way the other GPO checks do.
            $gpoStatusMap = Get-GPOStatusMap -GPO $allGPOs

            # Use Invoke-SMBAccess for SYSVOL access (handles SimpleBind credentials)
            $Script:smbGpoFindings = @()
            $Script:sysvolAccessible = $false

            Invoke-SMBAccess -Description "Scanning SYSVOL for SMB Signing GPOs" -ScriptBlock {
                $sysvolPath = "\\$dcServer\SYSVOL\$domainFQDN\Policies"

                if (-not (Test-Path $sysvolPath)) {
                    Write-Log "[Get-SMBSigningStatus] SYSVOL path not accessible: $sysvolPath"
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

                # GPO GUID -> its GptTmpl.inf, so the loop below can walk the GPOs that
                # carry these settings in EITHER file rather than only those with an .inf.
                $gptTmplByGuid = @{}
                foreach ($file in $gptTmplFiles) {
                    $fileGuid = Get-GPOFileGUID -File $file
                    if (-not $fileGuid) { continue }
                    $gptTmplByGuid[$fileGuid.ToUpper()] = $file
                }

                # ----- The same four values, delivered as a registry policy -----
                #
                # SMB signing has Security Options, so the Group Policy editor writes it
                # into GptTmpl.inf and the parser below finds it. A hardening baseline from
                # a third-party tool sets the registry values directly instead, an ordinary
                # way to deploy them; read from GptTmpl.inf alone, such a domain would look
                # as if no policy configured signing.
                $smbRegPolValueNames = @('RequireSecuritySignature', 'EnableSecuritySignature')
                $smbRegPolByGpo = @{}
                foreach ($polFile in @(Get-CachedSYSVOLFiles -Filter "Registry.pol")) {
                    $polGuid = Get-GPOFileGUID -File $polFile
                    if (-not $polGuid) { continue }
                    $polGuid = $polGuid.ToUpper()

                    # Machine-side only: both keys live under HKLM, and a user policy
                    # cannot set them.
                    if ((Get-GPORelativePath -Path $polFile.FullName) -notmatch '^Machine\\') { continue }

                    try {
                        foreach ($record in @(Parse-PRegRecords -PolFilePath $polFile.FullName -Hive 'HKLM')) {
                            $valueName = "$($record.ValueName)"
                            if ($valueName -notin $smbRegPolValueNames) { continue }

                            # The same value name exists on both sides, and which key it
                            # sits under is the entire difference between "this machine
                            # signs what it serves" and "this machine insists on signing
                            # what it consumes".
                            $recordKey = "$($record.Key)"
                            $side = $null
                            if ($recordKey -match 'Services\\LanmanServer\\Parameters$') { $side = 'Server' }
                            elseif ($recordKey -match 'Services\\LanmanWorkstation\\Parameters$') { $side = 'Client' }
                            if (-not $side) { continue }

                            # REG_DWORD (4) only - all four values are numbers
                            if ($record.Type -ne 4) { continue }
                            if ($null -eq $record.ValueInt) { continue }

                            if (-not $smbRegPolByGpo.ContainsKey($polGuid)) {
                                $smbRegPolByGpo[$polGuid] = @{}
                            }
                            $smbRegPolByGpo[$polGuid]["$side$valueName"] = [int]$record.ValueInt
                            Write-Log "[Get-SMBSigningStatus] $side $valueName = $($record.ValueInt) from Registry.pol of $polGuid"
                        }
                    } catch {
                        Write-Log "[Get-SMBSigningStatus] Could not read $($polFile.FullName): $($_.Exception.Message)"
                    }
                }

                # Parse GPOs for SMB Signing settings. The union of both sources: a GPO
                # that sets them only as a registry policy has no GptTmpl.inf at all, and
                # a loop over .inf files never reaches it.
                $candidateGuids = @(@($gptTmplByGuid.Keys) + @($smbRegPolByGpo.Keys) | Select-Object -Unique)
                $totalGPOs = $candidateGuids.Count
                $currentGPOIndex = 0
                foreach ($gpoGUID in $candidateGuids) {
                    $gpo = $gpoByGuid[$gpoGUID]
                    if (-not $gpo) { continue }

                    $currentGPOIndex++
                    if ($totalGPOs -gt $Script:ProgressThreshold) {
                        Show-Progress -Activity "Scanning SMB signing GPO settings" -Current $currentGPOIndex -Total $totalGPOs -ObjectName $gpo.DisplayName
                    }

                    $content = $null
                    if ($gptTmplByGuid.ContainsKey($gpoGUID)) {
                        $content = Get-CachedSYSVOLContent -Path $gptTmplByGuid[$gpoGUID].FullName
                    }
                    # Either source is enough to reach the construction below: a GPO that
                    # sets these values as a registry policy has no GptTmpl.inf at all.
                    if ($content -or $smbRegPolByGpo.ContainsKey($gpoGUID)) {
                        # Get-GptTmplRegistrySection ends the [Registry Values] section at
                        # the next line beginning with '[', not at the next '[' character:
                        # the section is sorted by key, and a logon banner containing a
                        # bracket sits under MACHINE\Software\..., before the four
                        # MACHINE\System\...\Lanman* values read below.
                        $registrySection = $null
                        if ($content) {
                            $registrySection = Get-GptTmplRegistrySection -Content $content
                        }
                        # The four reads below are -match against $null when there is no
                        # section, which is false rather than an error, so one path serves
                        # both sources and the finding is built in one place.
                        if ($registrySection -or $smbRegPolByGpo.ContainsKey($gpoGUID)) {

                            $serverRequire = $null
                            $serverEnable = $null
                            $clientRequire = $null
                            $clientEnable = $null

                            # Server Settings
                            if ($registrySection -match 'MACHINE\\System\\CurrentControlSet\\Services\\LanmanServer\\Parameters\\RequireSecuritySignature.*?=.*?4,(\d+)') {
                                $serverRequire = [int]$Matches[1]
                            }
                            if ($registrySection -match 'MACHINE\\System\\CurrentControlSet\\Services\\LanmanServer\\Parameters\\EnableSecuritySignature.*?=.*?4,(\d+)') {
                                $serverEnable = [int]$Matches[1]
                            }

                            # Client Settings
                            if ($registrySection -match 'MACHINE\\System\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters\\RequireSecuritySignature.*?=.*?4,(\d+)') {
                                $clientRequire = [int]$Matches[1]
                            }
                            if ($registrySection -match 'MACHINE\\System\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters\\EnableSecuritySignature.*?=.*?4,(\d+)') {
                                $clientEnable = [int]$Matches[1]
                            }

                            # Whatever GptTmpl.inf did not say, the registry policy may
                            # have. GptTmpl.inf wins where a GPO carries both: a policy
                            # setting one value twice is a question about that policy, not
                            # about the reading of it.
                            if ($smbRegPolByGpo.ContainsKey($gpoGUID)) {
                                $smbRegPol = $smbRegPolByGpo[$gpoGUID]
                                if ($null -eq $serverRequire -and $smbRegPol.ContainsKey('ServerRequireSecuritySignature')) {
                                    $serverRequire = $smbRegPol['ServerRequireSecuritySignature']
                                }
                                if ($null -eq $serverEnable -and $smbRegPol.ContainsKey('ServerEnableSecuritySignature')) {
                                    $serverEnable = $smbRegPol['ServerEnableSecuritySignature']
                                }
                                if ($null -eq $clientRequire -and $smbRegPol.ContainsKey('ClientRequireSecuritySignature')) {
                                    $clientRequire = $smbRegPol['ClientRequireSecuritySignature']
                                }
                                if ($null -eq $clientEnable -and $smbRegPol.ContainsKey('ClientEnableSecuritySignature')) {
                                    $clientEnable = $smbRegPol['ClientEnableSecuritySignature']
                                }
                            }

                            # If any SMB Signing settings found, add to findings
                            if ($null -ne $serverRequire -or $null -ne $serverEnable -or
                                $null -ne $clientRequire -or $null -ne $clientEnable) {

                                $serverStatus = ConvertTo-SMBSigningStatus -Require $serverRequire -Enable $serverEnable
                                $clientStatus = ConvertTo-SMBSigningStatus -Require $clientRequire -Enable $clientEnable

                                # The four values themselves, for the precedence: each is a
                                # setting of its own, and a policy that sets only one of them
                                # leaves the other to a policy below it.
                                $gpo | Add-Member -NotePropertyName '_ServerRequire' -NotePropertyValue $serverRequire -Force
                                $gpo | Add-Member -NotePropertyName '_ServerEnable' -NotePropertyValue $serverEnable -Force
                                $gpo | Add-Member -NotePropertyName '_ClientRequire' -NotePropertyValue $clientRequire -Force
                                $gpo | Add-Member -NotePropertyName '_ClientEnable' -NotePropertyValue $clientEnable -Force

                                # Get GPO linkage
                                $gpoLinkage = Get-GPOLinkage
                                # Normalize GUID to uppercase for hashtable lookup (Get-GPOLinkage uses uppercase keys)
                                $gpoGUIDUpper = $gpoGUID.ToUpper()

                                # Three-valued. A bare $gpoLinkage[$key] answers $null both
                                # when the map could not be built and when the map is fine but
                                # holds no entry for this GPO - and those two have to be
                                # reported as opposites: the second means "linked nowhere",
                                # which is knowledge. On a $null map the bare index also emits
                                # a "Cannot index into a null array" error record into the host.
                                $links = $null
                                if ($null -ne $gpoLinkage) {
                                    $links = @()
                                    if ($gpoLinkage.ContainsKey($gpoGUIDUpper)) {
                                        $links = @($gpoLinkage[$gpoGUIDUpper])
                                    }
                                }
                                $activeLinks = @()
                                $isDomainWide = $false

                                if ($links) {
                                    $activeLinks = @($links | Where-Object { $_.LinkStatus -ne "Disabled" })
                                    $domainWide = $activeLinks | Where-Object { $_.Scope -eq "Domain" }
                                    $isDomainWide = ($null -ne $domainWide)
                                }

                                # Enrich the native GPO object with SMB Signing attributes
                                $gpo | Add-Member -NotePropertyName "ServerSigning" -NotePropertyValue $serverStatus -Force
                                $gpo | Add-Member -NotePropertyName "ClientSigning" -NotePropertyValue $clientStatus -Force
                                $gpo | Add-Member -NotePropertyName "IsDomainWide" -NotePropertyValue $isDomainWide -Force

                                # Where the policy applies. The full link records, disabled
                                # ones included - the LinkedOUs transformer marks those and
                                # renders an empty list as "Not linked".
                                # Only the unresolved case needs a string: "Not linked" would
                                # be a claim the failed lookup cannot support. Plain
                                # assignment, then an override - an "if" whose branch yields
                                # @() writes nothing and would land the variable as $null.
                                $linkedOUsDisplay = $links
                                if ($null -eq $links) {
                                    $linkedOUsDisplay = 'Unknown - linkage could not be resolved'
                                }
                                $gpo | Add-Member -NotePropertyName "LinkedOUs" -NotePropertyValue $linkedOUsDisplay -Force

                                $gpoStatus = Get-GPOEffectiveStatus -StatusEntry $gpoStatusMap[$gpoGUIDUpper] `
                                    -Scope 'Machine' -Link $links
                                if ($gpoStatus) {
                                    $gpo | Add-Member -NotePropertyName "GPOStatus" -NotePropertyValue $gpoStatus -Force
                                }

                                $Script:smbGpoFindings += $gpo
                            }
                        }
                    }
                }
                if ($totalGPOs -gt $Script:ProgressThreshold) {
                    Show-Progress -Activity "Scanning SMB signing GPO settings" -Completed
                }
            }

            $gpoFindings = $Script:smbGpoFindings
            $Script:smbGpoFindings = $null
            $sysvolAccessible = $Script:sysvolAccessible
            $Script:sysvolAccessible = $null

            # Check if SYSVOL was accessible
            if (-not $sysvolAccessible) {
                if ((Test-SysvolAccessible) -eq $false) {
                    Show-Line "Skipped - SYSVOL not accessible" -Class Hint
                } else {
                    Show-Line "SYSVOL access failed - the GPO configuration for SMB Signing was not analyzed" -Class Finding
                }
                return
            }

            # On every path below, the one without a single signing policy included: a folder,
            # a file or a redirected policy that was not read can set either half anywhere.
            $coverageIncomplete = [bool](Show-SYSVOLCoverageNote -FileFilter @('GptTmpl.inf', 'Registry.pol'))
            $coverageText = "Not every GPO could be read (see above) - one left out may override the values below"

            if ($gpoFindings -and @($gpoFindings).Count -gt 0) {
                $gpoLinkageForEff = Get-GPOLinkage

                # Where each policy sits in the contest for the domain controllers, and how
                # it ranks there - see Get-GPODCPrecedence for the five scopes, including
                # why Unknown and NotLinked have to stay apart.
                foreach ($gpoFinding in $gpoFindings) {
                    $guid = $gpoFinding.Name.ToUpper()
                    $linksEff = $null
                    if ($null -ne $gpoLinkageForEff) {
                        $linksEff = @()
                        if ($gpoLinkageForEff.ContainsKey($guid)) { $linksEff = @($gpoLinkageForEff[$guid]) }
                    }
                    $precedence = Get-GPODCPrecedence -Link $linksEff
                    $precScope = $precedence.Scope

                    $gpoFinding | Add-Member -NotePropertyName '_PrecedenceScope' -NotePropertyValue $precScope -Force
                    $gpoFinding | Add-Member -NotePropertyName '_PrecedenceRank' -NotePropertyValue $precedence.Rank -Force
                    $gpoFinding | Add-Member -NotePropertyName '_PrecedenceOrder' -NotePropertyValue $precedence.Order -Force
                    $gpoFinding | Add-Member -NotePropertyName '_HasAnyLink' -NotePropertyValue $precedence.HasAnyLink -Force
                    $gpoFinding | Add-Member -NotePropertyName '_IsEffective' -NotePropertyValue $false -Force

                    # A server-side value nobody set does not mean the same thing on a
                    # domain controller as on a member server: the Default Domain
                    # Controllers Policy requires server-side signing; a member server
                    # before Windows Server 2025 has it enabled but not required - the
                    # state a relay needs.
                    #
                    # Only the server side is qualified. The client default is "not
                    # required" on every role up to Windows 11 24H2 - SYSVOL and NETLOGON
                    # aside, which are hardened separately - so a DC-linked policy that is
                    # silent about the client half says nothing reassuring.
                    #
                    # NotLinked and Unknown keep the bare wording on purpose: a policy
                    # that reaches no machine, or whose links could not be resolved, has
                    # no role to be read against.
                    if ($gpoFinding.ServerSigning -eq 'Not configured') {
                        if ($precScope -eq 'DomainControllers') {
                            $gpoFinding.ServerSigning = 'Not configured (DC default: required)'
                        } elseif ($precScope -in @('Domain', 'OtherOU', 'Site', 'Blocked')) {
                            $gpoFinding.ServerSigning = 'Not configured (not required before Server 2025)'
                        }
                    }
                }

                # Precedence is per setting, not per policy: each value comes from the
                # highest-ranked policy that sets it, and a policy that leaves one unset
                # does not override another policy's value for it. Unset server values carry
                # the role qualifier from above and still count as unset.
                $smbSettings = @(
                    @{ Property = 'ServerSigning'; Label = 'server signing' }
                    @{ Property = 'ClientSigning'; Label = 'client signing' }
                )
                # Require and Enable are two settings: a policy above the Default Domain
                # Controllers Policy that sets only EnableSecuritySignature leaves its
                # RequireSecuritySignature in force. Each is decided on its own, and the
                # status in force - and the policy it is credited to - built from the winners.
                $smbRawSettings = @(
                    @{ Property = '_ServerRequire'; Label = 'server require' }
                    @{ Property = '_ServerEnable';  Label = 'server enable' }
                    @{ Property = '_ClientRequire'; Label = 'client require' }
                    @{ Property = '_ClientEnable';  Label = 'client enable' }
                )
                $dcSigning = Resolve-SMBSigningWinner -RawWinner (
                    Resolve-GPOSettingPrecedence -Finding $gpoFindings -Setting $smbRawSettings -GPOStatusMap $gpoStatusMap)
                $settingWinners = $dcSigning.Winner

                # The verdict goes out as a sentence. In the contest it names which of the
                # policy's settings are in force and who overrides the rest; elsewhere it
                # keeps the wording that tells "applies on its OUs", "linked nowhere" and
                # "every link disabled" apart. A policy that reaches no machine is never in
                # force, however its settings read.
                foreach ($gpoFinding in $gpoFindings) {
                    if ($gpoFinding._PrecedenceScope -in @('DomainControllers', 'Domain', 'Site')) {
                        $winsSomething = @($smbSettings | Where-Object {
                            [object]::ReferenceEquals($settingWinners[$_.Property], $gpoFinding)
                        }).Count -gt 0
                        $gpoFinding._IsEffective = $winsSomething
                        $effectiveText = Get-GPOSettingPrecedenceText -Finding $gpoFinding -Setting $smbSettings -Winner $settingWinners
                    } else {
                        $gpoFinding._IsEffective = ($gpoFinding._PrecedenceScope -in @('OtherOU', 'Blocked'))
                        $effectiveText = Get-GPOEffectiveSettingText -Scope $gpoFinding._PrecedenceScope `
                            -IsEffective $gpoFinding._IsEffective -HasAnyLink $gpoFinding._HasAnyLink
                    }
                    $gpoFinding | Add-Member -NotePropertyName 'EffectiveSetting' -NotePropertyValue $effectiveText -Force
                }

                # A signing setting in a policy that is not linked or not enabled reaches no
                # machine. Held back rather than dropped - see Show-GPOInactiveSummary.
                # GuidProperty is Name: these are native GPO objects, and that is what a
                # GPO's GUID is called in the directory.
                $split = Split-GPOFindingByReach -Finding $gpoFindings -GPOStatusMap $gpoStatusMap `
                    -GPOLinkage $gpoLinkageForEff -Scope 'Machine' -GuidProperty 'Name'

                $shown = if ($IncludeInactive) { @($gpoFindings) } else { @($split.Active) }

                # The count of the held-back policies first, as fine print, then the
                # headline and the active ones, then the held-back policies by name.
                Show-GPOInactiveSummary -Unlinked $split.Unlinked -Disabled $split.Disabled `
                    -Dormant $split.Dormant -Listed:$IncludeInactive

                if (@($shown).Count -gt 0) {
                    Show-Line "Found SMB Signing configuration in $(@($shown).Count) GPO(s):" -Class Hint
                } else {
                    # Every policy that configures signing is dormant, which leaves every
                    # machine on the OS default - the same exposure as configuring nothing.
                    Show-Line "No SMB Signing configuration is deployed by a policy that is linked and enabled" -Class Finding
                }

                foreach ($gpoFinding in $shown) {
                    $gpoFinding | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'SMBSigning' -Force

                    if (@($split.Inactive) -contains $gpoFinding) {
                        Show-Object $gpoFinding -Class Note
                    } else {
                        Show-Object $gpoFinding -Class Hint
                    }
                }

                # The dormant policies by name, after the ones that apply.
                Show-GPOInactiveGroups -Dormant $split.Dormant -Listed:$IncludeInactive

                # What is in force on the domain controllers, value by value, and which
                # policy each comes from. Not without the linkage - every policy is then
                # Unknown, and "Not configured" for both halves would be a claim the failed
                # lookup cannot support. An unset server half stays plain "Not configured":
                # nothing linked to the domain controllers sets it, so the role qualifier
                # the rows above carry - the Domain Controllers default - is not in force.
                if ($null -ne $gpoLinkageForEff) {
                    $posture = [PSCustomObject]@{
                        ServerSigning = $dcSigning.Status['ServerSigning']
                        ClientSigning = $dcSigning.Status['ClientSigning']
                        decidedBy     = Get-GPOSettingPostureSource -Setting $smbSettings -Winner $settingWinners
                    }
                    $posture | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'EffectiveSMBSigning' -Force

                    # The class of the worst value in force, on the scale the value
                    # triggers use.
                    # Server signing Optional is not required either, the same for SMB2 and SMB3
                    # as Disabled.
                    $postureClasses = @(
                        switch ($posture.ServerSigning) { 'Required' { 'Secure' } 'Disabled' { 'Finding' } 'Optional' { 'Finding' } default { 'Hint' } }
                        switch ($posture.ClientSigning) { 'Required' { 'Secure' } 'Disabled' { 'Finding' } default { 'Hint' } }
                    )
                    $postureClass = if ($postureClasses -contains 'Finding') { 'Finding' } elseif ($postureClasses -contains 'Hint') { 'Hint' } else { 'Secure' }
                    # The precedence ran over the policies that were read; one left out may
                    # outrank them.
                    if ($coverageIncomplete -and $postureClass -eq 'Secure') { $postureClass = 'Note' }

                    # A card of its own, so its type's title and help are the ones shown.
                    Show-SubHeader "Checking which SMB signing values are in force on the domain controllers..." -ObjectType "EffectiveSMBSigning"
                    if ($coverageIncomplete) { Show-Line $coverageText -Class Note }
                    Show-Line "In force on the domain controllers, by policy precedence:" -Class $postureClass
                    Show-Object $posture -Class $postureClass
                }

                # The member computers' side. A policy reaches member servers and clients
                # through a link outside the Domain Controllers OU - at the domain root, on a
                # site or on another OU. When none of those requires server-side signing, a
                # member server signs as its Windows version does by default, or as a
                # weakening policy sets it: not required either way, which is the state an
                # SMB relay needs - a finding, whatever the domain controllers require. A
                # domain-wide policy that sets client signing alone leaves them as exposed.
                #
                # Not without the linkage, and not when no policy reaches a machine at all:
                # the headline above already says every machine is left on the default.
                # The values are what a member computer in an OU without a signing policy of
                # its own gets - from the domain root and its site, by precedence. A policy
                # on an OU reaches some members only: one that weakens signing is named
                # below, one that requires it is named on this object.
                #
                # Over the policies that actually reach a machine. $gpoFindings is every
                # policy that carries a signing value, dormant ones included: a disabled or
                # unlinked GPO is not an insecure configuration, and it is not a covering one.
                $reaching = @($split.Active)
                $gpoLinkage = Get-GPOLinkage
                $memberWinners = @{}
                if ($null -ne $gpoLinkage -and $reaching.Count -gt 0) {
                    $memberReaching = @($reaching | Where-Object {
                        $memberLinks = $null
                        if ($gpoLinkage.ContainsKey($_.Name.ToUpper())) { $memberLinks = $gpoLinkage[$_.Name.ToUpper()] }
                        @(@($memberLinks) | Where-Object {
                            $_ -and $_.LinkStatus -ne 'Disabled' -and "$($_.DistinguishedName)" -notmatch 'OU=Domain Controllers'
                        }).Count -gt 0
                    })
                    $memberRequired = @($memberReaching | Where-Object { $_.ServerSigning -eq 'Required' })
                    # Also for the policies that weaken signing below, card or not.
                    $memberSigning = Resolve-SMBSigningWinner -RawWinner (
                        Resolve-GPOMemberBaselinePrecedence -Finding $memberReaching -Setting $smbRawSettings -Linkage $gpoLinkage -GPOStatusMap $gpoStatusMap)
                    $memberWinners = $memberSigning.Winner

                    # The domain root and the sites decide the card: a policy there that requires
                    # server signing, and wins, covers every member. One on an OU covers that OU
                    # only - named on the card, a Hint then, since this check does not know
                    # whether any computer is outside those OUs (user decision). CN=Computers,
                    # where a join puts a computer, takes no policy link at all.
                    $baselineRequired = $memberSigning.Status['ServerSigning'] -eq 'Required'
                    $requiredOn = @(foreach ($policy in $memberRequired) {
                        foreach ($link in @($gpoLinkage[$policy.Name.ToUpper()])) {
                            if ($link -and $link.LinkStatus -ne 'Disabled' -and $link.Scope -eq 'OU' -and
                                "$($link.DistinguishedName)" -notmatch 'OU=Domain Controllers') {
                                "$($link.DistinguishedName) ($($policy.DisplayName))"
                            }
                        }
                    })

                    if (-not $baselineRequired) {
                        $memberClass = 'Finding'
                        $notRequired = 'Not required'
                        if ($requiredOn.Count -gt 0) {
                            $memberClass = 'Hint'
                            $notRequired = 'Not required except in the OUs that require it'
                        }
                        # The winner can only weaken here: a winning Required keeps this block
                        # from running.
                        $memberServer = "$notRequired (Windows default before Server 2025)"
                        if ($memberWinners['ServerSigning']) {
                            $memberServer = "$notRequired ($($memberSigning.Status['ServerSigning']) by policy)"
                        }
                        $memberClient = 'Not configured'
                        if ($memberWinners['ClientSigning']) {
                            $memberClient = $memberSigning.Status['ClientSigning']
                        }
                        # Short; what is not read here is the card's to say.
                        $memberSource = Get-GPOSettingPostureSource -Setting $smbSettings -Winner $memberWinners
                        if (@($memberSource).Count -eq 1 -and [string]$memberSource -eq 'None') {
                            $memberSource = 'None (nothing at the domain root or on a site sets signing)'
                            if ($memberReaching.Count -eq 0) {
                                $memberSource = 'None (signing is set on the DC OU only)'
                            }
                        }
                        $memberPosture = [PSCustomObject]@{
                            ServerSigning = $memberServer
                            ClientSigning = $memberClient
                            decidedBy     = $memberSource
                        }
                        if ($requiredOn.Count -gt 0) {
                            $memberPosture | Add-Member -NotePropertyName 'requiredOn' -NotePropertyValue $requiredOn -Force
                        }
                        $memberPosture | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'EffectiveSMBSigningMembers' -Force
                        Show-SubHeader "Checking which SMB signing values are in force on member servers and clients..." -ObjectType "EffectiveSMBSigningMembers"
                        if ($coverageIncomplete) { Show-Line $coverageText -Class Note }
                        Show-Line "In force on member servers and clients:" -Class $memberClass
                        Show-Object $memberPosture -Class $memberClass
                    }
                }

                # The policies that weaken signing: server signing Disabled or Optional
                # (allows relay attacks), client signing only where explicitly Disabled. One
                # object each, with what it sets and on which OUs.
                #
                # A weak value counts where it is in force: on the domain controllers when it
                # wins their contest, on member computers when it wins at the domain root and
                # the sites, and on an OU the policy is linked to - precedence among OU links
                # is not decided, so such a link counts. A value that loses everywhere it
                # reaches weakens nothing. Without the linkage nothing is decided, and every
                # weak value counts.
                $weakeningGPOs = @(
                    foreach ($policy in $reaching) {
                        $weakProperties = @()
                        if ($policy.ServerSigning -in @('Disabled', 'Optional')) { $weakProperties += 'ServerSigning' }
                        if ($policy.ClientSigning -eq 'Disabled') { $weakProperties += 'ClientSigning' }
                        if ($weakProperties.Count -eq 0) { continue }

                        $inForce = ($null -eq $gpoLinkage)
                        if (-not $inForce) {
                            $memberOULinks = @(@($gpoLinkage[([string]$policy.Name).ToUpper()]) | Where-Object {
                                $_ -and $_.LinkStatus -ne 'Disabled' -and $_.Scope -eq 'OU' -and
                                "$($_.DistinguishedName)" -notmatch 'OU=Domain Controllers'
                            })
                            $winsWeakValue = @($weakProperties | Where-Object {
                                [object]::ReferenceEquals($settingWinners[$_], $policy) -or
                                [object]::ReferenceEquals($memberWinners[$_], $policy)
                            }).Count -gt 0
                            $inForce = ($memberOULinks.Count -gt 0 -or $winsWeakValue)
                        }
                        if ($inForce) { $policy }
                    }
                )

                if ($weakeningGPOs.Count -gt 0) {
                    Show-SubHeader "Checking for policies that weaken SMB signing..." -ObjectType "SMBSigningWeakened"
                    Show-Line "Found $($weakeningGPOs.Count) GPO(s) that weaken SMB signing:" -Class Finding
                    foreach ($gpoFinding in $weakeningGPOs) {
                        $weakening = [PSCustomObject]@{
                            displayName   = $gpoFinding.DisplayName
                            Name          = $gpoFinding.Name
                            ServerSigning = $gpoFinding.ServerSigning
                            ClientSigning = $gpoFinding.ClientSigning
                            LinkedOUs     = $gpoFinding.LinkedOUs
                        }
                        $weakening | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'SMBSigningWeakened' -Force
                        Show-Object $weakening -Class Finding
                    }
                }

            } else {
                Show-Line "No SMB Signing configuration found in any GPO - computers rely on OS defaults (varies by Windows version)" -Class Finding
            }

        } catch {
            Write-Log "[Get-SMBSigningStatus] Error: $_" -Level Error
            Show-Line "Error during check - the SMB signing configuration could not be evaluated: $(Format-adPEASError $_)" -Class Finding
        }
    }

    end {
        Write-Log "[Get-SMBSigningStatus] Check completed"
    }
}

<#
.SYNOPSIS
    Names the SMB signing state one half (server or client) is left in by its Require and
    Enable values.

.DESCRIPTION
    Required when RequireSecuritySignature is 1, Optional when only EnableSecuritySignature
    is, Disabled when one of them is set to 0 and neither to 1, Not configured when neither
    is set.

.NOTES
    Internal helper function
#>
function ConvertTo-SMBSigningStatus {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        $Require,

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        $Enable
    )

    if ($null -eq $Require -and $null -eq $Enable) { return 'Not configured' }
    if ($Require -eq 1) { return 'Required' }
    if ($Enable -eq 1) { return 'Optional' }
    if ($Require -eq 0 -or $Enable -eq 0) { return 'Disabled' }
    return 'Not configured'
}

<#
.SYNOPSIS
    Builds the SMB signing state in force from the winners of the four raw values.

.DESCRIPTION
    Takes what Resolve-GPOSettingPrecedence or Resolve-GPOMemberBaselinePrecedence decided
    for _ServerRequire, _ServerEnable, _ClientRequire and _ClientEnable, and returns the
    status of each half together with the policy it is credited to: the policy whose
    Require value wins when that value is set, since it alone makes the half required or
    keeps it from being required; otherwise the policy whose Enable value wins.

.OUTPUTS
    [hashtable] @{ Status = @{ ServerSigning; ClientSigning }; Winner = @{ ServerSigning;
    ClientSigning } } - Winner holds a policy only for a half some policy configures.

.NOTES
    Internal helper function
#>
function Resolve-SMBSigningWinner {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [hashtable]$RawWinner
    )

    if ($null -eq $RawWinner) { $RawWinner = @{} }
    $status = @{}
    $winner = @{}
    foreach ($half in @(
            @{ Property = 'ServerSigning'; Require = '_ServerRequire'; Enable = '_ServerEnable' }
            @{ Property = 'ClientSigning'; Require = '_ClientRequire'; Enable = '_ClientEnable' })) {
        $requirePolicy = $RawWinner[$half.Require]
        $enablePolicy = $RawWinner[$half.Enable]
        $requireValue = $null
        $enableValue = $null
        if ($requirePolicy) { $requireValue = $requirePolicy.($half.Require) }
        if ($enablePolicy) { $enableValue = $enablePolicy.($half.Enable) }

        $status[$half.Property] = ConvertTo-SMBSigningStatus -Require $requireValue -Enable $enableValue
        if ($requirePolicy) {
            $winner[$half.Property] = $requirePolicy
        } elseif ($enablePolicy) {
            $winner[$half.Property] = $enablePolicy
        }
    }
    return @{ Status = $status; Winner = $winner }
}
