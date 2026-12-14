function Get-GPOUserRightsAssignment {
    <#
    .SYNOPSIS
    Reports where a GPO departs from the Windows defaults for a sensitive user right.

    .DESCRIPTION
    Parses the [Privilege Rights] section of GptTmpl.inf in every GPO and compares the
    holders it assigns against the set Windows ships, from the table in adPEAS-UserRights.

    Why a comparison rather than a list: the [Privilege Rights] section is absolute, not
    additive. The principals a GPO lists for a right become the complete set of holders on
    every machine the policy reaches. The GPO's list and the default list are therefore two
    descriptions of the same thing, and the difference between them is what an auditor
    needs - in both directions.

      Added   - holders beyond the Windows default. The escalation risk, and the finding.
      Removed - default holders the GPO drops. Usually deliberate hardening, occasionally
                an operational foot-gun; reported as a note, never as a finding.

    Only the Added direction is listed by default. adPEAS looks for a right granted to
    somebody who should not have it, and a GPO that takes Backup Operators off
    SeDebugPrivilege is the opposite of that: worth knowing it happened, nothing to act on.
    An assignment that only removes holders is therefore counted in one line and not printed,
    the same treatment as one that matches the default exactly; -IncludeDefaults lists both.
    Nine blocks of hardening printed ahead of two real findings is how that line was reached.

    A finding that does have additions still carries its RemovedFromDefault row. There the
    removals are not a separate claim but the rest of that right's holder set, and reading
    "svc_backup added" without seeing that Administrators was removed in the same breath
    would describe the wrong configuration.

    This replaces a filter on the identity of the holder, which asked the wrong question
    and failed both ways round. Backup Operators holding SeDebugPrivilege is not a Windows
    default and is a clean path to SYSTEM - and it was suppressed, because the group looked
    privileged. Meanwhile which principals hold a right by default depends on the right,
    not on how privileged the holder looks, and no identity list can express that.

    Member servers and domain controllers have different defaults, so the comparison uses
    the ones for the machines the GPO actually reaches: the Default Domain Controllers
    Policy and anything linked to the Domain Controllers OU are measured against the domain
    controller set, everything else against the member set, and a policy reaching both is
    measured against the union.

    Severity comes from the right's own tier, raised to a finding when a deviating holder
    is a broad group - Everyone, Authenticated Users, Domain Users - because a right that
    everybody holds is not a delegation, it is a configuration accident.

    A right with no documented default in the table is not guessed at. The check falls back
    to the identity filter for that one right and says so on the finding, so the gap is
    visible rather than silently decided. SeServiceLogonRight is the case that matters:
    what holds it depends on which products are installed.

    Also reported: whether the GPO currently applies at all. A deviation in a policy whose
    computer configuration is switched off, or that is linked nowhere, is real and worth
    cleaning up but is not reaching a machine today - and it used to read exactly like one
    that is.

    Every other right a policy assigns is not judged - a right outside the table, such as
    "Access this computer from the network". Such assignments are counted, so that "every
    right matches the default" is not read as "nothing else is assigned", and
    -IncludeUnknown lists them. The five deny rights are not counted among them:
    Get-GPOLogonRestrictions reads those.

    Requires SMB access to \\domain\SYSVOL.

    .PARAMETER Domain
    Target domain (optional, uses current domain if not specified)

    .PARAMETER Server
    Domain Controller to query (optional, uses auto-discovery if not specified)

    .PARAMETER Credential
    PSCredential object for authentication (optional, uses current user if not specified)

    .PARAMETER IncludeInactive
    Also lists the findings on policies that are not linked or not enabled, as notes.
    Without it they are counted and the policies named.

    .PARAMETER IncludeDefaults
    Also report the assignments that are not a deviation in the direction this check looks:
    the ones that match the Windows default exactly, and the ones that only remove default
    holders. Off by default - together they are the majority of what a domain contains, and
    none of them grants anybody anything.

    .PARAMETER IncludeUnknown
    List the assignments of rights the check does not judge, one object per policy file.
    Without it they are counted only.

    .PARAMETER IncludePrivileged
    An alias of -IncludeDefaults. Invoke-adPEAS -IncludePrivileged passes it on.

    .EXAMPLE
    Get-GPOUserRightsAssignment

    .EXAMPLE
    Get-GPOUserRightsAssignment -IncludeDefaults

    .NOTES
    Category: Rights
    Author: Alexander Sturz (@_61106960_)
    Reference: https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/user-rights-assignment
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
        [Alias('IncludePrivileged')]
        [switch]$IncludeDefaults,

        [Parameter(Mandatory=$false)]
        [switch]$IncludeInactive,

        [Parameter(Mandatory=$false)]
        [switch]$IncludeUnknown
    )

    begin {
        Write-Log "[Get-GPOUserRightsAssignment] Starting check"
    }

    process {
        try {
            # Connection parameters only - IncludeDefaults is ours.
            $CredParams = @{}
            if ($Domain) { $CredParams['Domain'] = $Domain }
            if ($Server) { $CredParams['Server'] = $Server }
            if ($Credential) { $CredParams['Credential'] = $Credential }

            if (-not (Ensure-LDAPConnection @CredParams)) {
                return
            }

            Show-SubHeader "Comparing GPO user rights against the Windows defaults..." -ObjectType "GPOUserRights"

            $gpos = @(Get-DomainGPO @CredParams)
            if ($gpos.Count -eq 0) {
                Show-Line "No GPOs found" -Class "Note"
                return
            }

            $gpoLinkage = Get-GPOLinkage
            $gpoStatusMap = Get-GPOStatusMap -GPO $gpos
            $domainFQDN = $Script:LDAPContext.Domain
            $dcServer = $Script:LDAPContext.Server
            $domainDN = $Script:LDAPContext.DomainDN

            # Closure-visible state
            $showDefaults = [bool]$IncludeDefaults
            $linkage = $gpoLinkage
            $statusMap = $gpoStatusMap
            $dcOU = if ($domainDN) { "OU=Domain Controllers,$domainDN" } else { $null }
            $Script:gpoUserRightsFindings = @()
            $Script:gpoUserRightsUnjudged = [System.Collections.ArrayList]::new()

            # Records whether the Policies path was actually read. Without it an empty
            # result cannot be told apart from a scan that never ran, and the check
            # reported a failed SMB access as a clean domain. Cleared inline below.
            $Script:gpoUserRightsSysvolScanned = $false

            Invoke-SMBAccess -Description "Scanning GPO user rights assignments" -ScriptBlock {
                $sysvolPath = "\\$dcServer\SYSVOL\$domainFQDN\Policies"
                if (-not (Test-Path $sysvolPath)) {
                    Write-Log "[Get-GPOUserRightsAssignment] SYSVOL path not accessible: $sysvolPath"
                    return
                }

                $Script:gpoUserRightsSysvolScanned = $true

                # Iterate the cached SYSVOL listing instead of probing a constructed path per
                # GPO: most GPOs have no GptTmpl.inf, so per-GPO probing costs one SMB round
                # trip each for a file that usually does not exist.
                $gptTmplFiles = @(Get-CachedSYSVOLFiles -Filter "GptTmpl.inf")

                $gpoByGuid = @{}
                foreach ($g in $gpos) {
                    if ($g.Name) { $gpoByGuid[([string]$g.Name).ToUpper()] = $g }
                }

                $totalGPOs = $gptTmplFiles.Count
                $currentGPOIndex = 0
                foreach ($file in $gptTmplFiles) {
                    $gpoGUIDKey = Get-GPOFileGUID -File $file
                    if (-not $gpoGUIDKey) { continue }
                    $gpoGUIDKey = $gpoGUIDKey.ToUpper()
                    $gpo = $gpoByGuid[$gpoGUIDKey]
                    if (-not $gpo) { continue }

                    # [Privilege Rights] is a Computer Configuration section, and its file
                    # is {GUID}\MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf. A GPO can
                    # carry a second GptTmpl.inf under USER\: read as a privilege assignment,
                    # it would reach every machine the policy reaches, and where both files
                    # named the same right the GPO would show twice for it.
                    if ((Get-GPORelativePath -Path $file.FullName) -notmatch '(?i)^MACHINE\\') { continue }

                    $currentGPOIndex++
                    if ($totalGPOs -gt $Script:ProgressThreshold) {
                        Show-Progress -Activity "Scanning GPO user rights assignments" -Current $currentGPOIndex -Total $totalGPOs -ObjectName $gpo.displayName
                    }

                    $content = Get-CachedSYSVOLContent -Path $file.FullName
                    if (-not $content) { continue }
                    $section = Get-GptTmplSection -Content $content -Name 'Privilege Rights'
                    if (-not $section) { continue }

                    # ----- Where this policy applies -----
                    #
                    # The full link records go to the display, disabled ones included: the
                    # LinkedOUs transformer marks those with "(link disabled)", and dropping
                    # them here meant a policy whose only link is switched off looked exactly
                    # like one that was never linked at all. The active subset still decides
                    # which baseline applies, because a disabled link reaches no machine.
                    # $null only when the linkage was never resolved. A GUID that is simply
                    # absent from a resolved map means no links, which is @() - and
                    # @($linkage[$missingKey]) would be an array holding one $null.
                    $links = $null
                    if ($linkage) {
                        $links = @()
                        if ($linkage.ContainsKey($gpoGUIDKey)) { $links = @($linkage[$gpoGUIDKey]) }
                    }
                    $activeLinks = @()
                    if ($links) {
                        $activeLinks = @($links | Where-Object { $_.LinkStatus -ne "Disabled" })
                    }

                    # ----- Which default set to measure against -----
                    #
                    # The Default Domain Controllers Policy carries a well-known GUID, and
                    # any policy linked at or below the Domain Controllers OU reaches a DC
                    # as well. A domain-wide link reaches both kinds of machine, so both
                    # baselines count and the union is what is expected. An unlinked policy
                    # is measured against the member set, the stricter of the two. Shared
                    # with Get-GPOLogonRestrictions.
                    $machineReach = Get-GPOMachineScope -GPOGUID $gpoGUIDKey -ActiveLink $activeLinks -DomainControllersOU $dcOU
                    $scopes = @($machineReach.Scopes)
                    $machineScope = $machineReach.Text

                    # ----- Compare every right the table knows -----
                    foreach ($right in $Script:UserRightsBaseline.Keys) {
                        # [ \t] around the '=', not \s: \s matches a newline. A right that is
                        # present but assigned to nobody - "SeCreateTokenPrivilege =" - let
                        # \s* swallow the line break, and (.+) then captured the whole next
                        # line as the principal list.
                        #
                        # [^\r\n]* rather than (.+): the value ends at the line, and an
                        # emptied right captures nothing - which is a real statement, because
                        # an emptied right removes every default holder.
                        $pattern = '(?im)^[ \t]*' + [regex]::Escape($right) + '[ \t]*=[ \t]*([^\r\n]*)'
                        $m = [regex]::Match($section, $pattern)
                        if (-not $m.Success) { continue }

                        # Resolve every token to a SID. GptTmpl.inf almost always writes *SID,
                        # but a hand-edited file can carry a name, and the comparison below is
                        # SID based - a name reaching it unresolved would count as a deviation
                        # against a baseline written in SIDs.
                        $holderSIDs = @()
                        $unresolved = @()
                        $localAccounts = @()
                        foreach ($token in ($m.Groups[1].Value -split ',')) {
                            $raw = $token.Trim().TrimStart('*')
                            if ([string]::IsNullOrWhiteSpace($raw)) { continue }

                            if ($raw -match '^S-1-') {
                                $holderSIDs += $raw
                                continue
                            }

                            $resolved = $null
                            try { $resolved = ConvertTo-SID -Identity $raw } catch { }
                            # "Administrator" without a domain is each member computer's own
                            # -500 there. A policy that also reaches the domain controllers is
                            # read for its member computers.
                            if ($resolved -and $machineReach.ReachesMember -and
                                (Test-IsMemberLocalTwinName -Name $raw -SID $resolved -DomainSID ([string]$Script:LDAPContext.DomainSID))) {
                                $localAccounts += $raw
                                continue
                            }
                            if ($resolved) { $holderSIDs += $resolved } else { $unresolved += $raw }
                        }

                        $comparison = Compare-UserRightAssignment -Right $right -HolderSID $holderSIDs -Scope $scopes `
                            -DomainSID $Script:LDAPContext.DomainSID
                        if (-not $comparison) { continue }

                        # A right with no documented default falls back to the identity
                        # filter rather than calling every holder a deviation.
                        $added = @($comparison.Added)
                        if (-not $comparison.HasBaseline) {
                            $added = @($added | Where-Object {
                                -not ((Test-IsPrivilegedSID -SID $_) -or
                                      [bool](Test-IsPrivilegedRID -SID $_) -or
                                      ($Script:OperatorSIDs -contains $_) -or
                                      (Test-IsWellKnownServiceSID -SID $_))
                            })
                        }

                        $removed = @($comparison.Removed)

                        # An unresolvable name cannot be compared, so it is reported rather
                        # than dropped - silently discarding a holder is the one outcome a
                        # rights check must not produce.
                        $hasDeviation = ($added.Count -gt 0) -or ($removed.Count -gt 0) -or ($unresolved.Count -gt 0) -or ($localAccounts.Count -gt 0)
                        if (-not $hasDeviation -and -not $showDefaults) { continue }

                        $addedNames = @($added | ForEach-Object { ConvertFrom-SID -SID $_ })
                        if ($unresolved.Count -gt 0) {
                            $addedNames += @($unresolved | ForEach-Object { "$_ [unresolved]" })
                        }
                        if ($localAccounts.Count -gt 0) {
                            $addedNames += @($localAccounts | ForEach-Object { "$_ (local account)" })
                        }
                        $removedNames = @($removed | ForEach-Object { ConvertFrom-SID -SID $_ })

                        # A broad group holding a sensitive right is not a delegation, it is
                        # a configuration accident, and it outranks the right's own tier.
                        $anyBroad = $false
                        foreach ($sid in $added) {
                            if (Test-IsBroadTrustee -SID $sid) {
                                $anyBroad = $true
                                break
                            }
                        }

                        # Exchange grants its own servers rights on the domain controllers
                        # at setup, and they cannot be taken away without breaking Exchange.
                        # Get-DangerousOUPermissions already renders such a group as
                        # Attention rather than as a finding; this is the same judgement for
                        # the same groups.
                        #
                        # Only when EVERY holder beyond the default is such a group. One
                        # ordinary account added beside Exchange is a finding on its own and
                        # must not be covered by the exemption.
                        $allExchange = $false
                        if ($added.Count -gt 0) {
                            $nonExchange = @($added | Where-Object {
                                -not (Test-IsExchangeServiceGroup -Identity $_).IsExchangeService
                            })
                            $allExchange = (@($nonExchange).Count -eq 0)
                        }

                        $severity = if ($added.Count -eq 0 -and $unresolved.Count -eq 0 -and $localAccounts.Count -eq 0) {
                            # Only default holders removed. Hardening more often than not,
                            # and never something to raise as an exposure.
                            'Note'
                        } elseif ($anyBroad) {
                            # Breadth first: a broad group beside Exchange is still a
                            # configuration accident, and the wider statement wins.
                            'Finding'
                        } elseif ($allExchange) {
                            # 'Hint', not 'Attention'. _severity is handed straight to
                            # Show-Object -Class, whose ValidateSet is
                            # Finding/Hint/Note/Secure/Standard - so Attention threw and the
                            # check's own try/catch turned that into 'Error during check',
                            # losing every finding in the domain. Get-DangerousOUPermissions
                            # can use the word because it keeps it in the object's own
                            # dangerousRightsSeverity and lets the renderer map it; here the
                            # value IS the render class. Hint is the colour Attention renders
                            # as in either case, and the holders stay in
                            # GrantedBeyondDefault so the reader sees who it is.
                            'Hint'
                        } else {
                            $comparison.Tier
                        }

                        $finding = [PSCustomObject]@{
                            GPOName              = $gpo.displayName
                            GPOGUID              = $gpo.Name
                            GPOPath              = $gpo.gPCFileSysPath
                            SourceFile           = Get-GPORelativePath -Path $file.FullName
                            UserRight            = $right
                            UserRightName        = $comparison.Name
                            WhyItMatters         = $comparison.Why
                            AppliesTo            = $machineScope
                            GrantedBeyondDefault = $addedNames
                            RemovedFromDefault   = $removedNames
                            LinkedOUs            = $(if ($null -eq $links) { 'Unknown - linkage could not be resolved' } else { $links })
                            _severity            = $severity
                        }

                        # On LinkedOUs, the links that reach a domain controller - a fact
                        # without a verdict. The baseline above keeps its own, coarser
                        # reading of where the policy applies.
                        Add-GPODomainControllerReach -Object $finding -Reach (Get-GPODomainControllerReachDetail -Link $links -GPOGUID $gpo.Name)
                        Add-GPOConditionRow -Object $finding -GPOGUID $gpo.Name

                        # A right without a documented default needs no row of its own saying
                        # so: only two rights have none, and the card of each - the tooltip of
                        # GrantedBeyondDefault - says how its holders were filtered. The row
                        # was one long sentence on the console.

                        $gpoStatus = Get-GPOEffectiveStatus -StatusEntry $statusMap[$gpoGUIDKey] `
                            -Scope 'Machine' -Link $(if ($null -eq $linkage) { $null } else { $links })
                        if ($gpoStatus) {
                            $finding | Add-Member -NotePropertyName 'GPOStatus' -NotePropertyValue $gpoStatus -Force
                        }

                        $Script:gpoUserRightsFindings += $finding
                    }

                    # ----- What the table does not judge -----
                    #
                    # Every other right the section assigns: counted, so that "every right
                    # matches the default" is not read as "nothing else is assigned", and
                    # listed with -IncludeUnknown. A deny right is not among them -
                    # Get-GPOLogonRestrictions reads those for what they protect.
                    foreach ($assignment in [regex]::Matches($section, '(?im)^[ \t]*(Se[A-Za-z]+)[ \t]*=[ \t]*([^\r\n]*)')) {
                        $assignedRight = $assignment.Groups[1].Value
                        if ($Script:UserRightsBaseline.Contains($assignedRight)) { continue }
                        if ($Script:LogonDenyRights.Contains($assignedRight)) { continue }
                        $holders = @()
                        foreach ($token in ($assignment.Groups[2].Value -split ',')) {
                            $raw = $token.Trim().TrimStart('*')
                            if (-not $raw) { continue }
                            $holderName = $raw
                            if ($raw -match '^S-1-') {
                                $resolvedName = $null
                                try { $resolvedName = ConvertFrom-SID -SID $raw } catch { }
                                if ($resolvedName) { $holderName = [string]$resolvedName }
                            }
                            $holders += $holderName
                        }
                        [void]$Script:gpoUserRightsUnjudged.Add([PSCustomObject]@{
                            GPOName    = $gpo.displayName
                            GPOGUID    = $gpo.Name
                            GPOPath    = $gpo.gPCFileSysPath
                            SourceFile = Get-GPORelativePath -Path $file.FullName
                            UserRight  = $assignedRight
                            Holders    = $holders
                        })
                    }
                }

                if ($totalGPOs -gt $Script:ProgressThreshold) {
                    Show-Progress -Activity "Scanning GPO user rights assignments" -Completed
                }
            }

            $findings = @($Script:gpoUserRightsFindings)
            $Script:gpoUserRightsFindings = $null
            $sysvolScanned = [bool]$Script:gpoUserRightsSysvolScanned
            $Script:gpoUserRightsSysvolScanned = $null
            $unjudged = @($Script:gpoUserRightsUnjudged)
            $Script:gpoUserRightsUnjudged = $null

            # What the table does not judge, counted over the policies that apply, ahead of
            # everything else: it is a statement about what was left out.
            $unjudgedSplit = Split-GPOFindingByReach -Finding $unjudged -GPOStatusMap $gpoStatusMap `
                -GPOLinkage $gpoLinkage -Scope 'Machine'
            # Wrapped as a whole: an if-expression unrolls a one-element array, and .Count of
            # the single object it leaves is $null on Windows PowerShell 5.1.
            $unjudgedShown = @(if ($IncludeInactive) { $unjudged } else { $unjudgedSplit.Active })
            if ($unjudgedShown.Count -gt 0) {
                $unjudgedPolicies = @($unjudgedShown | ForEach-Object { ([string]$_.GPOGUID).ToUpper() } | Sort-Object -Unique).Count
                $policyWord = if ($unjudgedPolicies -eq 1) { 'policy' } else { 'policies' }
                $unjudgedText = "$($unjudgedShown.Count) further user right assignment(s) from $unjudgedPolicies $policyWord are not on the list of this check - not judged"
                # Invoke-adPEAS passes no -IncludeUnknown; outside it the switch is reachable.
                if (-not $IncludeUnknown -and $null -eq $Script:adPEAS_CurrentCheckContext) { $unjudgedText += ' (-IncludeUnknown to list)' }
                Show-Line $unjudgedText -Class Note
            }

            if ($findings.Count -gt 0) {
                # A deviation in a policy that reaches no machine is configured and applies
                # nowhere. Reported, because an unlinked policy is one gPLink write from
                # being live, but not counted among the deviations and not printed row by
                # row: a service provider who ships a library of policies and links a few
                # otherwise buries the live ones under the dormant ones.
                $split = Split-GPOFindingByReach -Finding $findings -GPOStatusMap $gpoStatusMap `
                    -GPOLinkage $gpoLinkage -Scope 'Machine'

                $shown = if ($IncludeInactive) { @($findings) } else { @($split.Active) }
                $inactiveCount = @($split.Inactive).Count

                # Counted over what is actually printed. Counting all of them would promise
                # a number the body does not deliver.
                $deviations = @($shown | Where-Object { $_._severity -ne 'Note' })

                # Held back: the assignments that only remove default holders, and the dormant
                # policies. Counted above the "Found ..." line, as the fine print of the card,
                # and named after the deviations that are reported.
                #
                # Everything that is not a deviation in the direction this tool cares about:
                # assignments that only take default holders away, and - with -IncludeDefaults -
                # assignments that match the default exactly. Both carry severity Note; only a
                # removal takes a holder away.
                #
                # adPEAS looks for a right granted to somebody who should not have it. A GPO that
                # removes Backup Operators from SeDebugPrivilege is hardening: worth knowing,
                # nothing to act on, and nine of those as full blocks bury the two that matter.
                # Counted AND named, the same treatment the dormant policies get - a count alone
                # leaves a reader guessing which policies, which the dormant list does not.
                $noteAssignments = @($shown | Where-Object { $_._severity -eq 'Note' })
                $removalsOnly = @($noteAssignments | Where-Object { @($_.RemovedFromDefault).Count -gt 0 })
                $defaultMatches = @($noteAssignments | Where-Object { @($_.RemovedFromDefault).Count -eq 0 })
                if ($defaultMatches.Count -gt 0) {
                    Show-Line "$($defaultMatches.Count) assignment(s) match the Windows default exactly" -Class "Note"
                }
                if ($removalsOnly.Count -gt 0) {
                    $removalPolicies = @(Get-GPOPolicySummary -Finding $removalsOnly)

                    $text = "$($removalsOnly.Count) assignment(s) only remove default holders - hardening, or a service about to break"

                    # Assignments up front, policies in the card, so the unit is named whenever
                    # the two numbers differ - several rights in one GPO is the normal case here.
                    $countText = "$($removalsOnly.Count) assignment(s)"
                    if ($removalPolicies.Count -gt 0 -and $removalPolicies.Count -ne $removalsOnly.Count) {
                        $text += " on $($removalPolicies.Count) GPO(s)"
                        $countText += " on $($removalPolicies.Count) GPO(s)"
                    }
                    # A full scan hands its -IncludePrivileged on as -IncludeDefaults.
                    if (-not $showDefaults) {
                        $text += if ($null -eq $Script:adPEAS_CurrentCheckContext) { ' (-IncludeDefaults to list)' } else { ' (-IncludePrivileged to list)' }
                    }

                    Show-Line $text -Class "Note"
                }

                Show-GPOInactiveSummary -Unlinked $split.Unlinked -Disabled $split.Disabled `
                    -Dormant $split.Dormant -Listed:$IncludeInactive

                # What was read decides what may be claimed. Every GptTmpl.inf here comes out
                # of the SYSVOL walk, and that walk skips a Policies folder whose NTFS ACL
                # denies the running account - which is the normal case for a low-privileged
                # pentest account, not the exception. The note goes out before either
                # conclusion, because a list of deviations found in the readable folders is
                # incomplete in the same way a clean verdict is wrong.
                $rightsClass = 'Secure'
                if (Show-SYSVOLCoverageNote -FileFilter @('GptTmpl.inf')) { $rightsClass = 'Note' }

                # Findings first, then hints, then the removals.
                #
                # The removals are only in this list with -IncludeDefaults. Filtered on
                # _severity and not on the render class: an inactive finding is printed in the
                # colour of a note while its own severity still says Finding, and dropping
                # those would hide every deviation that sits on a dormant policy - which the
                # dampening already decides on separately.
                $listed = if ($showDefaults) { @($shown) } else { @($shown | Where-Object { $_._severity -ne 'Note' }) }
                $ordered = @($listed | Sort-Object @{Expression={
                    switch ($_._severity) { 'Finding' { 0 } 'Hint' { 1 } default { 2 } }
                }}, GPOName, UserRight)
                $rightEntries = @(foreach ($finding in $ordered) {
                    $finding | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'GPOUserRights' -Force

                    # An inactive one is printed in the colour of a note whatever its own
                    # severity says. The severity describes the setting; the colour has to
                    # describe the risk, and a setting that applies nowhere carries none
                    # today. LinkedOUs and GPOStatus on the row say why. It does not lift
                    # the headline either.
                    $isInactive = @($split.Inactive) -contains $finding
                    $class = if ($isInactive) { 'Note' } else { $finding._severity }
                    [PSCustomObject]@{ Object = $finding; Class = $class; Damped = $isInactive }
                })

                if ($deviations.Count -gt 0) {
                    Show-Line "Found $($deviations.Count) user right assignment(s) that depart from the Windows default:" -Class (Get-ObjectListClass -Entry $rightEntries -Default 'Note')
                } elseif ($inactiveCount -gt 0) {
                    # Not Secure. Every departure sits on a policy that reaches nothing, which is
                    # a different statement from having none, and the dampening line above
                    # carries the count.
                    Show-Line "No user right is granted beyond the Windows default by a policy that reaches a machine" -Class $rightsClass
                } else {
                    Show-Line "No user right is granted beyond the Windows default" -Class $rightsClass
                }

                foreach ($rightEntry in $rightEntries) {
                    Show-Object $rightEntry.Object -Class $rightEntry.Class
                }

                if ($removalsOnly.Count -gt 0) {
                    Show-GPOSuppressedGroup -Group 'Assignments that only remove default holders' `
                        -Reason 'Hardening more often than not, occasionally a service about to break - never a grant.' `
                        -CountText $countText -Policy $removalPolicies
                }
                Show-GPOInactiveGroups -Dormant $split.Dormant -Listed:$IncludeInactive
            } elseif ((Test-SysvolAccessible) -eq $false) {
                # SYSVOL could not be read - report honestly instead of implying a clean result
                Show-Line "SYSVOL is not accessible - GPO user rights could not be evaluated" -Class Hint
            } elseif (-not $sysvolScanned) {
                # SYSVOL answers in general, but this scan never got to read the Policies
                # path. Without this branch the check would fall through to the Secure
                # message below and call a blind scan a clean domain.
                Show-Line "SYSVOL access failed - GPO user rights could not be evaluated - SMB access failed (authentication/network issue)" -Class "Finding"
            } else {
                # Same question as above, on the branch where no GPO carried a user right at
                # all: that is only a clean domain if the folders were readable.
                $emptyClass = 'Secure'
                if (Show-SYSVOLCoverageNote -FileFilter @('GptTmpl.inf')) { $emptyClass = 'Note' }
                Show-Line "Every user right this check judges matches the Windows default" -Class $emptyClass
            }

            # The assignments the count above stands for, with -IncludeUnknown: on a card of
            # their own, one object per policy file, a row per right. No colour - nothing
            # here is judged.
            if ($IncludeUnknown -and $unjudgedShown.Count -gt 0) {
                $unjudgedGroups = @($unjudgedShown | Group-Object -Property { "$(([string]$_.GPOGUID).ToUpper())|$($_.SourceFile)" } |
                    Sort-Object -Property @{ Expression = { [string]$_.Group[0].GPOName } })
                Show-SubHeader "Listing the user right assignments no rule of this check judges..." -ObjectType "GPOUserRightValue"
                Show-Line "Found $($unjudgedShown.Count) user right assignment(s) in $($unjudgedGroups.Count) policy file(s) that no rule judges:" -Class Note
                foreach ($group in $unjudgedGroups) {
                    $first = $group.Group[0]
                    $inventory = [PSCustomObject][ordered]@{
                        GPOName           = $first.GPOName
                        GPOGUID           = $first.GPOGUID
                        GPOPath           = $first.GPOPath
                        SourceFile        = $first.SourceFile
                        UserRights        = @($group.Group | Sort-Object -Property UserRight | ForEach-Object {
                            $holderText = if (@($_.Holders).Count -gt 0) { @($_.Holders) -join ', ' } else { '(nobody)' }
                            "$($_.UserRight) = $holderText"
                        })
                        _adPEASObjectType = 'GPOUserRightValue'
                    }
                    Show-Object $inventory -Class Standard
                }
            }

        } catch {
            Write-Log "[Get-GPOUserRightsAssignment] Error: $_" -Level Error
            Show-Line "Error during check - the user rights the GPOs assign could not be evaluated: $(Format-adPEASError $_)" -Class "Finding"
        } finally {
            $Script:gpoUserRightsFindings = $null
            $Script:gpoUserRightsUnjudged = $null
        }
    }

    end {
        Write-Log "[Get-GPOUserRightsAssignment] Check completed"
    }
}
