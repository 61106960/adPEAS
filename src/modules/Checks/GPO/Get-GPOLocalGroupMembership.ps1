function Get-GPOLocalGroupMembership {
    <#
    .SYNOPSIS
    Detects GPO-based local group membership assignments.

    .DESCRIPTION
    Analyzes Group Policy Objects for local group membership modifications:
    - Restricted Groups (GptTmpl.inf)
    - Group Policy Preferences Groups (Groups.xml)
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

    .EXAMPLE
    Get-GPOLocalGroupMembership

    .EXAMPLE
    Get-GPOLocalGroupMembership -Domain "contoso.com" -Credential (Get-Credential)

    .NOTES
    Category: GPO
    Author: Alexander Sturz (@_61106960_)
    Reference:
    - Restricted Groups: https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/jj852219(v=ws.11)
    - Group Policy Preferences: https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn581922(v=ws.11)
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
        Write-Log "[Get-GPOLocalGroupMembership] Starting check"

        # The local groups this check names and rates; a BUILTIN group outside the table is
        # still reported (Resolve-LocalGroupTargetName). On a domain controller the three
        # operator groups are a direct path to the domain:
        # Server Operators: may configure services, and a service runs as SYSTEM on the DC.
        # Account Operators: may create and modify users, groups and computers domain-wide.
        # Print Operators: may load printer drivers, which is code as SYSTEM.
        $Script:LocalGroupSIDs = @{
            'S-1-5-32-544' = 'Administrators'
            'S-1-5-32-548' = 'Account Operators'
            'S-1-5-32-549' = 'Server Operators'
            'S-1-5-32-550' = 'Print Operators'
            'S-1-5-32-551' = 'Backup Operators'
            'S-1-5-32-555' = 'Remote Desktop Users'
            'S-1-5-32-556' = 'Network Configuration Operators'
            'S-1-5-32-559' = 'Performance Log Users'
            'S-1-5-32-562' = 'Distributed COM Users'
            'S-1-5-32-574' = 'Certificate Service DCOM Access'
            'S-1-5-32-578' = 'Hyper-V Administrators'
            'S-1-5-32-580' = 'Remote Management Users'
            'S-1-5-32-547' = 'Power Users'
        }

        # The canonical names of the well-known broad groups, so a member is shown the same
        # way whatever language the policy was written in. Whether a member is broad is
        # decided by Test-IsBroadTrustee (Resolve-GroupMemberRisk), not by this table.
        $Script:RiskySIDs = @{
            'S-1-1-0' = 'Everyone'
            'S-1-5-11' = 'Authenticated Users'
            'S-1-5-7' = 'Anonymous Logon'
            'S-1-5-4' = 'Interactive'
            'S-1-5-2' = 'Network'
            'S-1-5-32-545' = 'Users'
            'S-1-5-32-546' = 'Guests'
        }

        # Base severity per target group (using standard adPEAS severity values)
        # Finding = Critical/High issues, Hint = Medium issues, Note = Low/Info
        $Script:GroupSeverityConfig = @{
            'S-1-5-32-544' = @{ Severity = "Finding"; Risk = "Domain accounts added to local Administrators" }
            # The three operator groups are a Finding rather than a Hint because of what
            # they are on a domain controller, where they are domain-wide rights and not
            # machine-local ones. This check cannot tell from a policy alone which machines
            # it reaches, so the worse of the two readings is the one reported.
            'S-1-5-32-548' = @{ Severity = "Finding"; Risk = "Domain accounts added to Account Operators - on a domain controller this permits creating and modifying users, groups and computers domain-wide" }
            'S-1-5-32-549' = @{ Severity = "Finding"; Risk = "Domain accounts added to Server Operators - on a domain controller this permits configuring services, which run as SYSTEM" }
            'S-1-5-32-550' = @{ Severity = "Finding"; Risk = "Domain accounts added to Print Operators - on a domain controller this permits loading printer drivers, which is code as SYSTEM" }
            'S-1-5-32-551' = @{ Severity = "Hint"; Risk = "Domain accounts added to Backup Operators" }
            'S-1-5-32-555' = @{ Severity = "Hint"; Risk = "Domain accounts added to Remote Desktop Users" }
            'S-1-5-32-556' = @{ Severity = "Hint"; Risk = "Domain accounts added to Network Configuration Operators - permits changing the network configuration, including which DNS server the machine asks" }
            'S-1-5-32-559' = @{ Severity = "Hint"; Risk = "Domain accounts added to Performance Log Users - permits configuring tracing providers, which has been a local escalation path" }
            'S-1-5-32-562' = @{ Severity = "Hint"; Risk = "Domain accounts added to Distributed COM Users - permits launching and activating DCOM objects remotely" }
            'S-1-5-32-574' = @{ Severity = "Hint"; Risk = "Domain accounts added to Certificate Service DCOM Access - permits requesting certificates from the enterprise CA over DCOM" }
            'S-1-5-32-578' = @{ Severity = "Hint"; Risk = "Domain accounts added to Hyper-V Administrators - full control over every virtual machine on the host, which includes its disks" }
            'S-1-5-32-580' = @{ Severity = "Hint"; Risk = "Domain accounts added to Remote Management Users" }
            # A Hint (user decision), although the group grants nothing beyond Users since
            # Windows Vista: a Note is green and reads as a secure state on the coloured
            # member rows.
            'S-1-5-32-547' = @{ Severity = "Hint"; Risk = "Domain accounts added to Power Users" }
        }
    }

    process {
        try {
            # Not $PSBoundParameters: -IncludeInactive is no connection parameter and does
            # not bind on the callees.
            $connectionParams = @{}
            if ($Domain)     { $connectionParams['Domain']     = $Domain }
            if ($Server)     { $connectionParams['Server']     = $Server }
            if ($Credential) { $connectionParams['Credential'] = $Credential }

            if (-not (Ensure-LDAPConnection @connectionParams)) {
                return
            }

            $domainFQDN = $Script:LDAPContext.Domain
            $Script:vulnerableGPOs = @()

            Show-SubHeader "Searching for GPO local group assignments..." -ObjectType "GPOLocalGroup"

            $gpos = Get-DomainGPO @connectionParams

            if (-not $gpos -or @($gpos).Count -eq 0) {
                Show-Line "No GPOs found in domain" -Class Note
                return
            }

            $gpoLinkage = Get-GPOLinkage

            # Which policies have a half switched off (the flags attribute, decoded by
            # Get-DomainGPO), indexed the way a SYSVOL path names them.
            $gpoStatusMap = Get-GPOStatusMap -GPO $gpos

            $gpoNameMap = @{}
            foreach ($gpo in $gpos) {
                $gpoNameMap[$gpo.Name] = $gpo.DisplayName
            }
            $gpoPathMap = Get-GPOPathMap -GPO $gpos

            $Script:sysvolAccessible = $false

            # SYSVOL Access with Credential Support
            Invoke-SMBAccess -Description "Scanning GPO Groups.xml files" -ScriptBlock {
                $sysvolPath = "\\$($Script:LDAPContext.Server)\SYSVOL\$domainFQDN\Policies"

                if (-not (Test-Path $sysvolPath)) {
                    Write-Log "[Get-GPOLocalGroupMembership] SYSVOL path not accessible: $sysvolPath"
                    return
                }

                $Script:sysvolAccessible = $true

                # Use cached SYSVOL file listing (no redundant SMB directory traversal)
                $gptTmplFiles = Get-CachedSYSVOLFiles -Filter "GptTmpl.inf"

                $totalFiles = @($gptTmplFiles).Count
                $currentIndex = 0
                foreach ($file in $gptTmplFiles) {
                    $currentIndex++
                    if ($totalFiles -gt $Script:ProgressThreshold) { Show-Progress -Activity "Scanning GPO local group assignments" -Current $currentIndex -Total $totalFiles -ObjectName $file.Name }
                    $gpoGUID = Get-GPOFileGUID -File $file
                    if ($gpoGUID) {
                        $gpoName = if ($gpoNameMap.ContainsKey($gpoGUID)) { $gpoNameMap[$gpoGUID] } else { $gpoGUID }

                        try {
                            Write-Log "[Get-GPOLocalGroupMembership] Reading: $($file.FullName)"
                            $restrictedGroupsFindings = Parse-RestrictedGroups -FilePath $file.FullName -GPOName $gpoName -GPOGUID $gpoGUID -GPOPath $gpoPathMap[([string]$gpoGUID).ToUpper()]

                            if ($restrictedGroupsFindings) {
                                # Three-valued: Get-GPOLinkage returns $null when the linkage
                                # could not be resolved, @() is resolved and linked nowhere.
                                # .ContainsKey on $null throws, and the catch below would drop
                                # every finding of the file.
                                $linkedOUs = $null
                                if ($null -ne $gpoLinkage) {
                                    $linkedOUs = @()
                                    if ($gpoLinkage.ContainsKey($gpoGUID)) {
                                        $linkedOUs = @($gpoLinkage[$gpoGUID])
                                    }
                                }
                                # "Not linked" is what the transformer makes of an empty list,
                                # and that would be a claim the failed lookup cannot support.
                                # Plain assignment, then an override. An "if" whose branch
                                # yields @() writes nothing to the output stream, so
                                # "$x = if (...) { ... } else { $empty }" lands $x as $null -
                                # and @() is precisely the value that means "linked nowhere".
                                $linkedOUsDisplay = $linkedOUs
                                if ($null -eq $linkedOUs) {
                                    $linkedOUsDisplay = 'Unknown - linkage could not be resolved'
                                }

                                # Restricted Groups is a computer-side policy, so the
                                # computer half of the GPO is the one that has to be on.
                                # Where it applies is LinkedOUs' subject, not this one's.
                                $gpoStatus = Get-GPOEffectiveStatus `
                                    -StatusEntry $gpoStatusMap[$gpoGUID] -Scope 'Machine' `
                                    -Link $linkedOUs

                                # Which of those links put a domain controller in the
                                # policy's scope - marked on LinkedOUs, no verdict.
                                $gpoDCReach = Get-GPODomainControllerReachDetail -Link $linkedOUs -GPOGUID $gpoGUID

                                foreach ($finding in $restrictedGroupsFindings) {
                                    $finding | Add-Member -NotePropertyName 'LinkedOUs' -NotePropertyValue $linkedOUsDisplay -Force
                                    Add-GPODomainControllerReach -Object $finding -Reach $gpoDCReach
                                    Add-GPOConditionRow -Object $finding -GPOGUID $gpoGUID
                                    # Machine, as above - per finding, because
                                    # Split-GPOFindingByReach reads it from the row and the
                                    # GPP branch below answers per file.
                                    $finding | Add-Member -NotePropertyName '_ReachScope' -NotePropertyValue 'Machine' -Force
                                    if ($gpoStatus) {
                                        $finding | Add-Member -NotePropertyName 'GPOStatus' -NotePropertyValue $gpoStatus -Force
                                    }
                                }

                                $Script:vulnerableGPOs += @($restrictedGroupsFindings)
                            }
                        } catch {
                            Write-Log "[Get-GPOLocalGroupMembership] Error parsing $($file.FullName): $_"
                            Register-SYSVOLFileGap -Path $file.FullName -ErrorRecord $_
                        }
                    }
                }
                if ($totalFiles -gt $Script:ProgressThreshold) { Show-Progress -Activity "Scanning GPO local group assignments" -Completed }

                # Use cached SYSVOL file listing (no redundant SMB directory traversal)
                $groupsXmlFiles = Get-CachedSYSVOLFiles -Filter "Groups.xml"

                $totalXmlFiles = @($groupsXmlFiles).Count
                $currentXmlIndex = 0
                foreach ($file in $groupsXmlFiles) {
                    $currentXmlIndex++
                    if ($totalXmlFiles -gt $Script:ProgressThreshold) { Show-Progress -Activity "Scanning GPP Groups.xml files" -Current $currentXmlIndex -Total $totalXmlFiles -ObjectName $file.Name }
                    $gpoGUID = Get-GPOFileGUID -File $file
                    if ($gpoGUID) {
                        $gpoName = if ($gpoNameMap.ContainsKey($gpoGUID)) { $gpoNameMap[$gpoGUID] } else { $gpoGUID }

                        try {
                            Write-Log "[Get-GPOLocalGroupMembership] Reading: $($file.FullName)"
                            $gppGroupsFindings = Parse-GPPGroups -FilePath $file.FullName -GPOName $gpoName -GPOGUID $gpoGUID -GPOPath $gpoPathMap[([string]$gpoGUID).ToUpper()]

                            if ($gppGroupsFindings) {
                                # Same three-valued handling as the Restricted Groups branch
                                # above: $null means the linkage was never resolved, @() means
                                # resolved and linked nowhere, and .ContainsKey on a $null map
                                # throws into the catch below.
                                $linkedOUs = $null
                                if ($null -ne $gpoLinkage) {
                                    $linkedOUs = @()
                                    if ($gpoLinkage.ContainsKey($gpoGUID)) {
                                        $linkedOUs = @($gpoLinkage[$gpoGUID])
                                    }
                                }
                                # Plain assignment, then an override - as in the Restricted
                                # Groups branch above.
                                $linkedOUsDisplay = $linkedOUs
                                if ($null -eq $linkedOUs) {
                                    $linkedOUsDisplay = 'Unknown - linkage could not be resolved'
                                }

                                # Group Policy Preferences local groups can be deployed from
                                # either half, and the file's path is what says which.
                                $gpoStatus = Get-GPOEffectiveStatus `
                                    -StatusEntry $gpoStatusMap[$gpoGUID] `
                                    -Scope $(if ((Get-GPORelativePath -Path $file.FullName) -match '^Machine\\') { 'Machine' } else { 'User' }) `
                                    -Link $linkedOUs

                                $gpoDCReach = Get-GPODomainControllerReachDetail -Link $linkedOUs -GPOGUID $gpoGUID

                                foreach ($finding in $gppGroupsFindings) {
                                    $finding | Add-Member -NotePropertyName 'LinkedOUs' -NotePropertyValue $linkedOUsDisplay -Force
                                    Add-GPODomainControllerReach -Object $finding -Reach $gpoDCReach
                                    Add-GPOConditionRow -Object $finding -GPOGUID $gpoGUID
                                    # And here the file's path decides, the same way the
                                    # GPOStatus line above is computed.
                                    $finding | Add-Member -NotePropertyName '_ReachScope' `
                                        -NotePropertyValue (Get-GPOHalfFromSource -SourceFile (Get-GPORelativePath -Path $file.FullName)) -Force
                                    if ($gpoStatus) {
                                        $finding | Add-Member -NotePropertyName 'GPOStatus' -NotePropertyValue $gpoStatus -Force
                                    }
                                }

                                $Script:vulnerableGPOs += @($gppGroupsFindings)
                            }
                        } catch {
                            Write-Log "[Get-GPOLocalGroupMembership] Error parsing $($file.FullName): $_"
                            Register-SYSVOLFileGap -Path $file.FullName -ErrorRecord $_
                        }
                    }
                }
                if ($totalXmlFiles -gt $Script:ProgressThreshold) { Show-Progress -Activity "Scanning GPP Groups.xml files" -Completed }
            }

            # Collect findings from scriptblock (Script scope bridges the child scope boundary)
            $vulnerableGPOs = $Script:vulnerableGPOs
            $Script:vulnerableGPOs = $null

            $sysvolAccessible = $Script:sysvolAccessible
            $Script:sysvolAccessible = $null

            if (-not $sysvolAccessible) {
                if ((Test-SysvolAccessible) -eq $false) {
                    Show-Line "Skipped - SYSVOL not accessible" -Class Hint
                } else {
                    Show-Line "SYSVOL access failed - cannot analyze GPO local group assignments - SMB access failed (authentication/network issue)" -Class Finding
                }
                return
            }

            if (@($vulnerableGPOs).Count -gt 0) {
                # A local group assignment made by a policy that is not linked or not
                # enabled adds nobody to any group. Held back rather than dropped - see
                # Show-GPOInactiveSummary.
                # Per finding, from the half it came out of (_ReachScope): a Preferences
                # item under User\ is applied during user policy processing.
                $split = Split-GPOFindingByReach -Finding $vulnerableGPOs -GPOStatusMap $gpoStatusMap `
                    -GPOLinkage $gpoLinkage -ScopeProperty '_ReachScope'

                $shown = if ($IncludeInactive) { @($vulnerableGPOs) } else { @($split.Active) }

                # The count of the held-back policies first, as fine print, then the
                # headline and the active ones, then the held-back policies by name.
                # On every path, not only where nothing was found: a folder or a file that was not
                # read can hold what the rows below would have shown.
                $null = (Show-SYSVOLCoverageNote -FileFilter @('GptTmpl.inf', 'Groups.xml'))

                Show-GPOInactiveSummary -Unlinked $split.Unlinked -Disabled $split.Disabled `
                    -Dormant $split.Dormant -Listed:$IncludeInactive

                $severityRank = @{ 'Note' = 1; 'Hint' = 2; 'Finding' = 3 }
                $assignmentEntries = @(foreach ($finding in $shown) {
                    $finding | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'GPOLocalGroup' -Force

                    # The reason the row is there, on the row: Risk is in
                    # $Script:ExcludeAttributes, RiskReason is shown (as on the scheduled
                    # task rows).
                    if ($finding.Risk) {
                        $finding | Add-Member -NotePropertyName 'RiskReason' -NotePropertyValue ([string]$finding.Risk) -Force
                    }

                    # The computed severity decides the class; Show-Object would default to
                    # Standard. An assignment that applies nowhere is a note, and its rows
                    # do not lift the headline.
                    $isInactive = @($split.Inactive) -contains $finding
                    $assignmentClass = [string]$finding.Severity
                    if (-not $severityRank.ContainsKey($assignmentClass)) { $assignmentClass = 'Hint' }
                    if ($isInactive) { $assignmentClass = 'Note' }
                    [PSCustomObject]@{ Object = $finding; Class = $assignmentClass; Damped = $isInactive }
                })

                if (@($shown).Count -gt 0) {
                    # Counts what applies and is rated a finding, not every row below.
                    $vulnerableCount = @($assignmentEntries | Where-Object { -not $_.Damped -and $_.Class -eq 'Finding' }).Count
                    $countText = "Found $(@($shown).Count) GPO local group assignment(s)"
                    if ($vulnerableCount -gt 0) { $countText = "$countText, $vulnerableCount of them vulnerable" }
                    Show-Line "${countText}:" -Class (Get-ObjectListClass -Entry $assignmentEntries -Default 'Note')
                } else {
                    # Not Secure: the assignments exist, they just apply nowhere. Calling
                    # the domain clean here would be a different statement.
                    Show-Line "No local group assignment is made by a policy that is linked and enabled" -Class Note
                }

                foreach ($assignmentEntry in $assignmentEntries) {
                    Show-Object $assignmentEntry.Object -Class $assignmentEntry.Class
                }
                Show-GPOInactiveGroups -Dormant $split.Dormant -Listed:$IncludeInactive
            } else {
                # The count says how many GPOs were looked at, not how many were readable.
                # Without the coverage line a scan that was denied every Policies folder
                # ends on a green "nothing found in N GPOs" - and so does one whose
                # GptTmpl.inf or Groups.xml could not be read or parsed.
                $groupClass = 'Secure'
                if (Show-SYSVOLCoverageNote -FileFilter @('GptTmpl.inf', 'Groups.xml')) { $groupClass = 'Note' }
                Show-Line "No vulnerable GPO local group assignments found in $(@($gpos).Count) analyzed GPO(s)" -Class $groupClass
            }

        } catch {
            Write-Log "[Get-GPOLocalGroupMembership] Error: $_" -Level Error
            Show-Line "Error during check - GPO local group assignments could not be evaluated: $(Format-adPEASError $_)" -Class Finding
        }
    }

    end {
        Write-Log "[Get-GPOLocalGroupMembership] Check completed"
    }
}

<#
.SYNOPSIS
    The display name of a target local group, for any BUILTIN group.

.DESCRIPTION
    $Script:LocalGroupSIDs is not a gate for the three parsers: a group that is not in the
    table would otherwise produce no finding and no note, and every gap in the table would
    be invisible.

    A BUILTIN group (S-1-5-32-*) that is not in the table is resolved through
    ConvertFrom-SID and reported anyway; Get-GroupAssignmentSeverity gives it a Hint. An
    unresolvable one is reported under its raw SID, which is still enough to look up.

    Anything that is not a BUILTIN group returns $null, and Parse-RestrictedGroups skips
    it: this check is about local group membership, and a domain group on the left-hand
    side of a Restricted Groups entry is a different question. Parse-GPPGroups reports
    such a group (a custom local group) only when a broad principal is added to it.

.PARAMETER SID
    The target group's SID.

.OUTPUTS
    The display name, or $null when the SID is not a BUILTIN group.
#>
function Resolve-LocalGroupTargetName {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [AllowNull()]
        [string]$SID
    )

    $trimmed = ([string]$SID).Trim()
    if ([string]::IsNullOrWhiteSpace($trimmed)) { return $null }

    if ($Script:LocalGroupSIDs.ContainsKey($trimmed)) {
        return $Script:LocalGroupSIDs[$trimmed]
    }

    if ($trimmed -notmatch '^S-1-5-32-\d+$') { return $null }

    $resolved = $null
    try { $resolved = ConvertFrom-SID -SID $trimmed } catch { $resolved = $null }
    if ($resolved -and $resolved -ne $trimmed) {
        Write-Log "[Resolve-LocalGroupTargetName] Target group $trimmed is not in the table - reported as '$resolved'"
        return [string]$resolved
    }

    Write-Log "[Resolve-LocalGroupTargetName] Target group $trimmed is not in the table and did not resolve to a name"
    return $trimmed
}

# Helper Function: Get severity and risk for a group assignment
function Get-GroupAssignmentSeverity {
    param(
        [string]$GroupSID,
        [array]$RiskyMembers,
        # The Resolve-GroupMemberRisk verdict of every member added, and whether the item
        # replaces the group - a Restricted Groups Members list, or a preferences item that
        # deletes all members first.
        [array]$MemberVerdicts,
        [switch]$ReplacesGroup
    )

    # An assignment that adds Tier 0 only grants nobody anything: Domain Admins in the local
    # Administrators is the default. One that replaces the group removes every other member
    # as well - a lockout, no exposure, so a Note all the same (user decision); the risk
    # says what it removes. A list that adds nobody has no verdict and is judged by the group.
    $verdicts = @($MemberVerdicts | Where-Object { $_ })
    if ($verdicts.Count -gt 0 -and @($verdicts | Where-Object { $_ -ne 'Privileged' }).Count -eq 0) {
        if ($ReplacesGroup) {
            return @{ Severity = "Note"; Risk = "Replaces the group with Tier 0 principals only - they hold its rights already; all other members go at each refresh" }
        }
        return @{ Severity = "Note"; Risk = "Only Tier 0 principals added - they hold the group's rights already" }
    }

    $config = $Script:GroupSeverityConfig[$GroupSID]
    if (-not $config) {
        # A group this check has no configuration for: a BUILTIN group outside the curated
        # table, or a custom local group that is reported because of its members. Hint,
        # and it stays Hint even with a broad principal among them - without knowing what
        # the group is, "Everyone was added to it" is a reason to look rather than a
        # verdict. The broad members are named in the risk text all the same.
        $fallbackRisk = "Domain accounts added to local group"
        if (@($RiskyMembers).Count -gt 0) {
            $fallbackRisk = "$fallbackRisk (includes: $(@($RiskyMembers) -join ', '))"
        }
        return @{ Severity = "Hint"; Risk = $fallbackRisk }
    }

    $severity = $config.Severity
    $risk = $config.Risk

    # A broad member (Everyone, Domain Users, ...) escalates one step: Note -> Hint -> Finding
    if (@($RiskyMembers).Count -gt 0) {
        $riskyList = $RiskyMembers -join ', '

        $severity = switch ($severity) {
            "Note"     { "Hint" }
            "Hint"     { "Finding" }
            "Finding"  { "Finding" }
            default    { $severity }
        }

        $risk = "$risk (includes: $riskyList)"
    }

    return @{ Severity = $severity; Risk = $risk }
}

<#
.SYNOPSIS
    What the target group is worth, before any member is looked at.

.DESCRIPTION
    The severity of $Script:GroupSeverityConfig, not escalated by a broad member: the
    colour of the TargetGroup row and of every member that is neither broad nor Tier 0
    (_groupBaseSeverity). A group the table does not know is a Hint, as in
    Get-GroupAssignmentSeverity.

.NOTES
    Internal helper function
#>
function Get-LocalGroupBaseSeverity {
    param([string]$GroupSID)

    $config = $Script:GroupSeverityConfig[$GroupSID]
    if ($config) { return [string]$config.Severity }
    return 'Hint'
}

<#
.SYNOPSIS
    Normalizes one Restricted Groups entry to a SID.

.DESCRIPTION
    A [Group Membership] entry may name its principal either as a SID with the GptTmpl.inf
    '*' prefix or as a plain account name. Both forms are parsed: a name-keyed entry is
    what the Group Policy editor writes for a group it cannot resolve to a SID, and it is
    common on localized domains.

    A name is resolved through ConvertTo-SID so every downstream comparison stays SID based
    and language independent. An unresolvable name is returned unchanged, which simply fails
    the later privileged-group lookup instead of throwing.

.NOTES
    Internal helper function
#>
function Resolve-RestrictedGroupSID {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Identity
    )

    $trimmed = ([string]$Identity).Trim().TrimStart('*').Trim()
    if ([string]::IsNullOrWhiteSpace($trimmed)) { return $trimmed }
    if ($trimmed -match '^S-1-') { return $trimmed }

    try {
        $resolved = ConvertTo-SID -Identity $trimmed
        if ($resolved) {
            Write-Log "[Resolve-RestrictedGroupSID] Resolved name '$trimmed' to $resolved"
            return [string]$resolved
        }
    } catch {
        Write-Log "[Resolve-RestrictedGroupSID] Could not resolve '$trimmed' to a SID: $_"
    }

    return $trimmed
}

<#
.SYNOPSIS
    One member of a group assignment: the name to show, and whether the member is a group
    that holds most of the domain.

.DESCRIPTION
    The one broad-member test of all three parsers. Test-IsBroadTrustee asks both of the
    project's lists, which is what lets Domain Computers, Domain Guests, BUILTIN\Users,
    Interactive and Network escalate an assignment as Domain Users does.

    A broad group is shown under its canonical English name; any other member under
    -FallbackName when the caller has one, and otherwise under its resolved name.

    Verdict is what the member is worth in the group, by SID: Broad, Privileged (Tier 0 -
    it holds the group's rights already, and the member renderer leaves it uncoloured), or
    Other - a user, a group of the domain, an operator group, a SID nothing resolves - which
    the renderer marks in the colour of the target group.

.NOTES
    Internal helper function
#>
function Resolve-GroupMemberRisk {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$MemberSID,

        [Parameter(Mandatory = $false)]
        [string]$FallbackName
    )

    $broadRIDNames = @{ '-513' = 'Domain Users'; '-514' = 'Domain Guests'; '-515' = 'Domain Computers' }

    $isBroad = Test-IsBroadTrustee -SID $MemberSID
    $memberName = $null
    if ($Script:RiskySIDs -and $Script:RiskySIDs.ContainsKey($MemberSID)) {
        $memberName = $Script:RiskySIDs[$MemberSID]
    } elseif ($isBroad) {
        $suffix = Test-IsBroadGroupRID -SID $MemberSID
        if ($suffix -and $broadRIDNames.ContainsKey($suffix)) { $memberName = $broadRIDNames[$suffix] }
    }
    if (-not $memberName) {
        $memberName = if ($FallbackName) { $FallbackName } else { ConvertFrom-SID -SID $MemberSID }
    }

    $verdict = 'Other'
    if ($isBroad) {
        $verdict = 'Broad'
    } elseif ($MemberSID -match '^S-1-' -and (Test-IsPrivileged -Identity $MemberSID).Category -eq 'Privileged') {
        $verdict = 'Privileged'
    }

    [PSCustomObject]@{ Name = $memberName; IsBroad = [bool]$isBroad; Verdict = $verdict }
}

# Helper Function: Parse Restricted Groups (GptTmpl.inf)
function Parse-RestrictedGroups {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$FilePath,

        [Parameter(Mandatory=$true)]
        [string]$GPOName,

        [Parameter(Mandatory=$true)]
        [string]$GPOGUID,

        # Optional: a GPO whose gPCFileSysPath the directory does not record yields an
        # empty string here, and an empty row is skipped rather than printed blank.
        [Parameter(Mandatory=$false)]
        [string]$GPOPath
    )

    try {
        $content = Get-CachedSYSVOLContent -Path $FilePath
        if (-not $content) { return @() }
        $findings = @()

        $groupMembershipSection = Get-GptTmplSection -Content $content -Name 'Group Membership'
        if ($groupMembershipSection) {
            $lines = $groupMembershipSection -split "`n"

            foreach ($line in $lines) {
                $line = $line.Trim()

                if ($line -match '^\*?(.+?)__Members\s*=\s*(.*)$') {
                    # Variant 1: *LOCAL_GROUP_SID__Members = *SID1, *SID2
                    # The local group is on the LEFT, members are on the RIGHT.
                    # The leading * is optional: real GptTmpl.inf files also key the entry by
                    # group NAME, which is common on localized domains.
                    # (.*) rather than (.+): "*S-1-5-32-544__Members =" with nothing after it
                    # is the authoritative instruction to EMPTY the local administrators -
                    # an operational risk and a sabotage mechanism.
                    $groupSID = Resolve-RestrictedGroupSID -Identity $Matches[1]

                    # Both sides through the resolver: a name-keyed member such as
                    # "CONTOSO\Domain Users" is recognised as broad by its SID only.
                    $memberSIDs = $Matches[2] -split ',' |
                        ForEach-Object { Resolve-RestrictedGroupSID -Identity $_ }

                    # Resolve-LocalGroupTargetName rather than a lookup in the table: a
                    # BUILTIN group that is not in the table is reported too, under its
                    # resolved name and as a Hint.
                    $groupName = Resolve-LocalGroupTargetName -SID $groupSID
                    if ($groupName) {

                        $memberNames = @()
                        $riskyMembers = @()
                        $memberVerdicts = @()

                        foreach ($memberSID in $memberSIDs) {
                            if ([string]::IsNullOrWhiteSpace($memberSID)) { continue }

                            $memberRisk = Resolve-GroupMemberRisk -MemberSID $memberSID
                            $memberName = $memberRisk.Name
                            if ($memberRisk.IsBroad) { $riskyMembers += $memberName }

                            $memberNames += $memberName
                            $memberVerdicts += $memberRisk.Verdict
                        }

                        # Get severity from centralized configuration. A Members list always
                        # replaces the group; a blank one, which empties it, has no verdict to
                        # lower it.
                        $severityResult = Get-GroupAssignmentSeverity -GroupSID $groupSID -RiskyMembers $riskyMembers `
                            -MemberVerdicts $memberVerdicts -ReplacesGroup

                        # A Members list REPLACES the group on every policy refresh (Mode
                        # says so; Memberof only adds). A list naming one group removes the
                        # local administrator account and Domain Admins from every machine
                        # in scope, and an empty list removes everybody - operationally
                        # relevant, and a persistence and sabotage mechanism too.
                        $membersMode = 'Members (replaces the group on every refresh)'
                        $emptiesGroup = (@($memberNames).Count -eq 0)

                        $finding = [PSCustomObject]@{
                            GPOName = $GPOName
                            GPOGUID = $GPOGUID
                            GPOPath = $GPOPath
                            SourceFile = Get-GPORelativePath -Path $FilePath
                            Type = "Restricted Groups"
                            TargetGroup = $groupName
                            TargetGroupSID = $groupSID
                            Mode = $membersMode
                            MembersAdded = $memberNames
                            MemberSIDs = $memberSIDs
                            RiskyMembers = $riskyMembers
                            Severity = $severityResult.Severity
                            Risk = $severityResult.Risk
                            # One verdict per MembersAdded entry, in its order - what the
                            # member renderer colours each by.
                            _memberVerdicts = $memberVerdicts
                            _groupBaseSeverity = Get-LocalGroupBaseSeverity -GroupSID $groupSID
                        }

                        if ($emptiesGroup) {
                            $finding | Add-Member -NotePropertyName 'groupEmptied' -NotePropertyValue (
                                "This policy empties $groupName on every machine in scope - the member list is blank, so every existing member is removed at each refresh"
                            ) -Force
                            # The built-in Administrator is a member of Administrators only.
                            $removedToo = if ($groupSID -eq 'S-1-5-32-544') { 'the local Administrator account and any domain group' } else { 'any domain group' }
                            $finding.Risk = "The policy sets $groupName to an empty list, which removes every member on every machine in scope at the next refresh - including $removedToo that was there."
                        }

                        $findings += $finding
                    }
                }
                elseif ($line -match '^\*?(.+?)__Memberof\s*=\s*(.+)$') {
                    # Variant 2: *DOMAIN_SID__Memberof = *LOCAL_GROUP_SID1, *LOCAL_GROUP_SID2
                    # The account/group being added is on the LEFT, target local groups are on the RIGHT
                    # One finding per target local group (each may have different severity)
                    # The leading * is optional here for the same reason as in variant 1.
                    $memberSID = Resolve-RestrictedGroupSID -Identity $Matches[1]
                    $targetGroupSIDs = $Matches[2] -split ',' |
                        ForEach-Object { Resolve-RestrictedGroupSID -Identity $_ }

                    # Resolve the member name and check if it is itself a risky principal
                    $riskyMembers = @()
                    $memberRisk = Resolve-GroupMemberRisk -MemberSID $memberSID
                    $memberName = $memberRisk.Name
                    if ($memberRisk.IsBroad) { $riskyMembers += $memberName }

                    foreach ($groupSID in $targetGroupSIDs) {
                        if ([string]::IsNullOrWhiteSpace($groupSID)) { continue }

                        $groupName = Resolve-LocalGroupTargetName -SID $groupSID
                        if ($groupName) {

                            $severityResult = Get-GroupAssignmentSeverity -GroupSID $groupSID -RiskyMembers $riskyMembers `
                                -MemberVerdicts @($memberRisk.Verdict)

                            $findings += [PSCustomObject]@{
                                GPOName = $GPOName
                                GPOGUID = $GPOGUID
                                GPOPath = $GPOPath
                                SourceFile = Get-GPORelativePath -Path $FilePath
                                Type = "Restricted Groups"
                                TargetGroup = $groupName
                                TargetGroupSID = $groupSID
                                # Memberof only adds, and that difference decides what the
                                # policy does to the members already there.
                                Mode = 'Memberof (adds to the group)'
                                MembersAdded = @($memberName)
                                MemberSIDs = @($memberSID)
                                RiskyMembers = $riskyMembers
                                Severity = $severityResult.Severity
                                Risk = $severityResult.Risk
                                _memberVerdicts = @($memberRisk.Verdict)
                                _groupBaseSeverity = Get-LocalGroupBaseSeverity -GroupSID $groupSID
                            }
                        }
                    }
                }
            }
        }

        return $findings
    } catch {
        Write-Log "[Parse-RestrictedGroups] Error parsing $FilePath : $_"
        Register-SYSVOLFileGap -Path $FilePath -ErrorRecord $_
        return $null
    }
}

# Helper Function: Parse Group Policy Preferences Groups (Groups.xml)
function Parse-GPPGroups {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$FilePath,

        [Parameter(Mandatory=$true)]
        [string]$GPOName,

        [Parameter(Mandatory=$true)]
        [string]$GPOGUID,

        # Optional: a GPO whose gPCFileSysPath the directory does not record yields an
        # empty string here, and an empty row is skipped rather than printed blank.
        [Parameter(Mandatory=$false)]
        [string]$GPOPath
    )

    try {
        # Use XmlDocument.Load() to honor the XML encoding declaration / BOM.
        # Get-Content defaults to the ANSI code page in Windows PowerShell 5.1,
        # which mojibakes UTF-8 Groups.xml: a localized group name containing an umlaut
        # then decodes into two wrong characters and no longer matches.
        $xmlContent = Read-GPOContentXml -Path $FilePath
        $findings = @()

        # How the logged-on user is shown, whichever way the item names it.
        $currentUserName = 'Current user'

        $groups = $xmlContent.Groups.Group

        foreach ($group in $groups) {
            # Use groupSid attribute (SID-based, language-independent)
            $groupSID = [string]$group.Properties.groupSid
            $groupNameAttr = [string]$group.Properties.groupName

            # GPMC writes groupSid for the builtins, but a Groups.xml written by hand, one
            # produced by a migration and every custom local group lack it.
            if (-not $groupSID -and $groupNameAttr) {
                $groupSID = [string](Resolve-RestrictedGroupSID -Identity $groupNameAttr)
            }

            # Known BUILTIN group, resolved BUILTIN group, or something else entirely.
            $canonicalGroupName = Resolve-LocalGroupTargetName -SID $groupSID
            $targetGroupKnown = [bool]$canonicalGroupName
            if (-not $targetGroupKnown) {
                # Parsed anyway, and held to the end: an item that adds Everyone to a
                # group this check cannot classify is still worth a line, because whether
                # that group is privileged depends on a nesting another policy may well
                # establish. Without a risky member such an item is dropped further down.
                $canonicalGroupName = if ($groupNameAttr) { $groupNameAttr } elseif ($groupSID) { $groupSID } else { 'Unknown group' }
            }

            $members = @()
            $memberSIDs = @()
            $riskyMembers = @()
            $memberVerdicts = @()
            $removedMembers = @()

            # The item-level semantics: action C/R/U/D on the item, and the two flags that
            # clear the group before the members are applied. A Replace item with
            # deleteAllUsers and deleteAllGroups empties the local administrators on every
            # machine in scope and then adds its own list - the removal of Domain Admins is
            # the dangerous half, both an operational risk and a classic persistence
            # mechanism.
            $itemAction = [string]$group.Properties.action
            if ([string]::IsNullOrWhiteSpace($itemAction)) { $itemAction = 'U' }
            $itemAction = $itemAction.ToUpper()

            $itemDisabled = ([string]$group.disabled -eq '1')
            $deleteAllUsers = ([string]$group.Properties.deleteAllUsers -eq '1')
            $deleteAllGroups = ([string]$group.Properties.deleteAllGroups -eq '1')

            # A disabled item is never applied.
            if ($itemDisabled) { continue }

            # A Delete item removes the local group; its member list is never applied,
            # and a BUILTIN group cannot be deleted at all.
            if ($itemAction -eq 'D') {
                Write-Log "[Parse-GPPGroups] Delete item for '$canonicalGroupName' - adds no member, not reported"
                continue
            }

            if ($group.Properties.Members) {
                foreach ($member in $group.Properties.Members.Member) {
                    # REMOVE is the other half of the configuration, reported as
                    # MembersRemoved below.
                    if ($member.action -eq 'REMOVE') {
                        $removedName = [string]$member.name
                        if ($removedName -match '(?i)%LogonUser%') {
                            $removedName = $currentUserName
                        } elseif ($member.sid -and $Script:RiskySIDs.ContainsKey([string]$member.sid)) {
                            $removedName = $Script:RiskySIDs[[string]$member.sid]
                        } elseif (-not $removedName -and $member.sid) {
                            $removedName = ConvertFrom-SID -SID ([string]$member.sid)
                        }
                        if ($removedName) { $removedMembers += $removedName }
                        continue
                    }

                    # Only process ADD actions
                    if ($member.action -ne 'ADD') { continue }

                    $memberName = $member.name
                    $memberSID = $member.sid

                    # The logged-on user, written as a variable: whoever logs on to a
                    # computer in scope is added on it - broad, as Everyone is. There is no
                    # SID to ask, and asking for one puts a warning on the console.
                    if ([string]$memberName -match '(?i)%LogonUser%') {
                        if ($members -notcontains $currentUserName) {
                            $members += $currentUserName
                            $memberVerdicts += 'Broad'
                            $riskyMembers += $currentUserName
                        }
                        continue
                    }

                    # A Member with a name but no SID: the risk classification is by SID.
                    if (-not $memberSID -and $memberName) {
                        $memberSID = ConvertTo-SID -Identity ([string]$memberName)
                    }

                    # A risky principal is displayed under its canonical English name, not
                    # under the name this XML happens to carry: Groups.xml is written by
                    # whichever console authored it, so Everyone arrives as "Alla" on a
                    # Swedish domain. Classification is SID based either way; one name in
                    # MembersAdded and RiskyMembers is what lets the risky entries be
                    # recognized inside the member list itself.
                    # A member no SID is known for is Other: nothing says it is Tier 0.
                    $memberVerdict = 'Other'
                    if ($memberSID) {
                        # Language-independent: decided by SID. A Member element carrying
                        # only a SID gets its resolved name, or the group would look
                        # emptier than it is.
                        $memberRisk = Resolve-GroupMemberRisk -MemberSID ([string]$memberSID) -FallbackName ([string]$memberName)
                        $memberName = $memberRisk.Name
                        if ($memberRisk.IsBroad) { $riskyMembers += $memberName }
                        $memberVerdict = $memberRisk.Verdict

                        $memberSIDs += $memberSID
                    }

                    if ($memberName) {
                        $members += $memberName
                        $memberVerdicts += $memberVerdict
                    }
                }
            }

            # "Add the current user" and "Remove the current user" of an item under User
            # Configuration: userAction ADD or REMOVE (MS-GPPREF 2.2.1.11.1), unless
            # removeAccounts=1 says to leave the current user alone. ADD puts every user
            # into the group on the computer they log on to.
            if ([string]$group.Properties.removeAccounts -ne '1') {
                # -eq ignores case, so "add" is read as ADD.
                $userAction = [string]$group.Properties.userAction
                if ($userAction -eq 'ADD' -and $members -notcontains $currentUserName) {
                    $members += $currentUserName
                    $memberVerdicts += 'Broad'
                    $riskyMembers += $currentUserName
                } elseif ($userAction -eq 'REMOVE' -and $removedMembers -notcontains $currentUserName) {
                    $removedMembers += $currentUserName
                }
            }

            # An item that only removes members, or only clears the group, carries no
            # MembersAdded and is reported all the same.
            $clearsGroup = ($deleteAllUsers -or $deleteAllGroups)
            if (@($members).Count -eq 0 -and @($removedMembers).Count -eq 0 -and -not $clearsGroup) {
                continue
            }

            # A group that is not a BUILTIN one is only reported when a broad principal is
            # involved - see the note at the top of this loop. Everything else about it is
            # unknowable from one policy.
            if (-not $targetGroupKnown -and @($riskyMembers).Count -eq 0) {
                Write-Log "[Parse-GPPGroups] Item for '$canonicalGroupName' names no BUILTIN group and no broad principal - not reported"
                continue
            }

            # Get severity from centralized configuration. An item that clears the group
            # first removes everybody else, whatever it adds. One that adds nobody and clears
            # nothing grants nobody the group's rights: a removal is hardening, or a lockout.
            if (@($members).Count -eq 0 -and -not $clearsGroup) {
                $severityResult = @{ Severity = 'Note'; Risk = "Only removes members - adds nobody to $canonicalGroupName" }
            } else {
                $severityResult = Get-GroupAssignmentSeverity -GroupSID $groupSID -RiskyMembers $riskyMembers `
                    -MemberVerdicts $memberVerdicts -ReplacesGroup:$clearsGroup
            }

            $finding = [PSCustomObject]@{
                GPOName = $GPOName
                GPOGUID = $GPOGUID
                GPOPath = $GPOPath
                SourceFile = Get-GPORelativePath -Path $FilePath
                Type = "Group Policy Preferences"
                TargetGroup = $canonicalGroupName
                TargetGroupSID = $groupSID
                Mode = $(switch ($itemAction) { 'C' { 'Create' } 'R' { 'Replace' } 'U' { 'Update' } default { $itemAction } })
                MembersAdded = $members
                MemberSIDs = $memberSIDs
                RiskyMembers = $riskyMembers
                Severity = $severityResult.Severity
                Risk = $severityResult.Risk
                _memberVerdicts = $memberVerdicts
                _groupBaseSeverity = Get-LocalGroupBaseSeverity -GroupSID $groupSID
            }

            # The Description on the item's Common tab - why somebody put these members there.
            $itemDescription = ConvertTo-GPOTextRow -Text ([string]$group.GetAttribute('desc'))
            if ($null -ne $itemDescription) {
                $finding | Add-Member -NotePropertyName 'itemDescription' -NotePropertyValue $itemDescription -Force
            }

            if (@($removedMembers).Count -gt 0) {
                $finding | Add-Member -NotePropertyName 'MembersRemoved' -NotePropertyValue $removedMembers -Force
            }

            if ($clearsGroup) {
                $cleared = @()
                if ($deleteAllUsers)  { $cleared += 'all user members' }
                if ($deleteAllGroups) { $cleared += 'all group members' }
                $finding | Add-Member -NotePropertyName 'groupEmptied' -NotePropertyValue (
                    "This item removes $($cleared -join ' and ') of $canonicalGroupName on every machine in scope before applying its own list"
                ) -Force
            }

            $findings += $finding
        }

        return $findings
    } catch {
        Write-Log "[Parse-GPPGroups] Error parsing $FilePath : $_"
        Register-SYSVOLFileGap -Path $FilePath -ErrorRecord $_
        return $null
    }
}

