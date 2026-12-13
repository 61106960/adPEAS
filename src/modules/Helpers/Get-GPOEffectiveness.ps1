<#
.SYNOPSIS
    Says whether a setting found in a Group Policy Object currently applies to anything.

.DESCRIPTION
    A GPO carries two switches that decide whether what is written inside it reaches a
    machine at all, and the checks that read those settings consulted neither.

    The flags attribute disables half the policy or all of it: 1 turns off the user
    configuration, 2 the computer configuration, 3 both. Get-DomainGPO decodes it into
    GPOStatus already - nothing read the result. A dangerous startup script in a GPO whose
    computer configuration is switched off was reported exactly like one that runs on every
    boot.

    The other is linkage. A GPO linked nowhere applies nowhere.

    Neither makes a finding go away, and this does not suppress one. A disabled half is one
    click from being enabled again, an unlinked GPO one drag from being linked, and the
    dangerous setting inside is a cleanup candidate either way - often a forgotten one,
    which is exactly why it is still dangerous. What the reader needs is to be able to tell
    the two apart, and that is what this provides.

.NOTES
    Author: Alexander Sturz (@_61106960_)
#>

<#
.SYNOPSIS
    Indexes the GPO list by GUID so a finding can look up its policy's state.

.PARAMETER GPO
    The objects Get-DomainGPO returned.

.OUTPUTS
    Hashtable keyed by the GPO GUID in braces and upper case, the form a SYSVOL path
    yields, holding Status, ComputerDisabled and UserDisabled.
#>
function Get-GPOStatusMap {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory=$false)]
        [AllowNull()]
        $GPO
    )

    $map = @{}

    foreach ($policy in @($GPO)) {
        if (-not $policy) { continue }

        # The findings carry the GUID as it appears in the SYSVOL path: braces, upper case.
        $guid = "$($policy.Name)".ToUpper()
        if (-not $guid) { continue }

        # GPOStatus is the decoded form; flags is the raw attribute behind it. Reading the
        # decoded string keeps the mapping in one place, in Get-DomainGPO.
        $status = "$($policy.GPOStatus)"

        $map[$guid] = @{
            Status           = if ($status) { $status } else { 'Unknown' }
            ComputerDisabled = ($status -eq 'Computer configuration disabled' -or $status -eq 'All settings disabled')
            UserDisabled     = ($status -eq 'User configuration disabled' -or $status -eq 'All settings disabled')
        }
    }

    return $map
}

<#
.SYNOPSIS
    Returns the state of a GPO when something stops it taking effect, and nothing when
    nothing does.

.DESCRIPTION
    The value every GPO check reports as its GPOStatus attribute, in the vocabulary
    Get-DomainGPO decodes the flags attribute into.

    It deliberately says nothing about linkage to no OU at all. Where a GPO applies is the
    LinkedOUs attribute's subject, and it states an unlinked policy in one word; saying it
    a second time here is how the same fact came to stand twice in one block, in two
    wordings. What belongs here is what LinkedOUs cannot show: a half of the policy that is
    switched off, and a set of links that exists but is disabled to the last one - the case
    where a reader sees OUs listed and would otherwise conclude the settings reach them.

.PARAMETER StatusEntry
    The entry Get-GPOStatusMap holds for this GPO, or $null when the policy was not found.

.PARAMETER Scope
    Which half of the policy the setting lives in: Machine, User, or Any for a setting
    that is not tied to one - the GPO's own permissions, for instance.

.PARAMETER Link
    The GPO's links, as Get-GPOLinkage returns them. $null means the caller did not resolve
    the linkage, which is not the same as having resolved it to none.

.OUTPUTS
    String - the state, or $null when nothing stops the GPO taking effect.
#>
function Get-GPOEffectiveStatus {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory=$false)]
        [AllowNull()]
        $StatusEntry,

        [Parameter(Mandatory=$false)]
        [ValidateSet('Machine', 'User', 'Any')]
        [string]$Scope = 'Any',

        [Parameter(Mandatory=$false)]
        [AllowNull()]
        $Link
    )

    $reasons = @()

    if ($StatusEntry) {
        if ($StatusEntry.ComputerDisabled -and $StatusEntry.UserDisabled) {
            $reasons += 'all settings disabled'
        }
        elseif ($Scope -eq 'Machine' -and $StatusEntry.ComputerDisabled) {
            $reasons += 'computer configuration disabled'
        }
        elseif ($Scope -eq 'User' -and $StatusEntry.UserDisabled) {
            $reasons += 'user configuration disabled'
        }
    }

    # Links that exist but are all switched off. LinkedOUs shows each one with its state,
    # and on a policy with five links that means five suffixes to read before the reader
    # knows none of them counts. A GPO with no links at all is not mentioned here at all -
    # LinkedOUs says that in one word, and saying it twice is what this rewrite removed.
    #
    # A link record with no LinkStatus counts as enabled: that is the conservative
    # direction, and a cross-domain or hand-built entry has none.
    $links = @($Link)
    if ($null -ne $Link -and $links.Count -gt 0) {
        $activeLinks = @($links | Where-Object { $_.LinkStatus -ne 'Disabled' })
        if ($activeLinks.Count -eq 0) {
            $reasons += 'every link is disabled'
        }
    }

    if ($reasons.Count -eq 0) { return $null }

    $text = $reasons -join ', '
    return ($text.Substring(0, 1).ToUpper() + $text.Substring(1))
}

<#
.SYNOPSIS
    Puts the effective-setting verdict of a GPO into words.

.DESCRIPTION
    Several checks report more than one GPO configuring the same thing and have to say
    which of them actually decides the value. That used to be a boolean, IsEffectiveSetting,
    and a boolean cannot carry the answer: False meant either "a higher-priority policy
    overrides this one" or "this policy reaches no machine at all", which are different
    facts with different remediations. One of them is a precedence problem, the other is a
    policy nobody linked.

    So the verdict is a sentence, in the same spirit as Get-GPOEffectiveStatus above, and
    the wording lives here rather than in each check so that three reports do not describe
    the same situation three ways.

    The scopes mirror the precedence model the callers build:

      DomainControllers - linked at or below the Domain Controllers OU
      Domain            - linked at the domain root
      OtherOU           - actively linked, but to some ordinary OU
      NotLinked         - linked nowhere, or every link disabled

    The OtherOU wording stops short of claiming precedence. Two policies linked to the same
    workstation OU with opposite values are both reported as applying there, because none of
    these checks compares link order below the domain level - and a row that claimed a
    precedence it never evaluated would be worse than one that says so.

.PARAMETER Scope
    The precedence scope the caller determined: DomainControllers, Domain, Site, Blocked,
    OtherOU, NotLinked, or Unknown when the linkage could not be resolved. Anything else is
    treated as Unknown rather than as NotLinked - see the default branch.

.PARAMETER IsEffective
    Whether this GPO won its scope's precedence contest. Only consulted for the three scopes
    that hold a contest, DomainControllers, Domain and Site.

.PARAMETER WinnerName
    Display name of the GPO that won, for the overridden case. Omitted when unknown.

.PARAMETER WinnerLinkOrder
    Link order of the winner, appended when known - it is what decided the contest.

.PARAMETER HasAnyLink
    Whether the policy has link records at all. Separates "linked nowhere" from "every link
    is disabled", which reach the same set of machines by different routes.

.OUTPUTS
    [string] A sentence beginning with Yes, No, or Unknown.

.EXAMPLE
    Get-GPOEffectiveSettingText -Scope 'DomainControllers' -IsEffective $true
    Yes - wins precedence on the Domain Controllers OU

.EXAMPLE
    Get-GPOEffectiveSettingText -Scope 'Domain' -IsEffective $false -WinnerName 'DC LDAP Hardening' -WinnerLinkOrder 1
    No - overridden by 'DC LDAP Hardening' (link order 1)

.NOTES
    Author: Alexander Sturz (@_61106960_)
#>
function Get-GPOEffectiveSettingText {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$Scope,

        [Parameter(Mandatory=$false)]
        [bool]$IsEffective,

        [Parameter(Mandatory=$false)]
        [string]$WinnerName,

        [Parameter(Mandatory=$false)]
        $WinnerLinkOrder,

        [Parameter(Mandatory=$false)]
        [bool]$HasAnyLink
    )

    switch ($Scope) {
        'DomainControllers' {
            if ($IsEffective) { return 'Yes - wins precedence on the Domain Controllers OU' }
            return (Get-GPOOverriddenText -WinnerName $WinnerName -WinnerLinkOrder $WinnerLinkOrder)
        }
        'Domain' {
            if ($IsEffective) { return 'Yes - wins precedence at the domain root' }
            return (Get-GPOOverriddenText -WinnerName $WinnerName -WinnerLinkOrder $WinnerLinkOrder)
        }
        'Site' {
            if ($IsEffective) { return 'Yes - wins precedence on its site' }
            return (Get-GPOOverriddenText -WinnerName $WinnerName -WinnerLinkOrder $WinnerLinkOrder)
        }
        'OtherOU' {
            return 'Yes - applies on its linked OUs; no precedence comparison there'
        }
        'Blocked' {
            return 'Yes - applies below its links, but not on the domain controllers: inheritance is blocked between them and none of its links is enforced'
        }
        'NotLinked' {
            if ($HasAnyLink) { return 'No - every link is disabled' }
            return 'No - the policy is linked nowhere'
        }
        'Unknown' {
            return 'Unknown - the linkage could not be resolved'
        }
        default {
            # NotLinked used to live here, which made this the fall-through for every scope
            # the function does not recognise - including the unresolved one, which was then
            # reported as the definite "linked nowhere" while the LinkedOUs row on the same
            # object correctly said Unknown. The two contradicted each other in one block.
            #
            # Failing to "unknown" is the right direction for an unexpected value: a wrong
            # claim about where a policy applies sends a reader to the wrong GPO, an admission
            # of ignorance only sends them to check by hand.
            return 'Unknown - the policy scope could not be determined'
        }
    }
}

<#
.SYNOPSIS
    Wording for a GPO that lost its precedence contest.
.DESCRIPTION
    Split out so the two scopes that hold a contest cannot drift apart in how they phrase
    the loss. The winner's name is what a reader needs in order to go and look at it; the
    link order is what decided the contest and is appended when it is known.
.OUTPUTS
    [string]
#>
function Get-GPOOverriddenText {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$false)]
        [string]$WinnerName,

        [Parameter(Mandatory=$false)]
        $WinnerLinkOrder
    )

    if ([string]::IsNullOrWhiteSpace($WinnerName)) {
        return 'No - overridden by a higher-priority GPO'
    }

    # 999 is the placeholder the callers use for "no link order recorded", so it says
    # nothing worth printing.
    $order = $null
    if ($null -ne $WinnerLinkOrder -and "$WinnerLinkOrder" -ne '' -and "$WinnerLinkOrder" -ne '999') {
        $order = "$WinnerLinkOrder"
    }

    if ($order) { return "No - overridden by '$WinnerName' (link order $order)" }
    return "No - overridden by '$WinnerName'"
}

<#
.SYNOPSIS
    Answers whether a Group Policy reaches a machine at all.

.DESCRIPTION
    The one question eleven checks need and each used to answer for itself, which is how
    they drifted apart: the same unlinked policy was a finding in one section, a note in
    another and the effective setting in a third.

    What it reads is the directory: whether an enabled link exists, and whether the
    relevant half of the policy is switched on.

    WHAT IT DOES NOT DO, and the reason it is not called Test-GPOApplies. A policy that
    passes this can still apply to nothing:

      - A WMI filter that matches no machine.
      - Security filtering. Remove Authenticated Users from the Apply Group Policy right
        and grant it to nobody and the policy reaches nothing, while every link stays
        enabled. This one is computable from the GPO's own DACL and Get-GPOPermissions
        already parses it, so it is the obvious refinement - it is simply not read here.
      - Block inheritance and Enforced, which together need real RSoP.

    So a $true means "nothing in the directory stops this from applying", not "this
    applies". A name that claimed the latter would invite the next reader to trust it as
    an RSoP answer, which it is not.

    Reaches is deliberately three-valued. $null is unknown, and a caller must not dampen a
    finding on it: a linkage that could not be resolved is missing information, and
    demoting a real finding for missing information is the worse direction to be wrong in.
    Same discipline as the Resolved flag on Get-CertificateTrustAnchor.

.PARAMETER StatusEntry
    The policy's entry from Get-GPOStatusMap, or $null when it has none.

.PARAMETER Scope
    Which half of the policy the caller cares about. A check that reads MACHINE settings
    passes 'Machine', and a disabled user configuration then does not count against it.

.PARAMETER Link
    The policy's link records. Follows the convention the GPO checks already use, and the
    distinction carries the whole three-valued answer:

      $null  linkage could not be resolved -> Reaches is $null
      @()    resolved, and the policy is linked nowhere -> Reaches is $false

    Wrapped defensively, because @($null) is an array of count one holding $null, and a
    caller that built its list from a missing hashtable key hands over exactly that.

.OUTPUTS
    [PSCustomObject] with
      Reaches - $true, $false, or $null for unknown
      Reason  - $null when it reaches, otherwise a sentence naming what stops it

.EXAMPLE
    $reach = Get-GPOReach -StatusEntry $statusMap[$guid] -Scope 'Machine' -Link $links
    if ($reach.Reaches -eq $false) { "inactive: $($reach.Reason)" }

.NOTES
    Author: Alexander Sturz (@_61106960_)
#>
function Get-GPOReach {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory=$false)]
        [AllowNull()]
        $StatusEntry,

        [Parameter(Mandatory=$false)]
        [ValidateSet('Machine', 'User', 'Any')]
        [string]$Scope = 'Any',

        [Parameter(Mandatory=$false)]
        [AllowNull()]
        $Link
    )

    if ($null -eq $Link) {
        return [PSCustomObject]@{
            Reaches = $null
            Reason  = 'Unknown - the linkage could not be resolved'
        }
    }

    $reasons = @()

    # Real link records only. A slot holding $null is not a link, and counting it as one
    # would report a policy linked nowhere as linked.
    $links = @(@($Link) | Where-Object { $_ })

    if ($links.Count -eq 0) {
        $reasons += 'the policy is linked nowhere'
    } else {
        # A record with no LinkStatus counts as enabled, which is the conservative
        # direction - a cross-domain or hand-built entry carries none.
        $activeLinks = @($links | Where-Object { $_.LinkStatus -ne 'Disabled' })
        if ($activeLinks.Count -eq 0) { $reasons += 'every link is disabled' }
    }

    # The configuration half, worded once in Get-GPOEffectiveStatus. Called with no Link so
    # it reports only the status reasons; the link state is decided above.
    $statusReason = Get-GPOEffectiveStatus -StatusEntry $StatusEntry -Scope $Scope -Link $null
    if ($statusReason) { $reasons += $statusReason.ToLower() }

    if ($reasons.Count -eq 0) {
        return [PSCustomObject]@{ Reaches = $true; Reason = $null }
    }

    $text = $reasons -join ', '
    return [PSCustomObject]@{
        Reaches = $false
        Reason  = ($text.Substring(0, 1).ToUpper() + $text.Substring(1))
    }
}

<#
.SYNOPSIS
    Splits GPO findings into the ones whose policy reaches a machine and the ones whose
    does not.

.DESCRIPTION
    The partition every settings-level GPO check needs. A finding that says "this policy
    grants SeDebugPrivilege to Helpdesk" asserts that something is configured and takes
    effect; if the policy reaches nothing, the second half of that is false. A service
    provider who ships a library of policies and links a handful of them turns the rest
    into pages of findings about configuration that applies nowhere.

    What it does NOT do is drop them. "Nothing found" and "found but not shown" are
    different statements, and an unlinked policy is one gPLink write away from being live -
    a pre-staged policy with dangerous settings is a finding a tester wants, not noise. The
    caller decides what to print; this only sorts.

    Deliberately NOT applied to the checks that report a disclosure rather than a setting.
    A cpassword in Groups.xml is readable by Authenticated Users whether the policy is
    linked or not, so linkage has no bearing on it. Nor to the delegation checks: who may
    edit an unlinked policy still matters, because editing it and linking it is a two-step
    path.

.PARAMETER Finding
    The finding objects. Each must carry the policy's GUID under GuidProperty.

.PARAMETER GPOStatusMap
    From Get-GPOStatusMap, or $null when it could not be built.

.PARAMETER GPOLinkage
    From Get-GPOLinkage. $null means the linkage could not be resolved, and every finding
    then counts as active - see below.

.PARAMETER Scope
    Which half of the policy the check reads, when that is the same for every finding.

.PARAMETER ScopeProperty
    For a check whose findings do not share one half. The registry check derives it per
    finding from the hive - a value under Machine\Registry.pol writes HKLM, the one under
    User writes HKCU - and a policy with only its computer configuration switched off
    stops the first and not the second. Passing one scope for all of them would lose that
    and leave such a finding at full severity.

    Names a property holding 'Machine', 'User' or 'Any'. Where it is absent or holds
    something else, Scope applies.

.PARAMETER GuidProperty
    Where the GUID sits on the finding. GPOGUID for the checks that build their own
    objects; the checks that enrich a native GPO object pass 'Name', because that is what
    a GPO's GUID is called in the directory.

.OUTPUTS
    [PSCustomObject] with Active and Inactive, both arrays, and the two counts that say
    which of the two reasons applied: Unlinked and Disabled. There is no third reason - a
    policy either has no enabled link, or its relevant configuration half is switched off -
    and the summary line names them rather than saying "reaches no machine", which would
    claim a check on the target machines that nothing here performs. A policy linked to an
    OU holding no computer at all reaches nothing and still counts as active here.

    A finding whose reach is unknown counts as ACTIVE. Unknown is not inactive: demoting or
    hiding a real finding because the linkage could not be read would lose it, and that is
    the worse direction to be wrong in. This is why the test below is -eq $false rather
    than a falsiness check - $null is falsy too.

.EXAMPLE
    $split = Split-GPOFindingByReach -Finding $findings -GPOStatusMap $map -GPOLinkage $linkage -Scope 'Machine'
    $split.Active.Count
    $split.Inactive.Count

.NOTES
    Author: Alexander Sturz (@_61106960_)
#>
function Split-GPOFindingByReach {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory=$false)]
        [AllowNull()]
        $Finding,

        [Parameter(Mandatory=$false)]
        [AllowNull()]
        $GPOStatusMap,

        [Parameter(Mandatory=$false)]
        [AllowNull()]
        $GPOLinkage,

        [Parameter(Mandatory=$false)]
        [ValidateSet('Machine', 'User', 'Any')]
        [string]$Scope = 'Any',

        [Parameter(Mandatory=$false)]
        [string]$ScopeProperty,

        [Parameter(Mandatory=$false)]
        [string]$GuidProperty = 'GPOGUID'
    )

    $active   = New-Object System.Collections.Generic.List[object]
    $inactive = New-Object System.Collections.Generic.List[object]
    $unlinked = 0
    $disabled = 0

    # One entry per dormant POLICY, not per dormant finding, so that ten registry values in
    # one unlinked GPO name it once. Keyed by GUID; the first category wins, which is the
    # same precedence the counters use.
    $dormantByGuid = [ordered]@{}

    foreach ($item in @(@($Finding) | Where-Object { $_ })) {
        $guid = "$($item.$GuidProperty)".ToUpper()

        # Tested against $null, not for truth. An empty map is a real answer - the query
        # ran and nothing in the domain carries a gPLink - and it has to stay
        # distinguishable from a linkage that could not be read at all. Truthiness cannot
        # carry that: @{} happens to be truthy in PowerShell, so it would read as resolved,
        # but a caller that wrote `if ($GPOLinkage)` would be relying on an accident rather
        # than on the contract.
        $links = $null
        if ($null -ne $GPOLinkage) {
            $links = @()
            if ($GPOLinkage.ContainsKey($guid)) { $links = @($GPOLinkage[$guid]) }
        }

        $statusEntry = $null
        if ($GPOStatusMap -and $GPOStatusMap.ContainsKey($guid)) { $statusEntry = $GPOStatusMap[$guid] }

        # Per-finding scope where the check supplies one. Anything other than the three
        # Get-GPOReach accepts falls back rather than throwing on a ValidateSet: a finding
        # with a missing or malformed scope should be judged, not lose the whole run.
        $itemScope = $Scope
        if ($ScopeProperty) {
            $candidate = "$($item.$ScopeProperty)"
            if ($candidate -in @('Machine', 'User', 'Any')) { $itemScope = $candidate }
        }

        $reach = Get-GPOReach -StatusEntry $statusEntry -Scope $itemScope -Link $links

        # -eq $false, not -not: $null is falsy, and an unresolved linkage must not be read
        # as inactive. See the OUTPUTS note above.
        if ($reach.Reaches -eq $false) {
            $inactive.Add($item)
            # A setting no computer or user receives today carries no verdict: listed with
            # -IncludeInactive, its rows stay uncoloured (Get-TriggerMatch skips NotAssessed),
            # so a dormant policy does not turn the card red beside its grey object.
            if ($item -is [psobject] -and -not $item.PSObject.Properties['_adPEASContext']) {
                $item | Add-Member -NotePropertyName '_adPEASContext' -NotePropertyValue 'NotAssessed' -Force
            }

            # Which of the two reasons, for the summary line. "Linked nowhere" is checked
            # first because it is the one a reader acts on differently: an unlinked policy
            # is a cleanup candidate, a disabled one is a deliberate switch somebody threw.
            # A policy that is both counts as unlinked, since linking it would still not
            # make it apply.
            $category = if ($reach.Reason -like '*linked nowhere*') { 'unlinked' } else { 'disabled' }
            if ($category -eq 'unlinked') { $unlinked++ } else { $disabled++ }

            if (-not $dormantByGuid.Contains($guid)) {
                # The display name off the finding. Checks name it GPOName; the two that work
                # on native GPO objects carry displayName, and Name there is the GUID - so
                # falling back to Name would print the GUID twice on one line.
                $name = $null
                foreach ($candidate in @('GPOName', 'displayName')) {
                    if ($item.PSObject.Properties[$candidate] -and
                        -not [string]::IsNullOrWhiteSpace("$($item.$candidate)")) {
                        $name = "$($item.$candidate)"
                        break
                    }
                }

                $dormantByGuid[$guid] = [PSCustomObject]@{
                    GPOGUID  = "$($item.$GuidProperty)"
                    GPOName  = $name
                    Category = $category
                }
            }
        } else {
            $active.Add($item)
        }
    }

    # ToArray(), not @($active). Casting a hashtable to PSCustomObject throws
    # "Argument types do not match" when a value is @() wrapped around a
    # List[object] - @($list) and $list.ToArray() are not interchangeable here, and the
    # failure is a terminating error inside the function, which the calling check turns
    # into "Error during check" with no hint of where it came from.
    # @(...Values) rather than .Values: an OrderedDictionary's value collection is not an
    # array, and a single entry would reach the caller as a bare object whose .Count is empty.
    return [PSCustomObject]@{
        Active   = $active.ToArray()
        Inactive = $inactive.ToArray()
        Unlinked = $unlinked
        Disabled = $disabled
        Dormant  = @($dormantByGuid.Values)
    }
}

<#
.SYNOPSIS
    The one line that stands in for the GPO findings whose policy reaches nothing.

.DESCRIPTION
    Worded here so that eight checks say it the same way, and so that the count is never
    silently absent. Without this line a reader cannot tell a domain with nothing to report
    from one whose findings were all filtered out - the distinction a blind SYSVOL scan
    once got wrong by reporting a failed read as a clean result.

    Short on purpose. Ten GPO checks print this during a full scan, and a sentence of
    advice repeated ten times is the kind of noise the dampening exists to remove.

    It names the reason rather than the consequence: a policy linked to an OU that holds no
    computer reaches nothing too, and is not what this counts. There are only two reasons
    here, and they are the two a reader acts on differently - an unlinked policy is a
    cleanup candidate, a disabled one is a switch somebody threw on purpose.

    The line goes out before the check's headline, as the fine print of its card. The
    dormant policies themselves follow the check's objects, through Show-GPOInactiveGroups:
    in front of the headline, the HTML report took the line above them for the headline of
    the whole card.

    The -IncludeInactive hint appears only when the check was called directly, because that
    is the only context in which it is true: the switch belongs to the individual check and
    is deliberately not plumbed through Invoke-adPEAS, so telling a reader of a full scan
    to pass it would send them to a parameter that is not there. The check knows which
    context it is in - Invoke-adPEAS sets the check context before each check and clears it
    after, so an absent context means a direct call.

.PARAMETER Unlinked
    How many findings sit on a policy that is linked nowhere.

.PARAMETER Disabled
    How many sit on a policy whose links or whose relevant configuration half are switched
    off. Both are "not active" from a reader's point of view, so they share a word.

.PARAMETER Listed
    Whether those findings are being printed as well. Changes the line from an account of
    what is missing into an explanation of what is there.

.PARAMETER Dormant
    One entry per dormant POLICY - GPOGUID, GPOName, Category ('unlinked' or 'disabled') -
    as Split-GPOFindingByReach returns it in its Dormant field. Read for the number of
    policies only; Show-GPOInactiveGroups names them.

.OUTPUTS
    None. Writes one Note line, and nothing at all when both counts are zero.

.EXAMPLE
    Show-GPOInactiveSummary -Unlinked 2 -Disabled 1 -Dormant $split.Dormant

    [*] 3 finding(s) hidden - 2 on unlinked policies, 1 on disabled ones (-IncludeInactive to list)
#>
function Show-GPOInactiveSummary {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$false)]
        [int]$Unlinked = 0,

        [Parameter(Mandatory=$false)]
        [int]$Disabled = 0,

        [Parameter(Mandatory=$false)]
        [switch]$Listed,

        [Parameter(Mandatory=$false)]
        [AllowNull()]
        $Dormant
    )

    $Count = $Unlinked + $Disabled
    if ($Count -le 0) { return }

    # One reason or both. Naming only the reason that applies keeps the common case short.
    $reason = if ($Unlinked -gt 0 -and $Disabled -gt 0) {
        "$Unlinked on unlinked policies, $Disabled on disabled ones"
    } elseif ($Unlinked -gt 0) {
        'the policy is not linked'
    } else {
        'the policy is disabled'
    }

    if ($Listed) {
        Show-Line "$Count of the findings below sit on a policy that is not linked or not enabled" -Class Note
        return
    }

    # The two numbers count different things - findings here, policies in the group cards -
    # so when they differ the line has to name the unit. Thirty-four findings over four
    # policies otherwise reads as four findings. GPO(s) rather than "policies" because that
    # is the word the rest of the output uses.
    $text = "$Count finding(s)"
    $policyCount = @(@($Dormant) | Where-Object { $_ }).Count
    if ($policyCount -gt 0 -and $policyCount -ne $Count) {
        $text += " on $policyCount GPO(s)"
    }
    $text += " hidden - $reason"

    # Invoke-adPEAS sets the context for the duration of each check, so no context means
    # the check was called on its own and the switch is reachable.
    if ($null -eq $Script:adPEAS_CurrentCheckContext) {
        $text += ' (-IncludeInactive to list)'
    }

    Show-Line $text -Class Note
}

<#
.SYNOPSIS
    Names the dormant policies a check held back, one card per reason.

.DESCRIPTION
    The second half of Show-GPOInactiveSummary, called after the check's own objects: the
    count line stands above the headline, the policies below the findings it stands for.

    Naming them is the point: a count alone tells a reader that something was held back but
    not whether they care, and a GPO nobody can identify cannot be cleaned up either. Both
    the name and the GUID, because the name is what a reader recognises and the GUID is the
    folder under \\<domain>\SYSVOL\<domain>\Policies\ they need in order to go and look.

    A card each per reason rather than one for both, because an unlinked policy and a
    disabled one call for different work - cleanup versus a switch somebody threw. Policies,
    not findings: ten registry values in one unlinked GPO are one line.

    Not truncated. The list is bounded by the number of policies in the domain, and cutting
    it off would leave a reader with only -IncludeInactive to learn the missing names - which
    prints every held-back finding, far more output than the lines a cap saves.

.PARAMETER Dormant
    One entry per dormant policy - GPOGUID, GPOName, Category ('unlinked' or 'disabled') -
    as Split-GPOFindingByReach returns it in its Dormant field.

.PARAMETER Listed
    Whether the findings are printed as well (-IncludeInactive). Then each carries its own
    GPOName and GPOGUID rows, and a card repeating them would state the same fact twice.

.OUTPUTS
    None. Emits one GPOSuppressedGroup object per reason that occurs.
#>
function Show-GPOInactiveGroups {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$false)]
        [AllowNull()]
        $Dormant,

        [Parameter(Mandatory=$false)]
        [switch]$Listed
    )

    if ($Listed) { return }

    # Unlinked before disabled, matching the order the summary names them, and by name
    # within each so that two runs against the same domain print the same thing. A policy
    # with no name sorts under its GUID rather than to the front.
    $rows = @(@($Dormant) | Where-Object { $_ } | Sort-Object `
        @{Expression = { if ($_.Category -eq 'unlinked') { 0 } else { 1 } }}, `
        @{Expression = { if ([string]::IsNullOrWhiteSpace("$($_.GPOName)")) { "$($_.GPOGUID)" } else { "$($_.GPOName)" } }})
    if ($rows.Count -eq 0) { return }

    foreach ($category in @('unlinked', 'disabled')) {
        $inCategory = @($rows | Where-Object { $_.Category -eq $category })
        if ($inCategory.Count -eq 0) { continue }

        $label = if ($category -eq 'unlinked') { 'Dormant policies - not linked' } else { 'Dormant policies - disabled' }
        $why = if ($category -eq 'unlinked') {
            'Linked nowhere, so the settings reach no machine until the policy is linked.'
        } else {
            'Linked, but the link or the relevant configuration half is switched off.'
        }

        $policyWord = if ($inCategory.Count -eq 1) { 'policy' } else { 'policies' }
        Show-GPOSuppressedGroup -Group $label -Reason $why `
            -CountText "$($inCategory.Count) $policyWord" -Policy $inCategory
    }
}

<#
.SYNOPSIS
    Emits one object card for a group of policies a check held back.

.DESCRIPTION
    Hands a group of held-back policies to Show-Object as a single GPOSuppressedGroup object, so
    the group renders as a titled block in the console and as a grey object in the HTML report,
    the same machinery a finding uses. Called after the check's own objects: the report keeps
    the order it is given, and a group in front of the headline turns the line above it into
    the headline of the card.

    One card per group, never per policy: these are the things a check deliberately did not report
    in full, so a card each would put back the noise the grouping removed.

    The policies are deduplicated and sorted by Get-GPOPolicySummary and laid into one newline-
    joined attribute, rendered the way domainControllers is - name, a space, GUID.

.PARAMETER Group
    The heading: "Dormant policies - not linked", "Assignments that only remove default holders".

.PARAMETER Reason
    One sentence on why the group was held back.

.PARAMETER CountText
    What the title and the Count row say - "5 policies", or "10 assignment(s) on 3 GPO(s)" where
    the finding count and the policy count differ. The caller owns it, because only the caller
    knows what it is counting.

.PARAMETER Policy
    The findings or policy objects, carrying GPOName and GPOGUID.

.OUTPUTS
    None. Emits one Show-Object of type GPOSuppressedGroup, or nothing when no policy resolves.
#>
function Show-GPOSuppressedGroup {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$Group,

        [Parameter(Mandatory=$true)]
        [string]$Reason,

        [Parameter(Mandatory=$true)]
        [string]$CountText,

        [Parameter(Mandatory=$false)]
        [AllowNull()]
        $Policy
    )

    $rows = @(Get-GPOPolicySummary -Finding $Policy)
    if ($rows.Count -eq 0) { return }

    # Name, a space, GUID - one line per policy, so the policies travel as one attribute value
    # rather than one Show-Line each. The GUID used to start on column 45: GPO names vary so
    # much in length that the column left a wide gap after a short name, and a name of 39
    # characters or more ran straight into the GUID with no gap at all.
    $lines = foreach ($row in $rows) {
        $guid = "$($row.GPOGUID)"; if ([string]::IsNullOrWhiteSpace($guid)) { $guid = '(GUID unknown)' }
        $name = "$($row.GPOName)"; if ([string]::IsNullOrWhiteSpace($name)) { $name = '(name unavailable)' }
        "$name $guid"
    }

    $card = [PSCustomObject]@{
        Group    = $Group
        Reason   = $Reason
        Count    = $CountText
        Policies = (@($lines) -join "`n")
    }
    $card | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'GPOSuppressedGroup' -Force

    # Note, not a finding: held-back, low-priority material, grey in the HTML report.
    Show-Object $card -Class Note
}

<#
.SYNOPSIS
    Reduces findings to the distinct policies they sit on.

.DESCRIPTION
    Split out because the caller needs the count before the list is printed - Show-GPOSuppressedGroup
    needs the policies, and the check headlines need their number - so the dedup happens once here:
    a headline reads "35 finding(s) hidden on 13 GPO(s)", and the two numbers count different
    things. Asking the printer for them afterwards would mean deduplicating twice and would put
    the headline after the rows it introduces.

    Keyed on the GUID, uppercased, since that is the only identifier guaranteed unique - two
    policies may share a display name. The name of the first occurrence wins; they agree in
    practice, and a disagreement would mean the directory has two names for one GUID.

.PARAMETER Finding
    Objects carrying GPOName and GPOGUID.

.OUTPUTS
    [PSCustomObject[]] with GPOName and GPOGUID, sorted by name, one per distinct GUID.
#>
function Get-GPOPolicySummary {
    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    param(
        [Parameter(Mandatory=$false)]
        [AllowNull()]
        $Finding
    )

    $byGuid = [ordered]@{}
    foreach ($item in @(@($Finding) | Where-Object { $_ })) {
        $guid = "$($item.GPOGUID)"
        if ([string]::IsNullOrWhiteSpace($guid)) { continue }

        $key = $guid.ToUpperInvariant()
        if ($byGuid.Contains($key)) { continue }

        $byGuid[$key] = [PSCustomObject]@{
            GPOName = "$($item.GPOName)"
            GPOGUID = $guid
        }
    }

    # @(...Values), not .Values: an OrderedDictionary's value collection is not an array, and a
    # single entry would reach the caller as a bare object whose .Count is empty.
    $rows = @($byGuid.Values)
    if ($rows.Count -eq 0) { return @() }

    # A policy with no name sorts under its GUID rather than to the front.
    #
    # Returned bare, to be wrapped in @() by the caller. A leading comma was tried and is wrong
    # here: it nests the whole list inside a one-element array, which the caller's @() then
    # unrolls back to the inner array - fine for one policy, but it collapses several into one.
    # Every caller wraps, so the one-element unroll is handled where it has to be anyway.
    return $rows | Sort-Object @{Expression = {
        if ([string]::IsNullOrWhiteSpace($_.GPOName)) { $_.GPOGUID } else { $_.GPOName }
    }}
}

<#
.SYNOPSIS
    Says whether a GPO reaches a domain controller through its links, and by which link.

.DESCRIPTION
    A fact for the reader, not a verdict: a writable policy, a startup script or a
    privilege assignment that reaches a domain controller reaches tier 0, and a reader
    scanning a list of GPO findings could only work that out by reading every LinkedOUs row
    against the directory layout. The row changes no severity (user decision).

    What it reads, link by link (disabled links do not count):

      - a link on a container above a domain controller's computer object - the Domain
        Controllers OU, an OU above it, the domain root - reaches it, unless a container
        between the link and the domain controller blocks inheritance and the link is not
        enforced;
      - a link on a site reaches the domain controllers in that site, unless a container
        from the domain root down to the domain controller blocks inheritance and the link
        is not enforced.

    Given the policy's GUID, it also reads the policy's security filtering (coverage item
    A10, Get-GPOSecurityFilter): a link that reaches a domain controller does not apply the
    policy there unless the domain controller's token holds a principal granted Apply Group
    Policy and none denied it. Such a policy is "No - by its link on X it would, but only Y may
    apply it", and "Unknown" when a principal that could decide it could not be read. A
    policy whose filtering is not known is judged by its links, as before.

    WHAT IT DOES NOT READ, which is why every answer says "by its link": WMI filters, and
    whether the policy's computer half is switched on - GPOStatus is that row's subject.
    "Yes" therefore means the links and the security filtering put a domain controller in
    the policy's scope, not that RSoP on it lists the policy.

.PARAMETER Link
    The policy's link records as Get-GPOLinkage returns them. $null means the linkage could
    not be resolved, @() that the policy is linked nowhere - the convention every GPO check
    uses. Anything that is not a link record (a display string) counts as unresolved.

.PARAMETER Context
    From Get-DomainControllerGPOContext. Read from there when not given.

.PARAMETER GPOGUID
    The policy's GUID, for its security filtering. Without it the answer is the links'.

.OUTPUTS
    [string] beginning with Yes, No or Unknown - the Text of Get-GPODomainControllerReachDetail.

.EXAMPLE
    Get-GPODomainControllerReach -Link $links
    Yes - by its link on OU=Domain Controllers,DC=contoso,DC=com
#>
function Get-GPODomainControllerReach {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory=$false)]
        [AllowNull()]
        $Link,

        [Parameter(Mandatory=$false)]
        [AllowNull()]
        $Context,

        [Parameter(Mandatory=$false)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$GPOGUID
    )

    return (Get-GPODomainControllerReachDetail -Link $Link -Context $Context -GPOGUID $GPOGUID).Text
}

<#
.SYNOPSIS
    Get-GPODomainControllerReach's answer, with the links it rests on.

.DESCRIPTION
    The same reading, link by link - see Get-GPODomainControllerReach. Beside the sentence
    it returns the links through which the policy reaches a domain controller: a link that
    reaches one, and, where the policy's security filtering is known and narrows anything,
    one of whose domain controllers it lets apply the policy. Add-GPODomainControllerReach
    marks those links on a finding.

.OUTPUTS
    PSCustomObject with Text (beginning with Yes, No or Unknown) and ReachingDN (the
    DistinguishedName of each such link; empty unless Text begins with Yes).
#>
function Get-GPODomainControllerReachDetail {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory=$false)]
        [AllowNull()]
        $Link,

        [Parameter(Mandatory=$false)]
        [AllowNull()]
        $Context,

        [Parameter(Mandatory=$false)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$GPOGUID
    )

    $answer = {
        param([string]$Text, $ReachingDN)
        [PSCustomObject]@{ Text = $Text; ReachingDN = @(@($ReachingDN) | Where-Object { $_ }) }
    }

    if ($null -eq $Link) { return (& $answer 'Unknown - the linkage could not be resolved') }

    # Every GPO check calls this from inside its SYSVOL block, and an exception escaping
    # that block marks the share as failed for the rest of the session - every later SYSVOL
    # check would go blind over a display row. So nothing leaves here but a sentence.
    try {
        # Link records only. A display string such as "Unknown - linkage could not be
        # resolved" is not a link, and neither is a $null slot in an array built from a
        # missing key.
        $linkItems = @(@($Link) | Where-Object { $_ })
        $records = @($linkItems | Where-Object { $_.PSObject.Properties['DistinguishedName'] })
        if ($records.Count -ne $linkItems.Count) { return (& $answer 'Unknown - the linkage could not be resolved') }

        if ($records.Count -eq 0) { return (& $answer 'No - the policy is linked nowhere') }

        # A record with no LinkStatus counts as enabled, the conservative direction - the
        # same rule as Get-GPOReach.
        $activeLinks = @($records | Where-Object { $_.LinkStatus -ne 'Disabled' })
        if ($activeLinks.Count -eq 0) { return (& $answer 'No - every link is disabled') }

        if ($null -eq $Context) { $Context = Get-DomainControllerGPOContext }
        if ($null -eq $Context -or @($Context.DomainControllers).Count -eq 0) {
            return (& $answer 'Unknown - the domain controllers could not be read')
        }

        $reachingLabels = New-Object System.Collections.Generic.List[string]
        # Every domain controller a link reaches, for the security filtering below.
        $reachedDCs     = New-Object System.Collections.ArrayList
        # And per link, for the links Add-GPODomainControllerReach marks.
        $linkHits       = New-Object System.Collections.ArrayList
        $sawBlocked     = $false
        $sawUnknownSite = $false

        foreach ($activeLink in $activeLinks) {
            # The rules live in Get-GPOLinkDCReach, which the signing contest reads as well.
            $linkReach = Get-GPOLinkDCReach -Link $activeLink -Context $Context
            if ($linkReach.Blocked) { $sawBlocked = $true }
            if ($linkReach.UnknownSite) { $sawUnknownSite = $true }
            if (@($linkReach.Reached).Count -eq 0) { continue }

            $label = switch ($linkReach.Kind) {
                'Site'   { "site $(if ($activeLink.Name) { $activeLink.Name } else { [string]$activeLink.DistinguishedName })" }
                'Domain' { 'the domain root' }
                default  { [string]$activeLink.DistinguishedName }
            }
            if (-not $reachingLabels.Contains($label)) { $reachingLabels.Add($label) }
            foreach ($hit in @($linkReach.Reached)) {
                if (-not $reachedDCs.Contains($hit.DC)) { [void]$reachedDCs.Add($hit.DC) }
            }
            [void]$linkHits.Add([PSCustomObject]@{
                DN  = [string]$activeLink.DistinguishedName
                DCs = @(@($linkReach.Reached) | ForEach-Object { $_.DC })
            })
        }

        if ($reachingLabels.Count -gt 0) {
            $linkText = "by its link on $($reachingLabels[0])"
            if ($reachingLabels.Count -gt 1) { $linkText = "by its links on $($reachingLabels -join ' and ')" }

            # Security filtering, where it is known and narrows anything: a domain controller
            # the links reach applies the policy only if its token holds a principal granted
            # Apply Group Policy and none denied it.
            $securityFilter = $null
            if ($GPOGUID) { $securityFilter = Get-GPOSecurityFilter -GPOGUID $GPOGUID }
            if ($null -eq $securityFilter -or ($securityFilter.Everyone -and @($securityFilter.DenySIDs).Count -eq 0)) {
                return (& $answer "Yes - $linkText" @($linkHits | ForEach-Object { $_.DN }))
            }

            # A link counts where one of its domain controllers applies the policy - not every
            # link that reaches one, when the filtering keeps that one's out.
            $filteredDN = @(foreach ($linkHit in $linkHits) {
                $linkVerdicts = @(foreach ($linkDC in @($linkHit.DCs)) { Test-GPOFilterCoversComputer -Filter $securityFilter -Computer $linkDC })
                if ($linkVerdicts -contains 'Yes') { $linkHit.DN }
            })
            if ($filteredDN.Count -gt 0) { return (& $answer "Yes - $linkText" $filteredDN) }

            $dcVerdicts = @(foreach ($reachedDC in $reachedDCs) { Test-GPOFilterCoversComputer -Filter $securityFilter -Computer $reachedDC })
            $filterText = Format-GPOSecurityFilter -Filter $securityFilter
            if ($dcVerdicts -contains 'Unknown') {
                return (& $answer "Unknown - $linkText it would, but $filterText, and whether a domain controller is among them could not be read")
            }
            return (& $answer "No - $linkText it would, but $filterText")
        }

        # Unknown outranks No: the site whose membership could not be read may be exactly
        # the one this policy is linked to.
        if ($sawUnknownSite) { return (& $answer 'Unknown - the site of a domain controller could not be read') }
        if ($sawBlocked) {
            return (& $answer 'No - inheritance is blocked between its links and the domain controllers, and none of those links is enforced')
        }
        return (& $answer 'No - none of its links is above a domain controller')
    } catch {
        Write-Log "[Get-GPODomainControllerReach] Could not evaluate the links: $_"
        return (& $answer 'Unknown - the links could not be evaluated')
    }
}

<#
.SYNOPSIS
    Puts Get-GPODomainControllerReachDetail's answer on a GPO finding.

.DESCRIPTION
    Every link through which the policy reaches a domain controller is marked on the
    finding's LinkedOUs - a copy of the link record with ReachesDomainController, which the
    LinkedOUs transformer colours as a hint with the GPO_LINK_REACHES_DC card - and nothing
    is added where no link does: a row of its own on every GPO finding would mostly read
    "No - none of its links is above a domain controller" (user decision).

    The row stays where the answer could not be given - the domain controllers, the site of
    one or the security filtering could not be read - because silence there would read as
    "no domain controller". Not for an unresolved linkage: LinkedOUs says that already.

.PARAMETER Object
    The finding, with LinkedOUs attached.

.PARAMETER Reach
    From Get-GPODomainControllerReachDetail - once per policy, for all of its findings.
#>
function Add-GPODomainControllerReach {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        $Object,

        [Parameter(Mandatory=$false)]
        [AllowNull()]
        $Reach
    )

    if ($null -eq $Reach) { return }
    $reachText = [string]$Reach.Text

    if ($reachText -like 'Yes*') {
        $linkProperty = $Object.PSObject.Properties['LinkedOUs']
        if (-not $linkProperty) { return }
        $reachingDN = @($Reach.ReachingDN)

        # A copy, not the record: the records come out of the session's linkage cache, which
        # every other GPO check reads as well.
        $markedLinks = @(foreach ($linkItem in @($linkProperty.Value)) {
            if ($linkItem -and $linkItem -isnot [string] -and $linkItem.PSObject.Properties['DistinguishedName'] -and
                ($reachingDN -contains [string]$linkItem.DistinguishedName)) {
                $linkCopy = [ordered]@{}
                foreach ($linkMember in $linkItem.PSObject.Properties) { $linkCopy[$linkMember.Name] = $linkMember.Value }
                $linkCopy['ReachesDomainController'] = $true
                [PSCustomObject]$linkCopy
            } else {
                $linkItem
            }
        })
        $Object | Add-Member -NotePropertyName 'LinkedOUs' -NotePropertyValue $markedLinks -Force
        return
    }

    if ($reachText -like 'Unknown*' -and $reachText -ne 'Unknown - the linkage could not be resolved') {
        $Object | Add-Member -NotePropertyName 'reachesDomainControllers' -NotePropertyValue $reachText -Force
    }
}

<#
.SYNOPSIS
    The containers above an object, nearest first, ending at a given DN.

.DESCRIPTION
    Escape-aware, like every DN split in adPEAS: a comma inside an RDN is written as "\,"
    and is not a separator.

.PARAMETER DistinguishedName
    The object whose parents are wanted. The object itself is not part of the result.

.PARAMETER StopAt
    The last container to return, normally the domain root. When the object is not below
    it, the walk runs to the top.

.OUTPUTS
    [string[]]
#>
function Get-DNParentChain {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory=$true)]
        [string]$DistinguishedName,

        [Parameter(Mandatory=$false)]
        [string]$StopAt
    )

    $components = @([regex]::Matches($DistinguishedName, '(?:[^,\\]|\\.)+') | ForEach-Object { $_.Value })
    $chain = @()
    for ($index = 1; $index -lt $components.Count; $index++) {
        $parentDN = ($components[$index..($components.Count - 1)]) -join ','
        $chain += $parentDN
        if ($StopAt -and [string]::Equals($parentDN, $StopAt, [System.StringComparison]::OrdinalIgnoreCase)) { break }
    }
    return $chain
}

<#
.SYNOPSIS
    The domain controllers one GPO link reaches, by the rules Group Policy applies.

.DESCRIPTION
    Shared by Get-GPODomainControllerReach and Get-GPODCPrecedence (coverage item A11), so
    the reach row and the signing contest answer the same question the same way - the
    contest used to file a policy by the name of the OU it was linked to, and knew nothing
    of a moved domain controller, a site link or a container that blocks inheritance.

    A link on a container above a domain controller's computer object reaches it, and so
    does a link on the domain controller's site - unless a container the link has to pass
    blocks inheritance and the link is not enforced. A link on a container passes the
    containers strictly below it; a site link passes every one from the domain root down,
    because site policies are applied before the domain's. The containers above a domain
    controller are compared component by component, so an OU whose name only ends like the
    linked one is not mistaken for it.

.PARAMETER Link
    One link record as Get-GPOLinkage returns it.

.PARAMETER Context
    From Get-DomainControllerGPOContext.

.OUTPUTS
    PSCustomObject with
      Kind        - Site, Domain or OU
      IsEnforced  - whether the link is enforced
      Reached     - per domain controller reached: DC (its context entry), Index (where the
                    link sits in its chain, 0 its own container; -1 for a site) and
                    ChainLength (the containers from it up to the domain root)
      Blocked     - a domain controller the link would reach but for a block
      UnknownSite - a site link, and a domain controller whose site could not be read
#>
function Get-GPOLinkDCReach {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory=$true)]
        $Link,

        [Parameter(Mandatory=$true)]
        $Context
    )

    $linkDN = [string]$Link.DistinguishedName
    $domainDN = [string]$Context.DomainDN
    $isEnforced = ($Link.IsEnforced -eq $true) -or ($Link.LinkStatus -eq 'Enforced')
    $kind = 'OU'
    if (($Link.Scope -eq 'Site') -or ($linkDN -match '(?i),CN=Sites,CN=Configuration,')) {
        $kind = 'Site'
    } elseif ($domainDN -and [string]::Equals($linkDN, $domainDN, [System.StringComparison]::OrdinalIgnoreCase)) {
        $kind = 'Domain'
    }

    $blocked = $Context.BlockedContainers
    if ($null -eq $blocked) { $blocked = @{} }

    $reached = New-Object System.Collections.ArrayList
    $sawBlocked = $false
    $sawUnknownSite = $false

    foreach ($dc in @($Context.DomainControllers)) {
        $chain = @(Get-DNParentChain -DistinguishedName ([string]$dc.DistinguishedName) -StopAt $domainDN)

        $passes = @()
        $linkIndex = -1
        if ($kind -eq 'Site') {
            if ($null -eq $dc.SiteDN) { $sawUnknownSite = $true; continue }
            if (-not [string]::Equals([string]$dc.SiteDN, $linkDN, [System.StringComparison]::OrdinalIgnoreCase)) { continue }
            $passes = $chain
        } else {
            for ($chainIndex = 0; $chainIndex -lt $chain.Count; $chainIndex++) {
                if ([string]::Equals($chain[$chainIndex], $linkDN, [System.StringComparison]::OrdinalIgnoreCase)) {
                    $linkIndex = $chainIndex
                    break
                }
            }
            if ($linkIndex -lt 0) { continue }
            if ($linkIndex -gt 0) { $passes = @($chain[0..($linkIndex - 1)]) }
        }

        if (-not $isEnforced) {
            $blockedOnTheWay = @($passes | Where-Object { $blocked.ContainsKey($_.ToLowerInvariant()) })
            if ($blockedOnTheWay.Count -gt 0) { $sawBlocked = $true; continue }
        }

        [void]$reached.Add([PSCustomObject]@{ DC = $dc; Index = $linkIndex; ChainLength = $chain.Count })
    }

    [PSCustomObject]@{
        Kind        = $kind
        IsEnforced  = $isEnforced
        Reached     = @($reached)
        Blocked     = $sawBlocked
        UnknownSite = $sawUnknownSite
    }
}

<#
.SYNOPSIS
    Files a GPO into the precedence contest for the domain controllers.

.DESCRIPTION
    Get-LDAPConfiguration and Get-SMBSigningStatus each carried this block, word for word.
    It answers seven ways, and the distinctions among the last four are whether and why a
    policy reaches no domain controller:

      DomainControllers - linked to a container above a domain controller - the Domain
                          Controllers OU, or the OU a moved domain controller sits in
      Domain            - linked at the domain root
      Site              - linked to the site a domain controller is in, and nowhere above
                          a domain controller
      Blocked           - linked above a domain controller, but inheritance is blocked on
                          the way and none of those links is enforced
      OtherOU           - actively linked, but to nothing above a domain controller
      NotLinked         - linked nowhere, or every link disabled
      Unknown           - the linkage could not be resolved

    Which domain controllers a link reaches is Get-GPOLinkDCReach's answer, the one the
    reachesDomainControllers row gives (coverage item A11): where the domain controllers
    actually are, their sites, and the containers that block inheritance. The contest used to
    go by the name of the OU a link was on and knew nothing of a block, a site or a moved
    domain controller. When the domain controllers cannot be read, a link on an OU named
    Domain Controllers and a link at the domain root are filed as before.

    For a policy that reaches a domain controller it also ranks the policy, by the link that
    ranks highest. Group Policy applies site, domain and OUs in that order, the deeper OU
    last, so a later one wins - unless a link is enforced: enforced links are applied after
    all others, and among them the one higher up wins. Lowest first:

      0       enforced, on the site
      10      enforced, at the domain root
      20 + d  enforced, on an OU, d = its depth below the domain root
      40 + i  on an OU, i = how far above the domain controller (0 its own OU)
      60      at the domain root
      70      on the site

    and within a rank by link order, 1 first. A policy that reaches several domain
    controllers takes its best rank among them.

.PARAMETER Link
    The policy's link records, three-valued: $null unresolved, @() linked nowhere.

.PARAMETER Context
    From Get-DomainControllerGPOContext. Read from there when not given.

.OUTPUTS
    PSCustomObject with Scope, Rank (99 outside the contest), Order (999 where unknown) and
    HasAnyLink.
#>
function Get-GPODCPrecedence {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory=$false)]
        [AllowNull()]
        $Link,

        [Parameter(Mandatory=$false)]
        [AllowNull()]
        $Context
    )

    $result = [PSCustomObject]@{
        Scope      = 'Unknown'
        Rank       = 99
        Order      = 999
        HasAnyLink = $false
    }
    if ($null -eq $Link) { return $result }

    $records = @(@($Link) | Where-Object { $_ })
    $result.HasAnyLink = ($records.Count -gt 0)
    $result.Scope = 'NotLinked'

    # A link that is switched off reaches nothing, so a policy whose every link is
    # disabled stays NotLinked. A record with no IsDisabled counts as enabled - the
    # conservative direction, as everywhere else.
    $activeLinks = @($records | Where-Object { -not $_.IsDisabled })
    if ($activeLinks.Count -eq 0) { return $result }

    if ($null -eq $Context) { $Context = Get-DomainControllerGPOContext }

    # One candidate per link and domain controller it reaches, ranked - see the description.
    $candidates = @()
    $sawBlocked = $false
    if ($null -ne $Context -and @($Context.DomainControllers).Count -gt 0) {
        foreach ($activeLink in $activeLinks) {
            $linkReach = Get-GPOLinkDCReach -Link $activeLink -Context $Context
            if ($linkReach.Blocked) { $sawBlocked = $true }
            $linkOrder = $(if ($activeLink.LinkOrder) { [int]$activeLink.LinkOrder } else { 999 })
            foreach ($hit in @($linkReach.Reached)) {
                $rank = switch ($linkReach.Kind) {
                    'Site'   { $(if ($linkReach.IsEnforced) { 0 } else { 70 }) }
                    'Domain' { $(if ($linkReach.IsEnforced) { 10 } else { 60 }) }
                    default {
                        if ($linkReach.IsEnforced) { 20 + [Math]::Min(9, [Math]::Max(0, $hit.ChainLength - 2 - $hit.Index)) }
                        else { 40 + [Math]::Min(9, [Math]::Max(0, $hit.Index)) }
                    }
                }
                $candidates += [PSCustomObject]@{ Kind = $linkReach.Kind; Rank = $rank; Order = $linkOrder }
            }
        }
    } else {
        # The domain controllers could not be read: by the names, as before - a link on an
        # OU called Domain Controllers, or at the domain root.
        foreach ($activeLink in $activeLinks) {
            $linkOrder = $(if ($activeLink.LinkOrder) { [int]$activeLink.LinkOrder } else { 999 })
            if ("$($activeLink.DistinguishedName)" -match 'OU=Domain Controllers') {
                $candidates += [PSCustomObject]@{ Kind = 'OU'; Rank = $(if ($activeLink.IsEnforced -eq $true) { 20 } else { 40 }); Order = $linkOrder }
            } elseif ($activeLink.Scope -eq 'Domain') {
                $candidates += [PSCustomObject]@{ Kind = 'Domain'; Rank = $(if ($activeLink.IsEnforced -eq $true) { 10 } else { 60 }); Order = $linkOrder }
            }
        }
    }

    if ($candidates.Count -eq 0) {
        $result.Scope = $(if ($sawBlocked) { 'Blocked' } else { 'OtherOU' })
        return $result
    }

    # The scope names where the policy sits; the rank comes from the link that ranks
    # highest, which for a policy linked at several places can be the enforced root link.
    $kinds = @($candidates | ForEach-Object { $_.Kind })
    $result.Scope = if ($kinds -contains 'OU') { 'DomainControllers' } elseif ($kinds -contains 'Domain') { 'Domain' } else { 'Site' }

    $best = @($candidates | Sort-Object Rank, Order)[0]
    $result.Rank  = $best.Rank
    $result.Order = $best.Order
    return $result
}

<#
.SYNOPSIS
    Decides, setting by setting, which policy's value is in force on the domain controllers.

.DESCRIPTION
    Group Policy precedence is per setting, not per policy. "Not configured" is the absence
    of an instruction: a policy higher in the order that does not configure a value leaves
    whatever a lower one wrote; it does not reset it. Each value therefore comes from the
    highest-ranked policy that actually sets it. One winner per policy would call a Default
    Domain Policy that alone sets channel binding overridden by a Domain Controllers policy
    that only sets LDAP signing - and a weak value in force would read as ineffective.

    The contest is the policies Get-GPODCPrecedence filed as DomainControllers, Domain or
    Site, ordered by its rank, then link order, then display name - the last only so that a
    tie the directory cannot produce does not come out by hashtable order.

    A site policy is applied before the domain's: it loses every setting the domain or an
    OU above a domain controller configures, unless it is enforced, and keeps a setting
    nobody else configures.

.PARAMETER Finding
    The GPO findings, carrying _PrecedenceScope, _PrecedenceRank and _PrecedenceOrder, with
    the GUID in Name.

.PARAMETER Setting
    The settings to decide, each @{ Property = '<attribute>'; Label = '<words>' }.

.PARAMETER GPOStatusMap
    From Get-GPOStatusMap. A policy whose computer configuration is disabled writes none of
    its computer settings, so it takes no part - otherwise it wins a setting it never
    applies, and the policy actually in force reads as overridden.

.OUTPUTS
    [hashtable] Property -> the winning finding, for every setting some policy configures.
#>
function Resolve-GPOSettingPrecedence {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory=$false)]
        [AllowNull()]
        $Finding,

        [Parameter(Mandatory=$true)]
        [hashtable[]]$Setting,

        [Parameter(Mandatory=$false)]
        [AllowNull()]
        $GPOStatusMap
    )

    $contest = @(@($Finding) | Where-Object {
            $_ -and $_._PrecedenceScope -in @('DomainControllers', 'Domain', 'Site') -and
            -not (Test-GPOComputerSettingsDisabled -GUID ([string]$_.Name) -GPOStatusMap $GPOStatusMap)
        } |
        Sort-Object @{ Expression = { [int]$_._PrecedenceRank } },
                    @{ Expression = { [int]$_._PrecedenceOrder } },
                    @{ Expression = { [string]$_.DisplayName } })

    $winners = @{}
    foreach ($entry in $Setting) {
        foreach ($candidate in $contest) {
            if (Test-GPOSettingConfigured -Value $candidate.($entry.Property)) {
                $winners[$entry.Property] = $candidate
                break
            }
        }
    }
    return $winners
}

<#
.SYNOPSIS
    Decides, setting by setting, which policy's value a member computer gets from the
    domain root and its site.

.DESCRIPTION
    The member computers' counterpart of Resolve-GPOSettingPrecedence, for a computer in an
    OU that links no policy of its own setting the value: what reaches it then is what is
    linked at the domain root and on its site. Group Policy applies the site first and the
    domain after it, so the domain wins - unless a link is enforced. Enforced links are
    applied after all others, the one higher up last, so an enforced site link beats an
    enforced domain link, and both beat every link that is not enforced. Within a container
    the lower link order wins. The ranks are Get-GPODCPrecedence's.

    A policy linked to an OU takes no part: it reaches the members in that OU only.

    Not decided: inheritance blocked on the way to an OU, and which site a computer is in -
    a link on any site is read as reaching members.

.PARAMETER Finding
    The GPO findings to rank, with the GUID in Name.

.PARAMETER Setting
    The settings to decide, each @{ Property = '<attribute>'; Label = '<words>' }.

.PARAMETER Linkage
    Get-GPOLinkage's map, keyed by upper-case GUID.

.PARAMETER GPOStatusMap
    From Get-GPOStatusMap: a policy whose computer configuration is disabled takes no part,
    as in Resolve-GPOSettingPrecedence.

.OUTPUTS
    [hashtable] Property -> the winning finding, for every setting some policy configures.
#>
function Resolve-GPOMemberBaselinePrecedence {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory=$false)]
        [AllowNull()]
        $Finding,

        [Parameter(Mandatory=$true)]
        [hashtable[]]$Setting,

        [Parameter(Mandatory=$false)]
        [AllowNull()]
        [hashtable]$Linkage,

        [Parameter(Mandatory=$false)]
        [AllowNull()]
        $GPOStatusMap
    )

    $contest = @()
    foreach ($policy in @(@($Finding) | Where-Object { $_ })) {
        # Get-GPOLinkage's map is a PowerShell hashtable, which looks a key up whatever its
        # case - a GPO whose GUID comes in lower case is found all the same.
        $guid = [string]$policy.Name
        if ($null -eq $Linkage -or -not $Linkage.ContainsKey($guid)) { continue }
        if (Test-GPOComputerSettingsDisabled -GUID $guid -GPOStatusMap $GPOStatusMap) { continue }

        # The policy's best link at the domain root or on a site.
        $best = $null
        foreach ($link in @($Linkage[$guid])) {
            if (-not $link -or $link.IsDisabled) { continue }
            $rank = $null
            if ([string]$link.Scope -eq 'Site') {
                $rank = $(if ($link.IsEnforced) { 0 } else { 70 })
            } elseif ([string]$link.Scope -eq 'Domain') {
                $rank = $(if ($link.IsEnforced) { 10 } else { 60 })
            }
            if ($null -eq $rank) { continue }
            $order = $(if ($link.LinkOrder) { [int]$link.LinkOrder } else { 999 })
            if ($null -eq $best -or $rank -lt $best.Rank -or ($rank -eq $best.Rank -and $order -lt $best.Order)) {
                $best = @{ Rank = $rank; Order = $order }
            }
        }
        if ($best) {
            $contest += [PSCustomObject]@{ Policy = $policy; Rank = $best.Rank; Order = $best.Order }
        }
    }

    # The display name only so that a tie the directory cannot produce does not come out by
    # hashtable order.
    $contest = @($contest | Sort-Object @{ Expression = { [int]$_.Rank } },
                                        @{ Expression = { [int]$_.Order } },
                                        @{ Expression = { [string]$_.Policy.DisplayName } })

    $winners = @{}
    foreach ($entry in $Setting) {
        foreach ($candidate in $contest) {
            if (Test-GPOSettingConfigured -Value $candidate.Policy.($entry.Property)) {
                $winners[$entry.Property] = $candidate.Policy
                break
            }
        }
    }
    return $winners
}

<#
.SYNOPSIS
    Whether a policy's computer configuration is disabled, by its entry in Get-GPOStatusMap.

.DESCRIPTION
    "Computer configuration disabled" and "All settings disabled" both mean the computer
    half is not processed. No map, or no entry for the GUID, answers $false: a policy whose
    status is unknown keeps its place in the contest, as everywhere else.
#>
function Test-GPOComputerSettingsDisabled {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory=$false)]
        [AllowEmptyString()]
        [string]$GUID,

        [Parameter(Mandatory=$false)]
        [AllowNull()]
        $GPOStatusMap
    )

    if (-not $GUID -or $null -eq $GPOStatusMap -or -not ($GPOStatusMap -is [hashtable])) { return $false }
    if (-not $GPOStatusMap.ContainsKey($GUID)) { return $false }
    return [bool]$GPOStatusMap[$GUID].ComputerDisabled
}

<#
.SYNOPSIS
    Whether a decoded setting value says something, rather than "Not configured".

.DESCRIPTION
    The two checks write "Not Configured" and "Not configured", and the SMB check qualifies
    the latter with the role the policy lands on ("Not configured (DC default: required)").
    All of them are the absence of an instruction.
#>
function Test-GPOSettingConfigured {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory=$false)]
        [AllowNull()]
        $Value
    )

    $text = [string]$Value
    if ([string]::IsNullOrWhiteSpace($text)) { return $false }
    return ($text -notmatch '^Not configured')
}

<#
.SYNOPSIS
    The EffectiveSetting sentence for a policy in the domain controllers' contest.

.DESCRIPTION
    Names which of this policy's settings are in force and which another policy overrides,
    and by whom - the winner's name is what a reader needs to go and look, its link order
    what decided it. Starts with Yes, Partly or No, like the other EffectiveSetting
    sentences.

.PARAMETER Finding
    The policy.

.PARAMETER Setting
    The settings, as Resolve-GPOSettingPrecedence took them.

.PARAMETER Winner
    What Resolve-GPOSettingPrecedence returned.

.OUTPUTS
    [string]
#>
function Get-GPOSettingPrecedenceText {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory=$true)]
        $Finding,

        [Parameter(Mandatory=$true)]
        [hashtable[]]$Setting,

        [Parameter(Mandatory=$false)]
        [AllowNull()]
        [hashtable]$Winner
    )

    if ($null -eq $Winner) { $Winner = @{} }

    $inForce = @()
    $overriddenByWinner = [ordered]@{}
    foreach ($entry in $Setting) {
        if (-not (Test-GPOSettingConfigured -Value $Finding.($entry.Property))) { continue }
        $settingWinner = $Winner[$entry.Property]
        if ($null -eq $settingWinner -or [object]::ReferenceEquals($settingWinner, $Finding)) {
            $inForce += $entry.Label
            continue
        }

        $order = $null
        if ($null -ne $settingWinner._PrecedenceOrder -and "$($settingWinner._PrecedenceOrder)" -ne '999') {
            $order = "$($settingWinner._PrecedenceOrder)"
        }
        $winnerLabel = if ($order) { "'$($settingWinner.DisplayName)' (link order $order)" } else { "'$($settingWinner.DisplayName)'" }
        if (-not $overriddenByWinner.Contains($winnerLabel)) { $overriddenByWinner[$winnerLabel] = @() }
        $overriddenByWinner[$winnerLabel] += $entry.Label
    }

    $overriddenParts = @()
    foreach ($winnerLabel in $overriddenByWinner.Keys) {
        $overriddenParts += "$(@($overriddenByWinner[$winnerLabel]) -join ' and ') by $winnerLabel"
    }

    if ($overriddenParts.Count -eq 0) {
        return "Yes - in force on the domain controllers: $($inForce -join ', ')"
    }
    if ($inForce.Count -eq 0) {
        return "No - overridden on the domain controllers: $($overriddenParts -join '; ')"
    }
    return "Partly - in force on the domain controllers: $($inForce -join ', '); overridden: $($overriddenParts -join '; ')"
}

<#
.SYNOPSIS
    Names the policy each in-force setting on the domain controllers comes from.

.DESCRIPTION
    One entry per policy, with the settings it decides in brackets, so the row is a list
    of short lines rather than one sentence that repeats every setting's name. A policy
    is told apart by its object, not its name - two policies can share a display name.

    That the posture is read from the policies and not from the domain controllers -
    a value a policy wrote can outlive the policy (tattooing) - is the card's to say.

.PARAMETER Setting
    The settings, as Resolve-GPOSettingPrecedence took them.

.PARAMETER Winner
    What Resolve-GPOSettingPrecedence returned.

.OUTPUTS
    [string[]] "DC Hardening (LDAP signing)", "Default Domain Policy (channel binding)";
    'None' when no policy decides any of them.
#>
function Get-GPOSettingPostureSource {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory=$true)]
        [hashtable[]]$Setting,

        [Parameter(Mandatory=$false)]
        [AllowNull()]
        [hashtable]$Winner
    )

    $groups = New-Object System.Collections.ArrayList
    foreach ($entry in $Setting) {
        if (-not ($Winner -and $Winner[$entry.Property])) { continue }
        $policy = $Winner[$entry.Property]
        $group = $null
        foreach ($candidate in $groups) {
            if ([object]::ReferenceEquals($candidate.Policy, $policy)) { $group = $candidate; break }
        }
        if (-not $group) {
            $group = @{ Policy = $policy; Labels = @() }
            [void]$groups.Add($group)
        }
        $group.Labels += $entry.Label
    }
    if ($groups.Count -eq 0) {
        return 'None'
    }
    return [string[]]@($groups | ForEach-Object { "$($_.Policy.DisplayName) ($($_.Labels -join ', '))" })
}

<#
.SYNOPSIS
    Reads who may apply a GPO by its security filtering: the principals that hold the Apply
    Group Policy right on the policy object, and those denied it.

.DESCRIPTION
    A link puts computers and users in a policy's scope; security
    filtering decides which of them apply it. A computer or a user applies a policy only when
    its token holds a principal granted the Apply Group Policy extended right
    (edacfd8f-ffb3-11d1-b41d-00a0c968f939) on the groupPolicyContainer, and none that is denied
    it - Deny wins. By default Authenticated Users hold it, which every computer and user is
    in; filtering a policy replaces them with groups or accounts of its own.

    Full control and all extended rights (an ExtendedRight with no object type) include the
    right. An inherit-only entry reaches the policy's child containers, not the policy. SYSTEM
    holds full control on every policy and is left out: a computer applies policy with its
    own account's token, which does not carry SYSTEM.

.PARAMETER SecurityDescriptorBytes
    The policy object's nTSecurityDescriptor.

.OUTPUTS
    [PSCustomObject] with AllowSIDs (holders not denied), DenySIDs, and Everyone (Authenticated
    Users or Everyone among AllowSIDs).
#>
function ConvertTo-GPOSecurityFilter {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true)]
        [byte[]]$SecurityDescriptorBytes
    )

    $descriptor = New-Object System.DirectoryServices.ActiveDirectorySecurity
    $descriptor.SetSecurityDescriptorBinaryForm($SecurityDescriptorBytes)

    $applyGuid = [Guid]'edacfd8f-ffb3-11d1-b41d-00a0c968f939'
    $allow = [ordered]@{}
    $deny = [ordered]@{}
    foreach ($rule in @($descriptor.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
        if (([string]$rule.PropagationFlags) -match 'InheritOnly') { continue }

        $objectType = $rule.ObjectType
        $objectTypeIsEmpty = (-not $objectType -or $objectType -eq [Guid]::Empty)
        $grantsApply = (Test-ADRightsMask -Rights $rule.ActiveDirectoryRights -Has ([System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight)) -and
                       ($objectTypeIsEmpty -or $objectType -eq $applyGuid)
        if (-not $grantsApply) { continue }

        $sid = $rule.IdentityReference.Value
        if ($sid -eq 'S-1-5-18') { continue }
        if ($rule.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Deny) {
            $deny[$sid] = $true
        } else {
            $allow[$sid] = $true
        }
    }

    $allowSIDs = @($allow.Keys | Where-Object { -not $deny.Contains($_) })
    [PSCustomObject]@{
        AllowSIDs = $allowSIDs
        DenySIDs  = @($deny.Keys)
        Everyone  = (@($allowSIDs | Where-Object { $_ -in @('S-1-5-11', 'S-1-1-0') }).Count -gt 0)
    }
}

<#
.SYNOPSIS
    The security filtering of one GPO, by its GUID; $null when it is not known.

.DESCRIPTION
    Every policy object's descriptor is read in one query the first time a check asks, and
    the answer is kept in $Script:GPOSecurityFilterMap for the session; Disconnect-adPEAS
    clears it. A policy whose descriptor could not be read has no entry, and $null is the
    caller's cue to speak of the links alone, as before.

.PARAMETER GPOGUID
    The policy's GUID, with or without braces.
#>
function Get-GPOSecurityFilter {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$GPOGUID
    )

    if ([string]::IsNullOrWhiteSpace($GPOGUID)) { return $null }

    if ($null -eq $Script:GPOSecurityFilterMap) {
        $filterMap = @{}
        try {
            foreach ($rawGPO in @(Get-DomainObject -LDAPFilter '(objectClass=groupPolicyContainer)' -Properties 'distinguishedName', 'nTSecurityDescriptor' -Raw)) {
                $rawDN = [string]@($rawGPO.distinguishedName)[0]
                if ($rawDN -notmatch '^CN=(\{[0-9A-Fa-f-]+\}),') { continue }
                # @{} compares its keys without regard to case, as GUIDs are compared.
                $filterKey = $Matches[1]
                if (-not $rawGPO.nTSecurityDescriptor) { continue }
                try {
                    $filterMap[$filterKey] = ConvertTo-GPOSecurityFilter -SecurityDescriptorBytes ([byte[]]$rawGPO.nTSecurityDescriptor)
                } catch {
                    Write-Log "[Get-GPOSecurityFilter] Could not parse the descriptor of $rawDN : $_"
                }
            }
        } catch {
            Write-Log "[Get-GPOSecurityFilter] Could not read the policy objects: $_"
        }
        $Script:GPOSecurityFilterMap = $filterMap
    }

    $lookupKey = $GPOGUID.Trim()
    if ($lookupKey -notmatch '^\{') { $lookupKey = "{$lookupKey}" }
    if ($Script:GPOSecurityFilterMap.ContainsKey($lookupKey)) { return $Script:GPOSecurityFilterMap[$lookupKey] }
    return $null
}

<#
.SYNOPSIS
    Reads one principal a security filter names: who it is, and for a group the computers it
    holds.

.DESCRIPTION
    Internal helper of Test-GPOFilterCoversComputer, cached per SID in
    $Script:GPOFilterPrincipalCache for the session. For a group: the computers that are
    members through member links, nested groups included (LDAP_MATCHING_RULE_IN_CHAIN), and
    which of Domain Computers, Domain Controllers and Read-only Domain Controllers are nested
    into it - a computer is in those through its primaryGroupID, which no member link
    records, so the chain query does not find it there.

.PARAMETER SID
    A SID of this domain's form (S-1-5-21-...).
#>
function Resolve-GPOFilterPrincipal {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$SID
    )

    if ($null -eq $Script:GPOFilterPrincipalCache) { $Script:GPOFilterPrincipalCache = @{} }
    if ($Script:GPOFilterPrincipalCache.ContainsKey($SID)) { return $Script:GPOFilterPrincipalCache[$SID] }

    $principal = [PSCustomObject]@{
        SID              = $SID
        Resolved         = $false
        IsGroup          = $false
        MemberComputers  = @{}
        PrimaryGroupRIDs = @()
    }
    try {
        $sidHex = ConvertTo-LDAPSIDHex -SID $SID
        $principalObject = $null
        if ($sidHex) {
            $principalObject = @(Get-DomainObject -LDAPFilter "(objectSid=$sidHex)" -Properties 'distinguishedName', 'objectClass')[0]
        }
        if ($principalObject) {
            if (@($principalObject.objectClass) -icontains 'group') {
                $principal.IsGroup = $true
                $escapedDN = Escape-LDAPFilterDN -DistinguishedName ([string]@($principalObject.distinguishedName)[0])
                foreach ($member in @(Get-DomainComputer -LDAPFilter "(memberOf:1.2.840.113556.1.4.1941:=$escapedDN)" -Properties 'distinguishedName')) {
                    $memberDN = [string]@($member.distinguishedName)[0]
                    if ($memberDN) { $principal.MemberComputers[$memberDN.ToLowerInvariant()] = $true }
                }
                $domainSID = [string]$Script:LDAPContext.DomainSID
                $primaryClauses = ''
                foreach ($rid in @(515, 516, 521)) {
                    $ridHex = ConvertTo-LDAPSIDHex -SID "$domainSID-$rid"
                    if ($ridHex) { $primaryClauses += "(objectSid=$ridHex)" }
                }
                if ($primaryClauses) {
                    foreach ($nested in @(Get-DomainObject -LDAPFilter "(&(memberOf:1.2.840.113556.1.4.1941:=$escapedDN)(|$primaryClauses))" -Properties 'objectSid')) {
                        if ([string]@($nested.objectSid)[0] -match '-(\d+)$') { $principal.PrimaryGroupRIDs += [int]$Matches[1] }
                    }
                }
            }
            $principal.Resolved = $true
        }
    } catch {
        Write-Log "[Resolve-GPOFilterPrincipal] Could not read $SID : $_"
        $principal.Resolved = $false
    }

    $Script:GPOFilterPrincipalCache[$SID] = $principal
    return $principal
}

<#
.SYNOPSIS
    Whether a computer's token holds one of the given principals: Yes, No or Unknown.

.DESCRIPTION
    Internal helper of Test-GPOFilterCoversComputer. The token of a computer account holds
    Authenticated Users, Everyone, This Organization and Network on every logon over the
    network, its own SID, its primary group - Domain Computers, Domain Controllers or
    Read-only Domain Controllers - and every group it is a member of; a writable domain
    controller's holds Enterprise Domain Controllers, a read-only one's Enterprise Read-only
    Domain Controllers. A principal of this domain's form that cannot be read leaves the
    answer Unknown unless another one decides it.
#>
function Test-GPOFilterPrincipalSet {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [string[]]$SIDs,

        [Parameter(Mandatory = $true)]
        $Computer
    )

    $domainSID = [string]$Script:LDAPContext.DomainSID
    $computerSID = [string]@($Computer.objectSid)[0]
    $computerDN = ([string]@($Computer.distinguishedName)[0]).ToLowerInvariant()
    $primaryRID = 0
    $primaryText = [string]@($Computer.primaryGroupID)[0]
    if ($primaryText -match '^\d+$') { $primaryRID = [int]$primaryText }

    $unknown = $false
    foreach ($sid in @($SIDs)) {
        if (-not $sid) { continue }
        if ($sid -in @('S-1-5-11', 'S-1-1-0', 'S-1-5-15', 'S-1-5-2')) { return 'Yes' }
        if ($sid -eq 'S-1-5-9' -and $primaryRID -eq 516) { return 'Yes' }
        if ($computerSID -and $sid -eq $computerSID) { return 'Yes' }
        if ($primaryRID -and $domainSID -and $sid -eq "$domainSID-$primaryRID") { return 'Yes' }
        if ($sid -match '-498$' -and $primaryRID -eq 521) { return 'Yes' }

        if ($sid -match '^S-1-5-21-') {
            $principal = Resolve-GPOFilterPrincipal -SID $sid
            if (-not $principal.Resolved) { $unknown = $true; continue }
            if ($principal.IsGroup) {
                if ($computerDN -and $principal.MemberComputers.ContainsKey($computerDN)) { return 'Yes' }
                if ($primaryRID -and (@($principal.PrimaryGroupRIDs) -contains $primaryRID)) { return 'Yes' }
            }
        }
    }

    if ($unknown) { return 'Unknown' }
    return 'No'
}

<#
.SYNOPSIS
    Whether a computer applies a policy by its security filtering: Yes, No or Unknown.

.DESCRIPTION
    Yes when its token holds a principal granted Apply Group Policy and none denied it; No
    when it holds none of the first or one of the second; Unknown when a principal that could
    decide it could not be read.

.PARAMETER Filter
    From Get-GPOSecurityFilter.

.PARAMETER Computer
    An object with distinguishedName, objectSid and primaryGroupID.
#>
function Test-GPOFilterCoversComputer {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        $Filter,

        [Parameter(Mandatory = $true)]
        $Computer
    )

    $allowed = Test-GPOFilterPrincipalSet -SIDs @($Filter.AllowSIDs) -Computer $Computer
    if ($allowed -eq 'No') { return 'No' }
    $denied = 'No'
    if (@($Filter.DenySIDs).Count -gt 0) { $denied = Test-GPOFilterPrincipalSet -SIDs @($Filter.DenySIDs) -Computer $Computer }
    if ($denied -eq 'Yes') { return 'No' }
    if ($allowed -eq 'Yes' -and $denied -eq 'No') { return 'Yes' }
    return 'Unknown'
}

<#
.SYNOPSIS
    Says in words who may apply a policy by its security filtering.

.OUTPUTS
    [string] such as "only GPO-Servers may apply it", "no principal may apply it", or
    "it is denied to Kiosk-PCs".
#>
function Format-GPOSecurityFilter {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        $Filter
    )

    $nameOf = {
        param($sid)
        $resolvedName = ConvertFrom-SID -SID $sid
        if ($resolvedName) { $resolvedName } else { $sid }
    }
    $allowNames = @(@($Filter.AllowSIDs) | Where-Object { $_ } | ForEach-Object { & $nameOf $_ })
    $denyNames = @(@($Filter.DenySIDs) | Where-Object { $_ } | ForEach-Object { & $nameOf $_ })

    $parts = @()
    if ($allowNames.Count -eq 0) {
        $parts += 'no principal may apply it'
    } elseif (-not $Filter.Everyone) {
        $parts += "only $($allowNames -join ', ') may apply it"
    }
    if ($denyNames.Count -gt 0) { $parts += "it is denied to $($denyNames -join ', ')" }
    return ($parts -join ', and ')
}

<#
.SYNOPSIS
    The WMI filter a policy names, as the sentence for its row.

.DESCRIPTION
    A Group Policy object can name a WMI filter in gPCWQLFilter - [domain;{filter id};0] - and
    the filter, an msWMI-Som object under CN=SOM,CN=WMIPolicy,CN=System, holds the WQL query
    every client runs before it applies the policy. MS-GPOL, WMI Filter Evaluation: "If the
    WMI query returns no results, the GPO is considered denied". On which machines the query
    is true nothing in the directory says, so this is a fact beside LinkedOUs and
    reachesDomainControllers, not a reach adPEAS computes: a policy whose filter matches no
    machine reaches none, and those two rows do not know it.

    A filter the policy names and the directory does not hold is said to be missing. The
    client's WMI Filter Search is a base search on the filter's DN, which fails for an object
    that is not there, and MS-GPOL again: when that search fails, "the WMI filter evaluation
    MUST be skipped, and the GPO MUST be assumed to be allowed".

    Where the policies' links could not be read, every policy is answered with Unknown: a
    missing row would claim that the policy names no filter.

    msWMI-Parm2 holds the query list - "1;3;10;58;WQL;root\CIMv2;SELECT ...;", a count, then
    per query a type, the lengths of namespace and query, the language, the namespace and
    the query. Read by the lengths, because a query may contain a semicolon; a value that
    does not parse is shown as it stands.

    One query for the policies that name a filter and one for the filters, cached for the
    session in $Script:GPOWmiFilterMap.

.PARAMETER GPOGUID
    The policy's GUID, with or without braces.

.OUTPUTS
    [string] for the wmiFilter row, or $null when the policy is known to name no filter.
#>
function Get-GPOWmiFilter {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$GPOGUID
    )

    if ([string]::IsNullOrWhiteSpace($GPOGUID)) { return $null }

    if ($null -eq $Script:GPOWmiFilterMap) {
        $map = @{}
        $named = @{}
        try {
            foreach ($gpo in @(Get-DomainObject -LDAPFilter '(&(objectClass=groupPolicyContainer)(gPCWQLFilter=*))' -Properties 'distinguishedName', 'gPCWQLFilter')) {
                if ("$($gpo.distinguishedName)" -notmatch '^CN=(\{[0-9A-Fa-f-]+\}),') { continue }
                $gpoKey = $Matches[1]
                if ("$($gpo.gPCWQLFilter)" -match '^\[([^;]*);(\{[0-9A-Fa-f-]+\});\d+\]$') {
                    $named[$gpoKey] = [PSCustomObject]@{ Domain = $Matches[1]; FilterId = $Matches[2] }
                } else {
                    $map[$gpoKey] = "Unknown - gPCWQLFilter does not have the expected form: $($gpo.gPCWQLFilter)"
                }
            }
        } catch {
            Write-Log "[Get-GPOWmiFilter] Could not read the policies' WMI filter links: $_"
            # Then no policy can be said to have no filter. '*' is no GUID, and the lookup
            # below answers it for every policy.
            $map = @{ '*' = 'Unknown - the WMI filter links of the policies could not be read' }
        }

        if ($named.Count -gt 0) {
            # @{} compares its keys without regard to case, as GUIDs are compared.
            $filters = @{}
            $filtersRead = $false
            try {
                $somBase = "CN=SOM,CN=WMIPolicy,CN=System,$($Script:LDAPContext.DomainDN)"
                foreach ($som in @(Get-DomainObject -LDAPFilter '(objectClass=msWMI-Som)' -SearchBase $somBase -Properties 'msWMI-ID', 'msWMI-Name', 'msWMI-Parm2')) {
                    $somId = "$($som.'msWMI-ID')".Trim()
                    if ($somId) { $filters[$somId] = $som }
                }
                $filtersRead = $true
            } catch {
                Write-Log "[Get-GPOWmiFilter] Could not read the WMI filters: $_"
            }

            foreach ($gpoKey in @($named.Keys)) {
                $link = $named[$gpoKey]
                if (-not $filtersRead) {
                    $map[$gpoKey] = "Unknown - the policy names WMI filter $($link.FilterId), and the filters could not be read"
                    continue
                }
                if (-not $filters.ContainsKey($link.FilterId)) {
                    $map[$gpoKey] = "Missing - the policy names WMI filter $($link.FilterId), which this domain does not hold; a client that cannot find the filter applies the policy"
                    continue
                }
                $som = $filters[$link.FilterId]
                $name = "$($som.'msWMI-Name')"
                if (-not $name) { $name = $link.FilterId }
                $queries = @(ConvertFrom-WmiFilterQuery -Parm2 "$($som.'msWMI-Parm2')")
                $queryText = if ($queries.Count -gt 0) { $queries -join '; ' } else { 'no query' }
                $map[$gpoKey] = "$name - applies only where the query returns a result: $queryText"
            }
        }

        $Script:GPOWmiFilterMap = $map
    }

    if ($Script:GPOWmiFilterMap.ContainsKey('*')) { return $Script:GPOWmiFilterMap['*'] }
    $lookupKey = $GPOGUID.Trim()
    if ($lookupKey -notmatch '^\{') { $lookupKey = "{$lookupKey}" }
    if ($Script:GPOWmiFilterMap.ContainsKey($lookupKey)) { return $Script:GPOWmiFilterMap[$lookupKey] }
    return $null
}

<#
.SYNOPSIS
    The queries of a WMI filter, out of msWMI-Parm2.

.DESCRIPTION
    Internal helper of Get-GPOWmiFilter. Returns one query per entry, prefixed with its
    namespace unless that is root\CIMv2, which nearly every filter uses. A value that does
    not have the expected shape is returned as it stands, so the reader still sees what the
    filter says.

.PARAMETER Parm2
    The msWMI-Parm2 value.

.OUTPUTS
    [string[]]
#>
function ConvertFrom-WmiFilterQuery {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Parm2
    )

    if ([string]::IsNullOrWhiteSpace($Parm2)) { return @() }

    $text = $Parm2

    # The count, the type, the two lengths and the language are plain fields up to the next
    # semicolon; namespace and query are read by their lengths. The cursor is passed by
    # reference, because the scriptblock runs in a scope of its own.
    $readField = {
        param([ref]$cursor)
        $end = $text.IndexOf(';', $cursor.Value)
        if ($end -lt 0) { throw 'unterminated field' }
        $field = $text.Substring($cursor.Value, $end - $cursor.Value)
        $cursor.Value = $end + 1
        $field
    }

    try {
        $queries = @()
        $cursor = [ref]0
        $count = [int](& $readField $cursor)
        for ($i = 0; $i -lt $count; $i++) {
            $null = & $readField $cursor                     # query type
            $namespaceLength = [int](& $readField $cursor)
            $queryLength = [int](& $readField $cursor)
            $null = & $readField $cursor                     # language, WQL
            $namespace = $text.Substring($cursor.Value, $namespaceLength)
            $cursor.Value += $namespaceLength
            if ($text[$cursor.Value] -ne ';') { throw 'namespace length' }
            $cursor.Value++
            $query = $text.Substring($cursor.Value, $queryLength)
            $cursor.Value += $queryLength
            if ($cursor.Value -lt $text.Length -and $text[$cursor.Value] -eq ';') { $cursor.Value++ }

            if ($namespace -ieq 'root\CIMv2') { $queries += $query } else { $queries += "${namespace}: $query" }
        }
        return $queries
    } catch {
        return @($Parm2)
    }
}

<#
.SYNOPSIS
    Whether a policy switches user Group Policy loopback processing on, as the sentence for
    its row.

.DESCRIPTION
    "Configure user Group Policy loopback processing mode" writes UserPolicyMode under
    HKLM\Software\Policies\Microsoft\Windows\System into the computer half's Registry.pol -
    1 for Merge, 2 for Replace. Microsoft (KB 231287): in Merge mode the computer's list of
    policies is added after the user's and takes precedence; in Replace mode the user's
    list is not gathered at all. Either way the user settings of the policies that reach the
    computer apply to whoever logs on to it - which is how the user half of a policy linked
    to a server OU reaches anybody, and the reach rows beside it do not say so.

    A fact for the reader, no verdict. Read through the SYSVOL listing and parsed once,
    cached for the session in $Script:GPOLoopbackMap. Runs its own Invoke-SMBAccess: the
    callers ask from inside and outside an SMB block alike - inside one it runs on that
    block's mount - and the scriptblock hands its result back rather than assigning to the
    caller's scope, which it could not.

    Unknown where the answer was not read: SYSVOL as a whole, the policy's folder, or a
    Registry.pol that could not be read or parsed and did not show the value before it
    failed. A missing row would claim the policy leaves the mode unset.

.PARAMETER GPOGUID
    The policy's GUID, with or without braces.

.OUTPUTS
    [string] for the loopbackProcessing row, or $null when the policy is known to leave the
    mode unset.
#>
function Get-GPOLoopbackMode {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$GPOGUID
    )

    if ([string]::IsNullOrWhiteSpace($GPOGUID)) { return $null }

    if ($null -eq $Script:GPOLoopbackMap) {
        $built = $null
        try {
            $built = Invoke-SMBAccess -Description 'Reading the loopback processing mode of the GPOs' -ScriptBlock {
                $modes = @{}
                $polFiles = @(Get-CachedSYSVOLFiles -Filter 'Registry.pol')
                $coverage = Get-SYSVOLCacheCoverage
                if ($null -ne $coverage -and -not $coverage.Reachable) {
                    return @{ '*' = 'Unknown - SYSVOL could not be read' }
                }

                foreach ($polFile in $polFiles) {
                    $polGuid = Get-GPOFileGUID -File $polFile
                    if (-not $polGuid) { continue }
                    if ((Get-GPORelativePath -Path $polFile.FullName) -notmatch '(?i)^Machine\\Registry\.pol$') { continue }
                    foreach ($record in @(Parse-PRegRecords -PolFilePath $polFile.FullName -Hive 'HKLM')) {
                        if ("$($record.Key)".TrimStart('\') -ine 'Software\Policies\Microsoft\Windows\System') { continue }
                        if ("$($record.ValueName)" -ine 'UserPolicyMode') { continue }
                        switch ("$($record.ValueInt)") {
                            '1' { $modes[$polGuid] = 'Merge - the user settings of the policies that reach these computers apply to everyone who logs on to them, ahead of the user''s own' }
                            '2' { $modes[$polGuid] = 'Replace - only the user settings of the policies that reach these computers apply to whoever logs on to them; the user''s own policies do not' }
                        }
                    }
                    # The parser registers a file it could not read or parse, and returns what
                    # it got that far - which need not reach the value.
                    if (-not $modes.ContainsKey($polGuid)) {
                        $gap = @(Get-SYSVOLFileGap -FileFilter 'Registry.pol' | Where-Object { $_.Path -eq $polFile.FullName })
                        if ($gap.Count -gt 0) { $modes[$polGuid] = "Unknown - the policy's Machine\Registry.pol $($gap[0].Reason)" }
                    }
                }

                # A policy folder, or its Machine folder, that the listing could not read may
                # hold a Registry.pol nobody saw.
                # Not for a redirected policy, whose clients read another folder.
                $redirectStore = $Script:GPOContentRedirect
                if ($null -ne $coverage) {
                    foreach ($skipped in @($coverage.SkippedPaths)) {
                        if ("$skipped" -notmatch '(?i)\\Policies\\(\{[0-9A-F-]+\})(\\Machine)?\\?$') { continue }
                        $skippedGuid = $Matches[1]
                        if ($modes.ContainsKey($skippedGuid)) { continue }
                        if ($null -ne $redirectStore -and $redirectStore.Policies.ContainsKey($skippedGuid)) { continue }
                        $modes[$skippedGuid] = 'Unknown - the policy''s folder in SYSVOL could not be read'
                    }
                }
                # A redirected policy whose folder was not read may set it there.
                if ($null -ne $redirectStore) {
                    foreach ($unreadEntry in @($redirectStore.Entries | Where-Object { $_ -and $_.Reason })) {
                        if (-not $modes.ContainsKey($unreadEntry.GUID)) {
                            $modes[$unreadEntry.GUID] = 'Unknown - the folder its clients read it from was not read'
                        }
                    }
                }
                $modes
            }
        } catch {
            Write-Log "[Get-GPOLoopbackMode] Could not read the loopback processing mode: $_"
        }
        # No table back means SYSVOL was not read, and no policy can be said to leave the
        # mode unset. '*' is no GUID, and the lookup below answers it for every policy.
        if ($built -is [hashtable]) {
            $Script:GPOLoopbackMap = $built
        } else {
            $Script:GPOLoopbackMap = @{ '*' = 'Unknown - SYSVOL could not be read' }
        }
    }

    if ($Script:GPOLoopbackMap.ContainsKey('*')) { return $Script:GPOLoopbackMap['*'] }
    $lookupKey = $GPOGUID.Trim()
    if ($lookupKey -notmatch '^\{') { $lookupKey = "{$lookupKey}" }
    if ($Script:GPOLoopbackMap.ContainsKey($lookupKey)) { return $Script:GPOLoopbackMap[$lookupKey] }
    return $null
}

<#
.SYNOPSIS
    The lines of a policy comment, from the bytes of its GPO.cmt.

.DESCRIPTION
    The Group Policy Management Console writes the comment of a policy into GPO.cmt in the
    policy's SYSVOL folder as UTF-16LE without a byte order mark and without a terminator
    (measured on a Windows Server 2016 domain controller). That format is taken whenever no
    mark says otherwise and the length is even; a mark is honoured, and an odd length - no
    UTF-16 at all - is read in the system code page. The format being known, this needs none
    of the guessing ConvertFrom-CredentialScanBytes does for files of any kind, and a comment
    in Cyrillic or CJK reads as well as one in English.

.PARAMETER Bytes
    The content of GPO.cmt.

.OUTPUTS
    String - one per non-empty line, trimmed; nothing for a comment of only whitespace.
#>
function ConvertFrom-GPOCommentBytes {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [byte[]]$Bytes
    )

    $length = $Bytes.Length
    $text = if ($length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) {
        [System.Text.Encoding]::UTF8.GetString($Bytes, 3, $length - 3)
    } elseif ($length -ge 2 -and $Bytes[0] -eq 0xFF -and $Bytes[1] -eq 0xFE) {
        [System.Text.Encoding]::Unicode.GetString($Bytes, 2, $length - 2)
    } elseif ($length -ge 2 -and $Bytes[0] -eq 0xFE -and $Bytes[1] -eq 0xFF) {
        [System.Text.Encoding]::BigEndianUnicode.GetString($Bytes, 2, $length - 2)
    } elseif (($length % 2) -eq 0) {
        [System.Text.Encoding]::Unicode.GetString($Bytes)
    } else {
        [System.Text.Encoding]::Default.GetString($Bytes)
    }

    $lines = @(($text.TrimEnd([char]0) -split '\r?\n') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    return $lines
}

<#
.SYNOPSIS
    The comment of a policy - the text GPMC shows on the policy's Details tab.

.DESCRIPTION
    Read once per session from the GPO.cmt files of the SYSVOL listing, into
    $Script:GPOCommentMap (GUID -> lines). Unlike the WMI filter and the loopback mode a
    comment changes nothing about where a policy applies; it tells the reader what the
    policy is for. So nothing stands in for a comment that could not be read: a policy
    without one, a GPO.cmt that could not be read, and SYSVOL out of reach all give no
    row, and the comment is never "Unknown". Every authenticated user can read the file;
    a password typed into it is a finding of Get-CredentialExposure, which reads the
    same file.

.PARAMETER GPOGUID
    The policy's GUID, with or without braces.

.OUTPUTS
    String - one per line of the comment; nothing when the policy has none.
#>
function Get-GPOComment {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$GPOGUID
    )

    if ([string]::IsNullOrWhiteSpace($GPOGUID)) { return }

    if ($null -eq $Script:GPOCommentMap) {
        $built = $null
        try {
            $built = Invoke-SMBAccess -Description 'Reading the comments of the GPOs' -ScriptBlock {
                $comments = @{}
                foreach ($cmtFile in @(Get-CachedSYSVOLFiles -Filter 'GPO.cmt')) {
                    # The comment of a policy sits in the policy folder itself. A GPO.cmt
                    # deeper down - in a folder that happens to be named like another
                    # policy's GUID - is not that policy's comment.
                    $cmtGuid = Get-GPOFileGUID -File $cmtFile
                    if (-not $cmtGuid -or (Get-GPORelativePath -Path $cmtFile.FullName) -ine 'GPO.cmt') { continue }
                    try {
                        $lines = @(ConvertFrom-GPOCommentBytes -Bytes (Read-GPOContentBytes -Path $cmtFile.FullName))
                        if ($lines.Count -gt 0) { $comments[$cmtGuid] = $lines }
                    } catch {
                        Write-Log "[Get-GPOComment] Could not read $($cmtFile.FullName): $_"
                    }
                }
                $comments
            }
        } catch {
            Write-Log "[Get-GPOComment] Could not read the comments of the GPOs: $_"
        }
        if ($built -is [hashtable]) {
            $Script:GPOCommentMap = $built
        } else {
            $Script:GPOCommentMap = @{}
        }
    }

    $lookupKey = $GPOGUID.Trim()
    if ($lookupKey -notmatch '^\{') { $lookupKey = "{$lookupKey}" }
    if ($Script:GPOCommentMap.ContainsKey($lookupKey)) { return @($Script:GPOCommentMap[$lookupKey]) }
    return
}

<#
.SYNOPSIS
    A free text a policy carries - a description or a comment - as the value of one row.

.DESCRIPTION
    One entry per non-empty line, trimmed: a single line as a string, several as an array,
    which the output renders one under the other. Nothing for an empty or blank text, so
    the caller adds no row. Used for the descriptions of Group Policy Preferences items
    (itemDescription) and of scheduled tasks (TaskDescription).

.PARAMETER Text
    The text, as the file holds it.

.OUTPUTS
    String, String[], or nothing.
#>
function ConvertTo-GPOTextRow {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Text
    )

    $lines = @(([string]$Text -split '\r?\n') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($lines.Count -eq 0) { return }
    if ($lines.Count -eq 1) { return $lines[0] }
    return ,[string[]]$lines
}

<#
.SYNOPSIS
    Adds the WMI filter, loopback and comment rows to a GPO finding, where the policy has them.

.DESCRIPTION
    Two facts beside LinkedOUs and reachesDomainControllers that change which machines and
    which users a policy reaches, and that no reach computation in adPEAS evaluates: a WMI
    filter can narrow a policy to no machine at all, and loopback processing makes the user
    half of a policy apply through the computers it reaches. Rows only where the policy has
    one, or where it could not be read whether it has - a policy without either applies by
    its links alone, as the other rows already say.

    The third row, gpoComment, is the policy's own comment (Get-GPOComment): what an
    administrator wrote down the policy is for, which no other row can say. One entry per
    line of the comment, and no row for a policy without one.

.PARAMETER Object
    The finding to annotate.

.PARAMETER GPOGUID
    The policy's GUID. Without one, no row can be looked up and none is added.
#>
function Add-GPOConditionRow {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Object,

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$GPOGUID
    )

    $wmiFilter = Get-GPOWmiFilter -GPOGUID $GPOGUID
    if ($wmiFilter) { $Object | Add-Member -NotePropertyName 'wmiFilter' -NotePropertyValue $wmiFilter -Force }

    $loopback = Get-GPOLoopbackMode -GPOGUID $GPOGUID
    if ($loopback) { $Object | Add-Member -NotePropertyName 'loopbackProcessing' -NotePropertyValue $loopback -Force }

    $comment = @(Get-GPOComment -GPOGUID $GPOGUID)
    if ($comment.Count -eq 1) {
        $Object | Add-Member -NotePropertyName 'gpoComment' -NotePropertyValue $comment[0] -Force
    } elseif ($comment.Count -gt 1) {
        $Object | Add-Member -NotePropertyName 'gpoComment' -NotePropertyValue $comment -Force
    }
}

<#
.SYNOPSIS
    Whether a name a policy writes without a domain means a member computer's own built-in
    account rather than the domain's.

.DESCRIPTION
    The machine that applies the policy looks a name without a domain up in its own accounts
    first, then in its domain. Every member computer has its own Administrator, Guest,
    DefaultAccount and WDAGUtilityAccount, so a bare name the directory answers with the
    domain's -500, -501, -503 or -504 is the member's local account there (user decision).
    A domain controller has no accounts of its own and finds the domain's. Any other bare
    name finds the domain account on a member too, unless the member has a local account
    of that name - which the directory does not show.

.PARAMETER Name
    The name as the policy writes it.

.PARAMETER SID
    The SID the directory answers for the name.

.PARAMETER DomainSID
    The SID of the scanned domain.

.OUTPUTS
    Boolean.

.NOTES
    Author: Alexander Sturz (@_61106960_)
#>
function Test-IsMemberLocalTwinName {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory=$false)] [AllowEmptyString()] [string]$Name,
        [Parameter(Mandatory=$false)] [AllowEmptyString()] [string]$SID,
        [Parameter(Mandatory=$false)] [AllowEmptyString()] [string]$DomainSID
    )

    if (-not $Name -or -not $SID -or -not $DomainSID) { return $false }
    if ($Name.IndexOf([char]92) -ge 0 -or $Name.IndexOf('@') -ge 0) { return $false }
    return ($SID -match ('^' + [regex]::Escape($DomainSID) + '-(500|501|503|504)$'))
}

<#
.SYNOPSIS
    Which kinds of machine a policy's computer settings reach: domain controllers, member
    computers, or both - the defaults a user right is measured against.

.DESCRIPTION
    The Default Domain Controllers Policy is recognised by its well-known GUID, and an
    active link at or below the Domain Controllers OU reaches a domain controller. A
    domain-wide link reaches both kinds of machine. A site link reaches the computers in
    the site, and the domain controllers among them where one sits there - read per
    domain controller by Get-GPODomainControllerReachDetail, an unknown site counting as
    reaching one. Any other link reaches member computers. A policy without an active
    link is counted as reaching member computers: for a user right that is the stricter
    set of defaults, and it is what a policy linked tomorrow would most likely reach.

    Shared by Get-GPOUserRightsAssignment and Get-GPOLogonRestrictions, so that both read
    "where does this apply" the same way.

.PARAMETER GPOGUID
    The policy's GUID in braces, as its SYSVOL folder is named.

.PARAMETER ActiveLink
    The policy's enabled link records, as Get-GPOLinkage returns them.

.PARAMETER DomainControllersOU
    The distinguished name of OU=Domain Controllers.

.OUTPUTS
    PSCustomObject: ReachesDC, ReachesMember, Scopes ('Member' and/or 'DC'), Text.

.NOTES
    Author: Alexander Sturz (@_61106960_)
#>
function Get-GPOMachineScope {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory=$false)]
        [AllowEmptyString()]
        [string]$GPOGUID,

        [Parameter(Mandatory=$false)]
        [AllowNull()]
        $ActiveLink,

        [Parameter(Mandatory=$false)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$DomainControllersOU
    )

    $links = @($ActiveLink | Where-Object { $_ })
    $isDomainWide = @($links | Where-Object { $_.Scope -eq 'Domain' }).Count -gt 0
    $isSiteLink = { param($l) ([string]$l.Scope -eq 'Site') -or ("$($l.DistinguishedName)" -match '(?i),CN=Sites,CN=Configuration,') }
    $siteLinks = @($links | Where-Object { & $isSiteLink $_ })
    $linkedOUs = @($links | Where-Object { -not (& $isSiteLink $_) } | ForEach-Object { $_.DistinguishedName })

    $reachesDC = (([string]$GPOGUID).ToUpper() -eq '{6AC1786C-016F-11D2-945F-00C04FB984F9}') -or $isDomainWide
    $reachesMember = $isDomainWide -or ($links.Count -eq 0)
    if ($siteLinks.Count -gt 0) {
        # A site holds member computers, and domain controllers where one sits there.
        $reachesMember = $true
        if (-not $reachesDC) {
            $siteReach = Get-GPODomainControllerReachDetail -Link $siteLinks -GPOGUID $GPOGUID
            if ([string]$siteReach.Text -notlike 'No*') { $reachesDC = $true }
        }
    }
    foreach ($linkDN in $linkedOUs) {
        if ($DomainControllersOU -and "$linkDN".EndsWith($DomainControllersOU, [System.StringComparison]::OrdinalIgnoreCase)) {
            $reachesDC = $true
        } else {
            $reachesMember = $true
        }
    }
    if (-not $reachesDC -and -not $reachesMember) { $reachesMember = $true }

    $scopes = @()
    if ($reachesMember) { $scopes += 'Member' }
    if ($reachesDC)     { $scopes += 'DC' }

    $text = if ($reachesDC -and $reachesMember) {
        'Domain Controllers and member computers'
    } elseif ($reachesDC) {
        'Domain Controllers'
    } else {
        'Member computers'
    }

    return [PSCustomObject]@{
        ReachesDC     = $reachesDC
        ReachesMember = $reachesMember
        Scopes        = $scopes
        Text          = $text
    }
}
