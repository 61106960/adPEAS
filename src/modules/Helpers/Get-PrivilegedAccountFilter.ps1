<#
.SYNOPSIS
    Builds the LDAP clause that selects the domain's privileged accounts.

.DESCRIPTION
    Several checks want "every privileged account, then look at X on it", and all of them
    used to spell that as adminCount=1. That attribute is a poor definition in both
    directions.

    It over-reports, because AdminSDHolder sets it and never clears it: an account removed
    from Domain Admins years ago still carries adminCount=1. The checks that cared already
    handled this by verifying each candidate with Test-IsPrivileged.

    It under-reports, and nothing handled that. AdminSDHolder protects a fixed list of
    groups, and adPEAS counts groups outside it as privileged or operator - Group Policy
    Creator Owners (RID -520, an operator, so selected with -IncludeOperators) most
    obviously, whose members can create Group Policy and never receive adminCount at all. The propagation is also periodic, SDProp runs hourly by
    default, so an account added to Domain Admins this morning is not marked yet.

    The clause returned here is the union of the two: membership in one of the privileged
    groups - the domain's own and BUILTIN\Administrators, in a domain that is not the forest
    root also the root's Enterprise Admins and its kin, read through the Global Catalog -
    resolved through LDAP_MATCHING_RULE_IN_CHAIN so nested members count, OR
    adminCount=1 - which stays in, because it catches an account whose group this build
    does not know about. It is a candidate filter, not a verdict: the caller still confirms
    each hit with Test-IsPrivileged, which is what removes the accounts adminCount only
    remembers.

    The group DNs are resolved once and cached for the session; Disconnect-adPEAS clears
    the cache.

.PARAMETER Domain
    Target domain (optional, uses current domain if not specified)

.PARAMETER Server
    Domain Controller to query (optional, uses auto-discovery if not specified)

.PARAMETER Credential
    PSCredential object for authentication (optional, uses current user if not specified)

.PARAMETER IncludeOperators
    Also select members of the operator groups - Account Operators, Server Operators,
    Print Operators, Backup Operators, Cert Publishers and Group Policy Creator Owners. They
    cannot administer the domain outright but can reset passwords or log on to domain
    controllers, which is close enough for most checks.

.OUTPUTS
    String - an LDAP filter clause, ready to hand to -LDAPFilter.

.EXAMPLE
    $privileged = Get-PrivilegedAccountFilter @connectionParams
    Get-DomainUser -ReversibleEncryption -LDAPFilter $privileged @connectionParams

.NOTES
    Author: Alexander Sturz (@_61106960_)
#>

function Get-PrivilegedAccountFilter {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory=$false)]
        [string]$Domain,

        [Parameter(Mandatory=$false)]
        [string]$Server,

        [Parameter(Mandatory=$false)]
        [System.Management.Automation.PSCredential]$Credential,

        [Parameter(Mandatory=$false)]
        [switch]$IncludeOperators
    )

    process {
        $cacheKey = if ($IncludeOperators) { 'WithOperators' } else { 'PrivilegedOnly' }

        if ($Script:PrivilegedAccountFilterCache -and
            $Script:PrivilegedAccountFilterCache.ContainsKey($cacheKey)) {
            return $Script:PrivilegedAccountFilterCache[$cacheKey]
        }

        $connectionParams = @{}
        if ($PSBoundParameters.ContainsKey('Domain'))     { $connectionParams['Domain'] = $Domain }
        if ($PSBoundParameters.ContainsKey('Server'))     { $connectionParams['Server'] = $Server }
        if ($PSBoundParameters.ContainsKey('Credential')) { $connectionParams['Credential'] = $Credential }

        # adminCount is always part of the union. It is the fallback for a privileged group
        # this build does not list, and the caller's verification removes what it over-reports.
        $clauses = @('(adminCount=1)')

        $ridSuffixes = @($Script:PrivilegedRIDSuffixes)
        if ($IncludeOperators) { $ridSuffixes += @($Script:OperatorRIDSuffixes) }

        # Primary group membership, which memberOf does not express, and which needs no
        # domain SID and no query - so it is built first and survives both of the failures
        # the group resolution below can run into.
        #
        # An account whose primaryGroupID is 512 is a Domain Admin: the RID is in its token.
        # But the group does not list it in "member", the account has no "memberOf" pointing
        # back, and LDAP_MATCHING_RULE_IN_CHAIN therefore cannot see it either. Setting the
        # primary group is a known way to hold privilege out of sight of exactly the
        # enumeration everything else here does. The attribute is indexed, and 513 for a
        # user or 515 for a computer is the default that never appears in this list.
        foreach ($rid in $ridSuffixes) {
            # -500 and -502 are accounts rather than groups, so no primary group points at
            # them and no membership clause is built for them below either.
            if ($rid -in @('-500', '-502')) { continue }
            $clauses += ('(primaryGroupID=' + $rid.TrimStart('-') + ')')
        }

        # The groups whose membership is asked for: the domain-relative ones by RID, and
        # the BUILTIN groups - Administrators, with -IncludeOperators the four operator
        # groups - which carry no RID of this domain. AdminSDHolder marks their members
        # with adminCount, but not before its next run, not in an operator group
        # dsHeuristics exempts, and not again after someone cleared the attribute.
        $groupSIDs = @()
        $domainSID = $Script:LDAPContext['DomainSID']
        if ($domainSID) {
            foreach ($rid in $ridSuffixes) {
                # Only group RIDs produce a membership clause. -500 is the built-in
                # Administrator account and -502 is krbtgt: nobody is a member of either,
                # and asking would cost a query for a guaranteed empty answer.
                if ($rid -in @('-500', '-502')) { continue }
                $groupSIDs += "$domainSID$rid"
            }
        } else {
            Write-Log "[Get-PrivilegedAccountFilter] No domain SID in session - the domain groups are left to adminCount and the primary groups"
        }
        $builtinSIDs = @($Script:PrivilegedSIDs)
        if ($IncludeOperators) { $builtinSIDs += @($Script:OperatorSIDs) }
        foreach ($builtinSID in $builtinSIDs) {
            if ($builtinSID -like 'S-1-5-32-*') { $groupSIDs += $builtinSID }
        }

        foreach ($groupSID in $groupSIDs) {
            try {
                $group = @(Get-DomainGroup -Identity $groupSID -Properties 'distinguishedName' @connectionParams)[0]
            } catch {
                Write-Log "[Get-PrivilegedAccountFilter] Could not resolve group $groupSID : $($_.Exception.Message)"
                continue
            }

            if (-not $group -or -not $group.distinguishedName) {
                # Normal rather than exceptional: Schema Admins and Enterprise Admins
                # exist only in the forest root, so a child domain resolves neither.
                Write-Log "[Get-PrivilegedAccountFilter] No group $groupSID in this domain"
                continue
            }

            # The DN goes through the escaper: a group renamed to something containing
            # a parenthesis or an escaped comma would otherwise produce a filter the
            # server rejects, and the whole clause with it.
            $escapedDN = Escape-LDAPFilterDN -DistinguishedName $group.distinguishedName
            $clauses += "(memberOf:1.2.840.113556.1.4.1941:=$escapedDN)"

            # And the accounts whose primary group is a group nested in it: the
            # in-chain rule does not see primaryGroupID, and the RID clauses above name
            # the privileged groups only. One query for its nested groups of this domain;
            # without the domain SID, a nested group's RID cannot be told from one of
            # another domain.
            if (-not $domainSID) { continue }
            try {
                foreach ($nestedGroup in @(Get-DomainObject -LDAPFilter "(&(objectClass=group)(memberOf:1.2.840.113556.1.4.1941:=$escapedDN))" -Properties 'objectSid' @connectionParams)) {
                    if ([string]$nestedGroup.objectSid -match '^(S-1-5-21-\d+-\d+-\d+)-(\d+)$' -and $Matches[1] -eq [string]$domainSID) {
                        $nestedClause = "(primaryGroupID=$($Matches[2]))"
                        if ($clauses -notcontains $nestedClause) { $clauses += $nestedClause }
                    }
                }
            } catch {
                Write-Log "[Get-PrivilegedAccountFilter] Could not read the groups nested in $groupSID : $($_.Exception.Message)"
            }
        }

        # The forest root's own groups, from a domain that is not the root. Enterprise Admins
        # and the like are not in this domain, so no clause above can name them; the Global
        # Catalog lists their members forest-wide (Get-ForestRootPrivilegedMember). This
        # domain's principals among them are selected by SID, and a group among them also
        # by its members and as a primary group - the Global Catalog cannot expand a global
        # group of this domain, the in-chain clause here can.
        $rootDomainDN = [string]$Script:LDAPContext['RootDomainNamingContext']
        $ownDomainDN  = [string]$Script:LDAPContext['DomainDN']
        if ($domainSID -and $rootDomainDN -and $ownDomainDN -and $rootDomainDN -ne $ownDomainDN) {
            $rootMembers = $null
            try {
                $rootMembers = Get-ForestRootPrivilegedMember
            } catch {
                Write-Log "[Get-PrivilegedAccountFilter] Forest root groups not readable: $($_.Exception.Message)"
            }
            if ($rootMembers) {
                foreach ($memberSID in @($rootMembers.Keys)) {
                    if ($memberSID -notmatch '^(S-1-5-21-\d+-\d+-\d+)-(\d+)$' -or $Matches[1] -ne [string]$domainSID) { continue }
                    $memberRID = $Matches[2]
                    $memberSIDHex = ConvertTo-LDAPSIDHex -SID $memberSID
                    if ($memberSIDHex) { $clauses += "(objectSid=$memberSIDHex)" }

                    $rootMember = $rootMembers[$memberSID]
                    if ($rootMember.IsGroup -and $rootMember.DistinguishedName) {
                        $escapedDN = Escape-LDAPFilterDN -DistinguishedName $rootMember.DistinguishedName
                        $clauses += "(memberOf:1.2.840.113556.1.4.1941:=$escapedDN)"
                        $primaryClause = "(primaryGroupID=$memberRID)"
                        if ($clauses -notcontains $primaryClause) { $clauses += $primaryClause }
                    }
                }
            }
        }

        $filter = '(|' + ($clauses -join '') + ')'
        Write-Log "[Get-PrivilegedAccountFilter] $($clauses.Count) clause(s) for $cacheKey"

        if (-not $Script:PrivilegedAccountFilterCache) {
            $Script:PrivilegedAccountFilterCache = @{}
        }
        $Script:PrivilegedAccountFilterCache[$cacheKey] = $filter

        return $filter
    }
}
