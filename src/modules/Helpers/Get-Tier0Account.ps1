<#
.SYNOPSIS
    The Tier-0 accounts of the domain: the members of Domain Admins, Enterprise Admins,
    Schema Admins and the domain's Administrators, and the built-in Administrator.

.DESCRIPTION
    One definition for every check that asks about Tier 0, so that an account is Tier 0 in
    all of them or in none. The groups are those of Get-Tier0GroupSIDs.

    Members as Get-DomainGroup -Recurse resolves them: direct, through nested groups, and by
    primary group - of the group or of a group nested in it - over every object class. A
    computer or a gMSA in Domain Admins is Tier 0 as well; a caller that cannot use one
    excludes it with Test-IsExcludedFromProtectedUsers. A nested group is the path, not an
    account. A member of another domain is left out: this domain cannot read it in full.

    Enterprise Admins and Schema Admins exist in the forest root only. In a child domain the
    SIDs built from its own domain SID name nothing, and they add no account.

.PARAMETER ConnectionParams
    Domain, Server and Credential for the directory reads.

.OUTPUTS
    PSCustomObject:
    - Accounts: hashtable, SID -> the whole directory object
    - Groups:   hashtable, SID -> the names of the Tier-0 groups the account is a member of
    - Unread:   distinguished names of members whose object could not be read

.NOTES
    Internal helper function
#>
function Get-Tier0Account {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory=$false)]
        [hashtable]$ConnectionParams = @{}
    )

    $domainSID = [string]$Script:LDAPContext.DomainSID
    $accounts = @{}
    $groups = @{}
    $unread = @()

    foreach ($groupSID in @(Get-Tier0GroupSIDs -DomainSID $domainSID)) {
        $groupObj = @(Get-DomainGroup -Identity $groupSID @ConnectionParams)[0]

        if (-not $groupObj) {
            # RID 500 is the built-in Administrator, an account: asked for as a group it is
            # not found (measured), so it is read as a user.
            $builtinAdmin = $null
            if ($groupSID -like "$domainSID-500") {
                $builtinAdmin = @(Get-DomainUser -Identity $groupSID @ConnectionParams)[0]
            }
            if ($builtinAdmin -and $builtinAdmin.objectSid) {
                $adminSID = [string]$builtinAdmin.objectSid
                if (-not $accounts.ContainsKey($adminSID)) {
                    $accounts[$adminSID] = $builtinAdmin
                    $groups[$adminSID] = @()
                }
                if ('Built-in Administrator (RID 500)' -notin $groups[$adminSID]) {
                    $groups[$adminSID] += 'Built-in Administrator (RID 500)'
                }
                continue
            }
            Write-Log "[Get-Tier0Account] Group not found: $groupSID"
            continue
        }

        $groupName = $groupObj.sAMAccountName
        Write-Log "[Get-Tier0Account] Processing Tier-0 group: $groupName ($groupSID)"

        foreach ($memberEntry in @(Get-DomainGroup -Identity $groupSID -Recurse @ConnectionParams)) {
            if (-not $memberEntry -or -not $memberEntry.SID -or -not $memberEntry.DistinguishedName) { continue }
            if ([string]$memberEntry.ObjectClass -eq 'group' -or $memberEntry.Domain) { continue }

            $memberSID = [string]$memberEntry.SID
            if (-not $accounts.ContainsKey($memberSID)) {
                # The whole object: a caller shows it, and Show-Object decides the rows.
                $member = @(Get-DomainObject -Identity ([string]$memberEntry.DistinguishedName) @ConnectionParams)[0]
                if (-not $member -or -not $member.objectSid) {
                    $unread += [string]$memberEntry.DistinguishedName
                    continue
                }
                $accounts[$memberSID] = $member
                $groups[$memberSID] = @()
            }
            if ($groupName -notin $groups[$memberSID]) {
                $groups[$memberSID] += $groupName
            }
        }
    }

    Write-Log "[Get-Tier0Account] Found $($accounts.Count) unique Tier-0 accounts"

    return [PSCustomObject]@{
        Accounts = $accounts
        Groups   = $groups
        Unread   = @($unread | Select-Object -Unique)
    }
}
