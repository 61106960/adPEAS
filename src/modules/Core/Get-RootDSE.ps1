function Get-RootDSE {
<#
.SYNOPSIS
    Reads attributes of the rootDSE of the domain controller of the session.

.DESCRIPTION
    The rootDSE is the entry with the empty DN in which a domain controller describes
    itself: the naming contexts it holds, its functional levels, its DNS host name, its
    clock. It lies outside every naming context, and Invoke-LDAPSearch puts the domain DN
    in place of an empty search base - so it is read here, by one base search on the empty
    DN over the session's connection.

    Values come back as text. tokenGroups, the rootDSE attribute that holds binary SIDs, is
    read by Read-RootDSETokenGroups.

.PARAMETER Properties
    The rootDSE attributes to read, by name.

.EXAMPLE
    Get-RootDSE -Properties currentTime
    The domain controller's clock, as Generalized Time (yyyyMMddHHmmss.0Z, UTC).

.EXAMPLE
    Get-RootDSE -Properties dnsHostName, namingContexts
    The domain controller's name and every naming context it holds.

.OUTPUTS
    PSCustomObject with one property per attribute the domain controller returned, named as
    asked: a string, or a string array for an attribute with several values. $null without
    a session or when no entry came back.

.NOTES
    Author: Alexander Sturz (@_61106960_)
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string[]]$Properties
    )

    if (-not (Ensure-LDAPConnection)) {
        return $null
    }

    $request = New-Object System.DirectoryServices.Protocols.SearchRequest
    $request.DistinguishedName = ''
    $request.Filter = '(objectClass=*)'
    $request.Scope = [System.DirectoryServices.Protocols.SearchScope]::Base
    foreach ($name in $Properties) {
        [void]$request.Attributes.Add($name)
    }

    $response = $Script:LdapConnection.SendRequest($request)
    if (-not $response -or @($response.Entries).Count -eq 0) {
        Write-Log "[Get-RootDSE] No rootDSE entry returned"
        return $null
    }

    $entry = @($response.Entries)[0]
    $result = [ordered]@{}
    foreach ($name in $Properties) {
        if (-not $entry.Attributes.Contains($name)) { continue }
        $values = @($entry.Attributes.get_Item([string]$name).GetValues([string]))
        if ($values.Count -eq 0) { continue }
        if ($values.Count -eq 1) {
            $result[$name] = [string]$values[0]
        } else {
            $result[$name] = [string[]]$values
        }
    }

    Write-Log "[Get-RootDSE] Read $($result.Count) of $(@($Properties).Count) attribute(s)"
    return [PSCustomObject]$result
}
