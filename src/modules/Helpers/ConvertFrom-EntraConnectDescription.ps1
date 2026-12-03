<#
.SYNOPSIS
    Reads the server and the tenant out of the description of an Entra ID Connect sync
    account.

.DESCRIPTION
    Entra ID Connect (Azure AD Connect) writes the description of the MSOL_ account it
    creates in one fixed sentence: "Account created by Microsoft Azure Active Directory
    Connect with installation identifier <id> running on computer <server> configured to
    synchronize to tenant <tenant>. This account must have directory replication
    permissions ..." The server is the host the sync engine runs on; the password of the
    account is stored, encrypted, in its database.

.PARAMETER Description
    The description attribute of the account.

.OUTPUTS
    PSCustomObject with Server and Tenant, or $null when the description is not that
    sentence.
#>
function ConvertFrom-EntraConnectDescription {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyString()]
        $Description
    )

    $text = [string]@($Description)[0]
    if ($text -notmatch 'running on computer\s+(\S+)\s+configured to synchronize to tenant\s+(\S+)') {
        return $null
    }

    # The tenant ends the sentence, and \S+ takes the full stop with it. The server name is
    # anchored by the "configured" after it and needs no trim. A tenant name never ends in a
    # dot, and the value is one a tester copies into another tool.
    return [PSCustomObject]@{
        Server = [string]$Matches[1]
        Tenant = ([string]$Matches[2]).TrimEnd('.')
    }
}
