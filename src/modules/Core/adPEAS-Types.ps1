<#
.SYNOPSIS
    adPEAS Type definitions, constants, and helper functions.

.DESCRIPTION
    Central module containing:
    - Finding object schema (New-adPEASFinding)
    - ANSI escape sequences
    - Class prefixes and colors
    - Privileged principal patterns and SID mappings
    - Classification helper functions

.NOTES
    Author: Alexander Sturz (@_61106960_)
    This module must be loaded BEFORE Write-adPEASOutput and Get-RenderModel.
#>

# =============================================================================
# MODULES - Central Definition
# =============================================================================
# The check modules adPEAS runs, in the order it runs them.
#
# This one array is three things at once, which is why it lives here rather than in any
# of them:
#   - the default set for -Module, and the pool -ExcludeModule subtracts from
#   - the order the module blocks in Invoke-adPEAS execute in
#   - the order report sections appear in, because a module name IS a finding Category
#     (Sort-FindingsByCategory reads it)
#
# The one copy that cannot be replaced by a reference is the ValidateSet on -Module and
# -ExcludeModule: an attribute argument has to be a literal. ModuleParameters.Tests.ps1
# asserts the two agree, which is the drift this would otherwise invite.

$Script:adPEASModules = @('Domain','Creds','Rights','Delegation','ADCS','Accounts','GPO','Computer','Application','Shares','Bloodhound')

# The modules a scan runs only when it is asked for them by name. Everything else runs by
# default, so this list is what keeps a module out of the default pass without taking it
# out of -Module.
#
# Shares is one because of what it does rather than how long it takes: it opens an SMB
# connection to every Windows computer of the domain and reads files off the shares it
# finds. That is a decision for whoever runs the scan, not a default - and it is the one
# check whose traffic a monitored network will notice.
$Script:adPEASOptInModules = @('Shares')

# =============================================================================
# EXCHANGE WEB ENDPOINTS - Central Definition
# =============================================================================
# The Exchange web endpoints adPEAS probes, in the order it reports them.
#
# It lives here rather than beside the probe because it is a contract between two
# modules: Invoke-HTTPRequest walks it three times (transport derivation, the log
# summary, the Extended Protection loop) and Get-ExchangeInfrastructure walks it once
# to render the WebEndpoints rows. It used to be written out at each of those four
# sites, so adding an endpoint meant four edits - and forgetting one dropped it from
# that pass silently, with no test able to notice, because each loop looked complete
# on its own.
#
# The order is by attack surface. It is neither alphabetical nor the probe sequence:
#
#   OWA, ECP        the web UIs, and the surface ProxyLogon and ProxyShell reached
#   EWS, MRSProxy   the relay and impersonation surface. MRSProxy sits inside the EWS
#                   virtual directory but carries its own Extended Protection setting,
#                   so the two belong next to each other - an "EPA: Enabled" on EWS
#                   says nothing about MRSProxy, and that gap is a published
#                   pre-authentication relay path
#   API             the REST API - mailbox access like EWS, its own virtual directory
#   Autodiscover    hands out client configuration, and offers NTLM while doing it
#   OAB             hands out the offline address book, the directory of the
#                   organisation - Windows authentication with its own EPA setting
#   MAPI, RPC       the Outlook transport protocols
#   ActiveSync      mobile access, commonly Basic and commonly published externally
#   PowerShell      remote management, normally Kerberos-only
#
# Fixed rather than sorted by severity per server, so that several Exchange cards in
# one report list their endpoints in the same order and stay comparable.
#
# Deliberately NOT the order the endpoints are probed in. That sequence starts with OWA
# because its response carries the X-OWA-Version header the build number is read from;
# reordering the probes would change which method reports the version.

$Script:ExchangeEndpointOrder = @(
    'OWA'
    'ECP'
    'EWS'
    'MRSProxy'
    'API'
    'Autodiscover'
    'OAB'
    'MAPI'
    'RPC'
    'ActiveSync'
    'PowerShell'
)

# =============================================================================
# SEVERITY CLASSES - Central Definition
# =============================================================================
# These are the canonical severity class names used throughout adPEAS.
# All modules should reference these constants for consistency.
#
# Priority order (highest to lowest): Finding > Hint > Secure > Note > Standard. Hint above
# Secure (user decision): a card that holds one yellow item is yellow, even where part of it is
# confirmed secure.
#
# Usage:
#   - Finding  : Critical security issues requiring immediate attention (red)
#   - Secure   : Explicitly secure configurations worth highlighting (red on yellow)
#   - Hint     : Interesting findings that may be security-relevant (yellow)
#   - Note     : Informational items, generally positive (green)
#   - Standard : Normal output, no special classification (grey)
#   - Info     : Section headers and informational labels (blue)
#   - SubInfo  : Sub-section headers (blue)

$Script:SeverityClasses = @{
    Finding  = 'Finding'
    Secure   = 'Secure'
    Hint     = 'Hint'
    Note     = 'Note'
    Standard = 'Standard'
    Info     = 'Info'
    SubInfo  = 'SubInfo'
}

# Ordered list for priority comparisons (highest first)
$Script:SeverityPriority = @('Finding', 'Hint', 'Secure', 'Note', 'Standard')

# ANSI ESCAPE SEQUENCES
$Script:ANSI_esc = [char]27
$Script:ANSI = @{
    "RedYellow" = "$Script:ANSI_esc[1;31;103m"  # Bold Red on Yellow BG
    "Black"     = "$Script:ANSI_esc[1;30m"
    "Red"       = "$Script:ANSI_esc[1;31m"
    "Green"     = "$Script:ANSI_esc[1;32m"
    "Yellow"    = "$Script:ANSI_esc[1;33m"
    "Blue"      = "$Script:ANSI_esc[1;34m"
    "Magenta"   = "$Script:ANSI_esc[1;35m"
    "Cyan"      = "$Script:ANSI_esc[1;36m"
    "LightGrey" = "$Script:ANSI_esc[1;37m"
    "DarkGrey"  = "$Script:ANSI_esc[1;90m"
    "Reset"     = "$Script:ANSI_esc[0m"
}

# Class to Prefix mapping (uses SeverityClasses keys)
$Script:ClassPrefixes = @{
    $Script:SeverityClasses.Info     = "[?] "
    $Script:SeverityClasses.SubInfo  = "[?] "
    $Script:SeverityClasses.Finding  = "[!] "
    $Script:SeverityClasses.Hint     = "[+] "
    $Script:SeverityClasses.Note     = "[*] "
    $Script:SeverityClasses.Secure   = "[#] "
    $Script:SeverityClasses.Standard = ""
}

# Class to Color mapping (uses SeverityClasses keys)
$Script:ClassColors = @{
    $Script:SeverityClasses.Info     = "Blue"
    $Script:SeverityClasses.SubInfo  = "Blue"
    $Script:SeverityClasses.Finding  = "Red"
    $Script:SeverityClasses.Hint     = "Yellow"
    $Script:SeverityClasses.Note     = "Green"
    $Script:SeverityClasses.Secure   = "RedYellow"
    $Script:SeverityClasses.Standard = "LightGrey"
}

# ===== HELPER FUNCTIONS =====
<#
.SYNOPSIS
    Gets the prefix string for a severity class.
.DESCRIPTION
    Returns the appropriate prefix ([!], [+], [*], [#], [?]) for a given class.
#>
function Get-ClassPrefix {
    param([string]$Class)
    if ($Script:ClassPrefixes.ContainsKey($Class)) {
        return $Script:ClassPrefixes[$Class]
    }
    return ""
}

<#
.SYNOPSIS
    Gets the ANSI color code for a severity class.
.DESCRIPTION
    Returns the ANSI escape sequence for coloring output based on class.
#>
function Get-ClassColor {
    param([string]$Class)
    $colorName = if ($Script:ClassColors.ContainsKey($Class)) {
        $Script:ClassColors[$Class]
    } else {
        "LightGrey"
    }
    return $Script:ANSI[$colorName]
}

<#
.SYNOPSIS
    Classifies a principal based on privilege level using SID-based lookup.
.DESCRIPTION
    Returns a severity class based on whether the principal is a broad group, privileged, or standard. Uses Test-IsPrivileged for language-independent SID-based classification.

    Accepts either:
    - Principal name (e.g., "DOMAIN\User") - will be resolved to SID
    - SID string (e.g., "S-1-5-21-...-512") - used directly
    - Name for Exchange group detection (optional, with SID)

    Categories returned by Test-IsPrivileged:
    - "BroadGroup" -> maps to BroadGroupClass (default: "Hint")
    - "Privileged" -> maps to PrivilegedClass (default: "Finding")
    - "Standard"   -> maps to DefaultClass (default: "Standard")
    - "Unknown"    -> maps to DefaultClass (default: "Standard")

.PARAMETER Principal
    The principal name to classify (e.g., "DOMAIN\User"). Will be resolved to SID.
.PARAMETER SID
    Direct SID string to classify (e.g., "S-1-5-21-...-512"). Faster than name resolution.
.PARAMETER Name
    Optional group name for Exchange group detection (Exchange groups have dynamic SIDs but fixed names like "Organization Management").
.PARAMETER BroadGroupClass
    The class to return for broad groups (default: "Hint").
    Applies to: Domain Users, Domain Computers, Authenticated Users, Everyone, etc.
.PARAMETER PrivilegedClass
    The class to return for privileged principals (default: "Finding").
    Applies to: Domain Admins, Enterprise Admins, SYSTEM, etc.
.PARAMETER DefaultClass
    The class to return for other principals (default: "Standard").
    Applies to: Regular users/groups not in privileged or broad categories.
.PARAMETER IncludeOperators
    Include Operator groups (Account Operators, Server Operators, etc.) as privileged.
.RETURNS
    Severity class string: "Finding", "Hint", "Standard", etc.
#>
function Get-PrincipalClass {
    param(
        [string]$Principal,
        [string]$SID,
        [string]$Name,
        [string]$BroadGroupClass = "Hint",
        [string]$PrivilegedClass = "Finding",
        [string]$DefaultClass = "Standard",
        [switch]$IncludeOperators
    )

    # Determine identity for Test-IsPrivileged
    $identity = $null

    if (-not [string]::IsNullOrEmpty($SID)) {
        # SID provided directly - use it (optionally with Name for Exchange groups)
        if (-not [string]::IsNullOrEmpty($Name)) {
            $identity = [PSCustomObject]@{
                objectSid = $SID
                sAMAccountName = $Name
            }
        } else {
            $identity = $SID
        }
    } elseif (-not [string]::IsNullOrEmpty($Principal)) {
        # Principal name provided - resolve to SID
        $resolvedSID = ConvertTo-SID -Identity $Principal
        if (-not $resolvedSID) {
            Write-Log "[Get-PrincipalClass] Could not resolve principal to SID: $Principal"
            return $DefaultClass
        }
        $identity = $resolvedSID
    } else {
        # No input provided
        return $DefaultClass
    }

    # Use Test-IsPrivileged for centralized SID-based classification
    $category = (Test-IsPrivileged -Identity $identity -IncludeOperators:$IncludeOperators).Category

    switch ($category) {
        'BroadGroup' { return $BroadGroupClass }
        'Privileged' { return $PrivilegedClass }
        default      { return $DefaultClass }
    }
}

# FINDING OBJECT SCHEMA

<#
.SYNOPSIS
    Creates a new adPEAS Finding object.
.DESCRIPTION
    Factory function for creating standardized Finding objects used in the output architecture. Findings flow from Check-Modules through Get-RenderModel to Render-ConsoleObject/Render-HtmlObject.
.PARAMETER Type
    The type of finding: Text, KeyValue, Object, Header, or Separator.
.PARAMETER Class
    The severity class: Info, SubInfo, Finding, Hint, Note, Secure, or Standard.
.PARAMETER Value
    The text value (for Text, KeyValue, Header types).
.PARAMETER Key
    The key name (for KeyValue type).
.PARAMETER Object
    The AD object or PSCustomObject (for Object type).
.PARAMETER Metadata
    Additional metadata hashtable for custom data.
.EXAMPLE
    New-adPEASFinding -Type "Text" -Class "Finding" -Value "Vulnerability found!"
.EXAMPLE
    New-adPEASFinding -Type "Object" -Object $adUser
.EXAMPLE
    New-adPEASFinding -Type "KeyValue" -Key "Domain Name" -Value "contoso.com"
#>
function New-adPEASFinding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [ValidateSet("Text", "KeyValue", "Object", "Header", "Separator")]
        [string]$Type,

        [Parameter(Mandatory=$false)]
        [ValidateSet("Info", "SubInfo", "Finding", "Hint", "Note", "Secure", "Standard")]
        [string]$Class = "Standard",

        [Parameter(Mandatory=$false)]
        [string]$Value,

        [Parameter(Mandatory=$false)]
        [string]$Key,

        [Parameter(Mandatory=$false)]
        [object]$Object,

        [Parameter(Mandatory=$false)]
        [hashtable]$Metadata = @{}
    )

    [PSCustomObject]@{
        PSTypeName = 'adPEAS.Finding'
        Type       = $Type
        Class      = $Class
        Value      = $Value
        Key        = $Key
        Object     = $Object
        Metadata   = $Metadata
        Timestamp  = Get-Date
    }
}
