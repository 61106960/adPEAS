<#
.SYNOPSIS
    Output functions and message templates for adPEAS v2.

.DESCRIPTION
    This module provides the central output functions and message templates for adPEAS v2.

    OUTPUT FUNCTIONS (delegate to RenderModel pipeline):
    - Show-Output    - Low-level output with full control
    - Show-Line      - Single line output with optional styling
    - Show-KeyValue  - Key-value pairs with alignment
    - Show-Object    - AD object output with all properties
    - Show-Header    - Main section headers (+++++ text +++++)
    - Show-SubHeader - Sub-section headers

    Output Architecture:
    - adPEAS-Types.ps1         - Constants, helpers, Finding schema
    - Write-adPEASOutput.ps1   - Pure output (console, file)
    - Get-RenderModel.ps1      - RenderModel builder (enrichment, classification)
    - Render-ConsoleObject.ps1 - Console renderer
    - Render-HtmlObject.ps1    - HTML renderer

    Output Classes (compatible with adPEAS v1):
    - [?] Info (Blue)       - Section headers (with ++++)
    - [?] SubInfo (Blue)    - Sub-task headers (without ++++)
    - [!] Finding (Red)     - Vulnerabilities
    - [+] Hint (Yellow)     - Interesting findings
    - [*] Note (Green)      - General information
    - [#] Secure (RedYellow)- Secure configuration

    MESSAGE TEMPLATES:
    - Show-Message: Central function for Error/Warning/Success/Info messages
    - Show-NoSessionError: No active session errors
    - Show-Error: Unified error function
    - Show-DisconnectError: Disconnect failure messages
    - Show-NoParametersError: Missing parameters errors
    - Get-adPEASHelp: Help overview with -Section parameter (QuickStart, Checks, Commands)

    FINDINGS COLLECTION (for HTML/JSON export):
    - Initialize-FindingsCollection: Start collecting findings
    - Add-Finding: Add a finding to the collection (called automatically)
    - Get-FindingsCollection: Retrieve all collected findings
    - Clear-FindingsCollection: Clear the collection

.NOTES
    Author: Alexander Sturz (@_61106960_)
#>

# ============================================================================
# Findings Collection System
# ============================================================================
# This system collects findings in parallel to console/file output.
# It enables HTML and JSON report generation without modifying Check-Modules.
#
# Design: "Tap into the Output Layer"
# - Check-Modules call Show-Object, Show-Line as before (unchanged)
# - Show-Output intercepts and collects findings when enabled
# - After all checks, Export-HTMLReport uses the collection

# Module-level variables for findings collection (Script scope - shared across all functions in the standalone .ps1)
$Script:adPEAS_FindingsCollection = $null
$Script:adPEAS_FindingsCollectionEnabled = $false
$Script:adPEAS_CurrentCheckContext = $null

# Whether the logo the import printed is still the last thing adPEAS showed on the console.
# Set by the import, cleared by every other output - read by Show-ScanLogo. With it, the
# license line the import printed under the logo.
$Script:adPEASLogoOnScreen = $false
$Script:adPEASLogoDisclaimer = $null

<#
.SYNOPSIS
    Initializes the findings collection system.
.DESCRIPTION
    Call this before running checks to enable findings collection.
    The collection stores all findings for later export to HTML/JSON.
.EXAMPLE
    Initialize-FindingsCollection
    Invoke-adPEAS -Domain "contoso.com"
    $findings = Get-FindingsCollection
#>
function Initialize-FindingsCollection {
    [CmdletBinding()]
    param()

    $Script:adPEAS_FindingsCollection = [System.Collections.ArrayList]::new()
    $Script:adPEAS_FindingsCollectionEnabled = $true
    $Script:adPEAS_CurrentCheckContext = $null
    Write-Log "[FindingsCollection] Initialized"
}

<#
.SYNOPSIS
    Sets the current check context for findings collection.
.DESCRIPTION
    Called by Invoke-adPEAS before each check to provide context (category, check name, title) for collected findings.
.PARAMETER Category
    The module category (e.g., "Accounts", "Delegation", "ADCS")
.PARAMETER CheckName
    The function name (e.g., "Get-KerberoastableAccounts")
.PARAMETER Title
    Human-readable title for the check
#>
function Set-CheckContext {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$Category,

        [Parameter(Mandatory=$true)]
        [string]$CheckName,

        [Parameter(Mandatory=$false)]
        [string]$Title = ""
    )

    $Script:adPEAS_CurrentCheckContext = @{
        Category  = $Category
        CheckName = $CheckName
        Title     = if ($Title) { $Title } else { $CheckName }
        Timestamp = Get-Date
    }
}

<#
.SYNOPSIS
    Clears the current check context.
.DESCRIPTION
    Called by Invoke-adPEAS after each check completes.
#>
function Clear-CheckContext {
    [CmdletBinding()]
    param()

    $Script:adPEAS_CurrentCheckContext = $null
}

<#
.SYNOPSIS
    Adds a finding to the collection.
.DESCRIPTION
    Internal function called by Show-Output when collection is enabled.
    Captures the object, severity class, and current check context.
.PARAMETER Object
    The AD object or finding data.
.PARAMETER Class
    The severity class (Finding, Hint, Note, etc.)
.PARAMETER Text
    Text message (for Show-Line calls)
.PARAMETER Key
    Key name (for Show-KeyValue calls)
.PARAMETER Value
    Value (for Show-KeyValue calls)
#>
function Add-Finding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$false)]
        $Object,

        [Parameter(Mandatory=$false)]
        [string]$Class = "Standard",

        [Parameter(Mandatory=$false)]
        [string]$Text,

        [Parameter(Mandatory=$false)]
        [string]$Key,

        [Parameter(Mandatory=$false)]
        [string]$Value,

        [Parameter(Mandatory=$false)]
        [string]$FindingId,

        [Parameter(Mandatory=$false)]
        [string]$ObjectType,

        [Parameter(Mandatory=$false)]
        $RenderModel,

        # The object was damped by its check (Show-Object -Damped); kept so a report rebuilt
        # from JSON caps its rows the same way.
        [Parameter(Mandatory=$false)]
        [switch]$Damped
    )

    if (-not $Script:adPEAS_FindingsCollectionEnabled) { return }
    if ($null -eq $Script:adPEAS_FindingsCollection) { return }

    # Skip Standard class without Object AND without Key (neutral text like "Executing Modules: Domain")
    # But keep KeyValue pairs with Standard class (they contain useful data)
    if (-not $Object -and -not $Key -and $Class -eq "Standard") { return }

    # Determine type and severity
    $entryType = switch ($Class) {
        "Info"    { "Header" }      # Main section header
        "SubInfo" { "SubHeader" }   # Sub-section header
        default   { if ($Object) { "Object" } elseif ($Key) { "KeyValue" } else { "Line" } }
    }

    # Use original adPEAS class names as severity (Finding, Hint, Note, Secure)
    $severity = switch ($Class) {
        "Finding" { "Finding" }     # [!] Red - Vulnerabilities
        "Hint"    { "Hint" }        # [+] Yellow - Interesting findings
        "Note"    { "Note" }        # [*] Green - General information
        "Secure"  { "Secure" }      # [#] RedYellow - Secure configuration
        "Info"    { "Header" }      # Special marker for headers
        "SubInfo" { "SubHeader" }   # Special marker for sub-headers
        "Standard" { "Standard" }
        default   { "Note" }
    }

    # Derive attribute severities from RenderModel if available, otherwise use legacy function
    $attributeSeverities = $null
    if ($RenderModel) {
        # Derive from RenderModel - Single Source of Truth
        $attributeSeverities = @{}
        foreach ($row in @($RenderModel.Primary) + @($RenderModel.Extended) + @($RenderModel.PostObject)) {
            if ($row.OverallSeverity -ne 'Standard') {
                $attributeSeverities[$row.RawName] = $row.OverallSeverity
            }
        }
    } elseif ($Object) {
        # Fallback without a RenderModel - inline severity calculation
        $attributeSeverities = @{}
        foreach ($prop in $Object.PSObject.Properties) {
            if ($null -eq $prop.Value) { continue }
            $sev = Get-AttributeSeverity -Name $prop.Name -Value $prop.Value -SourceObject $Object
            if ($sev -ne "Standard") { $attributeSeverities[$prop.Name] = $sev }
        }
    }

    # Build the finding entry
    $finding = [PSCustomObject]@{
        Timestamp           = Get-Date
        Category            = if ($Script:adPEAS_CurrentCheckContext) { $Script:adPEAS_CurrentCheckContext.Category } else { "Unknown" }
        CheckName           = if ($Script:adPEAS_CurrentCheckContext) { $Script:adPEAS_CurrentCheckContext.CheckName } else { "Unknown" }
        CheckTitle          = if ($Script:adPEAS_CurrentCheckContext) { $Script:adPEAS_CurrentCheckContext.Title } else { "Unknown" }
        Severity            = $severity
        Class               = $Class
        Type                = $entryType
        Object              = $Object
        Text                = $Text
        Key                 = $Key
        Value               = $Value
        AttributeSeverities = $attributeSeverities  # Pre-calculated attribute classifications
        FindingId           = $FindingId            # Reference to FindingDefinitions for detailed tooltips
        ObjectType          = $ObjectType           # Direct ObjectType for SubHeader tooltip lookup (preferred over title mapping)
        RenderModel         = $RenderModel          # Cached RenderModel for HTML rendering (avoids re-computation)
        Damped              = [bool]$Damped
    }

    [void]$Script:adPEAS_FindingsCollection.Add($finding)
    Write-Verbose "[FindingsCollection] Added: $($finding.Type) - $($finding.Class) - $Text$Key$(if($ObjectType){" ObjectType=$ObjectType"})"
}

<#
.SYNOPSIS
    Retrieves the collected findings.
.DESCRIPTION
    Returns all findings collected since Initialize-FindingsCollection was called.
.EXAMPLE
    $findings = Get-FindingsCollection
    $findings | Where-Object Severity -eq "Critical"
#>
function Get-FindingsCollection {
    [CmdletBinding()]
    param()

    if ($null -eq $Script:adPEAS_FindingsCollection) {
        return @()
    }

    return $Script:adPEAS_FindingsCollection.ToArray()
}

<#
.SYNOPSIS
    Clears the findings collection.
.DESCRIPTION
    Resets the collection and disables collection mode.
#>
function Clear-FindingsCollection {
    [CmdletBinding()]
    param()

    $Script:adPEAS_FindingsCollection = $null
    $Script:adPEAS_FindingsCollectionEnabled = $false
    $Script:adPEAS_CurrentCheckContext = $null
    Write-Log "[FindingsCollection] Cleared"
}

# ============================================================================
# Findings Cache Functions (for -OutputAppend)
# ============================================================================
# These functions enable persisting findings between Invoke-adPEAS runs.
# A JSON cache file stores serialized findings alongside the HTML report.
# On subsequent runs with -OutputAppend, previous findings are loaded,
# merged with current findings (replacing by module/category), and re-exported.

<#
.SYNOPSIS
    Replaces the current in-memory findings collection.
.DESCRIPTION
    Overwrites the findings collection with a new set of findings.
    Used by the -OutputAppend feature to inject merged findings.
#>
function Set-FindingsCollection {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [array]$Findings
    )

    $Script:adPEAS_FindingsCollection = [System.Collections.ArrayList]@($Findings)
    Write-Log "[FindingsCollection] Set to $($Findings.Count) findings"
}

<#
.SYNOPSIS
    Prepares one object property for the findings cache, the same way on every host.
.DESCRIPTION
    The two ConvertTo-Json implementations write a date differently. Windows PowerShell
    5.1 writes "\/Date(<milliseconds since 1970 UTC>)\/", which loses whether the value
    was local time; pwsh 7 writes a round-trip string with the offset. The reader then
    had to guess, and guessed differently per host: a report rebuilt from a 5.1 export
    showed every logon time shifted by the UTC offset, and one rebuilt by 5.1 from a
    pwsh 7 export printed the raw string. So a date leaves here as its round-trip string,
    which keeps both the instant and whether it was local or UTC.

    Nested values are walked as well, because that is where the dates of a certificate
    (usercertificate[].NotBefore) and the arrays of a certificate (its CRL distribution
    points) sit. A nested object that is neither a PSCustomObject, a dictionary nor an
    array becomes its string, the rule Export-FindingsCache already applies at the top
    level - it keeps the depth of the file bounded by the data adPEAS builds rather than
    by the object graph of whatever .NET type ends up in a list.
.PARAMETER Value
    The property value.
.PARAMETER Depth
    Recursion depth, for the guard. Callers leave it out.
#>
function ConvertTo-FindingsCacheValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$false, Position=0)]
        $Value,

        [Parameter(Mandatory=$false, Position=1)]
        [int]$Depth = 0
    )

    if ($null -eq $Value) { return $null }
    # Every time in the export is UTC: a DateTime as its round-trip string with Z, a time in
    # a text (a certificate's display text, a check's own line) in its UTC spelling. The
    # export records the scan host's zone beside them, so a report rebuilt from it can show
    # that host's local time again (Convert-adPEASReport).
    if ($Value -is [datetime]) { return $Value.ToUniversalTime().ToString('o', [System.Globalization.CultureInfo]::InvariantCulture) }
    if ($Value -is [string]) { return (ConvertTo-adPEASTimeText $Value -Mode Utc) }
    if ($Value -is [ValueType]) { return $Value }
    if ($Depth -ge 6) { return [string]$Value }

    if ($Value -is [System.Collections.IDictionary]) {
        $copy = if ($Value -is [System.Collections.Specialized.OrderedDictionary]) { [ordered]@{} } else { @{} }
        foreach ($key in $Value.Keys) { $copy[$key] = ConvertTo-FindingsCacheValue $Value[$key] ($Depth + 1) }
        return $copy
    }
    if ($Value -is [System.Management.Automation.PSCustomObject]) {
        $copy = [ordered]@{}
        foreach ($property in $Value.PSObject.Properties) {
            $copy[$property.Name] = ConvertTo-FindingsCacheValue $property.Value ($Depth + 1)
        }
        return [PSCustomObject]$copy
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $items = New-Object System.Collections.Generic.List[object]
        foreach ($item in $Value) { $items.Add((ConvertTo-FindingsCacheValue $item ($Depth + 1))) }
        # The comma keeps a one-element list a list on the way out of the function
        return ,$items.ToArray()
    }
    return $Value.ToString()
}

<#
.SYNOPSIS
    Turns the dates in one object property of a findings cache back into DateTime.
.DESCRIPTION
    The reading half of ConvertTo-FindingsCacheValue. pwsh 7's ConvertFrom-Json already
    returns a round-trip string as a DateTime; Windows PowerShell 5.1 leaves it a string,
    and the report then showed "2022-04-26T17:01:58.8141482+02:00" where a date belongs.
    Parsed with RoundtripKind, then handed on as local time - the one form the live report
    shows a directory time in (ConvertFrom-adPEASGeneralizedTime). An export from before
    that rule holds whenCreated and its kind as UTC round-trip strings; they are converted
    here rather than shown an hour away from the times beside them. pwsh 7's
    ConvertFrom-Json returns such a string as a DateTime already, and it is converted the
    same way.
.PARAMETER Value
    The property value as ConvertFrom-Json returned it.
.PARAMETER Depth
    Recursion depth, for the guard. Callers leave it out.
#>
function ConvertFrom-FindingsCacheValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$false, Position=0)]
        $Value,

        [Parameter(Mandatory=$false, Position=1)]
        [int]$Depth = 0
    )

    if ($null -eq $Value) { return $null }
    # Kind compared as a string: Utc only. A Local value is right as it is, and an
    # Unspecified one carries no zone to convert from.
    if ($Value -is [datetime]) {
        if ([string]$Value.Kind -eq 'Utc') { return $Value.ToLocalTime() }
        return $Value
    }
    if ($Value -is [string]) {
        # A date as ConvertTo-FindingsCacheValue writes it ('o': seven fractional digits) or
        # as pwsh 7's ConvertTo-Json wrote it before that (trailing zeros dropped, 'Z' for
        # UTC). Anchored at both ends, so a description that merely contains a date stays
        # text.
        if ($Value -match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,7})?(Z|[+-]\d{2}:\d{2})?$') {
            try {
                $parsed = [datetime]::Parse($Value, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind)
                if ([string]$parsed.Kind -eq 'Utc') { return $parsed.ToLocalTime() }
                return $parsed
            } catch {
                return $Value
            }
        }
        return $Value
    }
    if ($Depth -ge 6) { return $Value }
    if ($Value -is [System.Management.Automation.PSCustomObject]) {
        foreach ($property in $Value.PSObject.Properties) {
            $property.Value = ConvertFrom-FindingsCacheValue $property.Value ($Depth + 1)
        }
        return $Value
    }
    if ($Value -is [array]) {
        $items = New-Object System.Collections.Generic.List[object]
        foreach ($item in $Value) { $items.Add((ConvertFrom-FindingsCacheValue $item ($Depth + 1))) }
        return ,$items.ToArray()
    }
    return $Value
}

<#
.SYNOPSIS
    Parses the text of a findings cache, including one written by an earlier version.
.DESCRIPTION
    Every reader of the cache goes through here - -OutputAppend, Convert-adPEASReport,
    Compare-adPEASReport - so a file reads the same whichever of them opens it.

    Before ConvertTo-FindingsCacheValue existed, a cache written by Windows PowerShell 5.1
    held its dates as "\/Date(<milliseconds since 1970 UTC>)\/". Both ConvertFrom-Json
    implementations read that as a UTC DateTime, and the report printed it as such - every
    logon and password time of such a file came out shifted by the UTC offset of the
    scanning host. Those values are rewritten to round-trip strings before parsing, in the
    form the live report uses: local time, for every attribute (see
    ConvertFrom-adPEASGeneralizedTime). The generalized-time attributes used to be kept UTC
    here, because the live report showed them so.
.PARAMETER Json
    The file content.
#>
function ConvertFrom-FindingsCacheJson {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [AllowEmptyString()]
        [string]$Json
    )

    # An empty file parses to nothing, as it did through ConvertFrom-Json, so each caller
    # still reports it through its own "invalid file" path rather than a binding error.
    if ([string]::IsNullOrWhiteSpace($Json)) { return $null }

    # The milliseconds count from 1970-01-01 UTC, which is 116444736000000000 as a FILETIME;
    # FromFileTime hands the instant back as local time.
    $Json = [regex]::Replace($Json, '(?:"(?<key>[^"\\]+)":\s*)?"\\/Date\((?<ms>-?\d+)(?:[+-]\d{4})?\)\\/"', {
        param($match)
        $date = [DateTime]::FromFileTime(116444736000000000L + ([long]$match.Groups['ms'].Value * 10000L))
        $key = $match.Groups['key'].Value
        $prefix = if ($key) { '"' + $key + '":' } else { '' }
        $prefix + '"' + $date.ToString('o', [System.Globalization.CultureInfo]::InvariantCulture) + '"'
    })
    return $Json | ConvertFrom-Json
}

<#
.SYNOPSIS
    Exports the current findings collection to a JSON cache file.
.DESCRIPTION
    Serializes all collected findings to a JSON file for persistence between runs.
    AD objects are serialized as property hashtables, RenderModel is excluded
    (it will be re-computed by Export-HTMLReport via Get-RenderModel).
    Written atomically: a temporary file next to the target is replaced onto it, so a
    process that dies mid-write leaves the previous export intact rather than a truncated
    file. That matters because this is now called repeatedly during a run, not once at
    the end - a plain truncate-and-write would multiply the window in which a crash
    destroys the export by the number of checkpoints.
.PARAMETER Path
    Path for the JSON cache file.
.PARAMETER Partial
    Marks the export as a mid-run checkpoint: the cache records Complete = $false, so a
    file left behind by an interrupted scan can be told apart from a finished one. The
    final export of a completed run omits this and overwrites the flag with $true.
.PARAMETER CompletedModules
    The modules whose checks had finished when this export was written. Says which part
    of an interrupted scan the file actually covers.
#>
function Export-FindingsCache {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$Path,

        [Parameter(Mandatory=$false)]
        [switch]$Partial,

        [Parameter(Mandatory=$false)]
        [AllowEmptyCollection()]
        [string[]]$CompletedModules = @()
    )

    $findings = Get-FindingsCollection
    $serializable = foreach ($f in $findings) {
        $objectProps = $null
        if ($f.Object) {
            $objectProps = @{}
            foreach ($p in $f.Object.PSObject.Properties) {
                # Serialize primitive types directly, convert complex types to string.
                # Dates, and whatever an array or dictionary holds, go through
                # ConvertTo-FindingsCacheValue, so the file is the same on 5.1 and pwsh 7.
                #
                # A PSCustomObject is kept as one too - a single certificate, the mailbox
                # security descriptor. Its string is empty, so as a string it would reach the
                # file as "" and a report rebuilt from it would show nothing where the live one
                # shows the value. Two kinds stay strings: an attribute the report never shows
                # ($Script:ExcludeAttributes - nTSecurityDescriptor would put every ACL of
                # every listed object into the file) and a picture, whose bytes would.
                $keepObject = $p.Value -is [System.Management.Automation.PSCustomObject] -and
                    -not ($Script:ExcludeAttributes -contains $p.Name) -and
                    -not ($p.Value.PSObject.TypeNames -contains 'adPEAS.ImageData')
                if ($keepObject -or
                    $p.Value -is [System.Collections.IDictionary] -or
                    $p.Value -is [array] -or
                    $p.Value -is [string] -or
                    $p.Value -is [int] -or $p.Value -is [long] -or
                    $p.Value -is [bool] -or $p.Value -is [datetime] -or
                    $null -eq $p.Value) {
                    $objectProps[$p.Name] = ConvertTo-FindingsCacheValue $p.Value
                } else {
                    $objectProps[$p.Name] = $p.Value.ToString()
                }
            }
        }

        # A finding imported without a readable timestamp keeps none (Import-FindingsFromCache);
        # $null.ToString() here would fail every later checkpoint of an -OutputAppend run.
        $timestampText = if ($f.Timestamp -is [datetime]) {
            $f.Timestamp.ToUniversalTime().ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
        } else { $null }

        @{
            Timestamp           = $timestampText
            Category            = $f.Category
            CheckName           = $f.CheckName
            CheckTitle          = $f.CheckTitle
            Severity            = $f.Severity
            Class               = $f.Class
            Type                = $f.Type
            Text                = (ConvertTo-adPEASTimeText $f.Text -Mode Utc)
            Key                 = (ConvertTo-adPEASTimeText $f.Key -Mode Utc)
            Value               = (ConvertTo-adPEASTimeText $f.Value -Mode Utc)
            FindingId           = $f.FindingId
            ObjectType          = $f.ObjectType
            AttributeSeverities = $f.AttributeSeverities
            ObjectProperties    = $objectProps
            Damped              = [bool]$f.Damped
        }
    }

    # ExportDate is when this file was written - every checkpoint, an -OutputAppend run and
    # Convert-adPEASReport write it anew. ScanStart is when the scan began and survives all
    # of them: Convert hands it on through $Script:adPEASScanStart. TimeZone is the zone of
    # the host the scan ran on, with its daylight saving rules, so "local time of the scan
    # host" can be shown again from an export whose times are all UTC; TimeDisplay is the
    # zone the scan showed (UTC with Invoke-adPEAS -UTC).
    $scanStartText = if ($Script:adPEASScanStart -is [datetime]) {
        $Script:adPEASScanStart.ToUniversalTime().ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
    } else { $null }

    $cache = @{
        CacheVersion  = 1
        ExportDate    = (Get-Date).ToUniversalTime().ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
        ScanStart     = $scanStartText
        TimeZone      = (Get-adPEASSerializedTimeZone)
        TimeDisplay   = $(if ($Script:adPEASTimeUtc) { 'UTC' } else { 'Local' })
        Domain        = if ($Script:LDAPContext) { $Script:LDAPContext.Domain } else { 'Unknown' }
        Server        = if ($Script:LDAPContext) { $Script:LDAPContext.Server } else { 'Unknown' }
        adPEASVersion = if ($Script:adPEASVersion) { $Script:adPEASVersion } else { 'Unknown' }
        # Absent in files written before checkpointing existed. A reader must treat a
        # missing Complete as $true: back then the export only ever ran at the end.
        Complete         = (-not $Partial)
        CompletedModules = @($CompletedModules)
        FindingCount  = $serializable.Count
        Findings      = @($serializable)
    }

    # Depth 8, not 5: a certificate's CRL distribution points are the sixth level
    # (Findings > finding > ObjectProperties > usercertificate > certificate > list), and
    # at 5 that list is joined into one space-separated string - silently on 5.1, with a
    # warning per checkpoint on pwsh 7. 6 would do; the rest is headroom, which
    # ConvertTo-FindingsCacheValue keeps bounded.
    $json = $cache | ConvertTo-Json -Depth 8 -Compress
    $utf8NoBom = New-Object System.Text.UTF8Encoding $false
    $resolvedPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)

    # Write beside the target, then swap it in. File.Replace is the atomic form and needs
    # an existing destination; Move covers the first write. Both can fail on a share or a
    # file system that does not support the operation, and losing the export over that
    # would be worse than losing atomicity - hence the direct write as a last resort.
    #
    # [NullString]::Value, not $null, for the backup-file argument. PowerShell turns a
    # $null bound to a [string] parameter into the empty string, and File.Replace rejects
    # that as a malformed path - so every call would take the fallback below and print its
    # warning after every module. Passing no backup file is
    # what the API's null means, and [NullString]::Value is the only way to say it from
    # PowerShell. Fails the same way under Windows PowerShell 5.1 and pwsh 7.
    $tempPath = "$resolvedPath.tmp"
    [System.IO.File]::WriteAllText($tempPath, $json, $utf8NoBom)
    try {
        if ([System.IO.File]::Exists($resolvedPath)) {
            [System.IO.File]::Replace($tempPath, $resolvedPath, [NullString]::Value)
        } else {
            [System.IO.File]::Move($tempPath, $resolvedPath)
        }
    } catch {
        Write-Log "[FindingsCache] Atomic replace failed, writing directly: $($_.Exception.Message)" -Level Warning
        [System.IO.File]::WriteAllText($resolvedPath, $json, $utf8NoBom)
        if ([System.IO.File]::Exists($tempPath)) {
            try { [System.IO.File]::Delete($tempPath) } catch { }
        }
    }

    Write-Log "[FindingsCache] Exported $($serializable.Count) findings to '$Path' (complete: $(-not $Partial))"
}

<#
.SYNOPSIS
    Imports findings from a JSON cache file.
.DESCRIPTION
    Reads a JSON cache file and delegates to Import-FindingsFromCache for deserialization.
    Includes version check and domain mismatch warning.
.PARAMETER Path
    Path to the JSON cache file.
#>
function Import-FindingsCache {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$Path
    )

    $raw = Get-Content -Path $Path -Raw -Encoding UTF8
    $cache = ConvertFrom-FindingsCacheJson -Json $raw

    # Version check
    if ($cache.CacheVersion -ne 1) {
        Write-adPEASWarning "[FindingsCache] Unsupported cache version $($cache.CacheVersion) - expected 1"
        return @()
    }

    # Domain mismatch warning
    $currentDomain = if ($Script:LDAPContext) { $Script:LDAPContext.Domain } else { $null }
    if ($currentDomain -and $cache.Domain -and $cache.Domain -ne $currentDomain -and $cache.Domain -ne 'Unknown') {
        Write-adPEASWarning "[FindingsCache] Cache domain '$($cache.Domain)' differs from current domain '$currentDomain'"
        Write-Warning "[FindingsCache] Continuing with merge - findings may be from different domains"
    }

    $result = Import-FindingsFromCache -Cache $cache
    Write-Log "[FindingsCache] Loaded $(@($result).Count) findings from '$Path'"
    return @($result)
}

<#
.SYNOPSIS
    Imports findings from an already-parsed JSON cache object.
.DESCRIPTION
    Reconstructs finding objects from a deserialized cache.
    Used by Import-FindingsCache (file-based) and Convert-adPEASReport (pre-parsed).
    AD objects are reconstructed using hashtable construction (24x faster than Add-Member).
    RenderModel is set to $null and will be re-computed during HTML export.
.PARAMETER Cache
    The deserialized cache object (from ConvertFrom-Json).
#>
function Import-FindingsFromCache {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        $Cache
    )

    $result = foreach ($f in $Cache.Findings) {
        # Both become CSS classes and parameters of the Show-* functions. A file edited by
        # hand can hold any text there, so only the classes adPEAS writes are taken over.
        $severity = $f.Severity
        if ($severity -and -not $Script:SeverityClasses.ContainsKey([string]$severity)) { $severity = 'Standard' }
        $class = $f.Class
        if ($class -and -not $Script:SeverityClasses.ContainsKey([string]$class)) { $class = 'Standard' }

        # Reconstruct AD-Object from serialized properties using hashtable construction
        $adObject = $null
        if ($f.ObjectProperties) {
            $props = @{}
            foreach ($p in $f.ObjectProperties.PSObject.Properties) {
                $props[$p.Name] = ConvertFrom-FindingsCacheValue $p.Value
            }
            $adObject = [PSCustomObject]$props
        }

        # Reconstruct AttributeSeverities as hashtable (ConvertFrom-Json returns PSCustomObject)
        $attrSev = $null
        if ($f.AttributeSeverities) {
            $attrSev = @{}
            foreach ($p in $f.AttributeSeverities.PSObject.Properties) {
                $attrSev[$p.Name] = $p.Value
            }
        }

        # Guarded the same way Compare-adPEASReport guards the export date, and for the
        # same reason: this file was written by some other run of adPEAS, possibly an
        # older version, possibly edited by hand. [datetime]::Parse throws on a missing
        # value, and an unguarded throw here ends the whole import - one finding without a
        # timestamp would cost the reader the entire report. The scan date the report shows
        # comes from the cache metadata (ScanStart); this one is the moment the finding was
        # collected, from which a rebuilt report measures ages (Get-adPEASReferenceTime).
        # InvariantCulture because Export-FindingsCache writes the round-trip format, which
        # must not be read through the reader's local culture. pwsh 7's ConvertFrom-Json
        # hands it over as a DateTime already; parsing that again would go through a string
        # without zone or fraction.
        $timestamp = $null
        if ($f.Timestamp -is [datetime]) {
            $timestamp = $f.Timestamp
        } elseif ($f.Timestamp) {
            try {
                $timestamp = [datetime]::Parse($f.Timestamp, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind)
            } catch {
                Write-Log "[Import-FindingsFromCache] Unreadable timestamp, finding kept without one: $($f.Timestamp)"
            }
        }

        [PSCustomObject]@{
            Timestamp           = $timestamp
            Category            = $f.Category
            CheckName           = $f.CheckName
            CheckTitle          = $f.CheckTitle
            Severity            = $severity
            Class               = $class
            Type                = $f.Type
            Object              = $adObject
            Text                = $f.Text
            Key                 = $f.Key
            Value               = $f.Value
            FindingId           = $f.FindingId
            ObjectType          = $f.ObjectType
            AttributeSeverities = $attrSev
            RenderModel         = $null  # Re-computed by Export-HTMLReport via Get-RenderModel
            Damped              = ($f.PSObject.Properties['Damped'] -and [bool]$f.Damped)
        }
    }

    return @($result)
}

<#
.SYNOPSIS
    Merges previous and current findings, replacing by category.
.DESCRIPTION
    Combines findings from a previous cache with current scan findings.
    Findings from categories that were re-scanned (in ReplacedCategories)
    are removed from the previous set and replaced with current findings.
.PARAMETER PreviousFindings
    Findings loaded from cache.
.PARAMETER CurrentFindings
    Findings from the current scan.
.PARAMETER ReplacedCategories
    Category names whose findings should be replaced (= modules that ran).
#>
function Merge-FindingsCollection {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [array]$PreviousFindings,

        [Parameter(Mandatory=$true)]
        [array]$CurrentFindings,

        [Parameter(Mandatory=$true)]
        [string[]]$ReplacedCategories
    )

    # Keep old findings EXCEPT those whose Category is being replaced
    # Use HashSet for O(1) lookups instead of Where-Object pipeline
    $replacedSet = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]$ReplacedCategories, [System.StringComparer]::OrdinalIgnoreCase
    )
    $kept = [System.Collections.ArrayList]::new($PreviousFindings.Count)
    foreach ($f in $PreviousFindings) {
        if (-not $replacedSet.Contains($f.Category)) {
            [void]$kept.Add($f)
        }
    }

    # Build merged list: kept previous + current, then restore canonical module order
    $merged = [System.Collections.ArrayList]::new($kept.Count + $CurrentFindings.Count)
    [void]$merged.AddRange(@($kept))
    [void]$merged.AddRange(@($CurrentFindings))
    $sorted = @(Sort-FindingsByCategory -Findings $merged)

    Write-Log "[FindingsCache] Merge: kept $($kept.Count) previous, added $($CurrentFindings.Count) new, total $($sorted.Count)"
    return $sorted
}

<#
.SYNOPSIS
    Puts a findings list back into canonical module order.
.DESCRIPTION
    Report structure is carried by the ORDER of this list, not by a grouping key:
    Export-HTMLReport walks it in sequence and treats Header and SubHeader entries as
    delimiters, so everything between two of them becomes one card group. A category
    whose findings are split across the list therefore does not merely render in an odd
    position - its content is attached to whichever header happens to precede it.

    Sort-Object is stable, so entries within one category keep the order they were
    emitted in, which is what keeps each subheader with the findings below it.

    Only reached when a run merges in an earlier export (-OutputAppend). A plain run
    emits its modules in canonical order already, and sorting it is a no-op that costs
    real time on a large collection - so callers guard the call rather than paying it
    unconditionally.
.PARAMETER Findings
    The findings to order. An unknown or missing category sorts last.
#>
function Sort-FindingsByCategory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [AllowEmptyCollection()]
        $Findings
    )

    # A finding Category is a module name, so report section order is module order. The
    # list lives in adPEAS-Types.ps1 because -Module, the execution order and this all
    # have to name the same ten things in the same sequence.
    $categoryOrder = @($Script:adPEASModules)
    $categoryIndex = @{}
    for ($i = 0; $i -lt $categoryOrder.Count; $i++) {
        $categoryIndex[$categoryOrder[$i]] = $i
    }

    return @(@($Findings) | Sort-Object { if ($categoryIndex.ContainsKey($_.Category)) { $categoryIndex[$_.Category] } else { 999 } })
}

# ============================================================================
# Core Output Functions
# ============================================================================
# These functions provide the primary output interface for adPEAS.
# They delegate to the three-layer output architecture.

<#
.SYNOPSIS
    Low-level output function with full control over output formatting.

.DESCRIPTION
    Core output function that dispatches to the RenderModel pipeline.
    Use the semantic wrapper functions (Show-Line, Show-Header, etc.) for most cases.

.PARAMETER Object
    AD object to output (uses Get-RenderModel + Render-ConsoleObject).

.PARAMETER Class
    Output class: Info, SubInfo, Finding, Hint, Note, Secure, Standard

.PARAMETER Value
    The message to output.

.PARAMETER Key
    Key name for key-value pairs with automatic alignment (used with -Value).

.PARAMETER AlignAt
    Column width for key alignment (default: 45 characters).

.PARAMETER Raw
    No prefixes ([?], [!], etc.)

.PARAMETER Logo
    Outputs the adPEAS logo.

.PARAMETER FileOnly
    With -Logo or a plain line: writes it to the text report only, not to the console.

.PARAMETER CollectOnly
    The HTML and JSON reports only, not the console or the text report: the rest of a list
    the console cuts short (Show-LineList).

.PARAMETER ObjectType
    The _adPEASObjectType for SubHeader checks. Used for tooltip lookup in HTML reports.

.EXAMPLE
    Show-Output -Class Info -Value "Checking Domain Information"
    Output: [?] +++++ Checking Domain Information +++++

.EXAMPLE
    Show-Output -Class Finding -Value "Vulnerability Found"
    Output: [!] Vulnerability Found

.EXAMPLE
    Show-Output -Key "Domain Name (DNS)" -Value "contoso.com"
    Output: Domain Name (DNS):                      contoso.com
#>
function Show-Output {
    [CmdletBinding()]
    param(
        [Parameter(Position=0, ValueFromPipeline=$true, ValueFromPipelineByPropertyName=$true, Mandatory=$false)]
        [ValidateNotNullOrEmpty()]
        $Object,

        [Parameter(Mandatory=$false)]
        [ValidateSet("Info", "SubInfo", "Finding", "Hint", "Note", "Secure", "Standard")]
        [string]$Class = "Standard",

        [Parameter(Mandatory=$false)]
        [string]$Value,

        [Parameter(Mandatory=$false)]
        [string]$Key,

        [Parameter(Mandatory=$false)]
        [int]$AlignAt = 45,

        [Parameter(Mandatory=$false)]
        [switch]$Raw,

        [Parameter(Mandatory=$false)]
        [switch]$Logo,

        [Parameter(Mandatory=$false)]
        [switch]$FileOnly,

        [Parameter(Mandatory=$false)]
        [string]$FindingId,

        [Parameter(Mandatory=$false)]
        [string]$ObjectType,

        [Parameter(Mandatory=$false)]
        [switch]$NoCollect,

        [Parameter(Mandatory=$false)]
        [switch]$CollectOnly,

        # With -Class Hint or Secure: no trigger colours a row of the object above that class.
        [Parameter(Mandatory=$false)]
        [switch]$Damped
    )

    # =========================================================================
    # FINDINGS COLLECTION: Collect findings in parallel to normal output
    # This enables HTML/JSON export without modifying Check-Modules
    # Skip collection if -NoCollect is specified (used for console-only output)
    # =========================================================================
    # Invoke-adPEAS -NoSecrets: from here on the object is the copy with its secrets
    # withheld - the console, the text report and the collection for HTML and JSON alike.
    if ($Object -and $Script:adPEAS_NoSecrets) {
        $Object = ConvertTo-NoSecretsObject -Object $Object
    }

    # Build RenderModel for objects (used by both console rendering and findings collection)
    $renderModel = $null
    if ($Object) {
        $renderModel = Get-RenderModel -Object $Object -CapAt $(if ($Damped) { $Class } else { '' })
    }

    if ($Script:adPEAS_FindingsCollectionEnabled -and -not $NoCollect) {
        Write-Verbose "[FindingsCollection] Show-Output called: Object=$($null -ne $Object), Key=$Key, Class=$Class, FindingId=$FindingId, ObjectType=$ObjectType"
        if ($Object) {
            # Collect object findings with pre-built RenderModel
            Add-Finding -Object $Object -Class $Class -FindingId $FindingId -RenderModel $renderModel -Damped:$Damped
        }
        elseif ($Key) {
            # Collect key-value findings
            Add-Finding -Class $Class -Key $Key -Value $Value -FindingId $FindingId
        }
        elseif ($Value) {
            # Collect ALL line findings including headers (Info/SubInfo)
            # These are used for structuring the HTML report
            # For SubHeaders, include ObjectType for direct tooltip lookup
            Add-Finding -Class $Class -Text $Value -FindingId $FindingId -ObjectType $ObjectType
        }
    }
    # =========================================================================

    if ($CollectOnly) { return }

    if ($Logo) {
        Write-adPEASLogo -Version $Value -FileOnly:$FileOnly
        return
    }

    # Anything else adPEAS prints now stands between the logo of the import and the next
    # scan, which shows its own again - see Show-ScanLogo.
    $Script:adPEASLogoOnScreen = $false

    if ($Object) {
        # Use RenderModel pipeline: Get-RenderModel -> Render-ConsoleObject
        Render-ConsoleObject -Model $renderModel -AlignAt $AlignAt
        return
    }

    if ($Key) {
        if ($Class -eq "Secure") {
            # Use Write-adPEASAttribute with ColorValue for proper key:value coloring
            # Remove trailing colon from Key if present (Write-adPEASAttribute adds it)
            $keyName = if ($Key.EndsWith(':')) { $Key.TrimEnd(':') } else { $Key }
            Write-adPEASAttribute -Name $keyName -Value $Value -Class $Class -ValueClass $Class -AlignAt $AlignAt
            return
        }

        # For other classes: color the entire line
        $hasPrefix = $Class -in @("Info", "SubInfo", "Finding", "Hint", "Note", "Secure")
        $paddingWidth = if ($hasPrefix) { $AlignAt - 4 } else { $AlignAt }
        $paddedKey = $Key.PadRight($paddingWidth)
        $formattedValue = "$paddedKey$Value"

        # Output with class coloring (entire line colored)
        Write-adPEASOutput -Text $formattedValue -Class $Class -LeadingNewline:($Class -eq "SubInfo")
        return
    }

    switch ($Class) {
        "Info" {
            # Main section header with decorative lines
            Write-adPEASHeader -Value $Value
        }

        "SubInfo" {
            # Sub-section header with leading newline.
            #
            # The function that produced the section is named here, and only here: a full scan
            # runs around sixty checks, and a reader who wants to re-run one of them by hand
            # has no other way to learn what it is called. It also completes the hints the checks
            # already print - "(-IncludeDefaults to list)" is only actionable once you know
            # which command takes that switch.
            #
            # Appended at render time rather than to $Value, so the text collected a few lines
            # above for the HTML and plain-text reports stays clean. A PowerShell function name
            # beside a section heading is provenance for an operator and clutter for the person
            # the report is written for.
            #
            # Only in a full scan, the same condition that gates the -IncludeInactive hint:
            # Invoke-adPEAS sets the check context around every check, so a context means the
            # name is not already on the reader's screen from their own command line.
            $subHeaderText = $Value
            if ($null -ne $Script:adPEAS_CurrentCheckContext -and
                $Script:adPEAS_CurrentCheckContext.CheckName) {
                $subHeaderText = "$Value ($($Script:adPEAS_CurrentCheckContext.CheckName))"
            }

            if ($Raw) {
                Write-adPEASOutput -Text $subHeaderText -Class "Standard" -NoPrefix -LeadingNewline
            } else {
                Write-adPEASOutput -Text $subHeaderText -Class "SubInfo" -LeadingNewline
            }
        }

        default {
            # Standard text output
            if ($Raw) {
                Write-adPEASOutput -Text $Value -Class "Standard" -NoPrefix -FileOnly:$FileOnly
            } else {
                Write-adPEASOutput -Text $Value -Class $Class -FileOnly:$FileOnly
            }
        }
    }
}

# ============================================================================
# Semantic Wrapper Functions
# ============================================================================
# These functions provide clearer semantics for common output patterns.
# They all delegate to Show-Output internally.

<#
.SYNOPSIS
    Outputs a single line of text with optional class styling.

.DESCRIPTION
    Simple wrapper for outputting a single line of text.
    Use this for status messages, simple text output, and informational lines.

.PARAMETER Text
    The text to output.

.PARAMETER Class
    Output class: Finding, Hint, Note, Secure, Standard (default: Standard)

.PARAMETER Raw
    Output without prefix ([?], [!], etc.)

.EXAMPLE
    Show-Line "Processing users..."
    Output: Processing users...

.EXAMPLE
    Show-Line "Vulnerability found!" -Class Finding
    Output: [!] Vulnerability found!
#>
function Show-Line {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true, Position=0)]
        [string]$Text,

        [Parameter(Mandatory=$false)]
        [ValidateSet("Info", "SubInfo", "Finding", "Hint", "Note", "Secure", "Standard")]
        [string]$Class = "Standard",

        [Parameter(Mandatory=$false)]
        [switch]$Raw,

        [Parameter(Mandatory=$false)]
        [string]$FindingId,

        [Parameter(Mandatory=$false)]
        [switch]$NoCollect,

        # The text report only, not the console - see Show-ScanLogo.
        [Parameter(Mandatory=$false)]
        [switch]$FileOnly,

        # The HTML and JSON reports only, not the console or the text report - see Show-LineList.
        [Parameter(Mandatory=$false)]
        [switch]$CollectOnly
    )

    Show-Output -Value $Text -Class $Class -Raw:$Raw -FindingId $FindingId -NoCollect:$NoCollect -FileOnly:$FileOnly -CollectOnly:$CollectOnly
}

<#
.SYNOPSIS
    Outputs a key-value pair with automatic alignment.

.DESCRIPTION
    Formats and outputs a key-value pair with consistent column alignment.
    The key is padded to AlignAt characters, then the value follows.

.PARAMETER Key
    The attribute/property name (left side).

.PARAMETER Value
    The attribute/property value (right side).

.PARAMETER Class
    Output class for styling: Finding, Hint, Note, Secure, Standard (default: Standard)

.PARAMETER AlignAt
    Column width for key alignment (default: 45 characters).

.EXAMPLE
    Show-KeyValue -Key "Domain Name" -Value "contoso.com"
    Output: Domain Name:                                contoso.com

.EXAMPLE
    Show-KeyValue -Key "Status" -Value "VULNERABLE" -Class Finding
    Output: [!] Status:                                 VULNERABLE
#>
function Show-KeyValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true, Position=0)]
        [string]$Key,

        [Parameter(Mandatory=$true, Position=1)]
        [string]$Value,

        [Parameter(Mandatory=$false)]
        [ValidateSet("Finding", "Hint", "Note", "Secure", "Standard")]
        [string]$Class = "Standard",

        [Parameter(Mandatory=$false)]
        [int]$AlignAt = 45,

        [Parameter(Mandatory=$false)]
        [string]$FindingId,

        [Parameter(Mandatory=$false)]
        [switch]$NoCollect
    )

    Show-Output -Key $Key -Value $Value -Class $Class -AlignAt $AlignAt -FindingId $FindingId -NoCollect:$NoCollect
}

<#
.SYNOPSIS
    Emits a standardized note when a web endpoint probe could not reach the target.

.DESCRIPTION
    Shared by every check that probes HTTP/HTTPS endpoints (ADCS web enrollment,
    Exchange endpoints, ...). Centralizing the wording and severity guarantees that
    all web endpoint checks behave identically, so a missing endpoint row is never
    mistaken for "the service exposes no web endpoint" when in reality the probe was
    simply blocked (firewall, VPN, host down). Does nothing when the probe succeeded.

.PARAMETER ProbeResult
    The result object returned by Invoke-HTTPRequest (-ScanADCS / -ScanExchange).
    May be $null when the probe was abandoned before it ran (e.g. a TCP pre-check failed).

.PARAMETER Hostname
    The target host name that was (or would have been) probed.

.PARAMETER CheckLabel
    Short label describing the probe, prefixed to the message (e.g. 'Web enrollment check').

.EXAMPLE
    Show-WebEndpointUnreachable -ProbeResult $webEnrollmentResult -Hostname $ca.DNSHostName -CheckLabel 'Web enrollment check'
#>
function Show-WebEndpointUnreachable {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [AllowNull()]
        $ProbeResult,

        [Parameter(Mandatory=$true)]
        [string]$Hostname,

        [Parameter(Mandatory=$false)]
        [string]$CheckLabel = 'Web endpoint check'
    )

    # Probe reached the target - nothing to report here.
    if ($ProbeResult -and $ProbeResult.Success) { return }

    Show-Line "$CheckLabel could not reach $Hostname (HTTP/HTTPS unreachable)" -Class Note
}

<#
.SYNOPSIS
    Emits the note for a web endpoint probe that -OPSEC leaves out.

.DESCRIPTION
    The counterpart of Show-WebEndpointUnreachable for a probe that is not made: under
    -OPSEC adPEAS connects to no host but the domain controllers, so the web endpoints of a
    CA or an Exchange server are not probed. Said per host, so a missing endpoint row is
    not read as "the service exposes no web endpoint".

.PARAMETER Hostname
    The host that would have been probed.

.PARAMETER CheckLabel
    Short label describing the probe, prefixed to the message (e.g. 'Web enrollment check').
#>
function Show-WebEndpointNotProbed {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$Hostname,

        [Parameter(Mandatory=$false)]
        [string]$CheckLabel = 'Web endpoint check'
    )

    Show-Line "OPSEC mode: $CheckLabel skipped for $Hostname - no connection to hosts other than the domain controllers" -Class Note
}

<#
.SYNOPSIS
    Outputs an AD object with all relevant properties formatted.

.DESCRIPTION
    Takes an AD object (user, computer, group, GPO, etc.) and outputs
    all its relevant properties in a formatted, aligned manner.
    Uses Get-RenderModel + Render-ConsoleObject internally.

.PARAMETER Object
    The AD object to output.

.PARAMETER AlignAt
    Column width for property name alignment (default: 45 characters).

.PARAMETER Damped
    The check damps this object on purpose - a finding that is a hint here, because it knows
    what the attribute triggers do not (no trust anchor, a paid ESU window). With -Class Hint
    or Secure no row of the object is coloured above that class; the card behind the row
    stays. Without it a Hint object keeps the colours of its triggers, which is what a list
    of interesting objects (privileged accounts, domain controllers) needs.

.EXAMPLE
    Show-Object $user
    Outputs all relevant properties of the AD user object.

.EXAMPLE
    Get-DomainUser -Identity "admin" | Show-Object
    Pipes a user object directly to Show-Object.
#>
function Show-Object {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true, Position=0, ValueFromPipeline=$true)]
        [ValidateNotNullOrEmpty()]
        $Object,

        [Parameter(Mandatory=$false)]
        [ValidateSet("Finding", "Hint", "Note", "Secure", "Standard")]
        [string]$Class = "Standard",

        [Parameter(Mandatory=$false)]
        [int]$AlignAt = 45,

        [Parameter(Mandatory=$false)]
        [switch]$NoCollect,

        [Parameter(Mandatory=$false)]
        [switch]$Damped
    )

    process {
        Show-Output -Object $Object -Class $Class -AlignAt $AlignAt -NoCollect:$NoCollect -Damped:$Damped
    }
}

<#
.SYNOPSIS
    Outputs a section header with decorative formatting.

.DESCRIPTION
    Outputs a main section header with decorative lines (+++++ text +++++).
    Use this for major section divisions in the output.

.PARAMETER Title
    The header title text.

.EXAMPLE
    Show-Header "Checking Domain Information"
    Output: [?] +++++ Checking Domain Information +++++
#>
function Show-Header {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true, Position=0)]
        [string]$Title
    )

    Show-Output -Class Info -Value $Title
}

<#
.SYNOPSIS
    Outputs a sub-section header.

.DESCRIPTION
    Outputs a sub-section header with a leading newline.
    Use this for sub-divisions within a main section.

.PARAMETER Title
    The sub-header title text.

.PARAMETER ObjectType
    The _adPEASObjectType for this check. Used for tooltip lookup in HTML reports.
    This should match a key in $Script:ObjectTypeDefinitions.

.PARAMETER Raw
    Output without prefix (just the text with leading newline).

.EXAMPLE
    Show-SubHeader "Searching for vulnerable accounts..." -ObjectType "Kerberoastable"
    Output: [?] Searching for vulnerable accounts...

.EXAMPLE
    Show-SubHeader "Checking AdminSDHolder ACLs..." -ObjectType "AdminSDHolderACL"
#>
function Show-SubHeader {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true, Position=0)]
        [string]$Title,

        [Parameter(Mandatory=$false)]
        [string]$ObjectType,

        [Parameter(Mandatory=$false)]
        [switch]$Raw,

        [Parameter(Mandatory=$false)]
        [switch]$NoCollect
    )

    Show-Output -Class SubInfo -Value $Title -ObjectType $ObjectType -Raw:$Raw -NoCollect:$NoCollect
}

<#
.SYNOPSIS
    Outputs the adPEAS logo.

.DESCRIPTION
    Wrapper for displaying the adPEAS logo with version information.

.PARAMETER Version
    The version string to display (e.g., "2.0.0").

.PARAMETER FileOnly
    Writes the logo to the text report only, not to the console.

.EXAMPLE
    Show-Logo -Version "2.0.0"
#>
function Show-Logo {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$false)]
        [string]$Version,

        [Parameter(Mandatory=$false)]
        [switch]$FileOnly
    )

    Show-Output -Logo -Value $Version -FileOnly:$FileOnly
}

<#
.SYNOPSIS
    Opens a scan with the logo and the license line under it - on the console unless the
    import's are still the last thing adPEAS printed there.

.DESCRIPTION
    Loading adPEAS prints the logo, the license line and the quick start, and Invoke-adPEAS
    opens every scan with the logo and the license line again. A script or one-liner that
    loads adPEAS and starts a scan at once showed the logo twice, with the quick start
    between the two.

    The import sets $Script:adPEASLogoOnScreen once its output is out, and records the
    license line it printed in $Script:adPEASLogoDisclaimer; every other output through
    Show-Output clears the flag. Set, and with the same license, the scan writes its logo
    and license line to the text report only; the report always starts with them, the
    console shows them once. A connection established in between, or an earlier scan, has
    printed something else, and both come back - as they do for another license, such as
    one handed to Invoke-adPEAS -License.

    The license line used to stand under the scan's logo only. Once that logo stayed off
    the console, it opened the scan on its own, straight under the command line.

.PARAMETER Version
    The version string to display.

.PARAMETER Disclaimer
    The license line, as Get-adPEASDisclaimer returns it (Text, Class).
#>
function Show-ScanLogo {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$false)]
        [string]$Version,

        [Parameter(Mandatory=$false)]
        [PSCustomObject]$Disclaimer
    )

    $importOnScreen = [bool]$Script:adPEASLogoOnScreen -and
        ($null -eq $Disclaimer -or [string]$Disclaimer.Text -eq [string]$Script:adPEASLogoDisclaimer)

    Show-Logo -Version $Version -FileOnly:$importOnScreen
    if ($Disclaimer) {
        Show-Line ([string]$Disclaimer.Text) -Class ([string]$Disclaimer.Class) -FileOnly:$importOnScreen
    }
    $Script:adPEASLogoOnScreen = $false
}

# ============================================================================
# Core Unified Message Functions
# ============================================================================

<#
.SYNOPSIS
    Unified function for displaying structured messages.

.DESCRIPTION
    Central function for all structured output messages in adPEAS.
    Provides consistent formatting for Error, Warning, Success, and Info messages.

    Output Format:
    - Title line with appropriate class (Finding/Hint/Note/Info)
    - Optional details as indented lines
    - Optional hints with Hint class prefix

.PARAMETER Type
    The message type: Error, Warning, Success, or Info.
    - Error:   Red output (Finding class) - for failures and errors
    - Warning: Yellow output (Hint class) - for warnings and important notices
    - Success: Green output (Note class) - for successful operations
    - Info:    Blue output (Info class) - for informational headers

.PARAMETER Title
    The main message title/headline.

.PARAMETER Details
    Optional array of detail lines to display below the title.

.PARAMETER Hints
    Optional array of hint messages displayed with Hint class prefix.

.PARAMETER NoLeadingLine
    Suppresses the leading empty line before the message.

.PARAMETER NoTrailingLine
    Suppresses the trailing empty line after the message.

.PARAMETER NoCollect
    Keeps the message out of the findings collection - for usage mistakes, which are
    no security finding.

.EXAMPLE
    Show-Message -Type Error -Title "CONNECTION FAILED" -Details @("Server not responding", "Check firewall settings")
    # Output:
    # [!] CONNECTION FAILED
    #
    # Server not responding
    # Check firewall settings

.EXAMPLE
    Show-Message -Type Success -Title "Template modified successfully" -Details @("WebServer", "2 attributes changed")
    # Output:
    # [*] Template modified successfully
    #
    # WebServer
    # 2 attributes changed

.EXAMPLE
    Show-Message -Type Warning -Title "DISCONNECT FAILED" -Details @("Error: Object disposed") -Hints @("Use -Force to force disconnect", "Check if already disconnected")
    # Output:
    # [+] DISCONNECT FAILED
    #
    # Error: Object disposed
    #
    # [+] Use -Force to force disconnect
    # [+] Check if already disconnected
#>
function Show-Message {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [ValidateSet('Error', 'Warning', 'Success', 'Info')]
        [string]$Type,

        [Parameter(Mandatory=$true)]
        [string]$Title,

        [Parameter(Mandatory=$false)]
        [string[]]$Details,

        [Parameter(Mandatory=$false)]
        [string[]]$Hints,

        [Parameter(Mandatory=$false)]
        [switch]$NoLeadingLine,

        [Parameter(Mandatory=$false)]
        [switch]$NoTrailingLine,

        [Parameter(Mandatory=$false)]
        [switch]$NoCollect
    )

    # Leading empty line (unless suppressed)
    if (-not $NoLeadingLine) {
        Show-EmptyLine
    }

    # Determine output class based on type
    $titleClass = switch ($Type) {
        'Error'   { 'Finding' }
        'Warning' { 'Hint' }
        'Success' { 'Note' }
        'Info'    { 'Info' }
    }

    # Output title (with class prefix, e.g., [!] for Error)
    Show-Line $Title -Class $titleClass -NoCollect:$NoCollect

    # Output details (no prefix - visually subordinate to title)
    if ($Details -and $Details.Count -gt 0) {
        Show-EmptyLine
        foreach ($detail in $Details) {
            Show-Line $detail -NoCollect:$NoCollect
        }
    }

    # Output hints (with [+] prefix - visually distinct action items)
    if ($Hints -and $Hints.Count -gt 0) {
        Show-EmptyLine
        foreach ($hint in $Hints) {
            Show-Line $hint -Class Hint -NoCollect:$NoCollect
        }
    }

    # Trailing empty line (unless suppressed)
    if (-not $NoTrailingLine) {
        Show-EmptyLine
    }
}

# ============================================================================
# Session Error Messages (Wrapper)
# ============================================================================

<#
.SYNOPSIS
    Displays a consistent "No Active Session" error message.

.DESCRIPTION
    Central function for displaying "No Active Session" errors with consistent formatting.
    Used by all modules when they require a session but none exists.

.PARAMETER Context
    Optional context information (e.g., module name that requires the session).

.EXAMPLE
    Show-NoSessionError
    Shows standard error message.

.EXAMPLE
    Show-NoSessionError -Context "Get-DomainPasswordPolicy"
    Shows error with module context.
#>
function Show-NoSessionError {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$false)]
        [string]$Context
    )

    # SubHeader with context (NoCollect: session errors are not security findings)
    if ($Context) {
        Show-SubHeader "No active session for $Context..." -NoCollect
    } else {
        Show-SubHeader "No active session..." -NoCollect
    }

    # Error details (NoCollect: session errors are not security findings)
    Show-KeyValue "Session:" "Not connected" -Class Finding -NoCollect

    # Help section
    Show-EmptyLine
    Show-Line "Help:" -Class Hint -NoCollect
    Show-Line "Connect-adPEAS -Domain 'contoso.com' -Credential (Get-Credential)" -NoCollect
    Show-Line "Get-Help Connect-adPEAS -Examples" -NoCollect
    Show-EmptyLine
}

# ============================================================================
# Unified Error Messages
# ============================================================================

<#
.SYNOPSIS
    Displays a consistent error message based on error type.

.DESCRIPTION
    Unified function for displaying all types of errors with consistent formatting.

    Error Types:
    - Permission:   "ERROR: Insufficient permissions to {Operation} '{Target}'"
    - NotFound:     "ERROR: {Message} '{Target}' not found"
    - Operation:    "ERROR: {Message} '{Target}'"
    - Connection:   "CONNECTION FAILED - {Message}"
    - HealthCheck:  "CONNECTION HEALTH CHECK FAILED - {Message}" + Hints

.PARAMETER Type
    The type of error: Permission, NotFound, Operation, Connection, or HealthCheck.

.PARAMETER Message
    The error message or operation description.
    - For Permission: The operation that failed (e.g., "modify template")
    - For NotFound: The object type (e.g., "User", "Certificate template")
    - For Operation: The error description (e.g., "Failed to connect")
    - For Connection: Optional additional context (default: "see error messages above")
    - For HealthCheck: The failure reason (e.g., "Domain Controller is not responding")

.PARAMETER Target
    The target object (e.g., template name, user identity, server name).

.PARAMETER Reason
    Optional detailed reason or original error message.

.PARAMETER Hints
    Optional array of hint messages to display after the error (as Hint class).

.EXAMPLE
    Show-Error -Type Permission -Message "modify template" -Target "WebServer" -Reason "Access denied"
    # Output:
    # [!] ERROR: Insufficient permissions to modify template 'WebServer'
    # [!]   Reason: Access denied

.EXAMPLE
    Show-Error -Type NotFound -Message "User" -Target "john.doe"
    # Output:
    # [!] ERROR: User 'john.doe' not found

.EXAMPLE
    Show-Error -Type Operation -Message "Failed to connect" -Target "DC01" -Reason "Connection timeout"
    # Output:
    # [!] ERROR: Failed to connect 'DC01'
    # [!]   Reason: Connection timeout

.EXAMPLE
    Show-Error -Type Connection
    # Output:
    # [!] CONNECTION FAILED - see error messages above

.EXAMPLE
    Show-Error -Type HealthCheck -Message "DC not responding" -Hints @("Connection established but queries failing", "Check firewall")
    # Output:
    # [!] CONNECTION HEALTH CHECK FAILED - DC not responding
    # [+] Connection established but queries failing
    # [+] Check firewall
#>
function Show-Error {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [ValidateSet('Permission', 'NotFound', 'Operation', 'Connection', 'HealthCheck')]
        [string]$Type,

        [Parameter(Mandatory=$false)]
        [string]$Message,

        [Parameter(Mandatory=$false)]
        [string]$Target,

        [Parameter(Mandatory=$false)]
        [string]$Reason,

        [Parameter(Mandatory=$false)]
        [string[]]$Hints
    )

    # Build error title based on type
    $errorTitle = switch ($Type) {
        'Permission' {
            if ($Target) {
                "ERROR: Insufficient permissions to $Message '$Target'"
            } else {
                "ERROR: Insufficient permissions to $Message"
            }
        }
        'NotFound' {
            "ERROR: $Message '$Target' not found"
        }
        'Operation' {
            if ($Target) {
                "ERROR: $Message '$Target'"
            } else {
                "ERROR: $Message"
            }
        }
        'Connection' {
            if ($Message) {
                "CONNECTION FAILED - $Message"
            } else {
                "CONNECTION FAILED - see error messages above"
            }
        }
        'HealthCheck' {
            if ($Message) {
                "CONNECTION HEALTH CHECK FAILED - $Message"
            } else {
                "CONNECTION HEALTH CHECK FAILED"
            }
        }
    }

    # Build details array
    $details = @()
    if ($Reason) {
        $details += "Reason: $Reason"
    }

    # Connection and HealthCheck have different formatting
    $noLeading = $Type -in @('Connection', 'HealthCheck')

    Show-Message -Type Error -Title $errorTitle -Details $details -Hints $Hints -NoLeadingLine:$noLeading
}

# ============================================================================
# Disconnect Error Messages
# ============================================================================

<#
.SYNOPSIS
    Displays a consistent disconnect failure error with troubleshooting hints.

.DESCRIPTION
    Central function for displaying disconnect failures with helpful troubleshooting steps.

.PARAMETER ErrorMessage
    The original error message.

.EXAMPLE
    Show-DisconnectError -ErrorMessage "Object already disposed"
#>
function Show-DisconnectError {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$ErrorMessage
    )

    $details = @("Error: $ErrorMessage")
    $hints = @(
        "Use -Force to force disconnect despite errors",
        "Check if session is already disconnected (Get-adPEASSession)"
    )

    Show-Message -Type Error -Title "DISCONNECT FAILED" -Details $details -Hints $hints -NoLeadingLine -NoTrailingLine
}

# ============================================================================
# No Parameters Error Messages
# ============================================================================

<#
.SYNOPSIS
    Displays a consistent "No parameters specified" error message.

.DESCRIPTION
    Central function for displaying errors when required parameters are missing.
    Shows the function name and a hint to view examples.

.PARAMETER FunctionName
    The name of the function that was called without parameters.

.EXAMPLE
    Show-NoParametersError -FunctionName "Set-CertificateTemplate"
#>
function Show-NoParametersError {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$FunctionName
    )

    $hints = @("For more information, run: Get-Help $FunctionName -Examples")

    Show-Message -Type Error -Title "${FunctionName}: No modification parameters specified" -Hints $hints
}

# ============================================================================
# Module Import / Quick Start Messages
# ============================================================================

<#
.SYNOPSIS
    The commands Get-adPEASHelp lists beside the checks, grouped as the help shows them.
.DESCRIPTION
    A constant table, read by the Commands section and by -Search. An entry may name a
    parameter after the command ("Set-DomainComputer -AddRBCD"); its first word is the
    command. The checks are not listed here - Get-adPEASCheckCatalog reads them out of
    Invoke-adPEAS, so the help cannot list a check the scan does not run, or miss one it does.
#>
$Script:adPEASHelpCommands = [ordered]@{
    'Connection' = @(
        @{ Name = 'Connect-adPEAS';        Text = 'Establish LDAP session' }
        @{ Name = 'Disconnect-adPEAS';     Text = 'Close LDAP session' }
        @{ Name = 'Get-adPEASSession';     Text = 'Show session status' }
        @{ Name = 'Build-CompletionCache'; Text = 'Tab completion for AD object names' }
    )
    'AD Queries' = @(
        @{ Name = 'Get-DomainUser';           Text = 'Query AD users' }
        @{ Name = 'Get-DomainComputer';       Text = 'Query AD computers' }
        @{ Name = 'Get-DomainGroup';          Text = 'Query AD groups' }
        @{ Name = 'Get-DomainGPO';            Text = 'Query Group Policy Objects' }
        @{ Name = 'Get-DomainObject';         Text = 'Query any AD object' }
        @{ Name = 'Get-RootDSE';              Text = 'Read the rootDSE of the domain controller' }
        @{ Name = 'Get-ObjectACL';            Text = 'Query object ACLs' }
        @{ Name = 'Get-DomainWriteAccess';    Text = 'What an account may write in the directory' }
        @{ Name = 'Get-CertificateTemplate';  Text = 'Query certificate templates' }
        @{ Name = 'Get-CertificateAuthority'; Text = 'Query certificate authorities' }
        @{ Name = 'Get-DomainDNSZone';        Text = 'Query AD-integrated DNS zones' }
        @{ Name = 'Get-DomainDNSRecord';      Text = 'Query AD-integrated DNS records' }
        @{ Name = 'Get-GPOLinkage';           Text = 'Which OUs, domains and sites link which GPOs' }
        @{ Name = 'Get-LAPSGPOConfig';        Text = 'LAPS settings out of the Group Policy Objects' }
    )
    'AD Modifications' = @(
        @{ Name = 'Set-DomainUser';          Text = 'Modify user attributes' }
        @{ Name = 'Set-DomainComputer';      Text = 'Modify computer attributes' }
        @{ Name = 'Set-DomainGroup';         Text = 'Modify group attributes' }
        @{ Name = 'Set-DomainObject';        Text = 'Modify any AD object' }
        @{ Name = 'Set-DomainGPO';           Text = 'Modify Group Policy Objects' }
        @{ Name = 'Set-CertificateTemplate'; Text = 'Modify certificate templates' }
        @{ Name = 'New-DomainUser';          Text = 'Create AD user' }
        @{ Name = 'New-DomainComputer';      Text = 'Create AD computer' }
        @{ Name = 'New-DomainGroup';         Text = 'Create AD group' }
        @{ Name = 'New-DomainGPO';           Text = 'Create Group Policy Object' }
        @{ Name = 'Move-DomainObject';       Text = 'Move or rename any AD object' }
    )
    'Kerberos Authentication' = @(
        @{ Name = 'Invoke-KerberosAuth';   Text = 'Request TGT (Password/Hash/Key/Cert)' }
        @{ Name = 'Request-ServiceTicket'; Text = 'Request TGS for a service' }
        @{ Name = 'Import-KerberosTicket'; Text = 'Pass-the-Ticket (inject into session)' }
    )
    'Credential Attacks' = @(
        @{ Name = 'Invoke-Kerberoast';    Text = 'Kerberoasting (request service tickets)' }
        @{ Name = 'Invoke-ASREPRoast';    Text = 'AS-REP Roasting (no preauth)' }
        @{ Name = 'Invoke-DCSync';        Text = 'DCSync (directory replication)' }
        @{ Name = 'Invoke-PasswordSpray'; Text = 'Password, NT-hash and computer default password spraying' }
        @{ Name = 'Get-Hash';             Text = 'Derive NT/AES/DES keys from a password' }
    )
    'Offensive Actions' = @(
        @{ Name = 'Invoke-TicketForge';                  Text = 'Golden/Silver/Diamond Tickets' }
        @{ Name = 'Invoke-ConstrainedDelegation';        Text = 'S4U attack via constrained delegation' }
        @{ Name = 'Invoke-RBCD';                         Text = 'S4U attack via resource-based delegation' }
        @{ Name = 'Invoke-S4U';                          Text = 'S4U2Self/S4U2Proxy from a secret or a TGT' }
        @{ Name = 'Set-DomainComputer -AddRBCD';         Text = 'Configure resource-based delegation' }
        @{ Name = 'Set-DomainUser -AddShadowCredential'; Text = 'Shadow Credentials' }
        @{ Name = 'Request-ADCSCertificate';             Text = 'Request ADCS certificate' }
    )
    'Network' = @(
        @{ Name = 'Invoke-PortScan'; Text = 'TCP connect scan of hosts, networks or the domain' }
    )
    'Decoding' = @(
        @{ Name = 'ConvertFrom-SID';                   Text = 'SID to DOMAIN\name' }
        @{ Name = 'ConvertFrom-GPPPassword';           Text = 'Decrypt a Group Policy Preferences cpassword' }
        @{ Name = 'ConvertFrom-VBE';                   Text = 'Decode a VBScript Encoded (.vbe) file' }
        @{ Name = 'ConvertFrom-LAPSEncryptedPassword'; Text = 'Parse or decrypt a Windows LAPS blob' }
    )
    'Reporting' = @(
        @{ Name = 'Convert-adPEASReport'; Text = 'Rebuild HTML/text report from a JSON export' }
        @{ Name = 'Compare-adPEASReport'; Text = 'Compare two JSON exports' }
    )
}

<#
.SYNOPSIS
    The checks the scan runs, read out of Invoke-adPEAS.
.DESCRIPTION
    Invoke-adPEAS calls every check through Invoke-CheckWithContext -Category -CheckName
    -Title, and its module titles sit in the $Script:ModuleCategoryHeaders literal it assigns.
    Both are read from its syntax tree - nothing is run - so this list is the scan's own and
    cannot drift from it. It used to be a second list in Get-adPEASHelp, which showed each
    check's section title but not the command that runs it.

    The summary is the check's section help (ObjectTypes, by the -ObjectType of its first
    Show-SubHeader): data, present in every build. The .SYNOPSIS is the fallback - the
    minimized builds strip comment-based help.
.OUTPUTS
    PSCustomObject: Name, Module, ModuleTitle, Title, Summary - in scan order.
#>
function Get-adPEASCheckCatalog {
    [CmdletBinding()]
    param()

    $scan = Get-Command -Name 'Invoke-adPEAS' -CommandType Function -ErrorAction SilentlyContinue
    if (-not $scan) { return }
    $scanAst = $scan.ScriptBlock.Ast

    $moduleTitles = @{}
    $assignment = $scanAst.Find({
        param($node)
        $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
        $node.Left.Extent.Text -eq '$Script:ModuleCategoryHeaders'
    }, $true)
    if ($assignment) {
        $table = $assignment.Find({ param($node) $node -is [System.Management.Automation.Language.HashtableAst] }, $true)
        if ($table) {
            try { $moduleTitles = $table.SafeGetValue() } catch {
                Write-Log "[Get-adPEASCheckCatalog] Could not read the module titles: $_"
            }
        }
    }

    $seen = @{}
    $calls = $scanAst.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'Invoke-CheckWithContext'
    }, $true)
    foreach ($call in $calls) {
        $arguments = Get-adPEASConstantArgument -CommandAst $call
        $name = $arguments['CheckName']
        if (-not $name -or $seen.ContainsKey($name)) { continue }
        $seen[$name] = $true

        $module = $arguments['Category']
        [PSCustomObject]@{
            Name        = $name
            Module      = $module
            ModuleTitle = $(if ($moduleTitles.ContainsKey($module)) { [string]$moduleTitles[$module] } else { $module })
            Title       = $arguments['Title']
            Summary     = Get-adPEASCheckSummary -Name $name
        }
    }
}

# The parameters of a command call that were given a string constant, by name.
function Get-adPEASConstantArgument {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] $CommandAst)

    $arguments = @{}
    $elements = $CommandAst.CommandElements
    for ($i = 1; $i -lt $elements.Count - 1; $i++) {
        if ($elements[$i] -is [System.Management.Automation.Language.CommandParameterAst] -and
            $elements[$i + 1] -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
            $arguments[$elements[$i].ParameterName] = $elements[$i + 1].Value
        }
    }
    return $arguments
}

# One line on what a check finds: its section help, or its .SYNOPSIS where it has none.
function Get-adPEASCheckSummary {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [string]$Name)

    $check = Get-Command -Name $Name -CommandType Function -ErrorAction SilentlyContinue
    if (-not $check) { return $null }
    $checkAst = $check.ScriptBlock.Ast

    $subHeaders = $checkAst.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'Show-SubHeader'
    }, $true)
    foreach ($subHeader in $subHeaders) {
        $objectType = (Get-adPEASConstantArgument -CommandAst $subHeader)['ObjectType']
        if ($objectType -and $Script:ObjectTypeDefinitions -and $Script:ObjectTypeDefinitions[$objectType] -and
            $Script:ObjectTypeDefinitions[$objectType].Summary) {
            return [string]$Script:ObjectTypeDefinitions[$objectType].Summary
        }
    }

    $help = $checkAst.GetHelpContent()
    if ($help -and $help.Synopsis) { return ($help.Synopsis -replace '\s+', ' ').Trim() }
    return $null
}

function Get-adPEASHelp {
<#
.SYNOPSIS
    Displays adPEAS help including check modules, commands, and usage examples.

.DESCRIPTION
    Shows a comprehensive overview of adPEAS: quick start examples, every check the scan
    runs - by the command that runs it alone, grouped by module - the other commands grouped
    by category, and how to access detailed help for individual commands.

    The checks are read out of Invoke-adPEAS (Get-adPEASCheckCatalog), so the list is the
    scan's own.

    Use the -Section parameter to display only specific sections, and -Search to find a check
    or command by a word.

.PARAMETER Section
    Which section(s) to display. Valid values: QuickStart, Checks, Commands.
    Default: all sections are shown.

.PARAMETER Search
    Lists the checks and commands whose name, title, module or description contains this
    text, case-insensitive. Wildcards (* and ?) are taken as such.

.EXAMPLE
    Get-adPEASHelp

    Displays the full adPEAS help overview.

.EXAMPLE
    Get-adPEASHelp -Section Checks

    Displays every check by the command that runs it, grouped by module.

.EXAMPLE
    Get-adPEASHelp -Section QuickStart,Commands

    Displays quick start examples and available commands.

.EXAMPLE
    Get-adPEASHelp -Search laps

    Every check and command around LAPS - the configuration, the read permissions, the
    credential access, the GPO settings and the blob decoder.
#>
    [CmdletBinding(DefaultParameterSetName = 'Section')]
    param(
        [Parameter(ParameterSetName = 'Section')]
        [ValidateSet('QuickStart','Checks','Commands')]
        [string[]]$Section,

        [Parameter(Mandatory = $true, ParameterSetName = 'Search')]
        [ValidateNotNullOrEmpty()]
        [string]$Search
    )

    if ($PSCmdlet.ParameterSetName -eq 'Search') {
        # A plain word is a substring; a pattern the caller wrote with * or ? is taken as is.
        $pattern = if ($Search -match '[\*\?]') { $Search } else { '*' + [System.Management.Automation.WildcardPattern]::Escape($Search) + '*' }

        $checkHits = @(Get-adPEASCheckCatalog | Where-Object {
            $_.Name -like $pattern -or $_.Title -like $pattern -or $_.Module -like $pattern -or
            $_.ModuleTitle -like $pattern -or $_.Summary -like $pattern
        })
        $commandHits = @(foreach ($category in $Script:adPEASHelpCommands.Keys) {
            foreach ($entry in $Script:adPEASHelpCommands[$category]) {
                if ($entry.Name -like $pattern -or $entry.Text -like $pattern -or $category -like $pattern) {
                    [PSCustomObject]@{ Name = $entry.Name; Category = $category; Text = $entry.Text }
                }
            }
        })

        Show-SubHeader "adPEAS checks and commands matching '$Search'"
        if ($checkHits.Count -gt 0) {
            Show-Line "Checks - run in the scan, or alone by this name:" -Class Hint
            foreach ($hit in $checkHits) {
                $summary = if ($hit.Summary) { $hit.Summary } else { $hit.Title }
                Show-KeyValue $hit.Name "[$($hit.Module)] $summary"
            }
            Show-EmptyLine
        }
        if ($commandHits.Count -gt 0) {
            Show-Line "Commands:" -Class Hint
            foreach ($hit in $commandHits) { Show-KeyValue $hit.Name "[$($hit.Category)] $($hit.Text)" }
            Show-EmptyLine
        }
        if ($checkHits.Count + $commandHits.Count -eq 0) {
            Show-Line "No check or command matches '$Search' - Get-adPEASHelp lists them all" -Class Note
        }
        return
    }

    # If no section specified, show all
    $showAll = -not $Section
    $showQuickStart = $showAll -or ($Section -contains 'QuickStart')
    $showChecks = $showAll -or ($Section -contains 'Checks')
    $showCommands = $showAll -or ($Section -contains 'Commands')

    # --- Quick Start ---
    if ($showQuickStart) {
        Show-SubHeader "Quick Start"

        Show-Line "Simple scan (Windows Auth):" -Class Hint
        Show-Line "Invoke-adPEAS -Domain 'contoso.com'"
        Show-EmptyLine

        Show-Line "Session-based with credentials:" -Class Hint
        Show-Line "Connect-adPEAS -Domain 'contoso.com' -Credential (Get-Credential)"
        Show-Line "Invoke-adPEAS"
        Show-EmptyLine

        # PTT Note (for domain-joined machines with alternate credentials)
        Show-Line "On domain-joined machines, -Password/-NTHash/-AES*Key/-Certificate replace your Kerberos tickets." -Class Note
        Show-Line "Use Connect-adPEAS with -ForceNTLM or -ForceSimpleBind to avoid this."
        Show-EmptyLine

        Show-Line "More help:" -Class Hint
        Show-Line "Get-adPEASHelp"
        Show-Line "Get-adPEASHelp -Search <word>"
        Show-Line "Get-Help Connect-adPEAS -Examples"
        Show-Line "Get-Help <Command> -Detailed"
        Show-EmptyLine

    }

    # --- Check Modules (dynamic from ObjectTypeDefinitions) ---
    if ($showChecks) {
        Show-SubHeader "Security Check Modules"

        Show-Line "Run all modules:" -Class Hint
        Show-Line "Invoke-adPEAS (without -Module)"
        Show-EmptyLine
        Show-Line "Run specific modules only:" -Class Hint
        Show-Line "Invoke-adPEAS -Module 'Domain','Creds','ADCS'"
        Show-EmptyLine
        Show-Line "Run one check alone - by the name on its left:" -Class Hint
        Show-Line "Get-ComputerInitialPassword -Domain 'contoso.com'"
        Show-EmptyLine

        # The scan's own list, in the order it runs (Get-adPEASCheckCatalog), not the section
        # titles out of ObjectTypes, which lack the command that runs a check.
        $catalog = @(Get-adPEASCheckCatalog)
        $modules = @($catalog | ForEach-Object { $_.Module } | Select-Object -Unique)
        foreach ($module in $modules) {
            $checks = @($catalog | Where-Object { $_.Module -eq $module })
            Show-Line "$($checks[0].ModuleTitle): -Module $module" -Class Hint
            foreach ($check in $checks) {
                $summary = if ($check.Summary) { $check.Summary } else { $check.Title }
                Show-KeyValue $check.Name $summary
            }
            Show-EmptyLine
        }
    }

    # --- Commands ---
    if ($showCommands) {
        Show-SubHeader "Additional Core and Helper Modules"

        # One table ($Script:adPEASHelpCommands), read by -Search as well.
        foreach ($category in $Script:adPEASHelpCommands.Keys) {
            Show-Line "$($category):" -Class Hint
            foreach ($entry in $Script:adPEASHelpCommands[$category]) {
                Show-KeyValue $entry.Name $entry.Text
            }
            Show-EmptyLine
        }
    }
}

