function Convert-adPEASReport {
    <#
    .SYNOPSIS
    Generates HTML and/or text reports from a previously exported JSON findings cache.

    .DESCRIPTION
    Converts an adPEAS JSON findings export into a fresh HTML, text, or JSON report without
    requiring an active LDAP connection. This enables:

    - Regenerating reports with a newer adPEAS version (updated finding definitions, scoring, templates)
    - Creating reports offline from previously collected scan data
    - Converting between output formats (e.g., JSON-only scan to HTML report)
    - Re-exporting JSON with updated version metadata (-Format JSON)

    The JSON file is produced automatically during any scan with -Outputfile parameter.

    .PARAMETER InputJson
    Path to the JSON findings cache file (produced by a previous adPEAS scan).

    .PARAMETER OutputPath
    Base path for output files (without extension). Files created:
    - .html (Interactive HTML report)
    - .txt  (Text report)
    - .json (Re-exported JSON with current adPEAS version metadata)

    .PARAMETER Format
    Output format: HTML, Text, JSON, or All (default: All).

    .PARAMETER License
    Optional path to a license JSON file for the report disclaimer.

    .PARAMETER NoColor
    Write plain text output without ANSI color codes.

    .PARAMETER UTC
    Show every time in UTC. Without it the report shows the local time of the host that ran
    the scan - its zone is recorded in the export - whatever zone this host is in. Every
    time names its zone either way, and the HTML report switches between the two.

    .EXAMPLE
    Convert-adPEASReport -InputJson ".\report.json" -OutputPath ".\new_report"

    .EXAMPLE
    Convert-adPEASReport -InputJson ".\report.json" -OutputPath ".\new_report" -Format HTML

    .EXAMPLE
    Convert-adPEASReport -InputJson ".\report.json" -OutputPath ".\new_report" -License ".\license.json"

    .NOTES
    Author: Alexander Sturz (@_61106960_)
    #>

    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$InputJson,

        [Parameter(Mandatory=$true)]
        [string]$OutputPath,

        [Parameter(Mandatory=$false)]
        [ValidateSet('Text', 'HTML', 'JSON', 'All')]
        [string]$Format = 'All',

        [Parameter(Mandatory=$false)]
        [string]$License,

        [Parameter(Mandatory=$false)]
        [switch]$NoColor,

        [Parameter(Mandatory=$false)]
        [switch]$UTC
    )

    begin {
        Write-Log "[Convert-adPEASReport] Starting offline report generation"
    }

    process {
        # Validate input file
        if (-not (Test-Path $InputJson)) {
            Write-Error "[Convert-adPEASReport] Input file not found: $InputJson"
            return
        }

        # Save current state for restoration
        $previousLDAPContext = $Script:LDAPContext
        $previousOutputfile = $Script:adPEAS_Outputfile
        $previousOutputColor = $Script:adPEAS_OutputColor
        $previousFindingsEnabled = $Script:adPEAS_FindingsCollectionEnabled
        $previousDisclaimer = $Script:adPEASDisclaimer
        $previousTimeUtc = $Script:adPEASTimeUtc
        $previousTimeZone = $Script:adPEASTimeZone
        $previousScanStart = $Script:adPEASScanStart
        $previousConverted = $Script:adPEASReportConverted

        try {
            # 1. Read and validate JSON (single read, reused for metadata and import)
            $rawJson = Get-Content -Path $InputJson -Raw -Encoding UTF8
            $cache = ConvertFrom-FindingsCacheJson -Json $rawJson

            if (-not $cache.CacheVersion) {
                Write-Error "[Convert-adPEASReport] Invalid JSON file - missing CacheVersion field"
                return
            }
            if ($cache.CacheVersion -ne 1) {
                Write-Error "[Convert-adPEASReport] Unsupported cache version $($cache.CacheVersion) - expected 1"
                return
            }

            $sourceDomain = if ($cache.Domain -and $cache.Domain -ne 'Unknown') { $cache.Domain } else { 'Unknown' }
            $sourceServer = if ($cache.Server) { $cache.Server } else { 'Unknown' }
            $sourceVersion = if ($cache.adPEASVersion) { $cache.adPEASVersion } else { 'Unknown' }
            $findingCount = if ($cache.FindingCount) { $cache.FindingCount } else { 0 }

            # The times of the report: the zone of the host that ran the scan, recorded in
            # the export (this host's for an export from before that), UTC with -UTC. The
            # scan date is the scan's start, or for an older export the time it was written -
            # never the time of this conversion, which the report names separately, and the
            # JSON written below keeps it.
            $Script:adPEASTimeUtc = [bool]$UTC
            $Script:adPEASTimeZone = ConvertFrom-adPEASSerializedTimeZone $cache.TimeZone
            $Script:adPEASReportConverted = $true
            $Script:adPEASScanStart = $null
            foreach ($candidate in @($cache.ScanStart, $cache.ExportDate)) {
                if ($candidate -is [datetime]) { $Script:adPEASScanStart = $candidate; break }
                if ($candidate) {
                    try {
                        $Script:adPEASScanStart = [datetime]::Parse([string]$candidate, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind)
                        break
                    } catch { }
                }
            }
            $sourceDate = if ($Script:adPEASScanStart) { Format-adPEASTime $Script:adPEASScanStart } else { 'Unknown' }

            # Display source info
            Show-Line "Source: $InputJson" -Class Note -NoCollect
            Show-Line "Domain: $sourceDomain, Server: $sourceServer" -Class Note -NoCollect
            Show-Line "Original scan: $sourceDate (adPEAS $sourceVersion)" -Class Note -NoCollect
            Show-Line "Findings: $findingCount" -Class Note -NoCollect
            $currentVersion = if ($Script:adPEASVersion) { $Script:adPEASVersion } else { '2.0.0' }
            if ($sourceVersion -ne $currentVersion -and $sourceVersion -ne 'Unknown') {
                Show-Line "Regenerating with adPEAS $currentVersion (updated definitions/scoring)" -Class Hint -NoCollect
            }

            # A scan writes this file after every module, so one left behind by an
            # interrupted run is a valid export of part of a domain. The report built from
            # it is complete for the modules it names and silent about the rest - which
            # reads exactly like a clean result for those. Say so here, because this is
            # where someone recovers such a file, and nothing later distinguishes it.
            #
            # Complete is absent in files written before checkpointing existed; back then
            # the export only ever ran at the end, so a missing flag means complete.
            if ($null -ne $cache.Complete -and -not $cache.Complete) {
                $covered = if ($cache.CompletedModules) { @($cache.CompletedModules) -join ', ' } else { 'unknown' }
                Write-adPEASWarning "[Convert-adPEASReport] This export is from an interrupted scan - it covers only: $covered"
                Show-Line "Source scan was interrupted - covers only these modules: $covered" -Class Finding -NoCollect
            }

            # 2. Import findings from already-parsed cache (avoids re-reading the file)
            $findings = Import-FindingsFromCache -Cache $cache
            if (@($findings).Count -eq 0) {
                Write-Warning "[Convert-adPEASReport] No findings loaded from JSON file"
                return
            }

            # 3. Stub LDAPContext for report generation
            $Script:LDAPContext = @{
                Domain   = $sourceDomain
                Server   = $sourceServer
                DomainDN = $null
                Username = 'Offline'
            }

            # 4. Handle license / disclaimer
            # Priority: -License param > RuntimeLicense > EmbeddedLicense > Default disclaimer
            $_licJson = $null
            if ($License) {
                if (Test-Path $License) {
                    $_licJson = Get-Content -Path $License -Raw -Encoding UTF8
                } else {
                    Write-adPEASWarning "[Convert-adPEASReport] License file not found: $License"
                }
            } elseif ($Script:RuntimeLicense) {
                $_licJson = $Script:RuntimeLicense
            } elseif ($Script:EmbeddedLicense) {
                $_licJson = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Script:EmbeddedLicense))
            }

            $_licResult = if ($_licJson) { Test-adPEASLicense -LicenseJson $_licJson } else { $null }

            if ($_licResult -and $_licResult.IsValid -and -not $_licResult.Expired) {
                $Script:adPEASDisclaimer = $_licResult.Message
            } else {
                # Default disclaimer (XOR obfuscated) - same as Invoke-adPEAS
                $_lm="GCQlP2w+KTwjPjhsOy0/bCspIik+LTgpKGw5PyUiK2wtbDgjIyBsOCQtOGw+KT05JT4pP2wtbDotICUobC8jISEpPi8lLSBsICUvKSI/KWwqIz5sLyMiPzkgOCUiK2wjPmwhLSItKykobD8pPjolLylsOT8pYg==";$_lk=0x4C
                $Script:adPEASDisclaimer=(-join([Convert]::FromBase64String($_lm)|ForEach-Object{[char]($_-bxor$_lk)}))
            }

            # 5. Resolve output path
            $resolvedBase = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)

            # Drop one of adPEAS's own extensions if the caller typed it; anything else is
            # part of the name they chose. See Get-adPEASOutputBasePath.
            $resolvedBase = Get-adPEASOutputBasePath $resolvedBase

            # Warn if output JSON would overwrite the input file
            $resolvedInput = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($InputJson)
            $outputJsonPath = "$resolvedBase.json"
            if ($Format -in @('All', 'JSON') -and $resolvedInput -eq $outputJsonPath) {
                Write-adPEASWarning "[Convert-adPEASReport] Output path '$outputJsonPath' is the same as input file. JSON will be re-exported in place."
            }

            # Ensure output directory exists
            $outputDir = Split-Path -Parent $resolvedBase
            if ($outputDir -and -not (Test-Path $outputDir)) {
                New-Item -ItemType Directory -Path $outputDir -Force | Out-Null
            }

            # 6. Generate HTML report
            $htmlWritten = $false
            if ($Format -in @('HTML', 'All')) {
                Initialize-FindingsCollection
                Set-FindingsCollection -Findings $findings

                $htmlPath = "$resolvedBase.html"
                try {
                    Export-HTMLReport -OutputPath $htmlPath
                    $htmlWritten = $true
                    Show-Line "HTML report saved to: $htmlPath" -Class Hint -NoCollect
                } catch {
                    Write-adPEASWarning "[Convert-adPEASReport] Error generating HTML report: $_"
                }

                Clear-FindingsCollection
            }

            # 6b. Generate JSON export (for -Format All or -Format JSON)
            if ($Format -in @('All', 'JSON')) {
                Initialize-FindingsCollection
                Set-FindingsCollection -Findings $findings

                $jsonPath = "$resolvedBase.json"
                try {
                    Export-FindingsCache -Path $jsonPath
                    Show-Line "JSON export saved to: $jsonPath" -Class Hint -NoCollect
                } catch {
                    Write-adPEASWarning "[Convert-adPEASReport] Error saving JSON: $_"
                }

                Clear-FindingsCollection
            }

            # 7. Generate text report
            if ($Format -in @('Text', 'All')) {
                $textPath = "$resolvedBase.txt"
                $Script:adPEAS_Outputfile = $textPath
                $Script:adPEAS_OutputColor = if ($NoColor) { $false } else { $null }

                # Create/clear the text file
                $utf8Encoding = [System.Text.Encoding]::UTF8
                [System.IO.File]::WriteAllText($textPath, "", $utf8Encoding)

                # The scan the text report shows, and that it was rebuilt - the lines above
                # went to the console before the file was open.
                Show-Line "Scan started: $sourceDate (adPEAS $sourceVersion)" -NoCollect
                Show-Line "Rebuilt from the JSON export: $(Format-adPEASTime (Get-Date))" -NoCollect

                # Replay findings through Show-* functions (writes to console + file)
                Invoke-FindingsReplay -Findings $findings

                $Script:adPEAS_Outputfile = $null
                Show-Line "Text report saved to: $textPath" -Class Hint -NoCollect
            }

            # Show HTML path again after text replay (the earlier message scrolls away).
            # Gated on the export having succeeded, not merely on the path having been
            # computed: the path is assigned before the attempt, so this repeat used to run
            # after a failed export as well, printing "HTML report saved to: ..." right
            # after the warning and naming a file that does not exist.
            if ($Format -eq 'All' -and $htmlWritten) {
                Show-Line "HTML report saved to: $htmlPath" -Class Hint -NoCollect
            }

        } finally {
            # Restore previous state
            $Script:LDAPContext = $previousLDAPContext
            $Script:adPEAS_Outputfile = $previousOutputfile
            $Script:adPEAS_OutputColor = $previousOutputColor
            $Script:adPEAS_FindingsCollectionEnabled = $previousFindingsEnabled
            $Script:adPEASDisclaimer = $previousDisclaimer
            $Script:adPEASTimeUtc = $previousTimeUtc
            $Script:adPEASTimeZone = $previousTimeZone
            $Script:adPEASScanStart = $previousScanStart
            $Script:adPEASReportConverted = $previousConverted
            $Script:adPEASReferenceTime = $null
            Clear-FindingsCollection
        }
    }

    end {
        Write-Log "[Convert-adPEASReport] Report generation completed"
    }
}

<#
.SYNOPSIS
    Replays findings through the Show-* output system for text report generation.
.DESCRIPTION
    Iterates over imported findings and calls the appropriate Show-* function for each,
    producing console and file output identical to a live scan. Uses -NoCollect to avoid
    re-collecting findings that are already in the collection.
#>
function Invoke-FindingsReplay {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [array]$Findings
    )

    foreach ($finding in $Findings) {
        # Ages of an object measured from when it was collected (Get-adPEASReferenceTime)
        $Script:adPEASReferenceTime = if ($finding.Timestamp -is [datetime]) { $finding.Timestamp } else { $null }
        switch ($finding.Type) {
            'Header' {
                # Show-Header delegates to Show-Output -Class Info which calls Write-adPEASHeader
                Show-Output -Class Info -Value $finding.Text -NoCollect
            }
            'SubHeader' {
                Show-SubHeader $finding.Text -ObjectType $finding.ObjectType -NoCollect
            }
            'Object' {
                if ($finding.Object) {
                    Show-Object $finding.Object -Class $finding.Class -NoCollect
                }
            }
            'KeyValue' {
                $kvParams = @{
                    Key       = $finding.Key
                    Value     = $finding.Value
                    Class     = $finding.Class
                    NoCollect = $true
                }
                if ($finding.FindingId) { $kvParams['FindingId'] = $finding.FindingId }
                Show-Output @kvParams
            }
            'Line' {
                $lineParams = @{
                    Text      = $finding.Text
                    Class     = $finding.Class
                    NoCollect = $true
                }
                if ($finding.FindingId) { $lineParams['FindingId'] = $finding.FindingId }
                Show-Line @lineParams
            }
        }
    }
    $Script:adPEASReferenceTime = $null
}
