function Get-OutdatedComputers {
    <#
    .SYNOPSIS
    Detects computers running an outdated Microsoft operating system.

    .DESCRIPTION
    Identifies active computer accounts running an unsupported Microsoft operating system,
    which poses a security risk because it no longer receives security updates.

    The subject is the Microsoft lifecycle. A member whose operatingSystem is not a
    Microsoft product - a Linux host, an appliance, a network printer - has no support date
    to run out and is not part of the figures. Every domain has some; reporting how many
    were "not evaluated" stated a number nobody could act on.

    .PARAMETER Domain
    Target domain (optional, uses current domain if not specified)

    .PARAMETER Server
    Domain Controller to query (optional, uses auto-discovery if not specified)

    .PARAMETER Credential
    PSCredential object for authentication (optional, uses current user if not specified)

    .PARAMETER OPSEC
    Skips the check: it reads every enabled computer account.

    .PARAMETER InactiveDays
    Number of days since last logon to consider a computer as inactive (default: 90)

    .EXAMPLE
    Get-OutdatedComputers

    .EXAMPLE
    Get-OutdatedComputers -InactiveDays 180

    .NOTES
    Category: Computer
    Author: Alexander Sturz (@_61106960_)
    Note: lastLogonTimestamp has 9-14 day replication latency.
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
        [int]$InactiveDays = 90,

        [Parameter(Mandatory=$false)]
        [switch]$OPSEC
    )

    begin {
        Write-Log "[Get-OutdatedComputers] Starting check"

        # Windows lifecycle data is now centralized in adPEAS-SoftwareLifecycle.ps1
        # Uses: $Script:WindowsLifecycle, Get-NormalizedOSName, Test-IsOutdatedOS

        # Properties needed for filtering
        $FilterProperties = @('distinguishedName', 'operatingSystem', 'operatingSystemVersion', 'userAccountControl', 'lastLogonTimestamp')
    }

    process {
        try {
            # Build connection parameters (exclude InactiveDays which is not a connection parameter)
            $connectionParams = @{}
            if ($Domain) { $connectionParams['Domain'] = $Domain }
            if ($Server) { $connectionParams['Server'] = $Server }
            if ($Credential) { $connectionParams['Credential'] = $Credential }

            # Ensure LDAP connection (displays error if needed)
            if (-not (Ensure-LDAPConnection @connectionParams)) {
                return
            }

            Show-SubHeader "Searching for computers with outdated Microsoft operating systems..." -ObjectType "OutdatedComputer"

            # OPSEC mode: Skip heavy-load enumeration
            if ($OPSEC) {
                Show-Line "OPSEC mode: Skipping outdated computer check (would check all enabled computers)" -Class "Hint"
                return
            }

            # Step 1: Get computers with minimal attributes for filtering
            $computers = @(Get-DomainComputer -Enabled -Properties $FilterProperties @connectionParams)

            $inactiveFilteredCount = 0
            $outdatedComputerDNs = @()

            # Three states instead of a boolean, because the middle one cannot be
            # expressed as one: a machine past the date everyone stopped getting updates,
            # but inside a paid Extended Security Updates window its owner may or may not
            # have bought. Reporting that as a plain finding accuses every ESU customer;
            # reporting it as clean hides the most common end-of-life server there is. It
            # gets its own count and its own sentence.
            $esuOnlyComputerDNs = @()

            # A Microsoft system this table cannot place: a Windows 11 build it does not
            # list, or a Windows name it does not know. Counted and named, because "not
            # assessable" is not "supported".
            $notAssessableCount = 0
            # Keyed by the OS string, so the output names the build or product the table
            # is missing - what a reader needs to look the support date up.
            $notAssessableOS = @{}

            if (@($computers).Count -gt 0) {
                # -InactiveDays handed on, or Test-AccountActivity falls back to the session
                # default.
                $computersWithActivity = $computers | Test-AccountActivity -IncludeDetails -InactiveDays $InactiveDays

                $currentIndex = 0
                $totalComputers = @($computersWithActivity).Count

                foreach ($computer in $computersWithActivity) {
                    $currentIndex++

                    # Progress indicator for large computer counts
                    if ($totalComputers -gt 50) {
                        Show-Progress -Activity "Checking outdated OS" `
                                     -Current $currentIndex `
                                     -Total $totalComputers
                    }
                    # Skip if no OS info
                    if ([string]::IsNullOrEmpty($computer.operatingSystem)) {
                        continue
                    }

                    # A system that is not Microsoft's - a Linux member, an appliance, a
                    # network printer - comes back Unknown and is not this check's subject:
                    # it has no Microsoft support date to run out.
                    $eolCheck = Test-IsOutdatedOS -OSName $computer.operatingSystem -OSVersion $computer.operatingSystemVersion

                    if ($eolCheck.SupportState -eq 'NotAssessable' -and $computer.ActivityDetails.IsActive) {
                        $notAssessableCount++
                        $osLabel = if ($computer.operatingSystemVersion) {
                            "$($computer.operatingSystem) / $($computer.operatingSystemVersion)"
                        } else {
                            [string]$computer.operatingSystem
                        }
                        if (-not $notAssessableOS.ContainsKey($osLabel)) { $notAssessableOS[$osLabel] = 0 }
                        $notAssessableOS[$osLabel]++
                        continue
                    }

                    if ($eolCheck.IsOutdated) {
                        # Check if computer is active
                        $isActive = $computer.ActivityDetails.IsActive

                        if ($isActive) {
                            # Store DN for later full fetch
                            if ($eolCheck.SupportState -eq 'ESUOnly') {
                                $esuOnlyComputerDNs += $computer.distinguishedName
                            } else {
                                $outdatedComputerDNs += $computer.distinguishedName
                            }
                        } else {
                            # Count inactive outdated computers (stale accounts, not displayed)
                            $inactiveFilteredCount++
                        }
                    }
                }

                # Clear progress bar
                if ($totalComputers -gt 50) {
                    Show-Progress -Activity "Checking outdated OS" -Completed
                }
            }

            # Step 2: Only fetch full objects for the machines that have a finding
            $inactiveInfo = if ($inactiveFilteredCount -gt 0) { " ($inactiveFilteredCount inactive accounts filtered)" } else { "" }

            # Fine print first, in one line: an indented line per operating system would be
            # the headline of the card in the HTML report, the last line above an object.
            if ($notAssessableCount -gt 0) {
                $osList = @($notAssessableOS.Keys | Sort-Object | ForEach-Object { "$_ ($($notAssessableOS[$_]))" }) -join ', '
                Show-Line "$notAssessableCount active computer(s) run a Microsoft operating system this lifecycle table cannot place: $osList" -Class "Note"
            }

            $findingDNs = @($outdatedComputerDNs) + @($esuOnlyComputerDNs)
            $outdatedObjects = @()
            $esuObjects = @()
            if (@($findingDNs).Count -gt 0) {
                # Read the full objects in batches. One query per finding meant a domain
                # with three hundred end-of-life machines paid three hundred round-trips
                # for data a handful of queries return.
                $dnFilters = @(ConvertTo-LDAPDNFilter -DistinguishedName $findingDNs)
                foreach ($dnFilter in $dnFilters) {
                    foreach ($fullComputer in @(Get-DomainComputer -LDAPFilter $dnFilter @connectionParams)) {
                        # Get EOL details using central lifecycle module
                        $eolCheck = Test-IsOutdatedOS -OSName $fullComputer.operatingSystem -OSVersion $fullComputer.operatingSystemVersion
                        if ($eolCheck.IsOutdated) {
                            # Format EOL date as string for display
                            $eolDateStr = if ($eolCheck.EOLDate) { (Format-adPEASDate $eolCheck.EOLDate 'yyyy-MM-dd') } else { "Unknown" }
                            $fullComputer | Add-Member -NotePropertyName 'eolDate' -NotePropertyValue $eolDateStr -Force
                            $fullComputer | Add-Member -NotePropertyName 'daysSinceEoL' -NotePropertyValue $eolCheck.DaysSinceEOL -Force

                            # Which Windows 11 release the build identifies. Without it the
                            # row says "Windows 11 Enterprise" and nothing about the one
                            # property that decides whether it still gets updates.
                            if ($eolCheck.Release) {
                                $fullComputer | Add-Member -NotePropertyName 'osRelease' -NotePropertyValue $eolCheck.Release -Force
                            }

                            # The ESU window gets a sentence rather than a silent downgrade:
                            # the reader has to know that the date above is when updates
                            # stopped by default, and what would have had to be bought.
                            if ($eolCheck.SupportState -eq 'ESUOnly' -and $eolCheck.ESUEnd) {
                                $fullComputer | Add-Member -NotePropertyName 'osExtendedSecurityUpdates' -NotePropertyValue (
                                    "General support ended on $eolDateStr. Extended Security Updates are available until $(Format-adPEASDate $eolCheck.ESUEnd 'yyyy-MM-dd'), so this machine is patched only if that extension was purchased - which Active Directory does not record. Without it, it has been unpatched since $eolDateStr."
                                ) -Force
                            }
                        }
                        $fullComputer | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'OutdatedComputer' -Force
                        if ($eolCheck.SupportState -eq 'ESUOnly') { $esuObjects += $fullComputer } else { $outdatedObjects += $fullComputer }
                    }
                }

                # Each group under the line that counts it: past general support is the
                # finding, inside the paid ESU window the hint - damped, because the triggers
                # on the OS rows do not know whether the extension was bought. The card says
                # what ESU means.
                if ($outdatedObjects.Count -gt 0) {
                    Show-Line "Found $($outdatedObjects.Count) computer(s) with an outdated Microsoft operating system$($inactiveInfo):" -Class "Finding"
                    foreach ($outdatedObject in $outdatedObjects) { Show-Object $outdatedObject -Class Finding }
                }
                if ($esuObjects.Count -gt 0) {
                    Show-Line "$($esuObjects.Count) computer(s) are past general support and inside the paid ESU window:" -Class "Hint"
                    foreach ($esuObject in $esuObjects) { Show-Object $esuObject -Class Hint -Damped }
                }
            } elseif ($notAssessableCount -eq 0 -and $inactiveFilteredCount -gt 0) {
                Show-Line "No active computers with an outdated Microsoft operating system ($inactiveFilteredCount inactive accounts filtered)" -Class "Secure"
            } elseif ($notAssessableCount -eq 0) {
                Show-Line "No computers with an outdated Microsoft operating system found" -Class "Secure"
            }

        } catch {
            # Say so on the console, not only in the log - an aborted check is otherwise
            # indistinguishable from a domain without an outdated machine.
            Write-Log "[Get-OutdatedComputers] Error: $_" -Level Error
            Show-Line "Error during check - outdated operating systems could not be evaluated: $(Format-adPEASError $_)" -Class Finding
        }
    }

    end {
        Write-Log "[Get-OutdatedComputers] Check completed"
    }
}

# Note: Get-NormalizedOSName and Test-IsOutdatedOS are now in adPEAS-SoftwareLifecycle.ps1
