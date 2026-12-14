function Get-ExchangeInfrastructure {
    <#
    .SYNOPSIS
    Detects Microsoft Exchange Server infrastructure and security issues via LDAP.

    .DESCRIPTION
    Detects Exchange Server infrastructure from LDAP, with an optional HTTP probe of each
    server's web endpoints. Reports:

    - Exchange organization, accepted domains and send connectors (Configuration partition)
    - Exchange servers, roles, version and lifecycle state
    - Web endpoints with their authentication methods and per-endpoint Extended Protection,
      including MRSProxy
    - Hybrid deployment with Exchange Online (a service principal shared with the tenant)
    - SMTP receive connectors that grant relay or sender rights to unauthenticated senders
    - Whether Exchange holds WriteDACL on the domain object (a member can grant itself the
      replication rights DCSync needs)
    - The three Exchange service groups, judged by what does not belong in them

    .PARAMETER Domain
    Target domain (optional, uses current domain if not specified)

    .PARAMETER Server
    Domain Controller to query (optional, uses auto-discovery if not specified)

    .PARAMETER Credential
    PSCredential object for authentication (optional, uses current user if not specified)

    .PARAMETER OPSEC
    Connect to no Exchange server: the web endpoints, their authentication methods and EPA
    are not probed, and the version comes from the directory. Without it every active
    server is reached on port 443 and logged on to over NTLM, up to four times per
    endpoint, as the session's account.

    .EXAMPLE
    Get-ExchangeInfrastructure
    Performs Exchange infrastructure detection and security analysis.

    .EXAMPLE
    Get-ExchangeInfrastructure -Domain "contoso.com" -Credential (Get-Credential)
    Performs Exchange detection with explicit credentials.

    .NOTES
    Category: Application
    Author: Alexander Sturz (@_61106960_)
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
        [switch]$OPSEC
    )

    begin {
        Write-Log "[Get-ExchangeInfrastructure] Starting check"
    }

    process {
        function Convert-ExchangeBuildToVersion {
            param([string]$BuildNumber)

            if (-not $BuildNumber) { return $null }

            $normalizedVersion = Get-NormalizedExchangeVersion -BuildNumber $BuildNumber

            if ($normalizedVersion) {
                # Convert lifecycle key to display name (add "Server" for consistency)
                return $normalizedVersion -replace '^Exchange ', 'Exchange Server '
            }

            return "Unknown Exchange Version"
        }

        function Get-ExchangeVersionClass {
            param([string]$BuildNumber)

            if (-not $BuildNumber) { return "Standard" }

            return Get-ExchangeSeverity -BuildNumber $BuildNumber
        }

        # Collapses repeated lines into one with a count, in first-seen order. Two identical
        # rows look like a renderer fault; "(x2)" says what is there - for an ACE list, two
        # grants of the same rights to the same trustee.
        function Merge-DuplicateLine {
            param([string[]]$Line)

            if (-not $Line) { return @() }

            $seen = [ordered]@{}
            foreach ($entry in $Line) {
                if ($seen.Contains($entry)) { $seen[$entry] = $seen[$entry] + 1 }
                else { $seen[$entry] = 1 }
            }

            $merged = @()
            foreach ($entry in $seen.Keys) {
                $merged += $(if ($seen[$entry] -gt 1) { "$entry (x$($seen[$entry]))" } else { $entry })
            }
            return $merged
        }

        try {
            # Connection parameters only: -OPSEC belongs to this check and binds on none of
            # the calls below.
            $connectionParams = @{}
            if ($Domain)     { $connectionParams['Domain']     = $Domain }
            if ($Server)     { $connectionParams['Server']     = $Server }
            if ($Credential) { $connectionParams['Credential'] = $Credential }

            if (-not (Ensure-LDAPConnection @connectionParams)) {
                return
            }

            $configDN = $Script:LDAPContext.ConfigurationNamingContext

            # ===== Step 1: Check for Exchange Organization (internal, no output) =====
            $exchangeOrgExists = $false
            $organizationName = $null

            try {
                $exchangeOrgs = Get-DomainObject -LDAPFilter "(objectClass=msExchOrganizationContainer)" -SearchBase "CN=Microsoft Exchange,CN=Services,$configDN" @connectionParams

                if ($exchangeOrgs) {
                    $exchangeOrgExists = $true

                    if ($exchangeOrgs -is [Array]) {
                        $organizationName = $exchangeOrgs[0].cn
                    } else {
                        $organizationName = $exchangeOrgs.cn
                    }
                }
            }
            catch {
                Write-Log "[Get-ExchangeInfrastructure] Exchange Organization not Found: $_"
            }

            if (-not $exchangeOrgExists) {
                Show-SubHeader "Checking for Exchange Organization..." -ObjectType "ExchangeServer"
                Show-Line "No Exchange Organization detected" -Class Note
                return
            }

            # ===== Step 1b: Exchange Organization Overview (Config Partition - forest-wide) =====
            # Queries the Configuration partition which is visible from any domain in the forest.
            # Outputs: 1 global Organization card + 1 card per Exchange server with VDirs/Connectors.
            Show-SubHeader "Checking Exchange Organization..." -ObjectType "ExchangeOrganization"

            $exchangeBase = "CN=Microsoft Exchange,CN=Services,$configDN"

            # --- Phase 1: Query all Config Partition data upfront ---
            $realServers = @()
            $allVDirs = @()
            $allRecvConnectors = @()
            $allSendConnectors = @()
            $allAcceptedDomains = @()

            try {
                # Exchange Servers: msExchExchangeServer includes role containers (Mailbox, Frontend).
                # Real servers have DN: CN=<name>,CN=Servers,CN=... (direct children of CN=Servers)
                # Role containers have DN: CN=Mailbox,CN=Transport Configuration,CN=<name>,CN=Servers,...
                $configServers = @(Get-DomainObject -LDAPFilter "(objectClass=msExchExchangeServer)" -SearchBase $exchangeBase @connectionParams)
                $realServers = @($configServers | Where-Object {
                    $_.distinguishedName -match "CN=$([regex]::Escape($_.name)),CN=Servers,"
                })
            } catch {
                Write-Log "[Get-ExchangeInfrastructure] Error querying Config partition servers: $_" -Level Error
            }

            try {
                $vdirParts = @(
                    "(objectClass=msExchOWAVirtualDirectory)", "(objectClass=msExchECPVirtualDirectory)",
                    "(objectClass=msExchWebServicesVirtualDirectory)", "(objectClass=msExchActiveSyncVirtualDirectory)",
                    "(objectClass=msExchAutoDiscoverVirtualDirectory)", "(objectClass=msExchMapiVirtualDirectory)",
                    "(objectClass=msExchPowerShellVirtualDirectory)", "(objectClass=msExchRpcHttpVirtualDirectory)"
                )
                $vdirFilter = '(|' + ($vdirParts -join '') + ')'
                $allVDirs = @(Get-DomainObject -LDAPFilter $vdirFilter -SearchBase $exchangeBase @connectionParams)
            } catch {
                Write-Log "[Get-ExchangeInfrastructure] Error querying Virtual Directories: $_" -Level Error
            }

            try {
                $allRecvConnectors = @(Get-DomainObject -LDAPFilter "(objectClass=msExchSmtpReceiveConnector)" -SearchBase $exchangeBase @connectionParams)
            } catch {
                Write-Log "[Get-ExchangeInfrastructure] Error querying SMTP Receive Connectors: $_" -Level Error
            }

            try {
                $allSendConnectors = @(Get-DomainObject -LDAPFilter "(objectClass=msExchRoutingSMTPConnector)" -SearchBase $exchangeBase @connectionParams)
            } catch {
                Write-Log "[Get-ExchangeInfrastructure] Error querying SMTP Send Connectors: $_" -Level Error
            }

            try {
                $allAcceptedDomains = @(Get-DomainObject -LDAPFilter "(objectClass=msExchAcceptedDomain)" -SearchBase $exchangeBase @connectionParams)
            } catch {
                Write-Log "[Get-ExchangeInfrastructure] Error querying Accepted Domains: $_" -Level Error
            }

            # The coexistence relationship, read here with the rest so the organization
            # card can name it when it is not readable - Step 3 explains why this object
            # and nothing else is the hybrid signal.
            $hybridRelationships = @()
            $hybridQueryFailed = $false
            try {
                $hybridRelationships = @(Get-DomainObject -LDAPFilter "(objectClass=msExchCoexistenceRelationship)" -SearchBase $exchangeBase @connectionParams)
            }
            catch {
                $hybridQueryFailed = $true
                Write-Log "[Get-ExchangeInfrastructure] Error querying hybrid configuration: $_" -Level Error
            }

            # Every organization has an accepted domain: setup creates the default one, and
            # Exchange refuses to remove it. None readable means this account cannot see the
            # configuration, not that it is empty. Measured with a domain user on Exchange SE:
            # the organization, its servers and address lists are readable; accepted domains,
            # connectors, virtual directories, role assignments and hybrid configuration are not.
            $orgConfigHidden = (@($allAcceptedDomains).Count -eq 0)

            # --- Phase 2: Global Organization Card ---
            $orgObj = [PSCustomObject]@{
                Name = $organizationName
                OrganizationName = $organizationName
            }

            if ($realServers.Count -gt 0) {
                $orgObj | Add-Member -NotePropertyName 'ExchangeServerCount' -NotePropertyValue "$($realServers.Count) server(s)" -Force
            }

            if ($orgConfigHidden) {
                $orgObj | Add-Member -NotePropertyName 'ConfigurationVisibility' -NotePropertyValue 'Not readable by this account - no accepted domain is visible, and every organization has one' -Force

                # What came back empty because of it, named once, on the card that carries the
                # reason; Steps 3 and 4 then add no line of their own.
                $notReadable = @('Accepted domains')
                if (@($allVDirs).Count -eq 0) { $notReadable += 'Virtual directories' }
                if (@($allRecvConnectors).Count -eq 0) { $notReadable += 'SMTP receive connectors - their permissions are unknown, not clean' }
                if (@($allSendConnectors).Count -eq 0) { $notReadable += 'SMTP send connectors' }
                if (-not $hybridQueryFailed -and @($hybridRelationships).Count -eq 0) { $notReadable += 'Hybrid configuration - unknown, not absent' }
                $orgObj | Add-Member -NotePropertyName 'NotReadable' -NotePropertyValue $notReadable -Force
            }

            if (@($allAcceptedDomains).Count -gt 0) {
                $typeMap = @{ 0 = "Authoritative"; 1 = "InternalRelay"; 2 = "ExternalRelay" }
                $adLines = @()
                foreach ($ad in $allAcceptedDomains) {
                    $domainType = $typeMap[[int]$ad.msExchAcceptedDomainType]
                    if (-not $domainType) { $domainType = "Unknown" }
                    $adLines += "$($ad.msExchAcceptedDomainName) ($domainType)"
                }
                $orgObj | Add-Member -NotePropertyName 'AcceptedDomains' -NotePropertyValue $adLines -Force
            }

            if (@($allSendConnectors).Count -gt 0) {
                $scLines = @()
                foreach ($sc in $allSendConnectors) {
                    $addrSpaces = $sc.msExchConnectorAddressSpaces
                    $addrInfo = if ($addrSpaces) { " ($addrSpaces)" } else { "" }
                    $scLines += "$($sc.name)$addrInfo"
                }
                $orgObj | Add-Member -NotePropertyName 'SMTPSendConnectors' -NotePropertyValue $scLines -Force
            }

            $orgObj | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'ExchangeOrganization' -Force
            Show-Line "Exchange Organization found in Configuration partition" -Class (Get-ObjectListClass -Entry @([PSCustomObject]@{ Object = $orgObj; Class = 'Hint' }))
            Show-Object $orgObj -Class Hint

            # --- Phase 3: Per-Server Config Cards ---
            # Server name -> build number, for the domain-partition rows further down: a
            # computer object carries no version attribute, and msExchVersion is the object
            # format version rather than the product one.
            $configVersionByName = @{}
            # Shown after the servers of this domain: a server that is a computer here takes
            # these details onto its card there, so an end-of-life server is one red card, not
            # two. The rest - servers of other domains of the forest - get a card of their own.
            $configServerObjects = @()
            $configServerByName = @{}
            $mergedConfigNames = @{}

            foreach ($srv in $realServers) {
                $srvName = $srv.name
                $srvDN = $srv.distinguishedName

                # Extract FQDN from networkAddress (ncacn_ip_tcp:ex01.contoso.com)
                $fqdn = $srvName
                $netAddr = $srv.networkAddress
                if ($netAddr) {
                    $addrStr = if ($netAddr -is [array]) { $netAddr -join ' ' } else { [string]$netAddr }
                    if ($addrStr -match 'ncacn_ip_tcp:([^\s]+)') { $fqdn = $Matches[1] }
                }

                # The version from serialNumber: "Version 15.2 (Build 32562.17)" is build
                # 15.2.2562.17 (ConvertFrom-ExchangeSerialNumber); as written it is a build no
                # Microsoft list carries. Setup writes it, so it names the release or
                # cumulative update last installed, not the security updates since - measured
                # 15.2.2562.17 on a server whose OWA answers with 15.2.2562.56.
                $sn = $srv.serialNumber
                $exchBuildNumber = ConvertFrom-ExchangeSerialNumber -SerialNumber ([string]$sn)
                $exchVersion = if ($exchBuildNumber) {
                    Convert-ExchangeBuildToVersion -BuildNumber $exchBuildNumber
                } elseif ($sn) {
                    [string]$sn
                } else {
                    "Unknown"
                }

                if ($srvName -and $exchBuildNumber) {
                    $configVersionByName[([string]$srvName).Split('.')[0].ToLower()] = $exchBuildNumber
                }

                # Extract domain from Config DN (DC= components after CN=Configuration)
                $serverDomain = $null
                if ($srvDN -match 'CN=Configuration,(.+)$') {
                    $dcPart = $Matches[1]
                    $serverDomain = ($dcPart -replace 'DC=', '' -replace ',', '.')
                }

                $srvObj = [PSCustomObject]@{
                    Name = $srvName
                    dNSHostName = $fqdn
                    ExchangeVersion = $exchVersion
                }

                if ($exchBuildNumber) {
                    $srvObj | Add-Member -NotePropertyName 'ExchangeBuildNumber' -NotePropertyValue $exchBuildNumber -Force
                }
                if ($serverDomain) {
                    $srvObj | Add-Member -NotePropertyName 'forestRootDomain' -NotePropertyValue $serverDomain -Force
                }
                $srvObj | Add-Member -NotePropertyName 'distinguishedName' -NotePropertyValue $srvDN -Force

                # Map VDirs to this server (DN contains CN=<srvName>,CN=Servers)
                $escapedSrvName = [regex]::Escape($srvName)
                $srvVDirs = @($allVDirs | Where-Object {
                    $_.distinguishedName -match "CN=$escapedSrvName,CN=Servers,"
                })
                if ($srvVDirs.Count -gt 0) {
                    $vdirTypes = [ordered]@{}
                    $externalUrls = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                    foreach ($vdir in $srvVDirs) {
                        # Skip VDirs without any configured URL (e.g., "Exchange Back End" entries)
                        if (-not $vdir.msExchInternalHostName -and -not $vdir.msExchExternalHostName) { continue }
                        $vdirClass = if ($vdir.objectClass -is [array]) { $vdir.objectClass[-1] } else { $vdir.objectClass }
                        $shortType = $vdirClass -replace 'msExch|VirtualDirectory', ''
                        if (-not $vdirTypes.Contains($shortType)) { $vdirTypes[$shortType] = $true }
                        if ($vdir.msExchExternalHostName) {
                            try { [void]$externalUrls.Add(([uri]$vdir.msExchExternalHostName).Host) } catch {}
                        }
                    }
                    if ($vdirTypes.Count -gt 0) {
                        $srvObj | Add-Member -NotePropertyName 'VirtualDirectories' -NotePropertyValue (($vdirTypes.Keys | Sort-Object) -join ', ') -Force
                    }
                    if ($externalUrls.Count -gt 0) {
                        $srvObj | Add-Member -NotePropertyName 'ExternalHostnames' -NotePropertyValue ($externalUrls -join ', ') -Force
                    }
                }

                # Map SMTP Receive Connectors to this server
                $srvRecvConn = @($allRecvConnectors | Where-Object {
                    $_.distinguishedName -match "CN=$escapedSrvName,CN=Servers,"
                })
                if ($srvRecvConn.Count -gt 0) {
                    $srvObj | Add-Member -NotePropertyName 'SMTPReceiveConnectors' -NotePropertyValue "$($srvRecvConn.Count) connector(s)" -Force
                    $listeningPorts = [System.Collections.Generic.HashSet[string]]::new()
                    foreach ($rc in $srvRecvConn) {
                        $bindings = $rc.msExchSMTPReceiveBindings
                        if ($bindings) {
                            $bindStr = if ($bindings -is [array]) { $bindings -join ' ' } else { [string]$bindings }
                            $portMatches = [regex]::Matches($bindStr, ':(\d+)')
                            foreach ($pm in $portMatches) { [void]$listeningPorts.Add($pm.Groups[1].Value) }
                        }
                    }
                    if ($listeningPorts.Count -gt 0) {
                        $sortedPorts = $listeningPorts | Sort-Object { [int]$_ }
                        $srvObj | Add-Member -NotePropertyName 'SMTPListeningPorts' -NotePropertyValue ($sortedPorts -join ', ') -Force
                    }
                }

                $srvObj | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'ExchangeConfigServer' -Force
                $configServerObjects += $srvObj
                if ($srvName) { $configServerByName[([string]$srvName).Split('.')[0].ToLower()] = $srvObj }
            }

            # ===== Step 2: Enumerate Exchange Servers (Domain Partition - detailed) =====
            # Not "Searching for Exchange servers...": Get-InfrastructureServers announces
            # its inventory of the same servers that way, one letter apart.
            Show-SubHeader "Checking the Exchange servers and their web endpoints..." -ObjectType "ExchangeServer"

            $exchangeServers = @()
            $serverQueryFailed = $false

            try {
                # Filter requires msExchCurrentServerRoles to have a value > 0 (valid Exchange role)
                $servers = Get-DomainComputer -LDAPFilter "(msExchCurrentServerRoles>=1)" @connectionParams

                # Also check for Exchange Servers group membership
                $groupMembers = @()
                $exchangeServersGroup = @(Get-DomainGroup -Identity "Exchange Servers" @connectionParams)[0]

                if ($exchangeServersGroup -and $exchangeServersGroup.member) {
                    foreach ($memberDN in $exchangeServersGroup.member) {
                        $memberObj = @(Get-DomainObject -Identity $memberDN @connectionParams)[0]
                        if ($memberObj -and $memberObj.objectClass -icontains "computer") {
                            $groupMembers += $memberObj
                        }
                    }
                }

                # Merge results: servers from attributes + servers from group membership
                # Group membership is authoritative - if a computer is in "Exchange Servers" group, it's an Exchange server
                $allServers = @{}

                # Add servers found via attributes
                foreach ($srv in $servers) {
                    $key = if ($srv.distinguishedName) { $srv.distinguishedName } else { $srv.cn }
                    if (-not $allServers.ContainsKey($key)) {
                        $allServers[$key] = $srv
                    }
                }

                # Add servers found via group membership (these are authoritative)
                foreach ($srv in $groupMembers) {
                    $key = if ($srv.distinguishedName) { $srv.distinguishedName } else { $srv.cn }
                    if (-not $allServers.ContainsKey($key)) {
                        $allServers[$key] = $srv
                    }
                }

                $validServers = @($allServers.Values)

                foreach ($rawServer in $validServers) {
                    $rolesValue = if ($rawServer.msExchCurrentServerRoles) {
                        [int]$rawServer.msExchCurrentServerRoles
                    } else { 0 }


                    # Decode server roles (bitfield)
                    $roles = @()
                    if ($rolesValue -band 2) { $roles += "Mailbox" }
                    if ($rolesValue -band 4) { $roles += "ClientAccess" }
                    if ($rolesValue -band 16) { $roles += "UnifiedMessaging" }
                    if ($rolesValue -band 32) { $roles += "HubTransport" }
                    if ($rolesValue -band 64) { $roles += "EdgeTransport" }

                    # The version comes from serialNumber in the Configuration partition
                    # (Phase 3), matched to this computer by name: a computer object has no
                    # version attribute. msExchVersion is the object format version - the
                    # same 2^50 for every build from Exchange 2013 on - not the product's.
                    $versionString = ''
                    $serverShortName = if ($rawServer.cn) { ([string]$rawServer.cn).Split('.')[0] } else { '' }
                    if ($serverShortName -and $configVersionByName.ContainsKey($serverShortName.ToLower())) {
                        $versionString = [string]$configVersionByName[$serverShortName.ToLower()]
                    }

                    $exchangeVersion = $null
                    $isEOL = $false
                    if ($versionString) {
                        $exchangeVersion = Convert-ExchangeBuildToVersion -BuildNumber $versionString
                        $versionClass = Get-ExchangeVersionClass -BuildNumber $versionString
                        $isEOL = ($versionClass -eq "Finding")
                    }

                    $serverObj = [PSCustomObject]@{
                        ComputerName = if ($rawServer.cn) { $rawServer.cn } else { "Unknown" }
                        # Carried so the row can show where the version came from.
                        SerialNumber = $versionString
                        DNSHostName = if ($rawServer.dNSHostName) { $rawServer.dNSHostName } else { "Unknown" }
                        OperatingSystem = if ($rawServer.operatingSystem) { $rawServer.operatingSystem } else { "Unknown" }
                        Roles = $roles
                        RolesValue = $rolesValue
                        ExchangeVersion = $exchangeVersion
                        VersionString = $versionString
                        IsEOL = $isEOL
                        SPNs = @($rawServer.servicePrincipalName | Where-Object { $_ -match 'exchange|SMTP|HTTP' })
                        RawObject = $rawServer  # Store original object for Show-Object display
                    }

                    $exchangeServers += $serverObj
                }
            }
            catch {
                Write-Log "[Get-ExchangeInfrastructure] Error enumerating Exchange servers: $_" -Level Error
                $serverQueryFailed = $true
            }

            if (@($exchangeServers).Count -gt 0) {
                # Shown after the loop, under a headline as heavy as the heaviest server: the
                # rows of an end-of-life server are red. What the probes say comes before it.
                $serverOutput = @()

                foreach ($exServer in $exchangeServers) {
                    # Get the raw object to add Exchange-specific attributes
                    $serverObject = $exServer.RawObject

                    if ($serverObject) {
                        # ===== HTTP-based Version Detection and Web Endpoint Analysis =====
                        # Try to get exact build number via HTTP/S, detect available endpoints,
                        # authentication methods, and EPA status - skip inactive servers to avoid timeouts
                        $webEnrollmentResult = $null

                        if ($exServer.DNSHostName -and $exServer.DNSHostName -ne "Unknown") {
                            # Check if server is inactive using Test-AccountActivity helper (uses $Script:DefaultInactiveDays)
                            $isInactive = $null -ne ($serverObject | Test-AccountActivity -IsInactive)

                            if ($isInactive) {
                                # Deliberately silent: the INACTIVE activity marker on the card
                                # already explains why no endpoints were probed.
                                Write-Log "[Get-ExchangeInfrastructure] Skipping HTTP check for $($exServer.DNSHostName) - server inactive"
                            } elseif ($OPSEC) {
                                Show-WebEndpointNotProbed -Hostname $exServer.DNSHostName -CheckLabel 'Exchange endpoint check'
                            } else {
                                # Fast TCP reachability check before expensive HTTP tests
                                # This avoids multiple 3-second timeouts for unreachable servers
                                $tcpReachable = $false
                                $tcpClient = $null
                                try {
                                    $tcpClient = New-Object System.Net.Sockets.TcpClient
                                    $connectResult = $tcpClient.BeginConnect($exServer.DNSHostName, 443, $null, $null)
                                    $tcpReachable = $connectResult.AsyncWaitHandle.WaitOne(2000, $false)  # 2 second timeout
                                    if ($tcpReachable) {
                                        $tcpClient.EndConnect($connectResult)
                                    }
                                }
                                catch {
                                    Write-Log "[Get-ExchangeInfrastructure] TCP check failed for $($exServer.DNSHostName): $_"
                                    $tcpReachable = $false
                                }
                                finally {
                                    if ($tcpClient) {
                                        try { $tcpClient.Close() } catch { }
                                        try { $tcpClient.Dispose() } catch { }
                                    }
                                }

                                if (-not $tcpReachable) {
                                    Write-Log "[Get-ExchangeInfrastructure] Skipping HTTP check for $($exServer.DNSHostName) - TCP port 443 not reachable"
                                } else {
                                    Write-Log "[Get-ExchangeInfrastructure] Detecting Exchange endpoints and EPA for $($exServer.DNSHostName)..."

                                    try {
                                        # Request with -TestEPA to check Extended Protection for Authentication,
                                        # logging on as the session's account: the server comes from the
                                        # session's own AD, so the logon stays inside the scanned scope
                                        $httpResult = Invoke-HTTPRequest -ScanExchange -Uri $exServer.DNSHostName -TestEPA -UseSession
                                        $webEnrollmentResult = $httpResult

                                        if ($httpResult.Success) {
                                            $httpBuildNumber = $httpResult.BuildNumber
                                            $httpVersion = Convert-ExchangeBuildToVersion -BuildNumber $httpBuildNumber
                                            Write-Log "[Get-ExchangeInfrastructure] HTTP detection successful: $httpBuildNumber"

                                            if ($httpBuildNumber) {
                                                $serverObject | Add-Member -NotePropertyName "ExchangeVersion" -NotePropertyValue $httpVersion -Force
                                                $serverObject | Add-Member -NotePropertyName "ExchangeBuildNumber" -NotePropertyValue $httpBuildNumber -Force
                                            }

                                            if ($null -ne $httpResult.EPAEnabled) {
                                                Write-Log "[Get-ExchangeInfrastructure] EPA detection: Enabled=$($httpResult.EPAEnabled), Confidence=$($httpResult.EPAConfidence)"
                                            }
                                        }
                                    }
                                    catch {
                                        Write-Log "[Get-ExchangeInfrastructure] HTTP detection failed: $_"
                                    }
                                }

                                # Active server, but the probe did not reach it (TCP port filtered
                                # or HTTP/HTTPS blocked). Surface it the same way as other web checks
                                # so a missing WebEndpoints row is not misread as "no web endpoints".
                                Show-WebEndpointUnreachable -ProbeResult $webEnrollmentResult -Hostname $exServer.DNSHostName -CheckLabel 'Exchange endpoint check'
                            }
                        }

                        # Add roles if available
                        if ($exServer.Roles -and @($exServer.Roles).Count -gt 0) {
                            $serverObject | Add-Member -NotePropertyName "ExchangeRoles" -NotePropertyValue ($exServer.Roles -join ', ') -Force
                        }

                        # Add protocol availability
                        if ($webEnrollmentResult) {
                            $serverObject | Add-Member -NotePropertyName "HttpAvailable" -NotePropertyValue $webEnrollmentResult.HttpAvailable -Force
                            $serverObject | Add-Member -NotePropertyName "HttpsAvailable" -NotePropertyValue $webEnrollmentResult.HttpsAvailable -Force

                            # Build WebEndpoints array with auth methods and EPA status
                            # Format: "OWA via HTTPS (NTLM, Negotiate) [EPA: Disabled]"
                            # Show HTTP and HTTPS as separate lines (EPA only relevant for HTTPS)
                            $activeEndpoints = @()
                            $endpointAuthMethods = @{}

                            foreach ($ep in $Script:ExchangeEndpointOrder) {
                                if ($webEnrollmentResult.Endpoints.$ep.Available) {
                                    $activeEndpoints += $ep
                                    if ($webEnrollmentResult.Endpoints.$ep.AuthMethods) {
                                        $endpointAuthMethods[$ep] = $webEnrollmentResult.Endpoints.$ep.AuthMethods
                                    }
                                }
                            }

                            if (@($activeEndpoints).Count -gt 0) {
                                $endpointsWithAuth = @()

                                foreach ($ep in $activeEndpoints) {
                                    $authMethods = $endpointAuthMethods[$ep]
                                    $epData = $webEnrollmentResult.Endpoints.$ep

                                    # Render each endpoint by ITS OWN transport (not the global
                                    # protocol flags) so an HTTPS-only endpoint such as EWS/MAPI is
                                    # not dropped when only OWA was reachable via HTTP (and vice versa).
                                    # Show HTTP line if reachable via HTTP (no EPA - not applicable for HTTP)
                                    if ($epData.AvailableHttp) {
                                        $epString = "$ep via HTTP"
                                        if ($authMethods) {
                                            $epString += " ($authMethods)"
                                        }
                                        $endpointsWithAuth += $epString
                                    }

                                    # Show HTTPS line if reachable via HTTPS (with EPA status if tested)
                                    if ($epData.AvailableHttps) {
                                        $epString = "$ep via HTTPS"
                                        if ($authMethods) {
                                            $epString += " ($authMethods)"
                                        }
                                        # EPA status only for HTTPS (EPA is TLS-based).
                                        # "Untested" is its own answer: EPA is probed only
                                        # where NTLM is on offer, and on a Negotiate-only
                                        # endpoint no marker would read as "nothing found"
                                        # instead of "not asked". "Undetermined": the probe
                                        # could not tell.
                                        $epaStatus = Get-EPAStatusLabel -EPAEnabled $epData.EPAEnabled -EPAConfidence $epData.EPAConfidence -EPAMode $epData.EPAMode
                                        $epString += " [EPA: $epaStatus]"
                                        $endpointsWithAuth += $epString
                                    }
                                }

                                $serverObject | Add-Member -NotePropertyName 'WebEndpoints' -NotePropertyValue $endpointsWithAuth -Force
                            }

                            # MRSProxy gets no attribute of its own: it is a WebEndpoints line
                            # like the others, with its own auth methods and EPA verdict.
                            # Extended Protection is configured per endpoint, so MRSProxy
                            # with [EPA: Disabled] is the finding, whatever its EWS root reports.

                            # Add legacy EPA properties (for quick reference)
                            if ($null -ne $webEnrollmentResult.EPAEnabled) {
                                $serverObject | Add-Member -NotePropertyName 'EPAEnabled' -NotePropertyValue $webEnrollmentResult.EPAEnabled -Force
                                $serverObject | Add-Member -NotePropertyName 'EPAConfidence' -NotePropertyValue $webEnrollmentResult.EPAConfidence -Force
                            }
                        }

                        # Add type marker for reliable detection in HTML report
                        $serverObject | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'ExchangeServer' -Force
                        # Set ExchangeVersion/BuildNumber from LDAP fallback only if HTTP didn't detect them
                        # and only if we actually have a valid version (not "Unknown" or "0.0.0.0")
                        if (-not $serverObject.ExchangeVersion -and $exServer.ExchangeVersion -and $exServer.ExchangeVersion -ne "Unknown Exchange Version") {
                            $serverObject | Add-Member -NotePropertyName "ExchangeVersion" -NotePropertyValue $exServer.ExchangeVersion -Force
                        }
                        if (-not $serverObject.ExchangeBuildNumber -and $exServer.VersionString -and $exServer.VersionString -ne "0.0.0.0") {
                            $serverObject | Add-Member -NotePropertyName "ExchangeBuildNumber" -NotePropertyValue $exServer.VersionString -Force
                        }
                        $configShortName = ([string]$exServer.ComputerName).Split('.')[0].ToLower()
                        if ($configServerByName.ContainsKey($configShortName)) {
                            $configServer = $configServerByName[$configShortName]
                            $mergedConfigNames[$configShortName] = $true
                            foreach ($detail in 'VirtualDirectories', 'ExternalHostnames', 'SMTPReceiveConnectors', 'SMTPListeningPorts') {
                                if ($configServer.PSObject.Properties[$detail] -and -not $serverObject.PSObject.Properties[$detail]) {
                                    $serverObject | Add-Member -NotePropertyName $detail -NotePropertyValue $configServer.$detail -Force
                                }
                            }
                        }
                        $displayVersion = if ($serverObject.ExchangeVersion) { $serverObject.ExchangeVersion } else { $exServer.ExchangeVersion }
                        # Only set context if we have a valid version (not "Unknown Exchange Version")
                        if ($displayVersion -and $displayVersion -ne "Unknown Exchange Version") {
                            $serverObject | Add-Member -NotePropertyName '_adPEASContext' -NotePropertyValue $displayVersion -Force
                        }

                        $serverOutput += [PSCustomObject]@{ Object = $serverObject; Class = 'Hint'; Server = $exServer }
                    } else {
                        $serverOutput += [PSCustomObject]@{ Object = $null; Class = 'Hint'; Server = $exServer }
                    }
                }

                Show-Line "Exchange Organization: $organizationName - Found $(@($exchangeServers).Count) Exchange Server(s)" -Class (Get-ObjectListClass -Entry $serverOutput)
                foreach ($shownServer in $serverOutput) {
                    if ($shownServer.Object) {
                        Show-Object $shownServer.Object -Class $shownServer.Class
                    } else {
                        # Fallback: show basic info if RawObject not available
                        Show-KeyValue "ComputerName" -Value $shownServer.Server.ComputerName
                        if ($shownServer.Server.DNSHostName -and $shownServer.Server.DNSHostName -ne "Unknown") {
                            Show-KeyValue "DNSHostName" -Value $shownServer.Server.DNSHostName
                        }
                    }
                }
            } elseif ($serverQueryFailed) {
                Show-Line "Exchange Organization: $organizationName - the Exchange servers could not be read - not checked" -Class Note
            } else {
                # Found by role attribute or Exchange Servers membership, enabled or not - so
                # no "active" here; and in this domain only, where the query ran.
                Show-Line "Exchange Organization: $organizationName - No Exchange server found in this domain" -Class Note
            }

            $otherConfigServers = @($configServerObjects | Where-Object { -not $mergedConfigNames.ContainsKey(([string]$_.Name).Split('.')[0].ToLower()) })
            if ($otherConfigServers.Count -gt 0) {
                Show-SubHeader "Checking the Exchange servers outside this domain..." -ObjectType "ExchangeConfigServer"
                $configEntries = @(foreach ($configServer in $otherConfigServers) { [PSCustomObject]@{ Object = $configServer; Class = 'Hint' } })
                Show-Line "Found $($otherConfigServers.Count) Exchange server(s) in the Configuration partition, not found among this domain's computers:" -Class (Get-ObjectListClass -Entry $configEntries)
                foreach ($configServer in $otherConfigServers) {
                    Show-Object $configServer -Class Hint
                }
            }

            # ===== Step 3: Hybrid deployment with Exchange Online =====
            # A hybrid organization shares one service principal between the on-premises
            # servers and the Exchange Online tenant. Through that trust, administrative
            # access to an on-premises Exchange server reaches the tenant
            # without the trace the tenant's own audit trail would show. Whether the
            # dedicated hybrid application has been deployed cannot be read from AD, so this
            # reports the exposure, not the patch state.
            #
            # The coexistence relationship (read in Phase 1) is the only signal: only the
            # Hybrid Configuration Wizard creates it. "Exchange Online-ApplicationAccount" is
            # NOT one - setup creates that account on every /PrepareAD and cumulative update,
            # in every organization. With the configuration hidden and nothing read, the
            # organization card already names the hybrid configuration as not readable.
            $hybridOnOrgCard = ($orgConfigHidden -and -not $hybridQueryFailed -and @($hybridRelationships).Count -eq 0)
            if (-not $hybridOnOrgCard) {
                Show-SubHeader "Checking for an Exchange hybrid deployment..." -ObjectType "ExchangeHybridConfiguration"
            }

            if (@($hybridRelationships).Count -gt 0) {
                $hybridObj = [PSCustomObject]@{
                    Name         = 'Exchange Hybrid Deployment'
                    HybridStatus = 'Hybrid with Exchange Online - administrative access to an on-premises Exchange server reaches the cloud tenant'
                }

                $hybridEvidence = @()
                foreach ($rel in $hybridRelationships) {
                    $relName = if ($rel.cn) { [string]$rel.cn } else { 'Hybrid Configuration' }
                    $hybridEvidence += "msExchCoexistenceRelationship: $relName"
                }
                $hybridObj | Add-Member -NotePropertyName 'HybridEvidence' -NotePropertyValue $hybridEvidence -Force

                # Coexistence details, where the relationship object carries them. Only
                # attributes that are actually present are added - an empty row would
                # suggest the feature is switched off rather than unset.
                $coexistenceMap = [ordered]@{
                    'msExchCoexistenceDomains'             = 'CoexistenceDomains'
                    'msExchCoexistenceTransportServers'    = 'CoexistenceTransportServers'
                    'msExchCoexistenceExternalIPAddresses' = 'CoexistenceExternalIPAddresses'
                    'msExchCoexistenceOnPremisesSmartHost' = 'CoexistenceSmartHost'
                }
                foreach ($rel in $hybridRelationships) {
                    foreach ($ldapName in $coexistenceMap.Keys) {
                        $value = $rel.$ldapName
                        if (-not $value) { continue }
                        $displayValue = if ($value -is [array]) { @($value | ForEach-Object { [string]$_ }) } else { [string]$value }
                        $hybridObj | Add-Member -NotePropertyName $coexistenceMap[$ldapName] -NotePropertyValue $displayValue -Force
                    }
                }

                $hybridObj | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'ExchangeHybridConfiguration' -Force
                Show-Line "Exchange hybrid deployment detected" -Class Hint
                Show-Object $hybridObj -Class Hint
            }
            elseif ($hybridQueryFailed) {
                # A failed query returns the same empty result as one that found nothing;
                # only the latter justifies "purely on-premises".
                Show-Line "Hybrid configuration could not be read - result unknown, not absent" -Class Hint
            }
            elseif (-not $hybridOnOrgCard) {
                Show-Line "No hybrid configuration found - this organization appears to be purely on-premises" -Class Note
            }

            # ===== Step 4: SMTP receive connector permissions =====
            # The connector object's own DACL decides what an unauthenticated SMTP session
            # may do: the ms-Exch-SMTP-* extended rights granted to ANONYMOUS LOGON say
            # whether it relays to any recipient and whether an anonymous sender may claim
            # an internal address. The msExchSMTPReceive* bitmask attributes encode the same
            # configuration in a format Microsoft does not publish, so every verdict comes
            # from the DACL alone.
            # None readable in a hidden configuration is named on the organization card,
            # like the hybrid configuration, and the section is left out.
            $recvConnectorsOnOrgCard = ($orgConfigHidden -and @($allRecvConnectors).Count -eq 0)
            if (-not $recvConnectorsOnOrgCard) {
                Show-SubHeader "Checking SMTP receive connector permissions..." -ObjectType "ExchangeReceiveConnector"
            }

            if (@($allRecvConnectors).Count -eq 0) {
                # A server that transports mail carries receive connectors - five default
                # ones on an Exchange 2013 or later Mailbox server - so none beside a server
                # that was found is a connector this account cannot see.
                if (-not $recvConnectorsOnOrgCard) {
                    if (@($realServers).Count -gt 0) {
                        Show-Line "No SMTP receive connector is readable by this account - their permissions are unknown, not clean" -Class Hint
                    }
                    else {
                        Show-Line "No SMTP receive connectors found in the Configuration partition" -Class Note
                    }
                }
            }
            else {
                # Exchange registers its extended rights in the forest's own Extended-Rights
                # container, so the GUIDs are read from there rather than hardcoded. A
                # hardcoded GUID that is wrong fails silently - the right never matches and
                # the connector reports as clean. The ms-Exch-* name is the cn; displayName
                # is a phrase such as "Submit Messages to any Recipient" (measured).
                $smtpRightsByGuid = @{}
                $smtpRightMeaning = @{
                    'ms-exch-smtp-accept-any-recipient'               = 'relay to any recipient domain'
                    'ms-exch-smtp-accept-any-sender'                  = 'use any sender address'
                    'ms-exch-smtp-accept-authoritative-domain-sender' = 'use an internal sender address'
                    'ms-exch-bypass-anti-spam'                        = 'bypass anti-spam filtering'
                    'ms-exch-smtp-submit'                             = 'submit messages'
                    'ms-exch-accept-headers-routing'                  = 'keep routing headers'
                    # "Controls whether messages ... are treated as authenticated"
                    # (Microsoft, Receive connector permissions). Only the Exchange server
                    # permission groups carry it by default, never Anonymous users.
                    'ms-exch-smtp-accept-authentication-flag'         = 'have messages treated as authenticated'
                }

                try {
                    $rightNameFilters = @($smtpRightMeaning.Keys | ForEach-Object { "(cn=$_)" })
                    $rightsFilter = '(&(objectClass=controlAccessRight)(|' + ($rightNameFilters -join '') + '))'
                    $smtpRights = @(Get-DomainObject -LDAPFilter $rightsFilter -SearchBase "CN=Extended-Rights,$configDN" -Properties 'cn','rightsGuid' @connectionParams)
                    foreach ($right in $smtpRights) {
                        if ($right.rightsGuid -and $right.cn) {
                            $smtpRightsByGuid[([string]$right.rightsGuid).ToLower()] = ([string]$right.cn).ToLower()
                        }
                    }
                    Write-Log "[Get-ExchangeInfrastructure] Resolved $($smtpRightsByGuid.Count) SMTP extended right(s) from the Configuration partition"
                }
                catch {
                    Write-Log "[Get-ExchangeInfrastructure] Error resolving SMTP extended rights: $_" -Level Error
                }
                # Without the rights' GUIDs an ACE scoped to one of them reads as no grant, and
                # every connector would come out as authenticated senders only.
                $smtpRightsUnread = ($smtpRightsByGuid.Count -eq 0)

                # Security descriptors for all connectors in one query. Get-ObjectACL reads
                # a single object per call, so handing it the bytes keeps this at one round
                # trip instead of one per connector.
                $connectorDescriptors = @{}
                try {
                    $rawConnectors = @(Get-DomainObject -LDAPFilter "(objectClass=msExchSmtpReceiveConnector)" -SearchBase $exchangeBase -Properties 'distinguishedName','nTSecurityDescriptor' -Raw @connectionParams)
                    foreach ($rawConnector in $rawConnectors) {
                        if ($rawConnector.distinguishedName -and $rawConnector.nTSecurityDescriptor) {
                            $connectorDescriptors[[string]$rawConnector.distinguishedName] = $rawConnector.nTSecurityDescriptor
                        }
                    }
                }
                catch {
                    Write-Log "[Get-ExchangeInfrastructure] Error reading receive connector descriptors: $_" -Level Error
                }

                # The unauthenticated subset of the central broad-principal list
                # ($Script:BroadGroupSIDs in adPEAS-SIDs.ps1). A grant to either of these
                # applies to a session that never presented a credential.
                $anonymousSIDs = @('S-1-5-7', 'S-1-1-0')   # Anonymous Logon, Everyone

                $connectorResults = @()

                foreach ($connector in $allRecvConnectors) {
                    $connectorDN = [string]$connector.distinguishedName
                    $anonymousGrants = @()
                    $broadGrants = @()
                    $descriptorRead = $false

                    $descriptorBytes = $connectorDescriptors[$connectorDN]
                    if ($descriptorBytes) {
                        try {
                            # Allow and Deny alike, no -AllowOnly: a Deny of relay for
                            # ANONYMOUS LOGON hardens the connector.
                            $connectorACL = Get-ObjectACL -DistinguishedName $connectorDN -SecurityDescriptor $descriptorBytes @connectionParams
                            if ($connectorACL) {
                                $descriptorRead = $true

                                # The ms-Exch-SMTP-* rights an ACE holds on the connector.
                                # An ACE with no ObjectType is not scoped to one extended right:
                                # GenericAll or a bare ExtendedRight grants all of them, so
                                # (A;;GA;;;S-1-1-0) is an open relay. RightsRaw is already
                                # expanded, so the generic bit (GA) arrives as GenericAll.
                                # A scoped ACE grants its right only with the control access
                                # bit - ExtendedRight, the right's name where Get-ObjectACL
                                # resolved it, or GenericAll - not by its GUID alone. An
                                # inherit-only ACE grants nothing on the connector.
                                $smtpRightsOfACE = {
                                    param($ConnectorACE)
                                    if (-not (Test-ACEAppliesToSelf -ACE $ConnectorACE)) { return }
                                    $aceRightsRaw = @($ConnectorACE.RightsRaw)
                                    $controlAccess = ($aceRightsRaw -contains 'GenericAll') -or ($aceRightsRaw -contains 'ExtendedRight')
                                    if ([string]::IsNullOrEmpty([string]$ConnectorACE.ObjectType)) {
                                        if ($controlAccess) { $smtpRightMeaning.Keys }
                                        return
                                    }
                                    $scopedRight = $smtpRightsByGuid[([string]$ConnectorACE.ObjectType).ToLower()]
                                    if (-not $scopedRight) { return }
                                    if ($controlAccess -or ($ConnectorACE.ObjectTypeName -and $aceRightsRaw -contains [string]$ConnectorACE.ObjectTypeName)) {
                                        $scopedRight
                                    }
                                }

                                # Deny first, keyed by trustee: a Deny of the same principal
                                # takes the right from its Allow. An inherited Deny is
                                # evaluated after every explicit ACE and takes nothing from
                                # an Allow written on the connector. A Deny that reaches a
                                # principal through a group is not resolved here.
                                $deniedSMTPRights = @{}
                                foreach ($ace in @($connectorACL.ACEs)) {
                                    if ([string]$ace.AccessControlType -ne 'Deny') { continue }
                                    $deniedNow = @(& $smtpRightsOfACE $ace)
                                    if ($deniedNow.Count -eq 0) { continue }
                                    $denySID = [string]$ace.TrusteeSID
                                    if (-not $deniedSMTPRights.ContainsKey($denySID)) { $deniedSMTPRights[$denySID] = @() }
                                    $deniedSMTPRights[$denySID] += [PSCustomObject]@{ Rights = $deniedNow; IsInherited = [bool]$ace.IsInherited }
                                }

                                foreach ($ace in @($connectorACL.ACEs)) {
                                    if ([string]$ace.AccessControlType -eq 'Deny') { continue }
                                    $grantedRights = @(& $smtpRightsOfACE $ace)
                                    $allowSID = [string]$ace.TrusteeSID
                                    if ($grantedRights.Count -gt 0 -and $deniedSMTPRights.ContainsKey($allowSID)) {
                                        $takenAway = @()
                                        foreach ($deny in $deniedSMTPRights[$allowSID]) {
                                            if ($deny.IsInherited -and -not $ace.IsInherited) { continue }
                                            $takenAway += @($deny.Rights)
                                        }
                                        $grantedRights = @($grantedRights | Where-Object { $takenAway -notcontains $_ })
                                    }

                                    if (@($grantedRights).Count -eq 0) { continue }

                                    $allRights = [string]::IsNullOrEmpty([string]$ace.ObjectType)

                                    foreach ($rightName in $grantedRights) {
                                        $meaning = $smtpRightMeaning[$rightName]
                                        # An unrestricted ACE yields one row per right; the
                                        # suffix says they all come from that one grant.
                                        $grant = if ($allRights) {
                                            "$($ace.Trustee): $meaning (through an unrestricted grant on the connector)"
                                        } else {
                                            "$($ace.Trustee): $meaning"
                                        }

                                        if ($anonymousSIDs -contains $ace.TrusteeSID) {
                                            $anonymousGrants += [PSCustomObject]@{ Right = $rightName; Display = $grant }
                                        }
                                        elseif (Test-IsBroadTrustee -SID ([string]$ace.TrusteeSID)) {
                                            # Test-IsBroadTrustee, not a -contains against
                                            # $Script:BroadGroupSIDs: that list holds the
                                            # static SIDs only, and Domain Users is domain
                                            # relative (RID 513).
                                            $broadGrants += [PSCustomObject]@{ Right = $rightName; Display = $grant; SID = [string]$ace.TrusteeSID }
                                        }
                                    }
                                }
                            }
                        }
                        catch {
                            Write-Log "[Get-ExchangeInfrastructure] Error parsing connector ACL for ${connectorDN}: $_" -Level Error
                        }
                    }

                    # Remote IP ranges say where the grants apply from. Printed only when every
                    # value reads as an address range - some Exchange builds store it in an
                    # encoded form, and printing that raw would look like a finding about a
                    # connector nobody can verify.
                    $rangeList = @()
                    $remoteRanges = $connector.msExchSMTPReceiveRemoteIPRanges
                    if ($remoteRanges) {
                        $rangeList = if ($remoteRanges -is [array]) { @($remoteRanges | ForEach-Object { [string]$_ }) } else { @([string]$remoteRanges) }
                    }
                    $printableRanges = @($rangeList | Where-Object { $_ -match '^[0-9a-fA-F:.\-/]+$' })
                    $rangesReadable = (@($rangeList).Count -gt 0 -and @($printableRanges).Count -eq @($rangeList).Count)
                    # The whole IPv4 or IPv6 space, as Exchange stores its default (measured)
                    # or as a /0 prefix.
                    $wholeAddressSpace = @('0.0.0.0-255.255.255.255', '::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', '0.0.0.0/0', '::/0')
                    $rangesUnrestricted = @($rangeList | Where-Object { $wholeAddressSpace -contains ([string]$_).Trim().ToLower() }).Count -gt 0

                    # AuthMechanism ExternalAuthoritative is bit 0x20 of the inbound security
                    # flag (measured: 32 alone, 33 with Tls; Tls is 1, Tls and Integrated 3).
                    # The other bits are not decoded. It leaves the DACL as it is: every session
                    # from the remote IP ranges counts as an Exchange server's, without a
                    # credential - relay, internal sender addresses, no anti-spam.
                    $externallySecured = $false
                    $securityFlagValue = 0L
                    if ($null -ne $connector.msExchSMTPReceiveInboundSecurityFlag -and
                        [int64]::TryParse([string]$connector.msExchSMTPReceiveInboundSecurityFlag, [ref]$securityFlagValue)) {
                        $externallySecured = (($securityFlagValue -band 0x20) -ne 0)
                    }

                    # One verdict per connector, drawn from a closed set. Worst condition
                    # first, and each string starts with its own word so the finding
                    # triggers stay mutually exclusive - the finding table is an unordered
                    # hashtable, so two triggers that can both match one value would pick a
                    # winner at random.
                    $anonymousRights = @($anonymousGrants | ForEach-Object { $_.Right })
                    $broadRights = @($broadGrants | ForEach-Object { $_.Right })

                    $verdict = $null
                    $consoleClass = 'Standard'

                    if (-not $descriptorRead -and -not $externallySecured) {
                        $verdict = 'Unknown - the connector security descriptor could not be read'
                        $consoleClass = 'Hint'
                    }
                    elseif ($anonymousRights -contains 'ms-exch-smtp-accept-any-recipient') {
                        $verdict = 'Open relay - unauthenticated senders can relay to any recipient domain'
                        $consoleClass = 'Finding'
                    }
                    elseif ($externallySecured -and ($rangesUnrestricted -or -not $rangesReadable)) {
                        # Finding where the ranges take every address or cannot be read, a
                        # hint where they are restricted (user decision).
                        $verdict = if ($rangesUnrestricted) {
                            'Externally secured relay - every address may relay and send as an internal sender without a credential'
                        } else {
                            'Externally secured relay - the remote IP ranges could not be read; every host in them may relay and send as an internal sender without a credential'
                        }
                        $consoleClass = 'Finding'
                    }
                    elseif ($externallySecured) {
                        $verdict = 'Restricted externally secured relay - the hosts in the remote IP ranges may relay and send as an internal sender without a credential'
                        $consoleClass = 'Hint'
                    }
                    elseif (($anonymousRights -contains 'ms-exch-smtp-accept-authoritative-domain-sender') -or
                            ($anonymousRights -contains 'ms-exch-smtp-accept-any-sender')) {
                        $verdict = 'Sender spoofing - unauthenticated senders can claim an internal sender address'
                        $consoleClass = 'Finding'
                    }
                    elseif ($anonymousRights -contains 'ms-exch-smtp-accept-authentication-flag') {
                        # Granted to an unauthenticated session, this has Exchange treat its
                        # mail as authenticated: it reaches distribution groups that accept
                        # internal senders only, and loses the marking as external.
                        $verdict = 'Unauthenticated mail treated as authenticated - anonymous senders reach recipients that accept internal senders only'
                        $consoleClass = 'Finding'
                    }
                    elseif ($broadRights -contains 'ms-exch-smtp-accept-any-recipient') {
                        # Exchange setup grants it to ExchangeUsers - Authenticated Users - on
                        # three connectors per server: Default, Client Frontend and Client
                        # Proxy. It is how a mail client submits. On another connector, or to
                        # another principal, somebody chose it (user decision).
                        $relaySIDs = @($broadGrants | Where-Object { $_.Right -eq 'ms-exch-smtp-accept-any-recipient' } |
                            ForEach-Object { $_.SID } | Select-Object -Unique)
                        $isDefaultClientConnector = ([string]$connectorDN -match '^CN=(Default|Client Frontend|Client Proxy) ([^,]+),CN=SMTP Receive Connectors,CN=Protocols,CN=([^,]+),') -and
                            ($Matches[2] -ieq $Matches[3])
                        if ($isDefaultClientConnector -and @($relaySIDs | Where-Object { $_ -ne 'S-1-5-11' }).Count -eq 0) {
                            $verdict = 'Client submission - every authenticated domain principal can relay, as on every Exchange server by default'
                            $consoleClass = 'Note'
                        } else {
                            $verdict = 'Broad relay - every authenticated domain principal can relay to any recipient domain'
                            $consoleClass = 'Hint'
                        }
                    }
                    elseif (($broadRights -contains 'ms-exch-smtp-accept-authoritative-domain-sender') -or
                            ($broadRights -contains 'ms-exch-smtp-accept-any-sender')) {
                        # A Finding where broad relay is a Hint: every domain user can send as
                        # anyone in the organization, the board of directors included.
                        $verdict = 'Broad sender spoofing - every authenticated domain principal can claim an internal sender address'
                        $consoleClass = 'Finding'
                    }
                    elseif ($anonymousRights -contains 'ms-exch-bypass-anti-spam') {
                        # Not the "expected" catch-all below: an unauthenticated session that
                        # bypasses anti-spam skips the filtering that exists for exactly this
                        # path, and Exchange handles its mail like internally classified mail.
                        $verdict = 'Anonymous anti-spam bypass - unauthenticated mail skips the spam and malware filters on this connector'
                        $consoleClass = 'Finding'
                    }
                    elseif (@($anonymousGrants).Count -gt 0) {
                        $verdict = 'Anonymous submission only - expected on an internet-facing connector'
                        $consoleClass = 'Standard'
                    }
                    elseif ($smtpRightsUnread) {
                        $verdict = 'Unknown - the SMTP extended rights could not be resolved, so the permissions scoped to them were not read'
                        $consoleClass = 'Note'
                    }
                    else {
                        $verdict = 'Authenticated senders only'
                        $consoleClass = 'Secure'
                    }

                    $connectorName = if ($connector.name) { [string]$connector.name } else { 'Unknown' }
                    $connectorObj = [PSCustomObject]@{
                        Name        = $connectorName
                        RelayStatus = $verdict
                    }

                    if ($connectorDN -match 'CN=([^,]+),CN=Servers,') {
                        $connectorObj | Add-Member -NotePropertyName 'ExchangeServer' -NotePropertyValue $Matches[1] -Force
                    }

                    $connectorBindings = $connector.msExchSMTPReceiveBindings
                    if ($connectorBindings) {
                        $bindingList = if ($connectorBindings -is [array]) { @($connectorBindings | ForEach-Object { [string]$_ }) } else { @([string]$connectorBindings) }
                        $connectorObj | Add-Member -NotePropertyName 'Bindings' -NotePropertyValue $bindingList -Force
                    }

                    if ($rangesReadable) {
                        $connectorObj | Add-Member -NotePropertyName 'RemoteIPRanges' -NotePropertyValue $rangeList -Force
                    }

                    $allGrants = @($anonymousGrants + $broadGrants | ForEach-Object { $_.Display })
                    if (@($allGrants).Count -gt 0) {
                        # Every SMTP right the connector grants to an anonymous or a broad
                        # principal - a grant to Domain Users is not anonymous.
                        $connectorObj | Add-Member -NotePropertyName 'GrantedSMTPRights' -NotePropertyValue $allGrants -Force
                    }

                    $connectorObj | Add-Member -NotePropertyName 'distinguishedName' -NotePropertyValue $connectorDN -Force
                    $connectorObj | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'ExchangeReceiveConnector' -Force
                    $connectorObj | Add-Member -NotePropertyName 'ConsoleClass' -NotePropertyValue $consoleClass -Force

                    $connectorResults += $connectorObj
                }

                $riskyConnectors = @($connectorResults | Where-Object { $_.ConsoleClass -eq 'Finding' })
                $broadRelayConnectors = @($connectorResults | Where-Object { $_.ConsoleClass -eq 'Hint' -and $_.RelayStatus -like 'Broad*' })
                $restrictedRelayConnectors = @($connectorResults | Where-Object { $_.RelayStatus -like 'Restricted externally secured relay*' })
                $unreadConnectors = @($connectorResults | Where-Object { $_.RelayStatus -like 'Unknown*' })

                # A connector whose descriptor did not come back was not assessed: said first,
                # and no Secure line claims a result for it.
                if ($unreadConnectors.Count -gt 0) {
                    Show-Line "$($unreadConnectors.Count) of $(@($connectorResults).Count) receive connector(s) could not be assessed - their permissions are unknown, not clean" -Class Hint
                }
                if ($riskyConnectors.Count -gt 0) {
                    # Broad sender spoofing is a finding as well, and is granted to every
                    # domain principal, not to unauthenticated senders.
                    $broadRiskyCount = @($riskyConnectors | Where-Object { $_.RelayStatus -like 'Broad*' }).Count
                    $whom = @()
                    if ($riskyConnectors.Count - $broadRiskyCount -gt 0) { $whom += "$($riskyConnectors.Count - $broadRiskyCount) for anonymous senders" }
                    if ($broadRiskyCount -gt 0) { $whom += "$broadRiskyCount for all domain principals" }
                    Show-Line "Found $($riskyConnectors.Count) of $(@($connectorResults).Count) receive connector(s) with abusable SMTP rights - $($whom -join ', '):" -Class Finding
                }
                elseif ($broadRelayConnectors.Count -gt 0 -or $restrictedRelayConnectors.Count -gt 0) {
                    $hintParts = @()
                    if ($broadRelayConnectors.Count -gt 0) {
                        $hintParts += "$($broadRelayConnectors.Count) of $(@($connectorResults).Count) receive connector(s) that let every domain principal relay"
                    }
                    if ($restrictedRelayConnectors.Count -gt 0) {
                        $ofTotal = if ($hintParts) { '' } else { " of $(@($connectorResults).Count)" }
                        $hintParts += "$($restrictedRelayConnectors.Count)$ofTotal receive connector(s) that let the hosts in their remote IP ranges relay without a credential"
                    }
                    Show-Line "Found $($hintParts -join ', '):" -Class Hint
                }
                elseif ($unreadConnectors.Count -eq 0) {
                    Show-Line "No receive connector grants relay or sender-spoofing rights to unauthenticated senders" -Class Secure
                }

                foreach ($connectorObj in $connectorResults) {
                    Show-Object $connectorObj -Class $connectorObj.ConsoleClass
                }
            }

            # ===== Step 5: Exchange permissions model on the domain object =====
            # In the shared permissions model Exchange setup grants Exchange Windows
            # Permissions WriteDACL on the domain object, so a member can give itself the
            # replication rights DCSync needs.
            # Microsoft's mitigation makes that ACE inherit-only, so it no longer applies to
            # the domain object, and AD split permissions removes the model. Reported here
            # because the generic ACL check treats Exchange groups as expected trustees
            # (by-design permissions) and drops them without -IncludePrivileged; this one
            # ACE is documented as removable.
            Show-SubHeader "Checking the Exchange permissions model on the domain object..." -ObjectType "ExchangePermissionsModel"

            $domainDN = $Script:LDAPContext.DomainDN

            # Only these two hold the domain-object ACEs in the shared model. Resolved to
            # SIDs because the trustee comparison has to be SID-based - the group names are
            # English in every installation, but the ACE stores a SID either way.
            $modelGroups = @()
            $modelGroupsUnread = @()
            foreach ($modelGroupName in @('Exchange Windows Permissions', 'Exchange Trusted Subsystem')) {
                try {
                    $modelGroup = @(Get-DomainGroup -Identity $modelGroupName @connectionParams)[0]
                    if ($modelGroup -and $modelGroup.objectSid) {
                        $modelGroups += [PSCustomObject]@{
                            Name = $modelGroupName
                            SID  = [string]$modelGroup.objectSid
                        }
                    }
                }
                catch {
                    Write-Log "[Get-ExchangeInfrastructure] Error resolving ${modelGroupName}: $_" -Level Error
                    $modelGroupsUnread += $modelGroupName
                }
            }

            # Not in this domain is not the same as not in this forest: Exchange creates its
            # groups once, in the forest root domain, and Setup /PrepareDomain grants them
            # their rights on every other domain object - a child domain has the ACEs but not
            # the groups. Asked of the Global Catalog, by name, in the OU setup creates them in.
            $modelGroupsFromRoot = $false
            $forestRootAsked = $false
            $rootWinPerm = $null
            $rootNC = [string]$Script:LDAPContext.RootDomainNamingContext
            if (@($modelGroups).Count -eq 0 -and $rootNC -and $rootNC -ne $domainDN) {
                $forestRootAsked = $true
                $rootGroups = Get-ForestRootExchangeGroup -Name @('Exchange Windows Permissions', 'Exchange Trusted Subsystem')
                if ($null -eq $rootGroups) {
                    $forestRootAsked = $false
                } else {
                    foreach ($modelGroupName in @('Exchange Windows Permissions', 'Exchange Trusted Subsystem')) {
                        if ($rootGroups.ContainsKey($modelGroupName) -and $rootGroups[$modelGroupName].SID) {
                            $modelGroups += [PSCustomObject]@{
                                Name = $modelGroupName
                                SID  = [string]$rootGroups[$modelGroupName].SID
                            }
                        }
                    }
                    $modelGroupsFromRoot = (@($modelGroups).Count -gt 0)
                    if ($rootGroups.ContainsKey('Exchange Windows Permissions')) {
                        $rootWinPerm = $rootGroups['Exchange Windows Permissions']
                    }
                }
            }

            # Split permissions creates this OU and moves the Exchange groups out of reach
            # of Exchange itself. Its presence corroborates the ACE reading below.
            $protectedGroupsOU = $null
            try {
                $protectedGroupsOU = @(Get-DomainObject -Identity "OU=Microsoft Exchange Protected Groups,$domainDN" @connectionParams)[0]
            }
            catch {
                Write-Log "[Get-ExchangeInfrastructure] Microsoft Exchange Protected Groups OU not present: $_"
            }

            # Setup /PrepareAD creates that OU in the forest root only. Where the groups came
            # from the forest root, the answer is where it keeps Exchange Windows Permissions:
            # split permissions moves it into the protected OU (Microsoft, "Split permissions
            # in Exchange Server").
            $splitPermissionsState = if ($protectedGroupsOU) { 'Enabled' } else { 'NotEnabled' }
            if ($modelGroupsFromRoot) {
                $splitPermissionsState = if (-not $rootWinPerm) {
                    'Unknown'
                } elseif ([string]$rootWinPerm.DistinguishedName -match '^CN=[^,]+,OU=Microsoft Exchange Protected Groups,') {
                    'Enabled'
                } else {
                    'NotEnabled'
                }
            }

            if (@($modelGroups).Count -eq 0) {
                # Not the same as "no ACE". Exchange prepares each domain separately, and a
                # domain that was never prepared has no groups here to compare against. In
                # a child domain the line says how far the search went.
                $absentScope = if ($rootNC -and $rootNC -ne $domainDN) {
                    if ($forestRootAsked) { ' in this domain or in the forest root' } else { ' in this domain, and the forest root could not be asked through the Global Catalog' }
                } else { '' }
                Show-Line "Neither Exchange Windows Permissions nor Exchange Trusted Subsystem exists$absentScope - the permissions model is unknown" -Class Note
            }
            else {
                $domainACEs = @()
                $domainACLReadable = $false
                try {
                    $domainACL = Get-ObjectACL -DistinguishedName $domainDN -AllowOnly -ExcludeDenied @connectionParams
                    if ($domainACL) {
                        $domainACLReadable = $true
                        $domainACEs = @($domainACL.ACEs)
                    }
                }
                catch {
                    Write-Log "[Get-ExchangeInfrastructure] Error reading domain object ACL: $_" -Level Error
                }

                if (-not $domainACLReadable) {
                    Show-Line "The domain object ACL could not be read - the permissions model is unknown, not clean" -Class Hint
                }
                else {
                    # WriteDacl is the one that matters, but WriteOwner and GenericAll reach
                    # the same place: ownership can rewrite the DACL afterwards.
                    $escalationRights = @('WriteDacl', 'WriteOwner', 'GenericAll')
                    $effectiveACEs = @()
                    $inheritOnlyACEs = @()
                    $inheritOnlyGrants = [ordered]@{}
                    $effectiveHolders = @()

                    foreach ($ace in $domainACEs) {
                        $matchedGroup = @($modelGroups | Where-Object { $_.SID -eq $ace.TrusteeSID })[0]
                        if (-not $matchedGroup) { continue }

                        $grantedRights = @($ace.RightsRaw | Where-Object { $escalationRights -contains $_ })
                        if (@($grantedRights).Count -eq 0) { continue }

                        # An object-specific ACE grants its rights on what its ObjectType
                        # names - a child class, a property, an extended right - and neither
                        # WriteDacl nor WriteOwner on the object (MS-DTYP 2.5.3.2: an object
                        # ACE applies to the node of the object type list its GUID names).
                        # Exchange setup writes one (measured, Exchange SE): Exchange Trusted
                        # Subsystem holds GenericAll scoped to msExchDynamicDistributionList,
                        # to create and delete such lists. Get-DangerousACLs reads these alike.
                        $aceObjectType = [string]$ace.ObjectType
                        if ($aceObjectType -and $aceObjectType -ne '00000000-0000-0000-0000-000000000000') {
                            Write-Log "[Get-ExchangeInfrastructure] Object-specific ACE grants no DACL rewrite: $($matchedGroup.Name), ObjectType=$aceObjectType"
                            continue
                        }

                        # An inherit-only ACE does not apply to the object carrying it. That
                        # is exactly the shape Microsoft's mitigation produces, and telling
                        # the two apart is the whole point of this check.
                        $isInheritOnly = ([string]$ace.PropagationFlags) -match 'InheritOnly'

                        $grantText = "$($matchedGroup.Name): $($grantedRights -join ', ')"

                        if ($isInheritOnly) {
                            # Name the class the ACE descends to, through the resolver rather
                            # than the static table alone: an Exchange-extended schema puts
                            # its own classes here (publicFolder, msExchActiveSyncDevices),
                            # and no table adPEAS ships can hold those.
                            $targetClass = if ($ace.InheritedObjectType) {
                                $resolved = Resolve-SchemaClassName -GUID $ace.InheritedObjectType @connectionParams
                                if ($resolved) { $resolved } else { [string]$ace.InheritedObjectType }
                            } else {
                                'all classes'
                            }

                            # Grouped by trustee and rights, so the classes collect on one
                            # line: a stock Exchange organization's four rows become two.
                            if (-not $inheritOnlyGrants.Contains($grantText)) {
                                $inheritOnlyGrants[$grantText] = @()
                            }
                            if ($inheritOnlyGrants[$grantText] -notcontains $targetClass) {
                                $inheritOnlyGrants[$grantText] += $targetClass
                            }
                        }
                        else {
                            # No scope clause on the row: EffectiveDomainACEs and
                            # InheritOnlyDomainACEs already say which is which.
                            $effectiveACEs += $grantText
                            if ($effectiveHolders -notcontains $matchedGroup.Name) {
                                $effectiveHolders += $matchedGroup.Name
                            }
                        }
                    }

                    # Classes sorted so the same directory renders the same way twice.
                    foreach ($grantText in $inheritOnlyGrants.Keys) {
                        $classList = @($inheritOnlyGrants[$grantText] | Sort-Object)
                        $inheritOnlyACEs += "$grantText -> $($classList -join ', ')"
                    }

                    # Two ACEs that read as the same sentence are the same grant twice. Only
                    # the effective list needs merging: the inherit-only rows are keyed by
                    # trustee and rights, so a repeat lands in an existing row's class list.
                    $effectiveACEs = @(Merge-DuplicateLine -Line $effectiveACEs)

                    $modelObj = [PSCustomObject]@{
                        Name = $Script:LDAPContext.DomainDN
                    }

                    if (@($effectiveACEs).Count -gt 0) {
                        # Names the group that holds the ACE: it decides whose membership
                        # has to be reviewed. Why rewriting the domain DACL matters is the
                        # write-up's job, not the row's.
                        $modelObj | Add-Member -NotePropertyName 'PermissionsModel' -NotePropertyValue "Shared permissions - $($effectiveHolders -join ' and ') can rewrite the domain DACL" -Force
                        $modelConsoleClass = 'Finding'
                    }
                    elseif (@($modelGroupsUnread).Count -gt 0) {
                        # The group that could not be read may hold the ACE the other does not.
                        $modelObj | Add-Member -NotePropertyName 'PermissionsModel' -NotePropertyValue "Not determined - $($modelGroupsUnread -join ' and ') could not be read" -Force
                        $modelConsoleClass = 'Note'
                    }
                    elseif (@($inheritOnlyACEs).Count -gt 0) {
                        $modelObj | Add-Member -NotePropertyName 'PermissionsModel' -NotePropertyValue 'Mitigated shared permissions - the Exchange ACE is inherit-only and does not apply to the domain object' -Force
                        $modelConsoleClass = 'Secure'
                    }
                    elseif ($splitPermissionsState -eq 'Enabled') {
                        $modelObj | Add-Member -NotePropertyName 'PermissionsModel' -NotePropertyValue 'Split permissions - no Exchange group holds escalation rights on the domain object' -Force
                        $modelConsoleClass = 'Secure'
                    }
                    else {
                        $modelObj | Add-Member -NotePropertyName 'PermissionsModel' -NotePropertyValue 'Clean - no Exchange group holds escalation rights on the domain object' -Force
                        $modelConsoleClass = 'Secure'
                    }

                    # Two attributes, not one list: the ACE that drives the finding must not
                    # sit among inherit-only ones that do not.
                    if (@($effectiveACEs).Count -gt 0) {
                        $modelObj | Add-Member -NotePropertyName 'EffectiveDomainACEs' -NotePropertyValue $effectiveACEs -Force
                    }
                    if (@($inheritOnlyACEs).Count -gt 0) {
                        $modelObj | Add-Member -NotePropertyName 'InheritOnlyDomainACEs' -NotePropertyValue $inheritOnlyACEs -Force
                    }

                    # Setup creates the protected OU only with
                    # /ActiveDirectorySplitPermissions:true, and the same run strips the
                    # Exchange Windows Permissions ACEs off the domain object - so the row
                    # states which model the organization was prepared with, not the OU.
                    # Prepared with it is not applied here: Setup removes those ACEs from a
                    # child domain object only when that domain is prepared again, so the
                    # ACE read above has the last word.
                    $splitPermissionsText = if ($splitPermissionsState -eq 'Unknown') {
                        'Unknown - Exchange Windows Permissions was not found in the forest root'
                    } elseif ($splitPermissionsState -ne 'Enabled') {
                        'Not enabled - shared permissions model'
                    } elseif ($effectiveHolders -contains 'Exchange Windows Permissions') {
                        'Not applied here - the forest was prepared for split permissions, but Exchange Windows Permissions still holds its ACEs on this domain object'
                    } else {
                        'Enabled - Exchange Windows Permissions holds no ACEs on the domain object'
                    }
                    $modelObj | Add-Member -NotePropertyName 'ADSplitPermissions' -NotePropertyValue $splitPermissionsText -Force

                    # Where the groups behind the ACEs were found, when it was not here.
                    if ($modelGroupsFromRoot) {
                        $modelObj | Add-Member -NotePropertyName 'ExchangeGroupsFrom' `
                            -NotePropertyValue "the forest root domain ($rootNC), through the Global Catalog - Exchange creates its groups there once" -Force
                    }
                    $modelObj | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'ExchangePermissionsModel' -Force

                    # "Found <thing>:" with the severity as colour, as other checks announce
                    # their object; the scope stays in the sub-header.
                    Show-Line "Found Exchange permissions model:" -Class $modelConsoleClass
                    Show-Object $modelObj -Class $modelConsoleClass
                }
            }

            # ===== Steps 6-9: The Exchange service groups =====
            # Exchange Trusted Subsystem and Exchange Windows Permissions are supposed to
            # hold Exchange servers and nothing else. Exchange Windows Permissions carries
            # WriteDACL on the domain object in the shared-permissions model, so an ordinary
            # user in it can write a DCSync ACE for itself; Exchange Trusted Subsystem is a
            # member of it. Organization Management can grant Exchange roles, and through
            # them access to every mailbox in the organization.
            #
            # The question is who is in it that does not belong there. The member renderer
            # answers it with Get-ExchangeGroupMemberClass - Exchange servers, computer
            # accounts, nested Exchange groups and privileged principals pass, the rest is
            # EXCHANGE_GROUP_LOW_PRIV_MEMBER - for the group object, and only when it carries
            # _isExchangeGroup.
            $exchangeServiceGroups = @(
                @{ Name       = 'Exchange Trusted Subsystem'
                   ObjectType = 'ExchangeTrustedSubsystem'
                   Title      = 'Checking Exchange Trusted Subsystem group...' }

                @{ Name       = 'Exchange Windows Permissions'
                   ObjectType = 'ExchangeWindowsPermissions'
                   Title      = 'Checking Exchange Windows Permissions group...' }

                @{ Name       = 'Organization Management'
                   ObjectType = 'ExchangeOrganizationManagement'
                   Title      = 'Checking Organization Management group...' }

                # Step 2 reads it to find the servers; judged here too. It is meant to hold
                # the Exchange servers' computer accounts and holds their rights on the
                # Exchange organization, so a user in it holds them too.
                @{ Name       = 'Exchange Servers'
                   ObjectType = 'ExchangeServersGroup'
                   Title      = 'Checking Exchange Servers group...' }
            )

            # Asked of the forest root at most once, for all four, and only where a group
            # is missing from a domain that is not the root.
            $rootServiceGroups = $null
            $rootServiceGroupsAsked = $false

            foreach ($serviceGroup in $exchangeServiceGroups) {
                Show-SubHeader $serviceGroup.Title -ObjectType $serviceGroup.ObjectType

                try {
                    $groupObject = @(Get-DomainGroup -Identity $serviceGroup.Name @connectionParams)[0]

                    if (-not $groupObject) {
                        # Exchange creates these groups at install time, so in an existing
                        # organization their absence is worth a line. In a child domain they
                        # are not absent: Exchange creates them once, in the forest root, and
                        # a scan of that domain reads their members.
                        if ($rootNC -and $rootNC -ne $domainDN) {
                            if (-not $rootServiceGroupsAsked) {
                                $rootServiceGroupsAsked = $true
                                $rootServiceGroups = Get-ForestRootExchangeGroup -Name @($exchangeServiceGroups | ForEach-Object { $_.Name })
                            }
                            if ($rootServiceGroups -and $rootServiceGroups.ContainsKey($serviceGroup.Name)) {
                                Show-Line "$($serviceGroup.Name) is in the forest root domain ($($rootServiceGroups[$serviceGroup.Name].DistinguishedName)) - a scan of that domain reports its members" -Class Note
                                continue
                            }
                        }
                        Show-Line "$($serviceGroup.Name) group not found" -Class Note
                        continue
                    }

                    # Where-Object is not cosmetic: a group with no member attribute yields
                    # $null, and @($null) is a one-element array - "1 member(s)".
                    $groupMembers = @($groupObject.member | Where-Object { $_ })

                    # And the accounts whose primary group it is: primaryGroupID puts the
                    # group in their token without a trace in member. Read by the same row
                    # renderer as member. A nested group is in member itself, and judged
                    # there. Internal: only the DNs are needed.
                    $primaryMembers = @()
                    if ([string]$groupObject.objectSid -match '^S-1-5-21-\d+-\d+-\d+-(\d+)$') {
                        $primaryMembers = @(Get-DomainObject -LDAPFilter "(primaryGroupID=$($Matches[1]))" -Properties 'distinguishedName' @connectionParams |
                            Where-Object { $_ -and $_.distinguishedName } | ForEach-Object { [string]$_.distinguishedName })
                    }
                    if ($primaryMembers.Count -gt 0) {
                        $groupObject | Add-Member -NotePropertyName 'primaryGroupMember' -NotePropertyValue $primaryMembers -Force
                    }

                    if (@($groupMembers).Count + $primaryMembers.Count -eq 0) {
                        Show-Line "$($serviceGroup.Name) group exists but has no members (unusual)" -Class Note
                        continue
                    }

                    $groupObject | Add-Member -NotePropertyName '_isExchangeGroup' -NotePropertyValue $true -Force
                    $groupObject | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue $serviceGroup.ObjectType -Force
                    # The headline as heavy as the card: a member row can be red
                    # (EXCHANGE_GROUP_LOW_PRIV_MEMBER) under the Hint object.
                    $groupEntry = @([PSCustomObject]@{ Object = $groupObject; Class = 'Hint' })
                    Show-Line "Found $(@($groupMembers).Count + $primaryMembers.Count) member(s) in $($serviceGroup.Name):" -Class (Get-ObjectListClass -Entry $groupEntry)
                    Show-Object $groupObject -Class Hint
                }
                catch {
                    Write-Log "[Get-ExchangeInfrastructure] Error checking $($serviceGroup.Name): $_" -Level Error
                    Show-Line "$($serviceGroup.Name) could not be read - result unknown, not empty" -Class Note
                }
            }

        }
        catch {
            Write-Log "[Get-ExchangeInfrastructure] Error: $_" -Level Error
            Show-Line "Error during check - the Exchange infrastructure could not be evaluated: $(Format-adPEASError $_)" -Class Finding
        }
    }

    end {
        Write-Log "[Get-ExchangeInfrastructure] Check completed"
    }
}