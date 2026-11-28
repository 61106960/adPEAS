function Get-SCOMInfrastructure {
    <#
    .SYNOPSIS
    Detects Microsoft System Center Operations Manager (SCOM) infrastructure.

    .DESCRIPTION
    Performs passive detection of SCOM infrastructure components using LDAP queries.
    Identifies management servers, service accounts, and SCOM-related security groups.

    Detection Methods:
    1. Computers with SCOM-related SPNs (MSOMSdkSvc/*, MSOMHSvc/*). Management servers are
       those with the Data Access Service SPN (MSOMSdkSvc), or named by it on the service's
       domain account; the Health Service SPN (MSOMHSvc) alone is an agent, and counted
    2. User accounts with SCOM-related SPNs, and whether they hold privileged rights in the
       domain - SCOM already makes them local administrator on every monitored server, so a
       privileged one turns a management server compromise into a domain compromise
    3. SCOM-related security groups: SCOM or OpsMgr as a word of its own in the name -
       SCOM Admins, SCOM_Admins, SCOM2022 Readers, OpsMgrAdmins - or Operations Manager

    .PARAMETER Domain
    Target domain (optional, uses current domain if not specified)

    .PARAMETER Server
    Domain Controller to query (optional, uses auto-discovery if not specified)

    .PARAMETER Credential
    PSCredential object for authentication (optional, uses current user if not specified)

    .EXAMPLE
    Get-SCOMInfrastructure

    .EXAMPLE
    Get-SCOMInfrastructure -Domain "contoso.com" -Credential (Get-Credential)

    .NOTES
    Category: Application
    Author: Alexander Sturz (@_61106960_)
    Based on research from SharpSCOM (@breakfix)
    Reference: https://github.com/breakfix/SharpSCOM
    #>

    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$false)]
        [string]$Domain,

        [Parameter(Mandatory=$false)]
        [string]$Server,

        [Parameter(Mandatory=$false)]
        [System.Management.Automation.PSCredential]$Credential
    )

    begin {
        Write-Log "[Get-SCOMInfrastructure] Starting check"
    }

    process {
        try {
            # Ensure LDAP connection (displays error if needed)
            if (-not (Ensure-LDAPConnection @PSBoundParameters)) {
                # Return without output to avoid redundant error display
                return
            }

            # ===== Step 1: Check for SCOM Infrastructure =====
            Show-SubHeader "Checking for SCOM infrastructure..." -ObjectType "SCOMServer"

            $scomDetected = $false

            # A SCOM group by its name: SCOM or OpsMgr as a word of its own, which an underscore,
            # a digit or a capital letter ends as well as a space does - SCOM_Admins, SCOM2022
            # Readers, OpsMgrAdmins - but not inside another word (TeamsCommunicationsCom,
            # MyOpsMgrTools). \b would not do: it counts "_" and digits as part of the word.
            $scomGroupNamePattern = '(?<![A-Za-z])(?:SCOM|OpsMgr)(?-i:(?![a-z]))|Operations\s+Manager'

            # Detection Method 1: SCOM SPNs on computers (SDK Service, Health Service)
            $scomSPNPatterns = @("MSOMSdkSvc*", "MSOMHSvc*")
            foreach ($spnPattern in $scomSPNPatterns) {
                $scomComputers = Get-DomainComputer -LDAPFilter "(servicePrincipalName=$spnPattern)" @PSBoundParameters
                if ($scomComputers) {
                    $scomDetected = $true
                    break
                }
            }

            # Detection Method 2: SCOM-related groups, by the name pattern above
            if (-not $scomDetected) {
                $allGroups = Get-DomainGroup -LDAPFilter "(|(cn=*SCOM*)(cn=*OpsMgr*)(cn=*Operations Manager*))" @PSBoundParameters
                if ($allGroups) {
                    $filteredGroups = @($allGroups | Where-Object { "$($_.cn)" -match $scomGroupNamePattern })
                    if ($filteredGroups.Count -gt 0) {
                        $scomDetected = $true
                    }
                }
            }

            # If no SCOM detected, stop here
            if (-not $scomDetected) {
                Show-Line "No SCOM infrastructure detected" -Class Note
                return
            }

            # ===== Step 2: Enumerate SCOM Management Servers =====
            # Under the header above: a "detected" line on a card of its own says nothing the
            # servers below do not.

            # $srv, not $server: the check declares a [string]$Server parameter, and PowerShell
            # keeps that type constraint on a loop variable of the same name - every AD object
            # would become its ToString() form, with dNSHostName $null.
            $scomServers = @()
            $agentCount = 0
            # Keyed on the distinguished name, which every object has. Deduplicating on
            # dNSHostName dropped the second of two servers that had none - two objects
            # both carrying $null compare as the same machine.
            $seenServerDNs = @{}

            # MSOMHSvc is the Health Service, which every agent runs as well; the Data
            # Access Service (MSOMSdkSvc) runs on management servers alone. Its SPN sits on
            # the computer where the service runs as Local System, and on its domain account
            # otherwise - then the SPN names the server.
            $sdkHosts = @{}
            foreach ($sdkAccount in @(Get-DomainUser -LDAPFilter "(servicePrincipalName=MSOMSdkSvc*)" @PSBoundParameters | Where-Object { $_ })) {
                foreach ($spn in @($sdkAccount.servicePrincipalName)) {
                    if ([string]$spn -match '^MSOMSdkSvc/([^:/]+)') { $sdkHosts[$Matches[1].ToLowerInvariant()] = $true }
                }
            }

            foreach ($spnPattern in $scomSPNPatterns) {
                $servers = Get-DomainComputer -LDAPFilter "(servicePrincipalName=$spnPattern)" @PSBoundParameters

                if ($servers) {
                    foreach ($srv in $servers) {
                        $srvDN = "$($srv.distinguishedName)"
                        if ([string]::IsNullOrWhiteSpace($srvDN)) { continue }
                        if ($seenServerDNs.ContainsKey($srvDN)) { continue }
                        $seenServerDNs[$srvDN] = $true

                        $srvSPNs = @(if ($srv.PSObject.Properties['servicePrincipalName']) { @($srv.servicePrincipalName) | ForEach-Object { [string]$_ } })
                        $srvHost = ''
                        if ($srv.PSObject.Properties['dNSHostName'] -and $srv.dNSHostName) { $srvHost = ([string]$srv.dNSHostName).ToLowerInvariant() }
                        $srvShort = ''
                        if ($srv.PSObject.Properties['cn'] -and $srv.cn) { $srvShort = ([string]$srv.cn).ToLowerInvariant() }
                        $isManagementServer = (@($srvSPNs | Where-Object { $_ -like 'MSOMSdkSvc/*' }).Count -gt 0) -or
                            ($srvHost -and $sdkHosts.ContainsKey($srvHost)) -or ($srvShort -and $sdkHosts.ContainsKey($srvShort))
                        if ($isManagementServer) { $scomServers += $srv } else { $agentCount++ }
                    }
                }
            }

            # Fine print first: the agents are counted, not listed.
            if ($agentCount -gt 0) {
                Show-Line "$agentCount computer(s) carry only the SCOM Health Service SPN (MSOMHSvc) - agents, not management servers" -Class Note
            }

            if (@($scomServers).Count -gt 0) {
                $serverEntries = @(foreach ($srv in $scomServers) {
                    $srv | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'SCOMServer' -Force
                    [PSCustomObject]@{ Object = $srv; Class = 'Hint' }
                })
                Show-Line "Found $(@($scomServers).Count) SCOM management server(s):" -Class (Get-ObjectListClass -Entry $serverEntries)
                foreach ($srv in $scomServers) {
                    Show-Object $srv -Class Hint
                }
            } else {
                Show-Line "No SCOM management servers found via SPN detection" -Class Note
            }

            # ===== Step 3: SCOM Service Accounts =====
            Show-SubHeader "Searching for SCOM service accounts..." -ObjectType "SCOMServiceAccount"

            $serviceAccounts = @()

            foreach ($spnPattern in $scomSPNPatterns) {
                $accounts = Get-DomainUser -LDAPFilter "(servicePrincipalName=$spnPattern)" @PSBoundParameters

                if ($accounts) {
                    foreach ($account in $accounts) {
                        if ($account.sAMAccountName -notin $serviceAccounts.sAMAccountName) {
                            $serviceAccounts += $account
                        }
                    }
                }
            }

            if (@($serviceAccounts).Count -gt 0) {
                # A SCOM action or SDK account is local administrator on every monitored
                # server by design, and a SCOM operator can run a task on any agent. That is
                # already a lot; the account being privileged in Active Directory on top of
                # it means compromising the management server is compromising the domain,
                # and it is the one thing about these accounts worth reporting rather than
                # listing.
                $privilegedServiceAccounts = 0
                # Accounts whose privilege could not be decided: not counted as unprivileged.
                $unassessedServiceAccounts = 0
                $unassessedText = 'Unknown - its group memberships could not be resolved'

                foreach ($account in $serviceAccounts) {
                    $accountSID = "$($account.objectSid)"
                    if ([string]::IsNullOrWhiteSpace($accountSID)) {
                        $unassessedServiceAccounts++
                        $account | Add-Member -NotePropertyName 'privilegedServiceAccount' -NotePropertyValue $unassessedText -Force
                        continue
                    }
                    try {
                        $privilegeCheck = Test-IsPrivileged -Identity $accountSID -IncludeOperators
                        if ($null -eq $privilegeCheck -or $null -eq $privilegeCheck.IsPrivileged) {
                            $unassessedServiceAccounts++
                            $account | Add-Member -NotePropertyName 'privilegedServiceAccount' -NotePropertyValue $unassessedText -Force
                            continue
                        }
                        if ($privilegeCheck.IsPrivileged -ne $true) { continue }

                        $privilegedServiceAccounts++
                        $via = if ($privilegeCheck.MatchedGroup) { $privilegeCheck.MatchedGroup } else { $privilegeCheck.Reason }
                        # The fact on the row; what SCOM adds to it is the card's.
                        $account | Add-Member -NotePropertyName 'privilegedServiceAccount' -NotePropertyValue "Privileged in the domain ($via)" -Force
                    } catch {
                        Write-Log "[Get-SCOMInfrastructure] Could not evaluate privileges of $($account.sAMAccountName): $_"
                        $unassessedServiceAccounts++
                        $account | Add-Member -NotePropertyName 'privilegedServiceAccount' -NotePropertyValue $unassessedText -Force
                    }
                }

                # A user account with an SPN: KERBEROASTABLE_SPN colours that row red, and the
                # headline takes the colour the card will show.
                $accountEntries = @(foreach ($account in $serviceAccounts) {
                    $account | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'SCOMServiceAccount' -Force
                    $isPrivilegedRow = $account.PSObject.Properties['privilegedServiceAccount'] -and [string]$account.privilegedServiceAccount -ne $unassessedText
                    [PSCustomObject]@{ Object = $account; Class = $(if ($isPrivilegedRow) { 'Finding' } else { 'Hint' }) }
                })
                $privilegedText = if ($privilegedServiceAccounts -gt 0) { "$privilegedServiceAccounts of them" } else { 'none of them' }
                if ($unassessedServiceAccounts -gt 0) {
                    $privilegedText = "$privilegedText privileged in the domain and $unassessedServiceAccounts not assessed"
                } else {
                    $privilegedText = "$privilegedText privileged in the domain"
                }
                Show-Line "Found $(@($serviceAccounts).Count) SCOM service account(s), ${privilegedText}:" -Class (Get-ObjectListClass -Entry $accountEntries)
                foreach ($accountEntry in $accountEntries) {
                    Show-Object $accountEntry.Object -Class $accountEntry.Class
                }
            } else {
                Show-Line "No SCOM service accounts found" -Class Note
            }

            # ===== Step 4: SCOM-Related Security Groups =====
            Show-SubHeader "Searching for SCOM-related security groups..." -ObjectType "SCOMGroup"

            # Broad LDAP query to get potential SCOM groups
            $allGroups = Get-DomainGroup -LDAPFilter "(|(cn=*SCOM*)(cn=*OpsMgr*)(cn=*Operations Manager*))" @PSBoundParameters

            # The LDAP wildcard is broad; the name pattern above decides.
            $scomGroupsFound = @()
            if ($allGroups) {
                $scomGroupsFound = @($allGroups | Where-Object { "$($_.cn)" -match $scomGroupNamePattern })
            }

            if (@($scomGroupsFound).Count -gt 0) {
                Show-Line "Found $(@($scomGroupsFound).Count) SCOM-related group(s):" -Class Hint

                foreach ($group in $scomGroupsFound) {
                    # Add member count without resolving individual members (avoids O(n) LDAP queries)
                    $memberCount = 0
                    if ($group.member) {
                        $memberCount = @($group.member).Count
                    }
                    # A number, not "3 member(s)": the report sorts and compares this
                    # column, and a string sorts 10 before 2.
                    $group | Add-Member -NotePropertyName 'MemberCount' -NotePropertyValue $memberCount -Force
                    # Remove member attribute to prevent Extended-attribute rendering from triggering
                    # per-DN SID resolution (Convert-DNsToMemberInfo -> ConvertTo-SID per member)
                    $group.PSObject.Properties.Remove('member')
                    $group | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'SCOMGroup' -Force
                    Show-Object $group -Class Hint
                }
            } else {
                Show-Line "No SCOM-related groups found" -Class Note
            }

        } catch {
            Write-Log "[Get-SCOMInfrastructure] Error: $_" -Level Error
            Show-Line "Error during check - the SCOM infrastructure could not be evaluated: $(Format-adPEASError $_)" -Class Finding
        }
    }

    end {
        Write-Log "[Get-SCOMInfrastructure] Check completed"
    }
}
