function Get-GPOScheduledTasks {
    <#
    .SYNOPSIS
    Detects Scheduled Tasks distributed via Group Policy Preferences.

    .DESCRIPTION
    Analyzes Group Policy Objects for Scheduled Tasks (ScheduledTasks.xml).
    All Scheduled Tasks distributed via GPO are manually configured by administrators.

    Focuses on security-critical configurations:
    - Tasks running as SYSTEM or privileged accounts
    - Tasks that name a UNC path (whoever can write the share controls what runs). Who
      may write it is not read: such a read breaks on host names, tickets, wildcards
      and copy sources in too many places
    - Tasks starting code from a directory in which every user may change or add files
      by Windows default (the permissions on the hosts themselves are not read)
    - Every Exec action of a task, not only the first one

    Requires SMB access to \\domain\SYSVOL.

    .PARAMETER Domain
    Target domain (optional, uses current domain if not specified)

    .PARAMETER Server
    Domain Controller to query (optional, uses auto-discovery if not specified)

    .PARAMETER Credential
    PSCredential object for authentication (optional, uses current user if not specified)

    .PARAMETER IncludeInactive
    Also list the tasks of policies that are not linked or not enabled, and the task items
    that only delete their task.

    .EXAMPLE
    Get-GPOScheduledTasks

    .EXAMPLE
    Get-GPOScheduledTasks -Domain "contoso.com" -Credential (Get-Credential)

    .NOTES
    Category: GPO
    Author: Alexander Sturz (@_61106960_)
    Reference:
    - Group Policy Preferences: https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn581922(v=ws.11)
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
        [switch]$IncludeInactive
    )

    begin {
        Write-Log "[Get-GPOScheduledTasks] Starting check"

        # Directories in which an ordinary user can put a file that a task then runs, as
        # measured with icacls on a default Windows 11 install. Two different rights, and
        # which one it is decides what the attack looks like:
        #
        #   Change - files there are writable for every user, so the file the task starts
        #            can be replaced
        #   Add    - every user may create files but not change anyone else's, so the file
        #            the task starts stays intact; a DLL planted beside a program, or the
        #            file itself while it is missing, is what runs
        #
        # C:\Temp and C:\Scripts are not part of Windows: a folder an administrator creates
        # in the root of the system drive inherits "Authenticated Users: Modify" from it.
        # C:\ProgramData gives Users "create files / create folders" on itself and on every
        # subfolder that keeps inheriting, so a vendor directory below it is Add - not the
        # harmless case it is often taken for.
        #
        # Not listed, because a default install gives ordinary users read access at most:
        # C:\Users\Default, C:\Windows\Installer, C:\Windows\System32\LogFiles,
        # C:\Windows\Downloaded Program Files, C:\PerfLogs and C:\inetpub. Of
        # C:\Windows\debug and C:\Windows\System32\spool\drivers only the subfolder named
        # below is writable.
        #
        # The first entry that matches decides the text, so Change comes before Add.
        # PerAccount marks the two variables that resolve into the profile of the account
        # the task runs as - see Parse-ScheduledTasksXML.
        $Script:RiskyPaths = @(
            @{ Path = 'C:\Temp';                                  Access = 'Change'; PerAccount = $false }
            @{ Path = 'C:\Scripts';                               Access = 'Change'; PerAccount = $false }
            @{ Path = 'C:\Users\Public';                          Access = 'Change'; PerAccount = $false }
            @{ Path = '%PUBLIC%';                                 Access = 'Change'; PerAccount = $false }
            @{ Path = 'C:\Windows\tracing';                       Access = 'Change'; PerAccount = $false }
            @{ Path = 'C:\Windows\Registration\CRMLog';           Access = 'Change'; PerAccount = $false }
            @{ Path = 'C:\Windows\debug\WIA';                     Access = 'Change'; PerAccount = $false }
            @{ Path = 'C:\Windows\System32\spool\drivers\color';  Access = 'Change'; PerAccount = $false }
            @{ Path = 'C:\ProgramData';                           Access = 'Add';    PerAccount = $false }
            @{ Path = '%ProgramData%';                            Access = 'Add';    PerAccount = $false }
            @{ Path = '%ALLUSERSPROFILE%';                        Access = 'Add';    PerAccount = $false }
            @{ Path = 'C:\Windows\Temp';                          Access = 'Add';    PerAccount = $false }
            @{ Path = '%SystemRoot%\Temp';                        Access = 'Add';    PerAccount = $false }
            @{ Path = '%windir%\Temp';                            Access = 'Add';    PerAccount = $false }
            @{ Path = 'C:\Windows\Tasks';                         Access = 'Add';    PerAccount = $false }
            @{ Path = '%TEMP%';                                   Access = 'Add';    PerAccount = $true }
            @{ Path = '%TMP%';                                    Access = 'Add';    PerAccount = $true }
        )
    }

    process {
        try {
            # Not $PSBoundParameters: -IncludeInactive is no connection parameter and does
            # not bind on the callees.
            $connectionParams = @{}
            if ($Domain)     { $connectionParams['Domain']     = $Domain }
            if ($Server)     { $connectionParams['Server']     = $Server }
            if ($Credential) { $connectionParams['Credential'] = $Credential }

            if (-not (Ensure-LDAPConnection @connectionParams)) {
                return
            }

            $domainFQDN = $Script:LDAPContext.Domain
            $Script:_gpoScheduledTasks = [System.Collections.ArrayList]::new()

            Show-SubHeader "Searching for GPO scheduled tasks..." -ObjectType "GPOScheduledTask"

            $gpos = Get-DomainGPO @connectionParams

            if (-not $gpos) {
                Show-Line "No GPOs found in domain" -Class Note
                return
            }

            $gpoLinkage = Get-GPOLinkage

            # Which policies have a half switched off (the flags attribute, decoded by
            # Get-DomainGPO), indexed the way a SYSVOL path names them.
            $gpoStatusMap = Get-GPOStatusMap -GPO $gpos

            $Script:sysvolAccessible = $false

            $gpoNameMap = @{}
            foreach ($gpo in $gpos) {
                $gpoNameMap[$gpo.Name] = $gpo.DisplayName
            }
            $gpoPathMap = Get-GPOPathMap -GPO $gpos

            # SYSVOL Access with Credential Support
            Invoke-SMBAccess -Description "Scanning GPO ScheduledTasks.xml files" -ScriptBlock {
                $sysvolPath = "\\$($Script:LDAPContext.Server)\SYSVOL\$domainFQDN\Policies"

                if (-not (Test-Path $sysvolPath)) {
                    return
                }

                $Script:sysvolAccessible = $true

                # Use cached SYSVOL file listing (no redundant SMB directory traversal)
                $scheduledTasksFiles = Get-CachedSYSVOLFiles -Filter "ScheduledTasks.xml"

                if (-not $scheduledTasksFiles) {
                    Write-Log "[Get-GPOScheduledTasks] No ScheduledTasks.xml files found in SYSVOL"
                    return
                }

                Write-Log "[Get-GPOScheduledTasks] Found $($scheduledTasksFiles.Count) ScheduledTasks.xml file(s)"

                $totalFiles = @($scheduledTasksFiles).Count
                $currentIndex = 0
                $dcOU = $null
                if ($Script:LDAPContext.DomainDN) { $dcOU = "OU=Domain Controllers,$($Script:LDAPContext.DomainDN)" }
                foreach ($file in $scheduledTasksFiles) {
                    $currentIndex++
                    if ($totalFiles -gt $Script:ProgressThreshold) { Show-Progress -Activity "Scanning GPO scheduled tasks" -Current $currentIndex -Total $totalFiles -ObjectName $file.Name }
                    $gpoGUID = Get-GPOFileGUID -File $file
                    if ($gpoGUID) {
                        $gpoName = if ($gpoNameMap.ContainsKey($gpoGUID)) { $gpoNameMap[$gpoGUID] } else { $gpoGUID }

                        try {
                            Write-Log "[Get-GPOScheduledTasks] Reading: $($file.FullName)"
                            # Whether the computer half reaches member computers, which decides
                            # what a RunAs name without a domain means (Test-IsMemberLocalTwinName).
                            $machineReachesMember = $true
                            if ($null -ne $gpoLinkage -and $gpoLinkage.ContainsKey($gpoGUID)) {
                                $activeLinks = @($gpoLinkage[$gpoGUID] | Where-Object { $_ -and $_.LinkStatus -ne 'Disabled' })
                                $machineReachesMember = [bool](Get-GPOMachineScope -GPOGUID $gpoGUID -ActiveLink $activeLinks -DomainControllersOU $dcOU).ReachesMember
                            }
                            $taskFindings = Parse-ScheduledTasksXML -FilePath $file.FullName -GPOName $gpoName -GPOGUID $gpoGUID -GPOPath $gpoPathMap[([string]$gpoGUID).ToUpper()] `
                                -MachineReachesMember $machineReachesMember

                            if ($taskFindings) {
                                # Three-valued: Get-GPOLinkage returns $null when the linkage
                                # could not be resolved, @() is resolved and linked nowhere.
                                # .ContainsKey on $null throws, and the catch below would drop
                                # every task of the file.
                                $linkedOUs = $null
                                if ($null -ne $gpoLinkage) {
                                    $linkedOUs = @()
                                    if ($gpoLinkage.ContainsKey($gpoGUID)) {
                                        $linkedOUs = @($gpoLinkage[$gpoGUID])
                                    }
                                }
                                # "Not linked" is what the transformer makes of an empty list,
                                # and that would be a claim the failed lookup cannot support.
                                #
                                # Plain assignment, then an override. An "if" whose branch
                                # yields @() writes nothing to the output stream, so
                                # "$x = if (...) { ... } else { $empty }" lands $x as $null -
                                # and @() is precisely the value that means "linked nowhere".
                                $linkedOUsDisplay = $linkedOUs
                                if ($null -eq $linkedOUs) {
                                    $linkedOUsDisplay = 'Unknown - linkage could not be resolved'
                                }

                                # Which of those links put a domain controller in the
                                # policy's scope - marked on LinkedOUs, no verdict.
                                $gpoDCReach = Get-GPODomainControllerReachDetail -Link $linkedOUs -GPOGUID $gpoGUID

                                foreach ($task in $taskFindings) {
                                    # Set unconditionally, including when the list is empty:
                                    # the transformer turns that into an explicit "Not
                                    # linked" row, and a policy that runs nowhere is a
                                    # statement rather than an absence.
                                    $task | Add-Member -NotePropertyName 'LinkedOUs' -NotePropertyValue $linkedOUsDisplay -Force
                                    Add-GPODomainControllerReach -Object $task -Reach $gpoDCReach
                                    Add-GPOConditionRow -Object $task -GPOGUID $gpoGUID

                                    # A task in a policy whose relevant half is switched off
                                    # does not run. The scope comes off the task itself: the
                                    # file's path decided it during parsing.
                                    $gpoStatus = Get-GPOEffectiveStatus `
                                        -StatusEntry $gpoStatusMap[$gpoGUID] `
                                        -Scope $(if ($task.Context -eq 'Machine') { 'Machine' } else { 'User' }) `
                                        -Link $linkedOUs
                                    if ($gpoStatus) {
                                        $task | Add-Member -NotePropertyName 'GPOStatus' -NotePropertyValue $gpoStatus -Force
                                    }
                                }

                                [void]$Script:_gpoScheduledTasks.AddRange(@($taskFindings))
                            }
                        } catch {
                            Write-Log "[Get-GPOScheduledTasks] Error parsing $($file.FullName): $_"
                            Register-SYSVOLFileGap -Path $file.FullName -ErrorRecord $_
                        }
                    }
                }
                if ($totalFiles -gt $Script:ProgressThreshold) { Show-Progress -Activity "Scanning GPO scheduled tasks" -Completed }
            }

            # Retrieve results and clean up Script-scoped temp variables
            $scheduledTasks = @($Script:_gpoScheduledTasks)
            $sysvolAccessible = $Script:sysvolAccessible
            $Script:_gpoScheduledTasks = $null
            $Script:sysvolAccessible = $null

            if (-not $sysvolAccessible) {
                if ((Test-SysvolAccessible) -eq $false) {
                    Show-Line "Skipped - SYSVOL not accessible" -Class Hint
                } else {
                    Show-Line "SYSVOL access failed - cannot analyze GPO scheduled tasks - SMB access failed (authentication/network issue)" -Class Finding
                }
                return
            }

            if ($scheduledTasks.Count -gt 0) {
                # Most severe first; the severity also decides the headline and each row.
                $severityRank = @{ 'Finding' = 0; 'Hint' = 1; 'Note' = 2 }
                $scheduledTasks = @($scheduledTasks | Sort-Object -Property `
                    @{ Expression = { if ($severityRank.ContainsKey([string]$_._Severity)) { $severityRank[[string]$_._Severity] } else { 9 } } }, `
                    @{ Expression = { $_.GPOName } })

                # A task defined by a policy that is not linked or not enabled is never
                # registered on any machine. Held back rather than dropped - see
                # Show-GPOInactiveSummary.
                # Per task, from the half it came out of - the same half the GPOStatus line
                # above is computed from. A task under User\ runs on the computer the user
                # logs on to, but it is created during user policy processing: with the
                # user half switched off it never exists.
                # Items that delete their task run nothing - see Parse-ScheduledTasksXML. Held
                # back like a dormant policy, and listed with -IncludeInactive.
                $deleteTasks = @($scheduledTasks | Where-Object { $_.PSObject.Properties['_DeletesTask'] })
                $scheduledTasks = @($scheduledTasks | Where-Object { -not $_.PSObject.Properties['_DeletesTask'] })

                foreach ($task in $scheduledTasks) {
                    $task | Add-Member -NotePropertyName '_ReachScope' `
                        -NotePropertyValue $(if ("$($task.Context)" -eq 'Machine') { 'Machine' } else { 'User' }) -Force
                }

                $split = Split-GPOFindingByReach -Finding $scheduledTasks -GPOStatusMap $gpoStatusMap `
                    -GPOLinkage $gpoLinkage -ScopeProperty '_ReachScope'

                $shown = if ($IncludeInactive) { @($scheduledTasks) + @($deleteTasks) } else { @($split.Active) }

                # The count of the held-back policies and items first, as fine print, then
                # the headline and the active tasks, then the held-back ones by name.
                # On every path, not only where nothing was found: a folder or a file that was not
                # read can hold what the rows below would have shown.
                $null = (Show-SYSVOLCoverageNote -FileFilter @('ScheduledTasks.xml'))

                Show-GPOInactiveSummary -Unlinked $split.Unlinked -Disabled $split.Disabled `
                    -Dormant $split.Dormant -Listed:$IncludeInactive

                if ($deleteTasks.Count -gt 0) {
                    if ($IncludeInactive) {
                        Show-Line "$($deleteTasks.Count) of the task items below delete their task - nothing runs" -Class Note
                    } else {
                        $deleteText = "$($deleteTasks.Count) task item(s) hidden - they delete their task, nothing runs"
                        # Invoke-adPEAS sets the context for each check; without one the
                        # switch is reachable, as in Show-GPOInactiveSummary.
                        if ($null -eq $Script:adPEAS_CurrentCheckContext) { $deleteText += ' (-IncludeInactive to list)' }
                        Show-Line $deleteText -Class Note
                    }
                }

                $taskEntries = @(foreach ($task in $shown) {
                    # Grey whatever the severity analysis concluded: the class describes the
                    # task, the colour has to describe today's risk.
                    $taskClass = if (@($split.Inactive) -contains $task) {
                        'Note'
                    } elseif ($task._Severity) {
                        [string]$task._Severity
                    } else {
                        'Standard'
                    }
                    $taskRisk  = [string]$task._Risk

                    $task.PSObject.Properties.Remove('_Severity')
                    $task.PSObject.Properties.Remove('_Risk')

                    # Keep the reason as a visible attribute. It is the only thing that
                    # explains why one task is red and the next one is not.
                    if ($taskRisk) {
                        $task | Add-Member -NotePropertyName 'RiskReason' -NotePropertyValue $taskRisk -Force
                    }
                    $task | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'GPOScheduledTask' -Force
                    # A dormant task does not lift the headline.
                    [PSCustomObject]@{ Object = $task; Class = $taskClass; Damped = (@($split.Inactive) -contains $task) }
                })

                if (@($shown).Count -gt 0) {
                    Show-Line "Found $(@($shown).Count) scheduled task(s) distributed via GPO:" -Class (Get-ObjectListClass -Entry $taskEntries -Default 'Note')
                } else {
                    Show-Line "No scheduled task is distributed by a policy that is linked and enabled" -Class Note
                }

                foreach ($taskEntry in $taskEntries) {
                    Show-Object $taskEntry.Object -Class $taskEntry.Class
                }

                # The held-back items and policies by name, after the tasks that apply.
                if ($deleteTasks.Count -gt 0 -and -not $IncludeInactive) {
                    $deletePolicies = @(Get-GPOPolicySummary -Finding $deleteTasks).Count
                    $deletePolicyWord = if ($deletePolicies -eq 1) { 'policy' } else { 'policies' }
                    Show-GPOSuppressedGroup -Group 'Task items that delete their task' `
                        -Reason 'A Delete item removes the task it names from the computers in scope. The account and the program in it are never used.' `
                        -CountText "$deletePolicies $deletePolicyWord" -Policy $deleteTasks
                }
                Show-GPOInactiveGroups -Dormant $split.Dormant -Listed:$IncludeInactive
            } else {
                # The count is the number of GPOs looked at, not the number that could be
                # read; the coverage line says which folders were skipped and which task
                # files could not be read or parsed.
                $null = Show-SYSVOLCoverageNote -FileFilter @('ScheduledTasks.xml')
                Show-Line "No scheduled tasks distributed via GPO in $($gpos.Count) analyzed GPO(s)" -Class Note
            }

        } catch {
            Write-Log "[Get-GPOScheduledTasks] Error: $_" -Level Error
            Show-Line "Error during check - scheduled tasks deployed via GPO could not be evaluated: $(Format-adPEASError $_)" -Class Finding
        }
    }

    end {
        Write-Log "[Get-GPOScheduledTasks] Check completed"
    }
}

# Helper Function: Parse ScheduledTasks.xml
function Parse-ScheduledTasksXML {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [string]$FilePath,

        [Parameter(Mandatory=$true)]
        [string]$GPOName,

        [Parameter(Mandatory=$true)]
        [string]$GPOGUID,

        # Optional: a GPO whose gPCFileSysPath the directory does not record yields an
        # empty string here, and an empty row is skipped rather than printed blank.
        [Parameter(Mandatory=$false)]
        [string]$GPOPath,

        # Whether the policy's computer half reaches member computers. A user task runs
        # where its user logs on, which is a member computer.
        [Parameter(Mandatory=$false)]
        [bool]$MachineReachesMember = $true
    )

    try {
        # Use XmlDocument.Load() to honor the XML encoding declaration / BOM.
        # Get-Content defaults to the ANSI code page in Windows PowerShell 5.1,
        # which mojibakes UTF-8 GPP XML (umlauts in task names / run-as accounts).
        $xmlContent = Read-GPOContentXml -Path $FilePath
        $tasks = @()

        $context = if ((Get-GPORelativePath -Path $FilePath) -match '^Machine\\') { 'Machine' } else { 'User' }

        $taskNodes = $xmlContent.SelectNodes("//Task | //TaskV2 | //ImmediateTask | //ImmediateTaskV2")

        foreach ($taskNode in $taskNodes) {
            # An item switched off in the Group Policy Preferences editor is never applied
            # (disabled="1" on the item itself), as in Groups.xml and Registry.xml.
            if ([string]$taskNode.GetAttribute('disabled') -eq '1') {
                Write-Log "[Parse-ScheduledTasksXML] Disabled item in $FilePath - not applied, not reported"
                continue
            }

            # GetAttribute, not property access: $node.name returns the XmlElement's own Name
            # member ("Properties") when the attribute is absent, and the fallback below would
            # never apply.
            $taskNameAttribute = if ($taskNode.Properties) { [string]$taskNode.Properties.GetAttribute('name') } else { '' }
            $taskName = if (-not [string]::IsNullOrWhiteSpace($taskNameAttribute)) { $taskNameAttribute } else { "Unnamed Task" }
            $runAs = if ($taskNode.Properties.runAs) { $taskNode.Properties.runAs } else { "Unknown" }
            # C, R, U or D - Create, Replace, Update, Delete (MS-GPPREF 2.2.1.18) - and U where
            # the attribute is missing. Spelled out: "Action: D" alone does not say that the
            # item deletes the task.
            $actionCode = ([string]$taskNode.Properties.action).Trim()
            if (-not $actionCode) { $actionCode = 'U' }
            $action = switch ($actionCode) {
                'C'     { 'Create' }
                'R'     { 'Replace' }
                'U'     { 'Update' }
                'D'     { 'Delete' }
                default { $actionCode }
            }

            # A group as the principal (logonType="Group", or a GroupId): the task runs in the
            # session of whichever member is logged on, with that member's token. No credential
            # is stored and the group's privilege is not the task's - its members' is.
            $isGroupPrincipal = ($taskNode.Properties -and [string]$taskNode.Properties.GetAttribute('logonType') -eq 'Group')

            # Every Exec action, as a pair each. A task may carry several, and
            # $taskXml.Actions.Exec then hands over all of them at once: .Command off that
            # collection is an array, and "$command $arguments" would glue the programs and
            # the argument lines into a single string that reads like one command line.
            $execPairs = @()

            if ($taskNode.Properties.Task) {
                $taskXml = $taskNode.Properties.Task

                if ($taskXml.Actions) {
                    foreach ($execAction in @($taskXml.Actions.Exec)) {
                        if (-not $execAction) { continue }
                        $execCommand = if ($execAction.Command) { [string]$execAction.Command } else { "" }
                        if ([string]::IsNullOrWhiteSpace($execCommand)) { continue }
                        $execPairs += [PSCustomObject]@{
                            Command   = $execCommand
                            Arguments = if ($execAction.Arguments) { [string]$execAction.Arguments } else { "" }
                        }
                    }
                }

                # The account the inner task names, where the Preferences wrapper says
                # nothing: a v2 task carries it in Principals/Principal/UserId (or GroupId).
                if (($runAs -eq 'Unknown' -or [string]::IsNullOrWhiteSpace($runAs)) -and $taskXml.Principals) {
                    $innerPrincipal = @($taskXml.Principals.Principal)[0]
                    if ($innerPrincipal) {
                        $innerId = [string]$innerPrincipal.UserId
                        if ([string]::IsNullOrWhiteSpace($innerId)) {
                            $innerId = [string]$innerPrincipal.GroupId
                            if (-not [string]::IsNullOrWhiteSpace($innerId)) { $isGroupPrincipal = $true }
                        }
                        if (-not [string]::IsNullOrWhiteSpace($innerId)) { $runAs = $innerId }
                    }
                }
            }

            if (@($execPairs).Count -eq 0) {
                # The v1 shape, where the wrapper carries appName and args - two separate
                # fields there as well.
                $legacyCommand = if ($taskNode.Properties.appName) { [string]$taskNode.Properties.appName } else { "" }
                if (-not [string]::IsNullOrWhiteSpace($legacyCommand)) {
                    $execPairs += [PSCustomObject]@{
                        Command   = $legacyCommand
                        Arguments = if ($taskNode.Properties.args) { [string]$taskNode.Properties.args } else { "" }
                    }
                }
            }

            if (@($execPairs).Count -eq 0) {
                continue
            }

            # The joined line is what the path tests read and what the row prints. The
            # separator is the point: two actions are two programs, not one command with
            # arguments.
            $allCommands = @($execPairs | ForEach-Object { [string]$_.Command })
            $fullCommand = (@($execPairs | ForEach-Object {
                if ($_.Arguments) { "$($_.Command) $($_.Arguments)" } else { [string]$_.Command }
            }) -join ' ; ')

            # A Delete item removes the task it names from the computers in scope. Nothing
            # runs: the account and the program apply only to Create, Replace and Update
            # (MS-GPPREF 2.2.1.18). Handed back as a Note, marked, for the caller to hold
            # back.
            if ($actionCode -eq 'D') {
                $tasks += [PSCustomObject][ordered]@{
                    GPOName      = $GPOName
                    GPOGUID      = $GPOGUID
                    GPOPath      = $GPOPath
                    SourceFile   = Get-GPORelativePath -Path $FilePath
                    TaskName     = $taskName
                    Command      = $fullCommand
                    RunAs        = $runAs
                    Context      = $context
                    Action       = $action
                    _Severity    = 'Note'
                    _Risk        = 'The item deletes the task - nothing runs'
                    _DeletesTask = $true
                }
                continue
            }

            # Security Analysis
            $severity = "Note"
            $risk = ""

            # Check for SYSTEM account (well-known SID S-1-5-18 or common string patterns)
            # The SID tests are the reliable half and come first. The name patterns are the
            # fallback for a Scheduled Tasks XML that carries a name instead, and every one
            # of them is anchored: unanchored, 'LocalSystem' would match an ordinary account
            # called svc-LocalSystemBackup. The domain part of DOMAIN\SYSTEM is any name, for
            # the localized spellings of NT AUTHORITY.
            # SYSTEM itself is kept apart from the two service accounts for one question
            # only: %TEMP% is C:\Windows\Temp for SYSTEM, and a profile of their own for
            # LOCAL SERVICE and NETWORK SERVICE.
            $isLocalSystem = ($runAs -match '^S-1-5-18$' -or                        # SYSTEM SID directly
                              $runAs -match '^(NT[ -]AUTHORITY|[^\\]+)\\SYSTEM$' -or # DOMAIN\SYSTEM, any language
                              $runAs -match '^SYSTEM$' -or                           # Just SYSTEM
                              $runAs -match '^LocalSystem$')                         # LocalSystem
            $isSystemAccount = $false
            if ($isLocalSystem -or
                $runAs -match '^S-1-5-19$' -or                            # LOCAL SERVICE
                $runAs -match '^(NT[ -]AUTHORITY|[^\\]+)\\LOCAL SERVICE$' -or
                $runAs -match '^S-1-5-20$' -or                            # NETWORK SERVICE
                $runAs -match '^(NT[ -]AUTHORITY|[^\\]+)\\NETWORK SERVICE$') {
                $isSystemAccount = $true
            }
            # Which of the three, for the texts: they are rated alike - each holds
            # SeImpersonatePrivilege - but the reader is told which one runs the task.
            $systemLabel = 'SYSTEM'
            if ($isSystemAccount -and -not $isLocalSystem) {
                $systemLabel = if ($runAs -match '^S-1-5-19$|\\LOCAL SERVICE$') { 'LOCAL SERVICE' } else { 'NETWORK SERVICE' }
            }

            # Try to resolve the account name to SID, then check if privileged. The category
            # also colours the RunAs row (_RunAsSeverity).
            $isPrivilegedAccount = $false
            $runAsCategory = $null
            $runAsLocalAccount = $false
            if (-not $isSystemAccount -and -not $isGroupPrincipal -and $runAs -ne "Unknown" -and -not [string]::IsNullOrEmpty($runAs)) {
                try {
                    $accountSID = $null
                    if ($runAs -match '^S-1-') {
                        $accountSID = $runAs
                    } else {
                        $accountSID = ConvertTo-SID -Identity $runAs
                        $memberApplies = ($context -ne 'Machine') -or $MachineReachesMember
                        if ($accountSID -and $memberApplies -and
                            (Test-IsMemberLocalTwinName -Name $runAs -SID $accountSID -DomainSID ([string]$Script:LDAPContext.DomainSID))) {
                            # The member computer's own account: no privilege in the domain.
                            $runAsLocalAccount = $true
                            $accountSID = $null
                        }
                    }

                    if ($accountSID) {
                        $runAsCategory = [string](Test-IsPrivileged -Identity $accountSID).Category
                        $isPrivilegedAccount = $runAsCategory -in @('Privileged', 'Operator')
                    }
                } catch {
                    Write-Log "[Parse-ScheduledTasksXML] Could not resolve account '$runAs' to SID: $_"
                }
            }

            # Every UNC path of every action, from the program field and out of the
            # arguments; device paths are no share (Get-TaskUNCPaths).
            $uncPaths = @(Get-TaskUNCPaths -Pairs $execPairs)
            $hasUNCPath = $uncPaths.Count -gt 0
            $riskyPath = $null
            $riskyPathInArguments = $false

            # At a path boundary, not anywhere in the string: unanchored, "C:\Temp" would
            # match C:\TempBackup. The prefix has to end at a separator, and start at a
            # boundary of its own so that "D:\Data\C:\Temp" is not a hit either.
            foreach ($candidate in $Script:RiskyPaths) {
                $escapedRisky = [regex]::Escape([string]$candidate.Path)
                foreach ($pair in $execPairs) {
                    if ([string]$pair.Command -match ('(?i)(^|["'' =,;])' + $escapedRisky + '($|[\\"''\s,;])')) {
                        $riskyPath = $candidate
                        break
                    }
                }
                if ($riskyPath) { break }
            }

            # An argument counts only where it names a file the program runs - a script or
            # an executable (user decision). "del C:\Windows\Temp\*" or a log file there
            # runs nothing from the directory. The file name may hold spaces, cmd.exe /c is
            # handed such paths unquoted, but no wildcard, drive or switch.
            if (-not $riskyPath) {
                $runnableFile = '(?:(?! [-/])[^"''<>|&*?;,:])*?\.(?:exe|com|dll|cpl|scr|msi|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|py)(?=$|["''\s,;])'
                foreach ($candidate in $Script:RiskyPaths) {
                    $escapedRisky = [regex]::Escape([string]$candidate.Path)
                    foreach ($pair in $execPairs) {
                        if ([string]$pair.Arguments -match ('(?i)(^|["'' =,;])' + $escapedRisky + '\\' + $runnableFile)) {
                            $riskyPath = $candidate
                            $riskyPathInArguments = $true
                            break
                        }
                    }
                    if ($riskyPath) { break }
                }
            }

            # %TEMP% and %TMP% are C:\Windows\Temp for SYSTEM, and the account's own profile
            # for anyone else - which nobody but that account can write.
            $riskyPathApplies = ($null -ne $riskyPath) -and ($isLocalSystem -or -not $riskyPath.PerAccount)

            # Named, and with the right a user really holds there: "world-writable" is not
            # even true of C:\Windows\Temp, the most common case - a user may add files there
            # but not change the ones an administrator put down.
            $riskyPathText = ''
            if ($riskyPathApplies -and $riskyPathInArguments) {
                # A file handed to the program: nothing is loaded beside it, it only runs.
                if ($riskyPath.Access -eq 'Change') {
                    $riskyPathText = "and hands its program a file from $($riskyPath.Path), where every user may change files by Windows default - replacing that file runs code"
                } else {
                    $riskyPathText = "and hands its program a file from $($riskyPath.Path), where every user may add files by Windows default - creating that file while it is missing runs code"
                }
            } elseif ($riskyPathApplies) {
                if ($riskyPath.Access -eq 'Change') {
                    $riskyPathText = "from $($riskyPath.Path), where every user may change files by Windows default - replacing the file the task starts runs code"
                } else {
                    $riskyPathText = "from $($riskyPath.Path), where every user may add files by Windows default - a DLL planted beside the program, or the file itself while it is missing, runs code"
                }
            }

            if ($runAsLocalAccount) { $runAs = "$runAs (local account)" }
            $runAsLabel = if ($runAs -and $runAs -ne 'Unknown') { $runAs } else { 'an account the file does not name' }
            if ($isGroupPrincipal) { $runAsLabel = "each logged-on member of $runAs" }

            # cmd.exe /c handed an unquoted program path with a space - the one place a
            # task's command line is split after all. See Get-CmdUnquotedTruncation.
            $cmdTruncation = $null
            foreach ($pair in $execPairs) {
                $cmdTruncation = Get-CmdUnquotedTruncation -Command $pair.Command -Arguments $pair.Arguments
                if ($cmdTruncation) { break }
            }

            # Who may create the truncated program where cmd.exe looks for it. The root of
            # the system drive is measured: ordinary users may create folders there, not
            # files. A directory of $Script:RiskyPaths carries its own right. Anything else
            # is not checked and is left $null.
            $cmdTruncationAccess = $null
            if ($cmdTruncation) {
                if ($cmdTruncation.Directory -ieq 'C:\') {
                    $cmdTruncationAccess = 'None'
                } else {
                    foreach ($entry in $Script:RiskyPaths) {
                        $entryPrefix = ([string]$entry.Path).TrimEnd([char]0x5C) + [char]0x5C
                        if ($cmdTruncation.Directory.StartsWith($entryPrefix, [StringComparison]::OrdinalIgnoreCase)) {
                            $cmdTruncationAccess = [string]$entry.Access
                            break
                        }
                    }
                }
            }

            # Who may write a share a task starts from is not read: the read - NTFS over SMB,
            # on the host the path names - breaks on host names, tickets, wildcards and copy
            # sources in too many places to be worth its connections (user decision).
            # A Tier 0 account is a finding of its own; SYSTEM and the operator accounts make
            # a task a finding only where something every user may write by Windows default
            # decides what runs. Every finding shows a red row - RunAs for the account,
            # Command for the directory - so that the headline is never red over yellow rows
            # (user decision).
            $isTier0Account = $runAsCategory -eq 'Privileged'
            $isElevatedAccount = $isSystemAccount -or $isPrivilegedAccount
            $riskyPathFinding = $isElevatedAccount -and $riskyPathApplies

            # Who the task runs as, in the words the verdicts below use.
            $accountSubject = $systemLabel
            $accountRunsAs = $systemLabel
            if (-not $isSystemAccount) {
                $accountSubject = "the operator account $runAsLabel"
                if ($isTier0Account) { $accountSubject = "the privileged account $runAsLabel" }
                $accountRunsAs = 'that account'
            }
            $uncRisk = "Task runs as $accountSubject and uses UNC path - whoever can write that share, or answer for its server name, controls what runs as $accountRunsAs on every computer in scope. Who may write there was not checked"

            $isPowerShell = (@($allCommands) -join ' ') -match 'powershell|pwsh'

            $scriptPrograms = @($allCommands | Where-Object { $_ -match '\.(bat|cmd|vbs|vbe|ps1|wsf)$' })
            $isScript = $scriptPrograms.Count -gt 0

            # Severity Determination (using standard adPEAS severity values)
            if ($riskyPathFinding) {
                # Ahead of the share and of the plain Tier 0 case, which would otherwise take
                # the headline and leave the way in unsaid: the directory is read off the
                # Windows default, the share is not read at all.
                $severity = "Finding"
                $risk = "Task runs as $accountSubject $riskyPathText as $accountRunsAs"
            } elseif ($isTier0Account -and $hasUNCPath) {
                $severity = "Finding"
                $risk = $uncRisk
            } elseif ($isTier0Account) {
                $severity = "Finding"
                $risk = "Task runs as privileged account"
            } elseif ($isElevatedAccount -and $hasUNCPath) {
                # A hint (user decision): who may write the share is not read, as the
                # permissions of a local script below are not.
                $severity = "Hint"
                $risk = $uncRisk
            } elseif ($isSystemAccount -and $isScript) {
                # A hint (user decision): the risk is real but unread. Who may change a local
                # script sits in the file system of every computer in scope, which the
                # directory does not show - and the risky directories this check can judge
                # are rated above.
                $severity = "Hint"
                $risk = "Task runs a script as $systemLabel - whoever can change the script controls what runs as $systemLabel on every computer in scope. Its permissions on those computers were not checked"
            } elseif ($isSystemAccount -and $isPowerShell) {
                # The command line itself sits in the policy and is protected by its
                # permissions; what can change is a script it loads. A static line has no
                # injection surface.
                $severity = "Hint"
                $risk = "Task runs PowerShell as $systemLabel - whoever can change a script it loads controls what runs as $systemLabel on every computer in scope. That was not checked"
            } elseif ($isPrivilegedAccount) {
                # An operator account: a hint, as an operator is elsewhere (user decision).
                $severity = "Hint"
                $risk = "Task runs as $accountSubject"
            } elseif ($riskyPathApplies) {
                # Any other account: whoever puts a file there runs code as that account on
                # every computer in scope - and as whoever logs on, for a task that runs as
                # the user.
                $severity = "Hint"
                $risk = "Task runs as $runAsLabel $riskyPathText as that account"
            } elseif ($hasUNCPath) {
                $severity = "Hint"
                $risk = "Task uses UNC path - whoever can write that share, or answer for its server name, controls what runs as the account the task uses. The permissions of the share were not checked"
            } elseif ($cmdTruncation -and $cmdTruncationAccess -ne 'None') {
                # A directory of $Script:RiskyPaths is reported by the branches above, which
                # name the right; what reaches this one is a directory nobody measured.
                $severity = "Hint"
                $risk = "Task hands cmd.exe the unquoted path $($cmdTruncation.Program) - cmd.exe starts $($cmdTruncation.Candidate).exe, .bat or .cmd if one exists, as $runAsLabel. Who may create files in $($cmdTruncation.Directory) was not checked"
            } elseif ($isSystemAccount) {
                $severity = "Hint"
                $risk = "Task runs as $systemLabel"
            }

            # Item-level targeting narrows the computers in scope to those its filters select
            # (Microsoft, Preference Item-Level Targeting). Shown, not evaluated: whether a
            # computer matches is decided on the computer.
            $itemTargeting = @(ConvertTo-GPOItemTargetingText -ItemNode $taskNode)
            if ($itemTargeting.Count -gt 0 -and $risk) {
                $risk = $risk.Replace('on every computer in scope', 'on the computers in scope its item-level targeting selects')
            }

            # A task registered disabled runs nothing until somebody enables it: the analysis
            # above says what it would do, not what it does. A note, its rows without a
            # verdict, as those of a policy that reaches no computer.
            $taskDisabled = Test-GPOTaskDisabled -TaskNode $taskNode
            if ($taskDisabled) {
                $severity = 'Note'
                $risk = if ($risk) { "Disabled - none of its triggers fire. Once enabled: $risk" } else { 'Disabled - none of its triggers fire' }
            }

            # When the task runs, one line per trigger: time, interval, days, repetition and
            # end - see ConvertTo-GPOTaskTriggerText.
            $trigger = @(ConvertTo-GPOTaskTriggerText -TaskNode $taskNode)

            # Build display object with only user-relevant properties
            # Internal analysis flags (Is*/Has*) are used above for severity but not displayed
            # _Severity and _Risk are internal transport properties (removed before Show-Object)
            $taskProps = [ordered]@{
                GPOName    = $GPOName
                # The display name alone does not find the policy's folder.
                GPOGUID    = $GPOGUID
                GPOPath    = $GPOPath
                SourceFile = Get-GPORelativePath -Path $FilePath
                TaskName   = $taskName
                Command    = $fullCommand
                RunAs      = $runAs
                Context    = $context
                Action     = $action
                Trigger    = $trigger
                _Severity  = $severity
                _Risk      = $risk
            }
            if ($taskDisabled) { $taskProps['_adPEASContext'] = 'NotAssessed' }
            if ($itemTargeting.Count -gt 0) { $taskProps['itemTargeting'] = $itemTargeting }

            # What the task is for, in the words of whoever set it up: the description of the
            # task itself - the General tab, RegistrationInfo/Description in a v2 task and the
            # comment attribute in a v1 one - and the Description on the item's Common tab.
            # Two boxes in the editor, two rows here; a row only where the box holds text.
            $taskDescriptionText = ''
            if ($taskNode.Properties -and $taskNode.Properties.Task -and $taskNode.Properties.Task.RegistrationInfo) {
                $taskDescriptionText = [string]$taskNode.Properties.Task.RegistrationInfo.Description
            } elseif ($taskNode.Properties) {
                $taskDescriptionText = [string]$taskNode.Properties.GetAttribute('comment')
            }
            $taskDescription = ConvertTo-GPOTextRow -Text $taskDescriptionText
            if ($null -ne $taskDescription) { $taskProps['TaskDescription'] = $taskDescription }
            $itemDescription = ConvertTo-GPOTextRow -Text ([string]$taskNode.GetAttribute('desc'))
            if ($null -ne $itemDescription) { $taskProps['itemDescription'] = $itemDescription }

            # The program path carries the UNC card where the task runs as SYSTEM, an operator
            # or a Tier 0 account from a share (gpo_task_unc_card). It is yellow on every task
            # (GPO_TASK_FIELD_SEVERITY), and red where a directory every user may write by
            # Windows default makes the task a finding (gpo_task_command_finding).
            if ($isElevatedAccount -and $hasUNCPath) { $taskProps['_UNCCard'] = $true }
            if ($riskyPathFinding) { $taskProps['_CommandSeverity'] = 'Finding' }

            # The account the task runs as, coloured by its privilege, as an identity is
            # elsewhere: a Tier 0 account red, an operator account and the machine's own
            # accounts - SYSTEM, LOCAL SERVICE, NETWORK SERVICE - yellow, anything else not at
            # all (gpo_task_runas_*).
            if ($isTier0Account) {
                $taskProps['_RunAsSeverity'] = 'Finding'
            } elseif ($runAsCategory -eq 'Operator' -or $isSystemAccount) {
                $taskProps['_RunAsSeverity'] = 'Hint'
            }

            # A fact about the program path, not a severity. Measured on Windows 11: the Task
            # Scheduler service quotes the program path itself when it builds the command
            # line. A task whose Exec action named "...\a b\real.exe" without quotes started
            # real.exe with the command line "...\a b\real.exe", with and without arguments,
            # and an a.exe planted at the truncated path never ran - the truncation hijack of
            # an unquoted service ImagePath does not happen here.
            # The statement is written only when it holds, so the attribute is absent on every
            # other task and the card cannot attach itself to one. Every action is asked.
            $unquotedPrograms = @($allCommands | Where-Object { $_ -match '\s' -and $_ -notmatch '^".*"$' })
            if ($unquotedPrograms.Count -gt 0) {
                $taskProps['gpoTaskUnquotedPath'] = 'The program path contains a space and is not quoted. The Task Scheduler quotes the program path itself when it starts the task, so this is not the truncation hijack of an unquoted service ImagePath - it only matters where the same string is handed to a shell, for example copied into a cmd.exe command line or a service definition'
            }

            # The case where it is handed to a shell: cmd.exe /c with such a path. Written
            # whatever the severity ladder chose as the headline, like the statement above,
            # and with the right a user holds where the truncated program would have to go -
            # GPO_TASK_CMD_UNQUOTED_PATH reads the colour off that wording.
            # Short, as a row on the console: the program is on the Command row above, and the
            # right is the Windows default of the directory - the card says so.
            if ($cmdTruncation) {
                $cmdWhere = 'who may create it was not checked'
                if ($cmdTruncationAccess -eq 'None') {
                    $cmdWhere = 'only administrators can create it'
                } elseif ($cmdTruncationAccess -eq 'Change') {
                    $cmdWhere = 'every user may change files there'
                } elseif ($cmdTruncationAccess -eq 'Add') {
                    $cmdWhere = 'every user may add files there'
                }
                $taskProps['gpoTaskCmdUnquotedPath'] = "cmd.exe splits the path at the space: $($cmdTruncation.Candidate).exe/.bat/.cmd runs if present - $cmdWhere"
            }

            $task = [PSCustomObject]$taskProps

            $tasks += $task
        }

        return $tasks
    } catch {
        Write-Log "[Parse-ScheduledTasksXML] Error parsing $FilePath : $_"
        Register-SYSVOLFileGap -Path $FilePath -ErrorRecord $_
        return $null
    }
}

<#
.SYNOPSIS
    Returns what cmd.exe /c (or /k) starts when it is handed a program path with a space
    and no quotes, or $null.

.DESCRIPTION
    The program field of an Exec action is quoted by the Task Scheduler itself (measured on
    Windows 11), so a space there splits nothing. A command line handed to
    cmd.exe is different: cmd.exe splits it at the first space and starts the first token,
    trying the executable extensions in turn. "cmd.exe /c C:\Tools\My App\run.bat" starts
    C:\Tools\My.exe, .bat or .cmd if one exists - in the account the task runs as.

    Only an absolute program path counts: a bare name is looked up through PATH and has no
    truncated form. The intended program is the shortest prefix that ends in an executable
    extension and is followed by a blank or the end of the line.

.OUTPUTS
    [PSCustomObject] with Program (the intended path), Candidate (the truncated path
    cmd.exe tries) and Directory (where the candidate would have to be created), or $null.
#>
function Get-CmdUnquotedTruncation {
    [CmdletBinding()]
    param(
        [string]$Command,
        [string]$Arguments
    )

    if ([string]::IsNullOrWhiteSpace($Command) -or [string]::IsNullOrWhiteSpace($Arguments)) { return $null }

    # cmd.exe in any of its spellings, quoted or not
    $program = $Command.Trim().Trim('"')
    if ($program -notmatch '(?i)(^|\\)cmd(\.exe)?$' -and $program -notmatch '(?i)^%ComSpec%$') { return $null }

    if ($Arguments -notmatch '(?i)^\s*/[ck]\s+(?<line>\S.*)$') { return $null }
    $line = $Matches['line']

    # Quoted, cmd.exe takes the path whole
    if ($line.StartsWith('"')) { return $null }

    if ($line -notmatch '(?i)^(?<prog>(?:[a-z]:|\\\\)[^"]*?\.(?:exe|bat|cmd|com|vbs|vbe|js|jse|wsf|ps1))(?:\s|$)') { return $null }
    $intended = $Matches['prog']
    $firstBlank = $intended.IndexOf(' ')
    if ($firstBlank -lt 0) { return $null }

    $candidate = $intended.Substring(0, $firstBlank)
    $lastSeparator = $candidate.LastIndexOf([char]0x5C)
    if ($lastSeparator -lt 0) { return $null }

    return [PSCustomObject]@{
        Program   = $intended
        Candidate = $candidate
        Directory = $candidate.Substring(0, $lastSeparator + 1)
    }
}

<#
.SYNOPSIS
    Returns the UNC paths a task's Exec actions name - the program and whatever is handed
    to it.

.DESCRIPTION
    The program field is one path. The Task Scheduler quotes it itself, so a UNC program
    with a space in its name is still a single path. The argument line is split the way a
    command line is: a quoted run stays together, and a UNC path inside a token such as
    -File:\\fs01\x.ps1 or /config=\\fs01\x.xml is cut out of it.

    Device paths are not network paths. \\?\C:\... names a local file and \\.\pipe\... a
    pipe; neither counts as a UNC path, or a SYSTEM task with a long local path would fall
    under the share-write finding. \\?\UNC\server\share\... is the long form of
    \\server\share\... and comes back in the short one.

.PARAMETER Pairs
    The Exec actions of a task, as Parse-ScheduledTasksXML collects them: objects with
    Command and Arguments.

.OUTPUTS
    [string] per distinct path, each naming at least \\host\share. Nothing if there is no
    UNC path.
#>
function Get-TaskUNCPaths {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$Pairs
    )

    $candidates = @()
    foreach ($pair in @($Pairs)) {
        if ($null -eq $pair) { continue }

        $program = ([string]$pair.Command).Trim().Trim('"')
        if ($program) { $candidates += $program }

        $argumentLine = [string]$pair.Arguments
        if ($argumentLine) {
            foreach ($token in [regex]::Matches($argumentLine, '"([^"]*)"|''([^'']*)''|(\S+)')) {
                # Exactly one of the three groups takes part in a match; the others are
                # empty strings.
                $candidates += ($token.Groups[1].Value + $token.Groups[2].Value + $token.Groups[3].Value)
            }
        }
    }

    $seen = @{}
    foreach ($candidate in $candidates) {
        $at = $candidate.IndexOf('\\')
        if ($at -lt 0) { continue }
        $uncPath = $candidate.Substring($at).TrimEnd(',', ';')

        if ($uncPath -match '^\\\\\?\\UNC\\(.+)$') {
            $uncPath = '\\' + $Matches[1]
        } elseif ($uncPath -match '^\\\\[?.]\\') {
            continue
        }

        if ($uncPath -notmatch '^\\\\[^\\]+\\[^\\]+') { continue }

        $pathKey = $uncPath.ToLowerInvariant()
        if ($seen.ContainsKey($pathKey)) { continue }
        $seen[$pathKey] = $true
        $uncPath
    }
}

# =============================================================================
# When a task runs: its triggers, decoded
# =============================================================================
#
# Two formats. A Task (Scheduled Task, at least Windows XP) carries v1 triggers as
# attributes of <Properties><Triggers><Trigger> (MS-GPPREF, Task Inner Element); a TaskV2
# or ImmediateTaskV2 carries the Task Scheduler 2.0 XML below <Properties><Task><Triggers>.
# An ImmediateTask carries none: it runs when the policy applies.
#
# Read as text, never through [datetime]: a boundary keeps the wall clock and the zone it
# was written with, and no host calendar can turn its year into another one.

<#
.SYNOPSIS
    The child elements of an XML node with one local name - namespace or none.

.NOTES
    Internal helper function
#>
function Get-GPOTaskXmlChild {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$false)] [AllowNull()] $Node,
        [Parameter(Mandatory=$true)] [string]$Name
    )

    if (-not $Node) { return }
    foreach ($child in @($Node.ChildNodes)) {
        if ($child -is [System.Xml.XmlElement] -and $child.LocalName -eq $Name) { $child }
    }
}

<#
.SYNOPSIS
    The trimmed text of the first child element of that name, or ''.

.NOTES
    Internal helper function
#>
function Get-GPOTaskXmlText {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory=$false)] [AllowNull()] $Node,
        [Parameter(Mandatory=$true)] [string]$Name
    )

    $child = @(Get-GPOTaskXmlChild -Node $Node -Name $Name)[0]
    if ($child) { return ([string]$child.InnerText).Trim() }
    return ''
}

<#
.SYNOPSIS
    An XML duration (PT15M, P1D, PT1H30M) as words: "15 minutes", "1 day", "1 hour 30 minutes".

.NOTES
    Internal helper function
#>
function Format-GPOTaskDuration {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory=$false)] [AllowEmptyString()] [string]$Value
    )

    if (-not $Value) { return '' }
    $span = $null
    try { $span = [System.Xml.XmlConvert]::ToTimeSpan($Value) } catch { return $Value }

    $parts = @()
    foreach ($unit in @(@{ N = [int][Math]::Floor($span.TotalDays); W = 'day' }, @{ N = $span.Hours; W = 'hour' },
                        @{ N = $span.Minutes; W = 'minute' }, @{ N = $span.Seconds; W = 'second' })) {
        if ($unit.N -gt 0) { $parts += "$($unit.N) $($unit.W)$(if ($unit.N -ne 1) { 's' })" }
    }
    if ($parts.Count -eq 0) { return '0 minutes' }
    return ($parts -join ' ')
}

<#
.SYNOPSIS
    A StartBoundary or EndBoundary taken apart: date, time with its zone, the whole as
    text, and whether it is a Preferences variable such as %LocalTimeXmlEx%, which the
    client fills in with the moment it applies the policy.

.NOTES
    Internal helper function
#>
function Split-GPOTaskBoundary {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$false)] [AllowEmptyString()] [string]$Value
    )

    $result = [PSCustomObject]@{ Date = ''; Time = ''; Text = $Value; IsVariable = ($Value -match '^%[^%]+%$') }
    if ($Value -match '^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})?$') {
        # A bound with a zone is an instant, written the way adPEAS labels one, so the
        # report shows it in its own zone. One without is the wall clock of each client
        # that runs the task - no instant, and said so rather than read as the scan host's.
        $zone = ' (client local time)'
        if ($Matches[5] -eq 'Z') { $zone = ' UTC' } elseif ($Matches[5]) { $zone = " UTC$($Matches[5])" }
        $result.Date = $Matches[1]
        $result.Time = "$($Matches[2])$zone"
        $result.Text = "$($Matches[1]) $($Matches[2])$zone"
    }
    return $result
}

<#
.SYNOPSIS
    Names joined for a trigger text, with the whole set left out: "in January, July", and
    nothing for every month.

.NOTES
    Internal helper function
#>
function Join-GPOTaskNames {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory=$false)] [AllowEmptyCollection()] [string[]]$Name = @(),
        [Parameter(Mandatory=$false)] [int]$All = 0,
        [Parameter(Mandatory=$false)] [string]$Prefix = ''
    )

    $names = @($Name | Where-Object { $_ })
    if ($names.Count -eq 0 -or ($All -gt 0 -and $names.Count -ge $All)) { return '' }
    return "$Prefix$($names -join ', ')"
}

<#
.SYNOPSIS
    One Task Scheduler 2.0 trigger as a line: what fires it, when, how often, until when.

.DESCRIPTION
    TimeTrigger, CalendarTrigger (by day, by week, by month, by weekday of the month),
    BootTrigger, LogonTrigger, IdleTrigger, EventTrigger, RegistrationTrigger and
    SessionStateChangeTrigger, each followed by what the common elements add: Delay,
    RandomDelay, Repetition, EndBoundary, and a disabled trigger marked as such.

    A TimeTrigger whose start is a Preferences variable fires the moment the policy is
    applied - that is how an immediate task is written - and a RegistrationTrigger fires
    when the policy registers the task. Preference items are rewritten at every Group Policy
    refresh unless Apply once is set, so both run again each time: Reapply says which.

.NOTES
    Internal helper function
#>
function ConvertFrom-GPOTaskTriggerV2 {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory=$true)] $Trigger,
        [Parameter(Mandatory=$true)] [string]$Reapply
    )

    $start = Split-GPOTaskBoundary -Value (Get-GPOTaskXmlText -Node $Trigger -Name 'StartBoundary')
    # The time goes with its date: with a zone the two are one instant, which the report
    # shows in its time mode, and a time without a date could not be converted.
    $at = ''
    $starting = ''
    if ($start.Date -and $start.Time) {
        $starting = ", starting $($start.Text)"
    } elseif ($start.Time) {
        $at = " at $($start.Time)"
    } elseif ($start.Date) {
        $starting = ", starting $($start.Date)"
    }
    $weekNames = @{ '1' = 'first'; '2' = 'second'; '3' = 'third'; '4' = 'fourth'; 'Last' = 'last' }

    $text = switch ($Trigger.LocalName) {
        'TimeTrigger' {
            if ($start.IsVariable) { "When the policy applies, $Reapply" }
            elseif ($start.Text) { "Once at $($start.Text)" }
            else { 'Once' }
        }
        'CalendarTrigger' {
            $byDay = @(Get-GPOTaskXmlChild -Node $Trigger -Name 'ScheduleByDay')[0]
            $byWeek = @(Get-GPOTaskXmlChild -Node $Trigger -Name 'ScheduleByWeek')[0]
            $byMonth = @(Get-GPOTaskXmlChild -Node $Trigger -Name 'ScheduleByMonth')[0]
            $byWeekday = @(Get-GPOTaskXmlChild -Node $Trigger -Name 'ScheduleByMonthDayOfWeek')[0]
            if ($byDay) {
                $every = 0; [void][int]::TryParse((Get-GPOTaskXmlText -Node $byDay -Name 'DaysInterval'), [ref]$every)
                $(if ($every -gt 1) { "Every $every days" } else { 'Daily' }) + $at + $starting
            } elseif ($byWeek) {
                $every = 0; [void][int]::TryParse((Get-GPOTaskXmlText -Node $byWeek -Name 'WeeksInterval'), [ref]$every)
                $days = @(@(Get-GPOTaskXmlChild -Node $byWeek -Name 'DaysOfWeek')[0].ChildNodes | Where-Object { $_ -is [System.Xml.XmlElement] } | ForEach-Object { $_.LocalName })
                $(if ($every -gt 1) { "Every $every weeks" } else { 'Weekly' }) + (Join-GPOTaskNames -Name $days -Prefix ' on ') + $at + $starting
            } elseif ($byMonth) {
                $daysOfMonth = @(Get-GPOTaskXmlChild -Node @(Get-GPOTaskXmlChild -Node $byMonth -Name 'DaysOfMonth')[0] -Name 'Day' | ForEach-Object { ([string]$_.InnerText).Trim() })
                $months = @(@(Get-GPOTaskXmlChild -Node $byMonth -Name 'Months')[0].ChildNodes | Where-Object { $_ -is [System.Xml.XmlElement] } | ForEach-Object { $_.LocalName })
                # <Day>Last</Day> is the last day of each month, whatever its number.
                $onDays = Join-GPOTaskNames -Name @($daysOfMonth | Where-Object { $_ -ne 'Last' }) -Prefix ' on day '
                if ($daysOfMonth -contains 'Last') { $onDays = $(if ($onDays) { "$onDays and the last day" } else { ' on the last day' }) }
                'Monthly' + $onDays + $at + (Join-GPOTaskNames -Name $months -All 12 -Prefix ' in ') + $starting
            } elseif ($byWeekday) {
                $weeks = @(Get-GPOTaskXmlChild -Node @(Get-GPOTaskXmlChild -Node $byWeekday -Name 'Weeks')[0] -Name 'Week' | ForEach-Object {
                    $week = ([string]$_.InnerText).Trim(); if ($weekNames.ContainsKey($week)) { $weekNames[$week] } else { $week } })
                $days = @(@(Get-GPOTaskXmlChild -Node $byWeekday -Name 'DaysOfWeek')[0].ChildNodes | Where-Object { $_ -is [System.Xml.XmlElement] } | ForEach-Object { $_.LocalName })
                $months = @(@(Get-GPOTaskXmlChild -Node $byWeekday -Name 'Months')[0].ChildNodes | Where-Object { $_ -is [System.Xml.XmlElement] } | ForEach-Object { $_.LocalName })
                'Monthly' + (Join-GPOTaskNames -Name $weeks -Prefix ' on the ') + (Join-GPOTaskNames -Name $days -Prefix ' ') + $at + (Join-GPOTaskNames -Name $months -All 12 -Prefix ' in ') + $starting
            } else {
                'On a calendar schedule' + $at + $starting
            }
        }
        'BootTrigger' { 'At startup' }
        'LogonTrigger' {
            $user = Get-GPOTaskXmlText -Node $Trigger -Name 'UserId'
            if ($user) { "At logon of $user" } else { 'At logon of any user' }
        }
        'IdleTrigger' { 'When the computer is idle' }
        'EventTrigger' {
            # The subscription is an event query; its path and filter say which event.
            $query = Get-GPOTaskXmlText -Node $Trigger -Name 'Subscription'
            $where = ''
            if ($query -match '(?i)Path="([^"]+)"') { $where = $Matches[1] }
            if ($query -match '(?i)EventID=(\d+)') { $where = "$where, event $($Matches[1])".TrimStart(', ') }
            if ($where) { "On an event: $where" } else { 'On an event' }
        }
        'RegistrationTrigger' { "When the policy registers the task, $Reapply" }
        'SessionStateChangeTrigger' {
            $states = @{ ConsoleConnect = 'console connect'; ConsoleDisconnect = 'console disconnect'; RemoteConnect = 'remote connect'
                         RemoteDisconnect = 'remote disconnect'; SessionLock = 'session lock'; SessionUnlock = 'session unlock' }
            $change = Get-GPOTaskXmlText -Node $Trigger -Name 'StateChange'
            $label = if ($states.ContainsKey($change)) { $states[$change] } else { 'session state change' }
            $user = Get-GPOTaskXmlText -Node $Trigger -Name 'UserId'
            "On $label of $(if ($user) { $user } else { 'any user' })"
        }
        default { "On a $($Trigger.LocalName)" }
    }

    $delay = Format-GPOTaskDuration -Value (Get-GPOTaskXmlText -Node $Trigger -Name 'Delay')
    if ($delay) { $text += ", delayed by $delay" }
    $random = Format-GPOTaskDuration -Value (Get-GPOTaskXmlText -Node $Trigger -Name 'RandomDelay')
    if ($random) { $text += ", random delay up to $random" }

    $repetition = @(Get-GPOTaskXmlChild -Node $Trigger -Name 'Repetition')[0]
    $interval = Format-GPOTaskDuration -Value (Get-GPOTaskXmlText -Node $repetition -Name 'Interval')
    if ($interval) {
        $duration = Format-GPOTaskDuration -Value (Get-GPOTaskXmlText -Node $repetition -Name 'Duration')
        $text += ", repeated every $interval " + $(if ($duration) { "for $duration" } else { 'indefinitely' })
    }

    $end = Split-GPOTaskBoundary -Value (Get-GPOTaskXmlText -Node $Trigger -Name 'EndBoundary')
    if ($end.Text -and -not $end.IsVariable) { $text += ", until $($end.Text)" }

    if ((Get-GPOTaskXmlText -Node $Trigger -Name 'Enabled') -eq 'false') { $text += ' (trigger disabled)' }
    return $text
}

<#
.SYNOPSIS
    One v1 trigger of a Task (Scheduled Task, at least Windows XP) as a line.

.DESCRIPTION
    The attributes of MS-GPPREF's Trigger element: type (ONCE, DAILY, WEEKLY, MONTHLY,
    IDLE, STARTUP, LOGON), startHour and startMinutes - UTC, the specification says - the
    begin and end date, interval in days, weeks or months, days as a weekday mask (1 Sunday
    to 64 Saturday), months as a month mask (1 January to 2048 December), week as the
    position in the month, and minutesInterval with minutesDuration for a repetition. A
    MONTHLY trigger without week names days of the month, read as Task Scheduler 1.0
    stores them: day n in bit n-1.

.NOTES
    Internal helper function
#>
function ConvertFrom-GPOTaskTriggerV1 {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory=$true)] $Trigger
    )

    $number = {
        param([string]$Name)
        $value = 0
        [void][int]::TryParse([string]$Trigger.GetAttribute($Name), [ref]$value)
        $value
    }
    $type = ([string]$Trigger.GetAttribute('type')).ToUpper()
    $time = ''
    if ([string]$Trigger.GetAttribute('startHour') -ne '') { $time = '{0:D2}:{1:D2} UTC' -f (& $number 'startHour'), (& $number 'startMinutes') }
    $begin = ''
    if ((& $number 'beginYear') -gt 0) { $begin = '{0:D4}-{1:D2}-{2:D2}' -f (& $number 'beginYear'), (& $number 'beginMonth'), (& $number 'beginDay') }
    # As in the v2 trigger: the time with its date is one instant the report can convert.
    $at = ''
    $startText = $begin
    if ($begin -and $time) { $startText = "$begin $time" } elseif ($time) { $at = " at $time" }
    $every = & $number 'interval'

    $dayNames = @('Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday')
    $monthNames = @('January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December')
    $dayMask = & $number 'days'
    $monthMask = & $number 'months'
    $weekdays = @(for ($i = 0; $i -lt 7; $i++) { if ($dayMask -band (1 -shl $i)) { $dayNames[$i] } })
    $months = @(for ($i = 0; $i -lt 12; $i++) { if ($monthMask -band (1 -shl $i)) { $monthNames[$i] } })
    $inMonths = Join-GPOTaskNames -Name $months -All 12 -Prefix ' in '
    $starting = if ($startText) { ", starting $startText" } else { '' }

    $text = switch ($type) {
        'ONCE'    { "Once$(if ($startText) { " at $startText" })$at" }
        'DAILY'   { $(if ($every -gt 1) { "Every $every days" } else { 'Daily' }) + $at + $starting }
        'WEEKLY'  { $(if ($every -gt 1) { "Every $every weeks" } else { 'Weekly' }) + (Join-GPOTaskNames -Name $weekdays -Prefix ' on ') + $at + $starting }
        'MONTHLY' {
            $week = ([string]$Trigger.GetAttribute('week')).ToLower()
            if ($week) {
                "Monthly on the $week" + (Join-GPOTaskNames -Name $weekdays -Prefix ' ') + $at + $inMonths + $starting
            } else {
                $daysOfMonth = @(for ($i = 0; $i -lt 31; $i++) { if ($dayMask -band (1L -shl $i)) { [string]($i + 1) } })
                'Monthly' + (Join-GPOTaskNames -Name $daysOfMonth -Prefix ' on day ') + $at + $inMonths + $starting
            }
        }
        'IDLE'    { 'When the computer is idle' + $(if ((& $number 'idleMinute') -gt 0) { " for $(& $number 'idleMinute') minutes" }) }
        'STARTUP' { 'At startup' }
        'LOGON'   { 'At logon of any user' }
        default   { "On a trigger of type $type" }
    }

    $repeat = & $number 'minutesInterval'
    if ($repeat -gt 0) {
        $for = & $number 'minutesDuration'
        $text += ", repeated every $repeat minutes" + $(if ($for -gt 0) { " for $for minutes" } else { '' })
    }
    if ([string]$Trigger.GetAttribute('hasEndDate') -eq '1' -and (& $number 'endMonth') -gt 0) {
        $text += ', until {0:D4}-{1:D2}-{2:D2}' -f (& $number 'endYear'), (& $number 'endMonth'), (& $number 'endDay')
    }
    return $text
}

<#
.SYNOPSIS
    Whether a Scheduled Tasks preference item registers its task disabled.

.DESCRIPTION
    A Task carries enabled="0" on its Properties, a TaskV2 or ImmediateTaskV2 Enabled false
    in the Settings of the task XML it embeds. The task is registered, and none of its
    triggers fire until somebody enables it. An ImmediateTask has no such switch.

.OUTPUTS
    [bool]

.NOTES
    Internal helper function
#>
function Test-GPOTaskDisabled {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory=$true)] $TaskNode
    )

    $kind = [string]$TaskNode.LocalName
    $properties = @(Get-GPOTaskXmlChild -Node $TaskNode -Name 'Properties')[0]
    if ($kind -eq 'Task') {
        return [bool]($properties -and [string]$properties.GetAttribute('enabled') -eq '0')
    }
    if ($kind -eq 'ImmediateTask') { return $false }
    $taskXml = @(Get-GPOTaskXmlChild -Node $properties -Name 'Task')[0]
    return ((Get-GPOTaskXmlText -Node @(Get-GPOTaskXmlChild -Node $taskXml -Name 'Settings')[0] -Name 'Enabled') -eq 'false')
}

<#
.SYNOPSIS
    When a Scheduled Tasks preference item runs its task: one line per trigger.

.DESCRIPTION
    A disabled task says so first - none of its triggers fire. An ImmediateTask, and an
    ImmediateTaskV2 without a trigger, runs when the policy applies. Preference items are
    rewritten at every Group Policy refresh (Microsoft, Configure Common Options), so a task
    that runs when it is applied or registered runs again at every refresh - unless the
    item is set to Apply once and do not reapply, which the file records as FilterRunOnce.
    A task with no trigger at all runs only when someone starts it.

.OUTPUTS
    [string[]]

.NOTES
    Internal helper function
#>
function ConvertTo-GPOTaskTriggerText {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)] $TaskNode
    )

    $kind = [string]$TaskNode.LocalName
    $properties = @(Get-GPOTaskXmlChild -Node $TaskNode -Name 'Properties')[0]
    $runOnce = @(Get-GPOTaskXmlChild -Node @(Get-GPOTaskXmlChild -Node $TaskNode -Name 'Filters')[0] -Name 'FilterRunOnce').Count -gt 0
    $reapply = if ($runOnce) { 'once only (Apply once and do not reapply)' } else { 'again at every Group Policy refresh' }

    $texts = @()
    if ($kind -eq 'Task') {
        foreach ($trigger in @(Get-GPOTaskXmlChild -Node @(Get-GPOTaskXmlChild -Node $properties -Name 'Triggers')[0] -Name 'Trigger')) {
            $texts += ConvertFrom-GPOTaskTriggerV1 -Trigger $trigger
        }
    } elseif ($kind -eq 'ImmediateTask') {
        $texts += "When the policy applies, $reapply"
    } else {
        $taskXml = @(Get-GPOTaskXmlChild -Node $properties -Name 'Task')[0]
        $triggersNode = @(Get-GPOTaskXmlChild -Node $taskXml -Name 'Triggers')[0]
        foreach ($trigger in @(if ($triggersNode) { $triggersNode.ChildNodes | Where-Object { $_ -is [System.Xml.XmlElement] } })) {
            $texts += ConvertFrom-GPOTaskTriggerV2 -Trigger $trigger -Reapply $reapply
        }
        if ($texts.Count -eq 0 -and $kind -eq 'ImmediateTaskV2') { $texts += "When the policy applies, $reapply" }
    }

    if ($texts.Count -eq 0) { $texts += 'No trigger - runs only when someone starts it' }
    if (Test-GPOTaskDisabled -TaskNode $TaskNode) { $texts = @('Task disabled - none of its triggers fire') + $texts }
    return $texts
}

<#
.SYNOPSIS
    The item-level targeting of a Group Policy Preferences item, one line per filter.

.DESCRIPTION
    The Filters element of the item holds one element per condition - FilterGroup,
    FilterOrgUnit, FilterComputer, FilterWmi and the rest - each with bool (AND or OR,
    joining it to the one before) and not="1" for a negated condition. A FilterCollection
    groups conditions and is written in brackets. FilterRunOnce is no condition but the
    "Apply once" option, and is said by ConvertTo-GPOTaskTriggerText.

.PARAMETER ItemNode
    The preference item element (a TaskV2, ImmediateTaskV2, ...).

.OUTPUTS
    [string[]] - empty where the item has no targeting.

.NOTES
    Internal helper function
#>
function ConvertTo-GPOItemTargetingText {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory=$false)] [AllowNull()] $ItemNode
    )

    $filters = @(Get-GPOTaskXmlChild -Node $ItemNode -Name 'Filters')[0]
    if (-not $filters) { return @() }
    $conditions = @(@($filters.ChildNodes) | Where-Object { $_ -is [System.Xml.XmlElement] -and $_.LocalName -ne 'FilterRunOnce' })
    return @(Format-GPOTargetingCondition -Condition $conditions)
}

<#
.SYNOPSIS
    One line per targeting condition: "and not Group CONTOSO\Kiosks".

.NOTES
    Internal helper function
#>
function Format-GPOTargetingCondition {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory=$false)] [AllowEmptyCollection()] [object[]]$Condition = @()
    )

    $lines = @()
    $first = $true
    foreach ($node in @($Condition)) {
        $text = ''
        if (-not $first) { $text = if ([string]$node.GetAttribute('bool') -ieq 'OR') { 'or ' } else { 'and ' } }
        if ([string]$node.GetAttribute('not') -eq '1') { $text += 'not ' }
        $kind = $node.LocalName -replace '^Filter', ''
        if ($kind -eq 'Collection') {
            $inner = @(@($node.ChildNodes) | Where-Object { $_ -is [System.Xml.XmlElement] })
            $text += '(' + (@(Format-GPOTargetingCondition -Condition $inner) -join ' ') + ')'
        } else {
            $value = ''
            foreach ($name in @('name', 'query', 'value', 'key', 'path')) {
                $candidate = [string]$node.GetAttribute($name)
                if ($candidate) { $value = $candidate; break }
            }
            if (-not $value) {
                $value = (@(@($node.Attributes) | Where-Object { $_.Name -notin @('bool', 'not') } |
                    ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ', ')
            }
            $text += $(if ($value) { "$kind $value" } else { $kind })
        }
        $lines += $text
        $first = $false
    }
    return $lines
}
