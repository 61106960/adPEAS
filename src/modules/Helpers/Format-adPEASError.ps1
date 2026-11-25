# The message of a caught error with the function and line it came from. A check's catch
# prints why it could not finish, and the message alone does not say where. Only the file's
# name is kept: a report is shared, and the path carries the local user name.
function Format-adPEASError {
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        $ErrorRecord
    )

    $text = [string]$ErrorRecord
    if ($ErrorRecord -isnot [System.Management.Automation.ErrorRecord]) { return $text }

    # The stack trace is localised ("at X, file: line 5", "bei X, Datei: Zeile 5"), so only
    # the name between its first word and the comma is read; <ScriptBlock> frames are skipped.
    $function = $null
    foreach ($frame in ([string]$ErrorRecord.ScriptStackTrace -split "`r?`n")) {
        if ($frame -match '^\S+\s+([^<\s,][^\s,]*),') { $function = $Matches[1]; break }
    }

    $where = @()
    if ($function) { $where += $function }
    $invocation = $ErrorRecord.InvocationInfo
    if ($invocation -and $invocation.ScriptLineNumber -gt 0) {
        if ($invocation.ScriptName) {
            $where += "$([System.IO.Path]::GetFileName($invocation.ScriptName)):$($invocation.ScriptLineNumber)"
        } else {
            $where += "line $($invocation.ScriptLineNumber)"
        }
    }

    if ($where.Count -eq 0) { return $text }
    return "$text [at $($where -join ', ')]"
}
