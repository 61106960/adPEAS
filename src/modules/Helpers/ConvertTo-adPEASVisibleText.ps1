# Text read from the directory, from SYSVOL or from a web server is printed to a terminal that
# acts on the control characters in it: an escape sequence in a description hides or rewrites
# the lines around it, sets the window title or writes to the clipboard, and a text report
# keeps it for every later "type". What adPEAS prints passes through here first.

# C0 without tab and line feed, DEL and C1 - U+009B alone introduces a control sequence. A
# carriage return is left where it ends a line; alone it returns to the start of the line,
# and what follows overwrites it.
$Script:ControlCharacterRegex = [regex]::new('[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]|\r(?!\n)')
$Script:ControlCharacterEvaluator = [System.Text.RegularExpressions.MatchEvaluator] {
    param($Match)
    '\x{0:X2}' -f [int][char]$Match.Value
}

<#
.SYNOPSIS
    Replaces the control characters of a text by their visible escape, ESC as \x1B.
.DESCRIPTION
    For text on its way to the console or the text report. Tab and line breaks stay. The
    colours adPEAS itself prints are added after this step, never passed through it.
.PARAMETER Text
    The text.
.EXAMPLE
    ConvertTo-adPEASVisibleText $user.description
.OUTPUTS
    [string]
#>
function ConvertTo-adPEASVisibleText {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $false, Position = 0)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Text
    )

    if (-not $Text -or -not $Script:ControlCharacterRegex.IsMatch($Text)) { return $Text }
    return $Script:ControlCharacterRegex.Replace($Text, $Script:ControlCharacterEvaluator)
}

<#
.SYNOPSIS
    Write-Warning for a message that carries text adPEAS did not write itself.
.DESCRIPTION
    A name, a path or an error message can hold what someone else put into the directory or
    a server's answer. Used for every warning that is not a fixed text.
.PARAMETER Message
    The warning.
.EXAMPLE
    Write-adPEASWarning "[Get-ObjectACL] Object not found: $Identity"
#>
function Write-adPEASWarning {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [AllowEmptyString()]
        [string]$Message
    )

    Write-Warning (ConvertTo-adPEASVisibleText $Message)
}
