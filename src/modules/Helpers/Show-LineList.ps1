<#
.SYNOPSIS
    Shows a list one line per item, cut short on the console only.
.DESCRIPTION
    The console and the text report show the first -First lines and "... and N more"; the
    HTML and JSON reports carry every line, so a reader of the report learns which ones.
.PARAMETER Item
    The lines, in the order to show them.
.PARAMETER Class
    The class of every line.
.PARAMETER First
    How many lines the console shows. Default 10.
.EXAMPLE
    Show-LineList -Item @($paths | ForEach-Object { "  not read: $_" }) -Class Hint
#>
function Show-LineList {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [string[]]$Item,

        [Parameter(Mandatory = $false)]
        [ValidateSet('Finding', 'Hint', 'Note', 'Secure', 'Standard')]
        [string]$Class = 'Standard',

        [Parameter(Mandatory = $false)]
        [int]$First = 10
    )

    $items = @($Item)
    for ($i = 0; $i -lt $items.Count; $i++) {
        Show-Line $items[$i] -Class $Class -CollectOnly:($i -ge $First)
    }
    if ($items.Count -gt $First) {
        Show-Line "  ... and $($items.Count - $First) more" -Class $Class -NoCollect
    }
}

<#
.SYNOPSIS
    Shows one line that ends in a list, the list cut short on the console only.
.DESCRIPTION
    Up to -First items it is one line everywhere. With more, the console and the text report
    get the first -First items and "and N more", the HTML and JSON reports the line with
    every item.
.PARAMETER Text
    The line up to the list.
.PARAMETER Item
    The items, joined with -Separator.
.PARAMETER Separator
    Between two items. Default ", ".
.PARAMETER Class
    The class of the line.
.PARAMETER First
    How many items the console shows. Default 10.
.EXAMPLE
    Show-InlineList -Text "$($names.Count) name(s) without an address: " -Item $names -Class Note
#>
function Show-InlineList {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Text,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [string[]]$Item,

        [Parameter(Mandatory = $false)]
        [string]$Separator = ', ',

        [Parameter(Mandatory = $false)]
        [ValidateSet('Finding', 'Hint', 'Note', 'Secure', 'Standard')]
        [string]$Class = 'Standard',

        [Parameter(Mandatory = $false)]
        [int]$First = 10
    )

    $items = @($Item)
    if ($items.Count -le $First) {
        Show-Line "$Text$($items -join $Separator)" -Class $Class
        return
    }
    $shown = @($items | Select-Object -First $First) -join $Separator
    Show-Line "$Text$shown and $($items.Count - $First) more" -Class $Class -NoCollect
    Show-Line "$Text$($items -join $Separator)" -Class $Class -CollectOnly
}
