# The script and configuration files this check greps, in one place for the custom path and
# the domain scan; docs/04-Security-Checks.md names the same list.
#
# .xml is deliberately not in here: it is the preference-file half of the check, queried
# separately because those files are parsed as XML rather than grepped.
$Script:CredentialScanExtensions = @(
    '*.txt', '*.bat', '*.ini', '*.conf', '*.cnf', '*.cmd', '*.vbs', '*.vbe', '*.kix',
    '*.ps1', '*.psm1',
    # The files a credential is written into besides scripts: the two comment files of a
    # policy an administrator types into - GPO.cmt, the comment of the policy itself as the
    # Group Policy Management Console shows it (UTF-16LE without a byte order mark, see
    # ConvertFrom-CredentialScanBytes), and comment.cmtx, the comments on its Administrative
    # Template settings; both readable by every authenticated user - application and
    # deployment configuration, an exported registry file - an AutoAdminLogon .reg carries
    # DefaultPassword in clear - and setup information, a sysprep.inf's AdminPassword among
    # it. Not GptTmpl.inf, which is skipped by name (see $Script:CredentialScanSkippedFiles).
    # Not *.pol: Registry.pol is binary and is parsed for password values on its own.
    '*.cmt', '*.cmtx', '*.config', '*.reg', '*.json', '*.yml', '*.yaml', '*.psd1', '*.inf',
    # A VNC viewer's connection file, which keeps the host and the VNC password - see
    # Get-VNCFileCredential.
    '*.vnc'
)

# Script files read in SYSVOL and NETLOGON only, not under -Path or by Invoke-ShareHunt: a
# JScript or Windows Script File logon script is rare there but real, while a web share full
# of .js would put a mention on every "password:" key of its code (user decision).
$Script:CredentialScanSysvolExtensions = @('*.js', '*.wsf')

# Files the grep leaves out although their extension is on the list. Every GptTmpl.inf
# with a password policy names MinimumPasswordAge and friends, which would put a mention
# on every such policy in the domain, and the security template holds no secret of its
# own - its settings are read by the checks that own them.
$Script:CredentialScanSkippedFiles = @('GptTmpl.inf')

# The patterns script and configuration files are read with - see Find-ScriptFileCredential.
# Both scan modes and Invoke-ShareHunt read with them. Constant tables, defined when the
# module loads.
#
# Tier 1 is an assignment with a value and a finding; the first pattern that matches
# names it. Tier 2 is a mention and a hint for review.
#
# A value that is a variable, a subexpression or a prompt is no credential written into the
# file: "-Password $securePw", "$password = Read-Host". The mention beside it stays a hint.
$Script:CredentialScanNoValue = '(?!\$[\w{(]|\(|Read-Host\b|Get-Credential\b)'
$Script:CredentialTier1Patterns = @(
    @{ Pattern = 'passw(or)?d\s*[=:]\s*["''][^"'']{3,}["'']'; Description = "Password assignment (quoted)" },
    @{ Pattern = 'passw(or)?d\s*[=:]\s*(?!["''])' + $Script:CredentialScanNoValue + '\S{3,}'; Description = "Password assignment (unquoted)" },
    @{ Pattern = '[-/]passw(or)?d\s+' + $Script:CredentialScanNoValue + '\S{3,}'; Description = "Password parameter" },
    @{ Pattern = 'psexec.{0,100}\s-p\s+\S+'; Description = "PSExec with password" },
    @{ Pattern = 'schtasks.{0,300}/rp\s+\S+'; Description = "Schtasks with password" },
    @{ Pattern = 'net\s+user\s+\S+\s+\S+\s+/add'; Description = "Net user creation" },
    @{ Pattern = 'cmdkey\s+/add:[^\s]+.*?/pass:\S+'; Description = "Cmdkey with password" },
    @{ Pattern = 'connectionstring.{1,200}passw'; Description = "DB connection string" },
    @{ Pattern = 'ConvertTo-SecureString\s+["''][^"'']+["'']'; Description = "SecureString conversion" },
    @{ Pattern = 'api[_-]?key\s*[=:]\s*["''][^"'']{10,}["'']'; Description = "API key assignment" },
    @{ Pattern = '\$cred(ential)?\s*=.*password'; Description = "Credential variable" },
    # The short forms, which carry a value just as often in a script as the
    # spelled-out word does - Get-PasswordInDescription (Get-CredentialTextMatch) has
    # them too. Without them "pwd=Hunter2" would be at best a tier 2 mention.
    #
    # Last in the list on purpose: the loop takes the first pattern that matches
    # and names the finding after it, and "/pass:Hunter2" is part of a cmdkey
    # line that has a pattern of its own with a better name.
    @{ Pattern = 'pwd\s*[=:]\s*' + $Script:CredentialScanNoValue + '\S{3,}'; Description = "Pwd assignment" },
    @{ Pattern = 'pw\s*[=:]\s*' + $Script:CredentialScanNoValue + '\S{3,}'; Description = "PW assignment" },
    @{ Pattern = '\bpass\s*[=:]\s*' + $Script:CredentialScanNoValue + '\S{3,}'; Description = "Pass assignment" },
    @{ Pattern = 'kennwort\s*[=:]\s*' + $Script:CredentialScanNoValue + '\S{3,}'; Description = "Kennwort assignment (German)" },
    # The other German word, and the more common one. passw(or)?d above stops at the d,
    # so it does not match "Passwort: Winter2024", as an assignment or a mention.
    @{ Pattern = 'passwort\s*[=:]\s*' + $Script:CredentialScanNoValue + '\S{3,}'; Description = "Passwort assignment (German)" },
    @{ Pattern = 'passord\s*[=:]\s*' + $Script:CredentialScanNoValue + '\S{3,}'; Description = "Passord assignment (Norwegian)" }
)

$Script:CredentialTier2Patterns = @(
    # Ordered most specific first: the list is first-match-wins, and the generic
    # "passw(or)?d" also matches "passwd" and an XML password element, so ahead of them
    # it would take every line those two descriptions are for.
    @{ Pattern = "<passw[^>]*>[^<]+</passw"; Description = "XML password element" },
    @{ Pattern = "passwd"; Description = "Passwd mention" },
    @{ Pattern = "passw(or)?d"; Description = "Password mention" },
    @{ Pattern = "credential"; Description = "Credential mention" },
    @{ Pattern = "(secret|token)\s*[=:]\s*\S{5,}"; Description = "Secret/token assignment" }
)

$Script:CredentialExclusionPatterns = @(
    'passw(or)?d\s*(policy|policies|requirement|guideline)',
    'passw(or)?d\s+(must|should|cannot|shall)\s+(be|contain|have|include)',
    'passw(or)?d\s+(length|complexity|history|age|expir)',
    'passw(or)?d\s+(reset|change|recover|forgot)',
    '(minimum|maximum)\s+passw(or)?d',
    '(set|change|update|reset)\s+(your|the|a)\s+passw(or)?d',
    '^\s*(REM|::|''|#)\s+.*passw',
    'echo\s+.*passw(or)?d.*help',
    'usage:.*passw(or)?d',
    'Enter\s+(your\s+)?passw(or)?d',
    'passw(or)?d\s+prompt'
)

# These describe the VALUE rather than the prose around it: the syntax is an
# assignment, but what was assigned is a row of asterisks or an
# angle-bracket placeholder, so there is no credential whatever the pattern
# says. That makes them the one list allowed to silence a line outright -
# the exclusions above only decide against a bare mention. Same split as
# Get-PasswordInDescription (Get-CredentialTextMatch).
$Script:CredentialPlaceholderPatterns = @(
    'passw(or)?d\s*[=:]\s*["'']?\*+["'']?\s*$',
    'passw(or)?d\s*[=:]\s*["'']?<[^>]+>',
    'pwd\s*[=:]\s*["'']?\*+["'']?\s*$',
    'pwd\s*[=:]\s*["'']?<[^>]+>',
    '[-/]pass(word)?[:\s]+["'']?\*+["'']?\s*$',
    '[-/]pass(word)?[:\s]+["'']?<[^>]+>'
)

$Script:CredentialNetUsePattern = "net use (?<devicename>(\w|\*|LPT\d):?) (?<path>\\\\?.*?)(( (?<user>/user:((?<domain>[\w.]*)\\)?(?<username>\S*)))|( /(p(ersistent)?|P(ERSISTENT)?):(no|NO|yes|YES))|( (?<password>(?!/)\S*))|( /(delete|DELETE))|( /(savecred|SAVECRED))|( /(smartcard|SMARTCARD)))+"

function Get-ReportedLineKey {
    <#
    .SYNOPSIS
    The whole line a regex match sits in, for the "already reported" bookkeeping.

    .DESCRIPTION
    The net use detector runs a regex over the file rather than over single lines, so what
    it has in hand is the command and not the line around it. The duplicate guard compares
    whole lines, so the key is the whole line the match sits in.

    .PARAMETER Lines
    The file's lines, as the caller split them.

    .PARAMETER Match
    The matched text to locate.

    .OUTPUTS
    [string] the trimmed line that contains the match, or the trimmed match if no line does.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [string[]]$Lines,

        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Match
    )

    foreach ($line in @($Lines)) {
        if ($null -eq $line) { continue }
        if ($line.Contains($Match)) { return $line.Trim() }
    }
    # A match that spans a line break has no single line to key on; its own text is then
    # the honest key.
    return $Match.Trim()
}

function ConvertFrom-CredentialScanBytes {
    <#
    .SYNOPSIS
    Decodes the bytes of one file the credential scan greps, by what the file is.

    .DESCRIPTION
    Get-Content without -Encoding reads a file that has no byte order mark as ANSI on
    Windows PowerShell 5.1 and as UTF-8 on PowerShell 7. A UTF-16LE file without one then
    comes out with a NUL after every character, and no pattern matches it. GPO.cmt is such a
    file: the comment of a policy, as the Group Policy Management Console writes it - measured
    on a Windows Server 2016 domain controller, "Ge" stored as 47 00 65 00, no mark, no
    terminator.

    In this order: a byte order mark (UTF-8, UTF-16LE, UTF-16BE); then UTF-16LE without one,
    taken when the length is even and, over the first 512 bytes, at least nine of ten odd
    bytes are NUL - text in an 8-bit encoding has none; otherwise
    [System.Text.Encoding]::Default, which is what Get-Content picks for a file without a
    mark on each runtime - ANSI on 5.1, UTF-8 on 7 - so every other file reads as
    Get-Content reads it.

    Every character up to U+00FF has a NUL in its odd byte, so a comment in a Latin script
    qualifies, a stray euro sign included. Text mostly beyond it - Cyrillic, Greek, CJK -
    does not, and is read as Get-Content reads it: a known gap for such a GPO.cmt.

    .PARAMETER Bytes
    The content of the file.

    .OUTPUTS
    String - the text, without the byte order mark.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [byte[]]$Bytes
    )

    $length = $Bytes.Length
    if ($length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) {
        return [System.Text.Encoding]::UTF8.GetString($Bytes, 3, $length - 3)
    }
    if ($length -ge 2 -and $Bytes[0] -eq 0xFF -and $Bytes[1] -eq 0xFE) {
        return [System.Text.Encoding]::Unicode.GetString($Bytes, 2, $length - 2)
    }
    if ($length -ge 2 -and $Bytes[0] -eq 0xFE -and $Bytes[1] -eq 0xFF) {
        return [System.Text.Encoding]::BigEndianUnicode.GetString($Bytes, 2, $length - 2)
    }
    if ($length -ge 2 -and ($length % 2) -eq 0) {
        $sample = [Math]::Min($length, 512)
        $pairs = [int]($sample / 2)
        $nulOdd = 0
        for ($i = 1; $i -lt $sample; $i += 2) {
            if ($Bytes[$i] -eq 0) { $nulOdd++ }
        }
        if (($nulOdd * 10) -ge ($pairs * 9)) {
            return [System.Text.Encoding]::Unicode.GetString($Bytes)
        }
    }
    return [System.Text.Encoding]::Default.GetString($Bytes)
}

function Read-CredentialScanText {
    <#
    .SYNOPSIS
    The text of one file the credential scan greps - see ConvertFrom-CredentialScanBytes.

    .DESCRIPTION
    Reads the bytes once, by literal path: Get-Content -Path takes a file name with
    brackets in it as a wildcard.

    .PARAMETER Path
    The file.

    .OUTPUTS
    String.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    return (ConvertFrom-CredentialScanBytes -Bytes (Read-GPOContentBytes -Path $Path))
}

function Get-CredentialScanFile {
    <#
    .SYNOPSIS
    The files below a path whose names match one of the given patterns.

    .DESCRIPTION
    By literal path: Get-ChildItem -Path reads brackets in a folder name as a wildcard and
    skips that folder without an error. -Include does not filter under -LiteralPath on
    Windows PowerShell 5.1, so the names are matched here.

    .PARAMETER Path
    The folder to walk.

    .PARAMETER Include
    Name patterns, such as '*.xml'.

    .OUTPUTS
    FileInfo objects.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [string[]]$Include
    )

    foreach ($file in @(Get-ChildItem -Force -LiteralPath $Path -Recurse -File -ErrorAction SilentlyContinue)) {
        foreach ($pattern in $Include) {
            if ($file.Name -like $pattern) { $file; break }
        }
    }
}

function Read-CredentialXml {
    <#
    .SYNOPSIS
    Parses one XML file the credential scan reads.

    .DESCRIPTION
    XmlDocument.Load, by literal path. Get-Content -Path takes a file name with brackets in
    it as a wildcard, and on Windows PowerShell 5.1 reads a UTF-8 file without a byte order
    mark as ANSI, which turns a non-ASCII account name into two wrong characters.
    XmlDocument.Load honours the encoding declaration a preference file starts with - the
    way Parse-GPPGroups and Parse-RegistryXml read the same files.

    .PARAMETER Path
    The file.

    .OUTPUTS
    [xml]. A file that is not well-formed XML throws.
    #>
    [CmdletBinding()]
    [OutputType([xml])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    return (Read-GPOContentXml -Path $Path)
}

function Get-WinlogonCredential {
    <#
    .SYNOPSIS
    One entry per plaintext Winlogon password in a Group Policy Preferences Registry.xml.

    .DESCRIPTION
    Every DefaultPassword or AltDefaultPassword item under the Winlogon key that carries a
    value is returned, with the user and domain name of its own set: a file can deploy two
    accounts. Also in a file that does not say AutoAdminLogon anywhere - a GPO that deploys
    the user name and the password while AutoAdminLogon is switched on by another GPO puts
    the password into SYSVOL all the same.

    Names are paired within the element that holds the items, the file or a collection.
    A single user name there goes with every password in it; as many names as passwords
    pair in document order, which is how each set is written; otherwise the nearest name
    before the password is taken, or the first one after it.

    .PARAMETER XmlContent
    The parsed Registry.xml.

    .OUTPUTS
    PSCustomObject with UserName and Password, one per password item that has a value.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [xml]$XmlContent
    )

    function Select-SetValue {
        param($Candidates, $Anchor, $Passwords)
        $candidates = @($Candidates)
        if ($candidates.Count -eq 0) { return '' }
        if ($candidates.Count -eq @($Passwords).Count) {
            $rank = @($Passwords | Where-Object { $_.Position -lt $Anchor.Position }).Count
            return $candidates[$rank].Value
        }
        $before = @($candidates | Where-Object { $_.Position -lt $Anchor.Position })
        if ($before.Count -gt 0) { return $before[$before.Count - 1].Value }
        return $candidates[0].Value
    }

    $winlogonItems = @()
    $position = 0
    foreach ($prop in $XmlContent.GetElementsByTagName('Properties')) {
        $position++
        $keyPath = ([string]$prop.GetAttribute('key')).Trim('\')
        if ($keyPath -notmatch '\\Windows NT\\CurrentVersion\\Winlogon$') { continue }
        $valueName = [string]$prop.GetAttribute('name')
        if (-not ($valueName -match '^(?<set>(Alt)?)Default(?<part>UserName|Password|DomainName)$')) { continue }

        # The element that holds the Registry item - the file root or a collection. An
        # XmlNode enumerates its children, so it is compared by reference below, never
        # with -eq.
        $holder = $null
        if ($prop.ParentNode) { $holder = $prop.ParentNode.ParentNode }
        $winlogonItems += [PSCustomObject]@{
            Position = $position
            Holder   = $holder
            Set      = $Matches['set']
            Part     = $Matches['part']
            Value    = [string]$prop.GetAttribute('value')
        }
    }

    foreach ($passwordItem in @($winlogonItems | Where-Object { $_.Part -eq 'password' })) {
        if (-not $passwordItem.Value) { continue }
        $sameSet = @($winlogonItems | Where-Object {
            $_.Set -eq $passwordItem.Set -and [object]::ReferenceEquals($_.Holder, $passwordItem.Holder)
        })
        # An emptied password still marks its place in the sequence of sets.
        $passwords = @($sameSet | Where-Object { $_.Part -eq 'password' })
        $user   = Select-SetValue -Candidates @($sameSet | Where-Object { $_.Part -eq 'username' }) -Anchor $passwordItem -Passwords $passwords
        $domain = Select-SetValue -Candidates @($sameSet | Where-Object { $_.Part -eq 'domainname' }) -Anchor $passwordItem -Passwords $passwords

        # A name that already says its domain is not prefixed a second time.
        $fullName = $user
        if ($user -and $domain -and $user -notmatch '[\\@]') { $fullName = "$domain\$user" }

        [PSCustomObject]@{
            UserName = $fullName
            Password = $passwordItem.Value
        }
    }
}

function Get-VNCFileCredential {
    <#
    .SYNOPSIS
    The VNC passwords in a file a VNC product writes, decrypted.

    .DESCRIPTION
    A VNC viewer's connection file (.vnc) holds the host and, when the connection was saved
    with it, the password; the .ini of UltraVNC and TightVNC holds the server's. Both write
    it as 16 hex digits - 18 for UltraVNC, a multiple of 16 for a password over eight
    characters - DES-encrypted with the key every VNC installation shares; see
    ConvertFrom-VNCPassword. The generic grep would report such a line as a password
    assignment and show the hex, which is not the password.

    Only a .vnc file, or an .ini whose name says VNC, is read this way: elsewhere sixteen
    hex digits after "Password=" are as likely a hash or a key.

    .PARAMETER FileName
    The file's name, which decides whether it is read.

    .PARAMETER Lines
    The file's lines.

    .OUTPUTS
    PSCustomObject with Line (the trimmed line), Setting, VNCHost and Password, one per
    password line that decrypts.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$FileName,

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [string[]]$Lines
    )

    if ($FileName -notmatch '(?i)(\.vnc$|vnc[^\\]*\.ini$)') { return }

    $vncHost = $null
    foreach ($line in @($Lines)) {
        if ([string]$line -match '^\s*Host\s*=\s*(\S+)') { $vncHost = $Matches[1]; break }
    }

    foreach ($line in @($Lines)) {
        $trimmed = ([string]$line).Trim()
        if ($trimmed -notmatch '(?i)^(Password|PasswordViewOnly|ControlPassword|passwd|passwd2)\s*=\s*((?:[0-9A-F]{16})+([0-9A-F]{2})?)$') { continue }
        $setting = $Matches[1]
        $password = ConvertFrom-VNCPassword -Hex $Matches[2]
        if ($null -eq $password) { continue }
        [PSCustomObject]@{
            Line     = $trimmed
            Setting  = $setting
            VNCHost  = $vncHost
            Password = $password
        }
    }
}

function Show-CredentialExposureResult {
    <#
    .SYNOPSIS
    Writes one card of collected credential findings: what was not read, the headline, the
    objects - or the verdict when there are none.

    .DESCRIPTION
    The findings are collected while the files are read and written here afterwards, so the
    card has one headline directly over its objects rather than a line before each of them:
    in the HTML report the line above the first object is the headline, and the lines before
    it are the section's fine print. What each object is - a GPP password, an AutoAdminLogon
    value, a credential mention - is on the object, in CredentialType and the card title.

    The headline is as heavy as the heaviest object. A card with nothing to show says so,
    and not as Secure when part of the scan went unread.

    .PARAMETER Row
    The findings: objects with Object and Class.

    .PARAMETER Noun
    What the headline counts, after "Found N".

    .PARAMETER CleanText
    The verdict when there is nothing to show.

    .PARAMETER FileFilter
    The file patterns this card covers, for Show-SYSVOLCoverageNote. Without it the coverage
    note is skipped - the custom-path scan counts its own read failures.

    .PARAMETER UnreadText
    A not-read line of the caller's own, written above the headline; it also keeps the
    verdict from being Secure.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowEmptyCollection()]
        [object[]]$Row = @(),

        [Parameter(Mandatory = $true)]
        [string]$Noun,

        [Parameter(Mandatory = $true)]
        [string]$CleanText,

        [Parameter(Mandatory = $false)]
        [string[]]$FileFilter,

        [Parameter(Mandatory = $false)]
        [string]$UnreadText
    )

    $incomplete = $false
    if ($FileFilter) {
        if (Show-SYSVOLCoverageNote -FileFilter $FileFilter) { $incomplete = $true }
    }
    if ($UnreadText) {
        Show-Line $UnreadText -Class Note
        $incomplete = $true
    }

    $rows = @($Row | Where-Object { $_ })
    if ($rows.Count -gt 0) {
        Show-Line "Found $($rows.Count) $($Noun):" -Class (Get-ObjectListClass -Entry $rows -Default 'Hint')
        foreach ($entry in $rows) {
            Show-Object $entry.Object -Class $entry.Class
        }
    } else {
        Show-Line $CleanText -Class $(if ($incomplete) { 'Note' } else { 'Secure' })
    }
}

function Get-RegistryCredentialDisplay {
    <#
    .SYNOPSIS
    The class a registry credential is reported at.

    .DESCRIPTION
    Get-RegistryPasswordCredential returns three kinds of value - from the preference
    files, from Registry.pol, and from the custom-path pass. A password in clear and a
    decrypted VNC password are findings. A VNC value that is not the reversible form is a
    hint: nothing was recovered from it, and the stored hash authenticates nobody - what it
    does say is that the machines in the policy's scope run a VNC server with password
    authentication, all with the same one. Which of the three it is, the object says in
    CredentialType.

    .PARAMETER Credential
    A credential object from Get-RegistryPasswordCredential.

    .OUTPUTS
    PSCustomObject with Class.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $Credential
    )

    if ([string]$Credential.CredentialType -eq 'VNC Password Hash') {
        return [PSCustomObject]@{ Class = 'Hint' }
    }
    return [PSCustomObject]@{ Class = 'Finding' }
}

function Get-RegistryPasswordCredential {
    <#
    .SYNOPSIS
    The registry values a policy writes whose name says they hold a password, as
    credential objects.

    .DESCRIPTION
    A GPO that deploys a string value named like a password - Password, ProxyPassword,
    ServiceAccountPassword, Pwd - puts that password into SYSVOL in clear text, in
    Registry.pol for an Administrative Template and in Registry.xml for a preference item.

    Only string types count: a DWORD such as RequirePassword or PasswordComplexity
    switches a setting and holds no secret. The Winlogon DefaultPassword and
    AltDefaultPassword are left out, because Get-WinlogonCredential reports them with the
    account they belong to. So are a preference item switched off in the editor, one that
    deletes the value, and the "**del." pseudo-values of Registry.pol.

    The password of a VNC product (Test-VNCPasswordRecord) is decrypted - see
    ConvertFrom-VNCPassword - and returned as a VNC Password, whatever its type: TightVNC
    and TigerVNC store it as REG_BINARY, RealVNC as hex in a REG_SZ. The hex it is stored as
    is not the password.

    A value under such a key that is not that form - above all the salted hash RealVNC
    Server writes since 6.11.0 - is returned as a VNC Password Hash carrying what it is
    instead (Get-VNCPasswordForm), and no password. Left to the generic match below, a
    REG_SZ would show its whole blob as the password and a REG_BINARY would be dropped,
    while Get-GPORegistrySettings counts it as judged here either way.

    .PARAMETER Records
    Records from Parse-PRegRecords or Parse-RegistryXml.

    .PARAMETER FilePath
    The file the records were read from.

    .OUTPUTS
    PSCustomObject with CredentialType, FilePath, RegistryValue and Password - StoredForm
    in place of the password for a VNC value that cannot be reversed - one per matching
    value.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyCollection()]
        $Records,

        [Parameter(Mandatory = $true)]
        [string]$FilePath
    )

    foreach ($record in @($Records)) {
        if (-not $record) { continue }
        $valueName = [string]$record.ValueName

        if (Test-VNCPasswordRecord -Record $record) {
            if ($record.PSObject.Properties['Disabled'] -and $record.Disabled) { continue }
            if ($record.PSObject.Properties['Action'] -and $record.Action -eq 'D') { continue }
            # Registry.pol hands a REG_BINARY on as bytes, Registry.xml writes it as hex.
            $vncPassword = $null
            $vncForm = $null
            if ($record.PSObject.Properties['ValueBytes'] -and $record.ValueBytes) {
                $vncPassword = ConvertFrom-VNCPassword -Bytes $record.ValueBytes
                if ($null -eq $vncPassword) { $vncForm = Get-VNCPasswordForm -Bytes $record.ValueBytes }
            } elseif ($record.ValueString) {
                $vncPassword = ConvertFrom-VNCPassword -Hex ([string]$record.ValueString)
                if ($null -eq $vncPassword) { $vncForm = Get-VNCPasswordForm -Hex ([string]$record.ValueString) }
            }
            $vncRegistryValue = (@($record.Hive, $record.Key, $valueName) | Where-Object { $_ }) -join '\'
            if ($null -ne $vncPassword) {
                [PSCustomObject]@{
                    CredentialType = 'VNC Password'
                    FilePath       = $FilePath
                    RegistryValue  = $vncRegistryValue
                    Password       = $vncPassword
                }
                continue
            }
            if ($vncForm) {
                # Not the reversible form, so there is no password to show - what the value
                # is, and nothing that reads as one.
                [PSCustomObject]@{
                    CredentialType = 'VNC Password Hash'
                    FilePath       = $FilePath
                    RegistryValue  = $vncRegistryValue
                    StoredForm     = $vncForm
                }
                continue
            }
        }

        if ($valueName -notmatch '(?i)(password|passwd|pwd)$' -or $valueName -match '^\*\*') { continue }
        # Registry.xml carries the type as the name, Registry.pol as the number (UInt32):
        # REG_SZ 1, REG_EXPAND_SZ 2, REG_MULTI_SZ 7.
        $isString = if ($record.Type -is [string]) {
            $record.Type -match '^REG_(EXPAND_|MULTI_)?SZ$'
        } else {
            @(1, 2, 7) -contains [int64]$record.Type
        }
        if (-not $isString -or -not $record.ValueString) { continue }
        if ($record.PSObject.Properties['Disabled'] -and $record.Disabled) { continue }
        if ($record.PSObject.Properties['Action'] -and $record.Action -eq 'D') { continue }
        if ([string]$record.Key -match '\\Windows NT\\CurrentVersion\\Winlogon\\?$' -and $valueName -match '^(Alt)?DefaultPassword$') { continue }

        [PSCustomObject]@{
            CredentialType = 'Registry Value'
            FilePath       = $FilePath
            RegistryValue  = (@($record.Hive, $record.Key, $valueName) | Where-Object { $_ }) -join '\'
            Password       = [string]$record.ValueString
        }
    }
}

function Get-UnattendCredential {
    <#
    .SYNOPSIS
    The passwords in a Windows answer file (unattend.xml, autounattend.xml and the like).

    .DESCRIPTION
    An answer file configures Windows Setup, and four of its settings carry a password:
    the built-in administrator's (UserAccounts/AdministratorPassword), a local account's
    (LocalAccounts/LocalAccount/Password), the automatic logon's (AutoLogon/Password) and
    the account that joins the machine to the domain (UnattendedJoin,
    Identification/Credentials).

    Windows SIM can "hide" the first three, and Microsoft says plainly that it "does not
    provide encryption or other security benefits": the value becomes Base64 of the
    UTF-16LE password with the setting's name appended - AdministratorPassword or Password -
    and PlainText becomes false. Microsoft's own example decodes to "Password12346Password".
    The domain account cannot be hidden at all: "Domain passwords ... may still be available
    as clear text in an answer file."

    Recognised by its root element - unattend - and not by its file name, which is
    whatever the deployment chose.

    .PARAMETER XmlContent
    The parsed XML file.

    .OUTPUTS
    PSCustomObject with UserName, Password and Setting, one per password that has a value.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [xml]$XmlContent
    )

    $root = $XmlContent.DocumentElement
    if (-not $root -or $root.LocalName -ne 'unattend') { return }

    # By local name throughout: every element sits in the unattend namespace, and the
    # components declare wcm and xsi prefixes of their own.
    $child = {
        param($node, [string]$name)
        if (-not $node) { return $null }
        @($node.ChildNodes | Where-Object { $_.LocalName -eq $name })[0]
    }
    $reveal = {
        param($passwordNode, [string]$suffix)
        if (-not $passwordNode) { return $null }
        $valueNode = & $child $passwordNode 'Value'
        $text = if ($valueNode) { [string]$valueNode.InnerText } else { [string]$passwordNode.InnerText }
        if ([string]::IsNullOrEmpty($text)) { return $null }

        $plainNode = & $child $passwordNode 'PlainText'
        if ($plainNode -and ([string]$plainNode.InnerText).Trim() -ieq 'false') {
            try {
                $decoded = [System.Text.Encoding]::Unicode.GetString([System.Convert]::FromBase64String($text))
                if ($decoded.EndsWith($suffix) -and $decoded.Length -gt $suffix.Length) {
                    $decoded = $decoded.Substring(0, $decoded.Length - $suffix.Length)
                }
                return $decoded
            } catch {
                # Marked hidden and not Base64: shown as it stands rather than dropped.
                return $text
            }
        }
        return $text
    }
    $all = { param([string]$name) @($root.SelectNodes("//*[local-name()='$name']")) }

    # The local accounts are named .\name: the machine being set up owns them, and the
    # domain account of the same name - which Resolve-CredentialAccount would otherwise
    # look up - is not the account they mean. The administrator password belongs to the
    # built-in account whatever it is called.
    foreach ($node in (& $all 'AdministratorPassword')) {
        $password = & $reveal $node 'AdministratorPassword'
        if ($null -eq $password) { continue }
        [PSCustomObject]@{ UserName = '.\Administrator'; Password = $password; Setting = 'UserAccounts/AdministratorPassword' }
    }

    foreach ($node in (& $all 'LocalAccount')) {
        $password = & $reveal (& $child $node 'Password') 'Password'
        if ($null -eq $password) { continue }
        $nameNode = & $child $node 'Name'
        $userName = if ($nameNode -and $nameNode.InnerText) { ".\$($nameNode.InnerText)" } else { '' }
        [PSCustomObject]@{ UserName = $userName; Password = $password; Setting = 'LocalAccounts/LocalAccount' }
    }

    foreach ($node in (& $all 'AutoLogon')) {
        $password = & $reveal (& $child $node 'Password') 'Password'
        if ($null -eq $password) { continue }
        $userNode = & $child $node 'Username'
        $domainNode = & $child $node 'Domain'
        $userName = if ($userNode) { [string]$userNode.InnerText } else { '' }
        # With a domain the automatic logon is a domain account; without one, a local one.
        if ($userName) {
            if ($domainNode -and $domainNode.InnerText) { $userName = "$($domainNode.InnerText)\$userName" }
            else { $userName = ".\$userName" }
        }
        [PSCustomObject]@{ UserName = $userName; Password = $password; Setting = 'AutoLogon' }
    }

    foreach ($node in (& $all 'Credentials')) {
        # The domain join account, under UnattendedJoin's Identification. Credentials
        # elsewhere in an answer file are not a password setting.
        if (-not $node.ParentNode -or $node.ParentNode.LocalName -ne 'Identification') { continue }
        $passwordNode = & $child $node 'Password'
        if (-not $passwordNode -or [string]::IsNullOrEmpty([string]$passwordNode.InnerText)) { continue }
        $userNode = & $child $node 'Username'
        $domainNode = & $child $node 'Domain'
        $userName = if ($userNode) { [string]$userNode.InnerText } else { '' }
        if ($domainNode -and $domainNode.InnerText -and $userName) { $userName = "$($domainNode.InnerText)\$userName" }
        [PSCustomObject]@{ UserName = $userName; Password = [string]$passwordNode.InnerText; Setting = 'UnattendedJoin/Identification/Credentials' }
    }
}

function Get-PreferenceItemName {
    <#
    .SYNOPSIS
    The name of the preference item a node belongs to: the first name attribute on the way
    up - the item element itself, or its Properties for a node inside a v2 task.

    .PARAMETER Node
    A node of a Group Policy Preferences file.

    .OUTPUTS
    String - empty where no element above names one.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [AllowNull()]
        $Node
    )

    $current = $Node
    while ($current -is [System.Xml.XmlElement]) {
        $name = [string]$current.GetAttribute('name')
        if (-not [string]::IsNullOrWhiteSpace($name)) { return $name }
        $current = $current.ParentNode
    }
    return ''
}

function Get-PreferenceFreeText {
    <#
    .SYNOPSIS
    The free text of the Group Policy Preferences items in one XML file.

    .DESCRIPTION
    The fields an administrator types into that no structural check reads:
    - desc on an item element - the Description box on the Common tab of every item
    - the description of a scheduled task itself: RegistrationInfo/Description in a v2 task
      (TaskV2, ImmediateTaskV2), the comment attribute of Properties in a v1 one (Task,
      ImmediateTask)
    - the description a Local Users and Groups item writes to the local account or group
      (Properties description) - the field an administrator notes a password in on an AD
      account as well

    Measured: the description typed on the General tab of a v2 task lands in
    RegistrationInfo/Description.

    .PARAMETER XmlContent
    The parsed file.

    .OUTPUTS
    PSCustomObject per non-empty field: Item (the name of the item), Field, Text.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true)]
        [xml]$XmlContent
    )

    foreach ($node in @($XmlContent.SelectNodes('//*[@desc]'))) {
        $text = [string]$node.GetAttribute('desc')
        if ([string]::IsNullOrWhiteSpace($text)) { continue }
        [PSCustomObject]@{ Item = (Get-PreferenceItemName -Node $node); Field = 'Item description'; Text = $text }
    }
    # local-name(): the task XML inside a preference item carries no namespace, a task
    # exported from Task Scheduler and copied to a share does.
    foreach ($node in @($XmlContent.SelectNodes("//*[local-name()='RegistrationInfo']/*[local-name()='Description']"))) {
        $text = [string]$node.InnerText
        if ([string]::IsNullOrWhiteSpace($text)) { continue }
        [PSCustomObject]@{ Item = (Get-PreferenceItemName -Node $node); Field = 'Task description'; Text = $text }
    }
    foreach ($node in @($XmlContent.SelectNodes('//Task/Properties[@comment] | //ImmediateTask/Properties[@comment]'))) {
        $text = [string]$node.GetAttribute('comment')
        if ([string]::IsNullOrWhiteSpace($text)) { continue }
        [PSCustomObject]@{ Item = (Get-PreferenceItemName -Node $node); Field = 'Task comment'; Text = $text }
    }
    foreach ($node in @($XmlContent.SelectNodes('//User/Properties[@description] | //Group/Properties[@description]'))) {
        $text = [string]$node.GetAttribute('description')
        if ([string]::IsNullOrWhiteSpace($text)) { continue }
        $field = if ($node.ParentNode.LocalName -eq 'User') { 'Local user description' } else { 'Local group description' }
        [PSCustomObject]@{ Item = (Get-PreferenceItemName -Node $node); Field = $field; Text = $text }
    }
}

function Find-XmlFileCredential {
    <#
    .SYNOPSIS
    Finds the credentials in one XML file.

    .DESCRIPTION
    What the SYSVOL scan and the custom path scan of Get-CredentialExposure do to each XML
    file, and what Invoke-ShareHunt does to the XML files of a share:

    - a cpassword attribute, the Group Policy Preferences password (MS14-025), decrypted
    - in a Registry.xml, every Winlogon password (Get-WinlogonCredential) and every other
      value whose name says it is a password (Get-RegistryPasswordCredential) - the latter
      read from FilePath again by Parse-RegistryXml, which honours the encoding the file
      declares
    - a Windows answer file, by its root element (Get-UnattendCredential)
    - the free text of the preference items (Get-PreferenceFreeText) - the description of an
      item and of a scheduled task - read with the patterns of a script line, field by field

    They are independent of each other: a Registry.xml with a cpassword item and the
    Winlogon values reports both.

    The objects carry no object type and no context: the caller adds what it adds - the
    policy and its links in the SYSVOL scan - and then those two.

    .PARAMETER XmlContent
    The parsed file.

    .PARAMETER FilePath
    The path the findings name, and the file Parse-RegistryXml reads.

    .PARAMETER FileName
    The file name: Registry.xml is told by it, and it is what the account lookup is told.

    .PARAMETER FileTime
    When the file was last written, for the account lookup.

    .OUTPUTS
    PSCustomObject per finding: Credential (the row object), Class (Finding) and Context
    (its _adPEASContext).
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true)]
        [xml]$XmlContent,

        [Parameter(Mandatory = $true)]
        [string]$FilePath,

        [Parameter(Mandatory = $true)]
        [string]$FileName,

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        $FileTime
    )

    # cpassword attribute (GPP encrypted passwords)
    if ($XmlContent.InnerXml -match 'cpassword') {
        foreach ($properties in @($XmlContent.GetElementsByTagName('Properties'))) {
            if (-not $properties.cpassword) { continue }
            $decryptedPassword = ConvertFrom-GPPPassword -EncryptedPassword $properties.cpassword

            $username = ""
            if ($properties.userName) { $username = $properties.userName }
            elseif ($properties.accountName) { $username = $properties.accountName }
            elseif ($properties.newName) { $username = $properties.newName }
            elseif ($properties.runAs) { $username = $properties.runAs }

            $credObj = [PSCustomObject]@{
                CredentialType = "GPP Password"
                FilePath       = $FilePath
                UserName       = $username
                Password       = $decryptedPassword
            }
            # The Description on the item's Common tab, which often says what the account
            # is for.
            if ($properties.ParentNode -is [System.Xml.XmlElement]) {
                $itemDescription = [string]$properties.ParentNode.GetAttribute('desc')
                if (-not [string]::IsNullOrWhiteSpace($itemDescription)) {
                    $credObj | Add-Member -NotePropertyName 'itemDescription' -NotePropertyValue $itemDescription.Trim() -Force
                }
            }
            # What the name stands for in the directory. The password of an account that is
            # gone, disabled or changed since the file was written is history, and the
            # finding alone cannot tell it from one that still works.
            $accountInAD = Resolve-CredentialAccount -UserName $username -FileName $FileName -FileTime $FileTime
            if ($accountInAD) { $credObj | Add-Member -NotePropertyName 'accountInAD' -NotePropertyValue $accountInAD -Force }
            [PSCustomObject]@{ Credential = $credObj; Class = 'Finding'; Context = 'GPP Password' }
        }
    }

    # AutoAdminLogon in Registry.xml (plaintext passwords!), and any other value the
    # preference item writes whose name says it is a password.
    #
    # Independent of the cpassword check: a Registry.xml can hold both a cpassword item and
    # the Winlogon values. Every Winlogon password in the file, each with its own account,
    # and also in a file that does not name AutoAdminLogon itself - see
    # Get-WinlogonCredential.
    if ($FileName -match 'Registry\.xml') {
        foreach ($winlogonCredential in @(Get-WinlogonCredential -XmlContent $XmlContent)) {
            $credObj = [PSCustomObject]@{
                CredentialType = "AutoAdminLogon"
                FilePath       = $FilePath
                UserName       = $winlogonCredential.UserName
                Password       = $winlogonCredential.Password
            }
            $accountInAD = Resolve-CredentialAccount -UserName $winlogonCredential.UserName -FileName $FileName -FileTime $FileTime
            if ($accountInAD) { $credObj | Add-Member -NotePropertyName 'accountInAD' -NotePropertyValue $accountInAD -Force }
            [PSCustomObject]@{ Credential = $credObj; Class = 'Finding'; Context = 'AutoAdminLogon' }
        }

        foreach ($credObj in @(Get-RegistryPasswordCredential -Records @(Parse-RegistryXml -XmlFilePath $FilePath) -FilePath $FilePath)) {
            $display = Get-RegistryCredentialDisplay -Credential $credObj
            [PSCustomObject]@{ Credential = $credObj; Class = $display.Class; Context = [string]$credObj.CredentialType }
        }
    }

    # A Windows answer file, by its root element - see Get-UnattendCredential. Parsed as XML
    # like the preference files; the script grep does not read .xml.
    foreach ($unattendCredential in @(Get-UnattendCredential -XmlContent $XmlContent)) {
        $credObj = [PSCustomObject]@{
            CredentialType  = "Unattend Answer File"
            FilePath        = $FilePath
            UnattendSetting = $unattendCredential.Setting
            UserName        = $unattendCredential.UserName
            Password        = $unattendCredential.Password
        }
        $accountInAD = Resolve-CredentialAccount -UserName $unattendCredential.UserName -FileName $FileName -FileTime $FileTime
        if ($accountInAD) { $credObj | Add-Member -NotePropertyName 'accountInAD' -NotePropertyValue $accountInAD -Force }
        [PSCustomObject]@{ Credential = $credObj; Class = 'Finding'; Context = 'Unattend' }
    }

    # The free text of the preference items - see Get-PreferenceFreeText - with the
    # patterns of a script line, one field at a time. Not the whole file as text: every
    # empty cpassword="" would then be a mention of a password.
    foreach ($field in @(Get-PreferenceFreeText -XmlContent $XmlContent)) {
        foreach ($result in @(Find-ScriptFileCredential -Content $field.Text -FilePath $FilePath -FileName $FileName -FileTime $FileTime)) {
            if ($field.Item) { $result.Credential | Add-Member -NotePropertyName 'PreferenceItem' -NotePropertyValue $field.Item -Force }
            $result.Credential | Add-Member -NotePropertyName 'PreferenceField' -NotePropertyValue $field.Field -Force
            $result
        }
    }
}

function Find-ScriptFileCredential {
    <#
    .SYNOPSIS
    Finds the credentials in the text of one script or configuration file.

    .DESCRIPTION
    What the SYSVOL scan and the custom path scan of Get-CredentialExposure do to each such
    file, and what Invoke-ShareHunt does to the files of a share:

    - VNC passwords, decrypted - see Get-VNCFileCredential
    - net use with a password on it
    - tier 1, an assignment with a value ($Script:CredentialTier1Patterns): a finding
    - tier 2, a mention ($Script:CredentialTier2Patterns): a hint for review, unless the line
      reads like policy text ($Script:CredentialExclusionPatterns)

    One report per line: a line reported by one step is not reported again by a later one.
    A line whose value is a placeholder ($Script:CredentialPlaceholderPatterns) is no
    credential, whatever its syntax.

    Tier 1 is decided before the prose exclusions are consulted: policy wording and a real
    credential share a line all the time, and a script line is long enough for both.
    "echo Set the password: Winter2024" matches an exclusion and is an assignment all the
    same, and a commented-out line carrying "passw" - a net use with a password on it, say -
    is readable whether the line runs or not. Get-PasswordInDescription
    (Get-CredentialTextMatch) orders the two steps the same way for the same reason: an
    exclusion says "this reads like policy text", which is a reason to distrust a bare
    mention and never a reason to ignore an assignment with a value next to it.

    The objects carry no object type and no context: the caller adds what it adds - the
    policy and its links in the SYSVOL scan - and then those two.

    .PARAMETER Content
    The text of the file, decoded - a .vbe already run through ConvertFrom-VBE.

    .PARAMETER FilePath
    The path the findings name.

    .PARAMETER FileName
    The file name: it decides whether the file is a VNC file, and it is what the account
    lookup is told.

    .PARAMETER FileTime
    When the file was last written, for the account lookup.

    .OUTPUTS
    PSCustomObject per finding: Credential (the row object), Class (Finding or Hint) and
    Context (its _adPEASContext).
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Content,

        [Parameter(Mandatory = $true)]
        [string]$FilePath,

        [Parameter(Mandatory = $true)]
        [string]$FileName,

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        $FileTime
    )

    # No content needs no guard: it splits into one empty line, and an empty line is
    # skipped below.
    $lines = $Content -split "`n"
    $reportedLines = @{}

    # VNC passwords, decrypted - see Get-VNCFileCredential. Their lines are reported, so
    # the grep below does not show the hex.
    foreach ($vncCredential in @(Get-VNCFileCredential -FileName $FileName -Lines $lines)) {
        $credObj = [PSCustomObject]@{
            CredentialType = 'VNC Password'
            FilePath       = $FilePath
            VNCHost        = $vncCredential.VNCHost
            VNCSetting     = $vncCredential.Setting
            Password       = $vncCredential.Password
        }
        [PSCustomObject]@{ Credential = $credObj; Class = 'Finding'; Context = 'VNC Password' }
        $reportedLines[$vncCredential.Line] = $true
    }

    # net use with a password on it
    # IgnoreCase: cmd.exe takes NET USE and /USER: in any case.
    foreach ($match in [Regex]::Matches($Content, $Script:CredentialNetUsePattern, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)) {
        $foundUsername = $match.Groups["username"].Value
        $foundPassword = $match.Groups["password"].Value
        $foundDomain = $match.Groups["domain"].Value
        if (-not ($foundUsername -and $foundPassword)) { continue }

        $fullUser = if ($foundDomain) { "$foundDomain\$foundUsername" } else { $foundUsername }
        $credObj = [PSCustomObject]@{
            CredentialType = "Net Use"
            FilePath       = $FilePath
            UserName       = $fullUser
            Password       = $foundPassword
        }
        $accountInAD = Resolve-CredentialAccount -UserName $fullUser -FileName $FileName -FileTime $FileTime
        if ($accountInAD) { $credObj | Add-Member -NotePropertyName 'accountInAD' -NotePropertyValue $accountInAD -Force }
        [PSCustomObject]@{ Credential = $credObj; Class = 'Finding'; Context = 'Net Use' }
        # The whole line, not the match: the guard below compares whole lines, and a net
        # use match covers only the command.
        $reportedLines[(Get-ReportedLineKey -Lines $lines -Match $match.Value)] = $true
    }

    # Two-tier detection on each line
    foreach ($line in $lines) {
        $trimmedLine = $line.Trim()
        # Saves the thirty-odd patterns on every empty line of a large file; an empty line
        # would match none of them.
        if ([string]::IsNullOrWhiteSpace($trimmedLine)) { continue }

        # One report per line, decided by the line itself. Every key is a whole trimmed
        # line, which makes equality the right test: a substring test would let a short key
        # silence every longer line that contains it, and -like would let a reported
        # password containing * or ? match unrelated later lines.
        if ($reportedLines.ContainsKey($trimmedLine)) { continue }

        # A masked or bracketed value is not a credential however much the syntax around it
        # looks like an assignment.
        $isPlaceholder = $false
        foreach ($phPattern in $Script:CredentialPlaceholderPatterns) {
            if ($trimmedLine -imatch $phPattern) { $isPlaceholder = $true; break }
        }
        if ($isPlaceholder) { continue }

        $tier1 = $null
        foreach ($pattern in $Script:CredentialTier1Patterns) {
            if ($trimmedLine -match $pattern.Pattern) { $tier1 = $pattern; break }
        }
        if ($tier1) {
            $credObj = [PSCustomObject]@{
                CredentialType = $tier1.Description
                FilePath       = $FilePath
                MatchedLine    = $trimmedLine
            }
            [PSCustomObject]@{ Credential = $credObj; Class = 'Finding'; Context = $tier1.Description }
            $reportedLines[$trimmedLine] = $true
            continue
        }

        # No assignment on this line, so wording that reads like policy text is what it
        # looks like - and here it does mean the line can be dropped.
        $isExcluded = $false
        foreach ($exclusion in $Script:CredentialExclusionPatterns) {
            if ($trimmedLine -match $exclusion) {
                $isExcluded = $true
                Write-Log "[Find-ScriptFileCredential] Excluded by pattern: $trimmedLine"
                break
            }
        }
        if ($isExcluded) { continue }

        foreach ($pattern in $Script:CredentialTier2Patterns) {
            if ($trimmedLine -match $pattern.Pattern) {
                $credObj = [PSCustomObject]@{
                    CredentialType = "$($pattern.Description) (needs review)"
                    FilePath       = $FilePath
                    MatchedLine    = $trimmedLine
                }
                [PSCustomObject]@{ Credential = $credObj; Class = 'Hint'; Context = $pattern.Description }
                $reportedLines[$trimmedLine] = $true
                break
            }
        }
    }
}


function Get-CredentialExposure {
    <#
    .SYNOPSIS
    Detects credential exposure in SYSVOL (GPP Passwords), NETLOGON scripts, or custom paths.

    .DESCRIPTION
    Performs comprehensive credential leakage detection:
    - Group Policy Preferences (GPP) passwords (cpassword attribute, MS14-025)
    - AutoAdminLogon passwords in Registry.xml (plaintext!)
    - VNC passwords in .vnc connection files, VNC .ini files and registry values, decrypted
      (one DES key shared by every VNC installation), and what a value is that cannot be
      reversed
    - NETLOGON/SYSVOL scripts with hardcoded credentials
    - VBScript Encoded (.vbe) file decoding
    - Custom UNC paths or local directories

    GPP Password Decryption:
    Microsoft published the AES-256 key used for cpassword encryption in MS14-025.
    All GPP passwords found will be automatically decrypted.

    Uses a two-tier detection system (Snaffler-inspired):
    - Tier 1 (Finding/Red): High-confidence patterns with extractable values
    - Tier 2 (Hint/Yellow): Lower-confidence patterns needing manual review

    .PARAMETER Domain
    Target domain (optional, uses current domain if not specified)

    .PARAMETER Server
    Domain Controller to query (optional, uses auto-discovery if not specified)

    .PARAMETER Credential
    PSCredential object for authentication (optional, uses current user if not specified)

    .PARAMETER Path
    Custom UNC path or local directory to scan instead of SYSVOL/NETLOGON.
    When specified, skips LDAP connection and domain-based scanning.
    Supports UNC paths (\\server\share) and local paths (C:\Scripts).

    .EXAMPLE
    Get-CredentialExposure
    Scans SYSVOL/NETLOGON of the current or specified domain.

    .EXAMPLE
    Get-CredentialExposure -Domain "contoso.com" -Credential (Get-Credential)
    Scans SYSVOL/NETLOGON with explicit credentials.

    .EXAMPLE
    Get-CredentialExposure -Path "\\fileserver\scripts"
    Scans a custom UNC path for credentials (uses current user context).

    .EXAMPLE
    Get-CredentialExposure -Path "\\fileserver\scripts" -Credential (Get-Credential)
    Scans a custom UNC path with explicit credentials for authentication.

    .EXAMPLE
    Get-CredentialExposure -Path "C:\AdminScripts"
    Scans a local directory for credentials.

    .NOTES
    Category: Creds
    Author: Alexander Sturz (@_61106960_)
    Reference:
    - MS14-025: https://support.microsoft.com/en-us/kb/2962486
    - GPP AES Key published by Microsoft in 2014
    - Snaffler: https://github.com/SnaffCon/Snaffler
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
        [string]$Path
    )

    begin {
        Write-Log "[Get-CredentialExposure] Starting check"
    }

    process {
        try {
            # Mode 1: Custom Path scanning (standalone mode)
            if ($Path) {
                # The same two cards as the SYSVOL scan, each naming the path it covers. A
                # path that cannot be reached is said on both, so neither card is missing
                # or reads as clean.
                Show-SubHeader "Searching for credentials in policy files under $Path..." -ObjectType "GPPCredential"
                $showPathUnreachable = {
                    param([string]$Text)
                    Show-Line $Text -Class Note
                    Show-SubHeader "Searching for sensitive information in files under $Path..." -ObjectType "SYSVOLCredential"
                    Show-Line $Text -Class Note
                }

                # Check if UNC path and credentials provided - use temporary drive mapping
                $useTempDrive = $false
                $tempDriveLetter = $null
                $scanPath = $Path

                if ($Path -match '^\\\\' -and $Credential) {
                    Write-Log "[Get-CredentialExposure] UNC path with credentials - creating temporary drive mapping"

                    # Find an available drive letter (starting from Z: going down)
                    $usedDrives = (Get-PSDrive -PSProvider FileSystem).Name
                    $tempDriveLetter = ([char[]](90..65) | Where-Object { [string]$_ -notin $usedDrives } | Select-Object -First 1)

                    if ($tempDriveLetter) {
                        try {
                            $null = New-PSDrive -Name $tempDriveLetter -PSProvider FileSystem -Root $Path -Credential $Credential -ErrorAction Stop
                            $scanPath = "${tempDriveLetter}:\"
                            $useTempDrive = $true
                            Write-Log "[Get-CredentialExposure] Mapped $Path to ${tempDriveLetter}:"
                        }
                        catch {
                            & $showPathUnreachable "Could not connect to $Path with the given credentials - not checked: $_"
                            return
                        }
                    }
                    else {
                        & $showPathUnreachable "No drive letter is free to map $Path - not checked"
                        return
                    }
                }
                elseif ($Path -match '^\\\\') {
                    # UNC path without credentials - test access with current user
                    if (-not (Test-Path -LiteralPath $Path)) {
                        & $showPathUnreachable "$Path could not be accessed - not checked (-Credential to authenticate)"
                        return
                    }
                }
                elseif (-not (Test-Path -LiteralPath $Path)) {
                    & $showPathUnreachable "$Path could not be accessed - not checked"
                    return
                }

                # Collected while the files are read and written per card afterwards, with
                # one headline over the objects (Show-CredentialExposureResult).
                $gppRows = New-Object System.Collections.Generic.List[object]
                $scriptRows = New-Object System.Collections.Generic.List[object]
                $unreadPolicyFiles = 0
                $unreadScriptFiles = 0

                try {
                # Scan XML files for GPP passwords and AutoAdminLogon
                $xmlFiles = @(Get-CredentialScanFile -Path $scanPath -Include @('*.xml'))
                if (@($xmlFiles).Count -gt 0) {
                    Write-Log "[Get-CredentialExposure] Found $(@($xmlFiles).Count) XML file(s) in custom path"
                    foreach ($xmlFile in $xmlFiles) {
                        try {
                            # Read-CredentialXml, not Get-Content: a literal path, and the
                            # file's own encoding declaration.
                            $xmlContent = Read-CredentialXml -Path $xmlFile.FullName
                            $fileName = Split-Path $xmlFile.FullName -Leaf

                            # The analysis itself - see Find-XmlFileCredential.
                            foreach ($result in @(Find-XmlFileCredential -XmlContent $xmlContent -FilePath $xmlFile.FullName -FileName $fileName -FileTime $xmlFile.LastWriteTime)) {
                                $credObj = $result.Credential
                                $credObj | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'GPPCredential' -Force
                                $credObj | Add-Member -NotePropertyName '_adPEASContext' -NotePropertyValue $result.Context -Force
                                $gppRows.Add([PSCustomObject]@{ Object = $credObj; Class = $result.Class })
                            }
                        }
                        catch {
                            Write-Log "[Get-CredentialExposure] Error parsing $($xmlFile.Fullname): $_"
                            $unreadPolicyFiles++
                        }
                    }
                }

                # And the Administrative Template files, which are binary and which no other
                # pass reads for credentials.
                foreach ($polFile in @(Get-CredentialScanFile -Path $scanPath -Include @('Registry.pol'))) {
                    try {
                        $polHive = if ($polFile.FullName -match '\\Machine\\') { 'HKLM' } else { 'HKCU' }
                        foreach ($credObj in @(Get-RegistryPasswordCredential -Records @(Parse-PRegRecords -PolFilePath $polFile.FullName -Hive $polHive) -FilePath $polFile.FullName)) {
                            $display = Get-RegistryCredentialDisplay -Credential $credObj
                            $credObj | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'GPPCredential' -Force
                            $credObj | Add-Member -NotePropertyName '_adPEASContext' -NotePropertyValue ([string]$credObj.CredentialType) -Force
                            $gppRows.Add([PSCustomObject]@{ Object = $credObj; Class = $display.Class })
                        }
                    }
                    catch {
                        Write-Log "[Get-CredentialExposure] Error parsing $($polFile.FullName): $_"
                        $unreadPolicyFiles++
                    }
                }

                $policyUnreadText = $null
                if ($unreadPolicyFiles -gt 0) { $policyUnreadText = "$unreadPolicyFiles policy file(s) under $Path could not be read - not checked" }
                Show-CredentialExposureResult -Row $gppRows.ToArray() -Noun "credential(s) in policy files under $Path" `
                    -CleanText "No credentials found in policy files under $Path" -UnreadText $policyUnreadText

                Show-SubHeader "Searching for sensitive information in files under $Path..." -ObjectType "SYSVOLCredential"

                # Scan script/config files
                $searchExtensions = $Script:CredentialScanExtensions
                $files = @(Get-CredentialScanFile -Path $scanPath -Include $searchExtensions |
                    Where-Object { $Script:CredentialScanSkippedFiles -notcontains $_.Name })

                if (@($files).Count -gt 0) {
                    Write-Log "[Get-CredentialExposure] Found $(@($files).Count) script/config file(s) in custom path"
                    foreach ($file in $files) {
                        try {
                            $fileContent = $null
                            if ($file.Extension -eq ".vbe") {
                                try {
                                    $encodedContent = Read-CredentialScanText -Path $file.FullName
                                    $fileContent = ConvertFrom-VBE -EncodedScript $encodedContent
                                    Write-Log "[Get-CredentialExposure] Decoded VBE file: $($file.Name)"
                                }
                                catch {
                                    Write-Log "[Get-CredentialExposure] Failed to decode VBE file: $($file.Name)"
                                    $unreadScriptFiles++
                                    continue
                                }
                            }
                            else {
                                $fileContent = Read-CredentialScanText -Path $file.FullName
                            }

                            # The analysis itself - see Find-ScriptFileCredential.
                            foreach ($result in @(Find-ScriptFileCredential -Content $fileContent -FilePath $file.FullName -FileName $file.Name -FileTime $file.LastWriteTime)) {
                                $credObj = $result.Credential
                                $credObj | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'SYSVOLCredential' -Force
                                $credObj | Add-Member -NotePropertyName '_adPEASContext' -NotePropertyValue $result.Context -Force
                                $scriptRows.Add([PSCustomObject]@{ Object = $credObj; Class = $result.Class })
                            }
                        }
                        catch {
                            Write-Log "[Get-CredentialExposure] Error analyzing $($file.Name): $_"
                            $unreadScriptFiles++
                        }
                    }

                    $scriptUnreadText = $null
                    if ($unreadScriptFiles -gt 0) { $scriptUnreadText = "$unreadScriptFiles file(s) under $Path could not be read - not checked" }
                    Show-CredentialExposureResult -Row $scriptRows.ToArray() -Noun "credential(s) or credential mention(s) in files under $Path" `
                        -CleanText "No sensitive information found in the files under $Path" -UnreadText $scriptUnreadText
                }
                else {
                    Show-Line "No script or configuration file found under $Path" -Class "Note"
                }

                }
                finally {
                    # Cleanup: Remove temporary drive mapping if created (always runs, even on error)
                    if ($useTempDrive -and $tempDriveLetter) {
                        try {
                            Remove-PSDrive -Name $tempDriveLetter -Force -ErrorAction SilentlyContinue
                            Write-Log "[Get-CredentialExposure] Removed temporary drive mapping ${tempDriveLetter}:"
                        }
                        catch {
                            Write-Log "[Get-CredentialExposure] Failed to remove temporary drive: $_"
                        }
                    }
                }

                return
            }

            # Mode 2: Domain-based SYSVOL/NETLOGON scanning
            # Not $PSBoundParameters: an empty -Path is falsy enough to fall past the Mode 1
            # branch above while still sitting in $PSBoundParameters, and
            # Ensure-LDAPConnection takes no -Path.
            $connectionParams = @{}
            if ($PSBoundParameters.ContainsKey('Domain'))     { $connectionParams['Domain'] = $Domain }
            if ($PSBoundParameters.ContainsKey('Server'))     { $connectionParams['Server'] = $Server }
            if ($PSBoundParameters.ContainsKey('Credential')) { $connectionParams['Credential'] = $Credential }

            if (-not (Ensure-LDAPConnection @connectionParams)) {
                return
            }

            $dcServer = $Script:LDAPContext.Server

            # ===== Single SYSVOL scan: Mount once, enumerate once, analyze all =====
            Show-SubHeader "Searching for credentials in Group Policy files..." -ObjectType "GPPCredential"

            # Pre-load GPO linkage and name mapping (LDAP queries - must run before SMB block)
            $gpoLinkage = Get-GPOLinkage
            $gpoNameMap = @{}
            $allGPOs = @(Get-DomainGPO @connectionParams)
            foreach ($gpo in $allGPOs) {
                if ($gpo.Name) {
                    $gpoNameMap[$gpo.Name.ToUpper()] = $gpo.DisplayName
                }
            }

            # Collected inside the SMB block and written after it, both cards at once: the
            # block runs in a child scope, so it fills these objects rather than assigning
            # variables of its own, and no script-scope variable outlives the check.
            $gppRows = New-Object System.Collections.Generic.List[object]
            $scriptRows = New-Object System.Collections.Generic.List[object]
            $scanState = @{ Accessible = $false }

            $domainFQDN = $Script:LDAPContext.Domain
            Invoke-SMBAccess -Description "Scanning SYSVOL for credentials and sensitive information" -ScriptBlock {
                $sysvolBase = "\\$dcServer\SYSVOL\$domainFQDN"

                if (-not (Test-Path $sysvolBase)) {
                    # Reported once, after the SMB block, where Test-SysvolAccessible can tell
                    # "not reachable at all" from "reachable but this read failed".
                    Write-Log "[Get-CredentialExposure] SYSVOL path not accessible: $sysvolBase"
                }
                else {
                    $scanState.Accessible = $true
                    Write-Log "[Get-CredentialExposure] SYSVOL accessible: $sysvolBase"

                    # Use cached SYSVOL file listing (builds cache on first call, reuses on subsequent calls)
                    # One walk for both halves: the preference files are parsed as XML, the
                    # rest is grepped, and splitting them locally costs nothing.
                    $allExtensions = @('*.xml') + $Script:CredentialScanExtensions + $Script:CredentialScanSysvolExtensions + @('Registry.pol')
                    $allFiles = @(Get-CachedSYSVOLFiles -Filter $allExtensions -SYSVOLPath $sysvolBase)
                    # A folder in SYSVOL another policy is read from is listed a second time for
                    # that policy; a file is scanned once, as the file of the folder it is in.
                    $listedPaths = @{}
                    $allFiles = @(foreach ($listedFile in $allFiles) {
                        $listedKey = [string]$listedFile.FullName
                        if ($listedPaths.ContainsKey($listedKey)) { continue }
                        $listedPaths[$listedKey] = $true
                        $listedFile
                    })

                    # Split into XML and script files locally (no additional SMB round-trips)
                    $xmlFiles = @($allFiles | Where-Object { $_.Extension -eq '.xml' })
                    $polFiles = @($allFiles | Where-Object { $_.Name -ieq 'Registry.pol' })
                    $scriptFiles = @($allFiles | Where-Object { $_.Extension -ne '.xml' -and $_.Name -ine 'Registry.pol' -and
                        $Script:CredentialScanSkippedFiles -notcontains $_.Name })

                    Write-Log "[Get-CredentialExposure] Split: $($xmlFiles.Count) XML, $($scriptFiles.Count) script/config"

                    # ===== Part 1: GPP Password Search (XML files) =====
                    if ($xmlFiles.Count -gt 0) {
                        Write-Log "[Get-CredentialExposure] Analyzing $($xmlFiles.Count) XML file(s)..."

                        $totalXmlFiles = @($xmlFiles).Count
                        $currentXmlIndex = 0
                        foreach ($xmlFile in $xmlFiles) {
                            $currentXmlIndex++
                            if ($totalXmlFiles -gt $Script:ProgressThreshold) {
                                Show-Progress -Activity "Scanning SYSVOL for GPP credentials" -Current $currentXmlIndex -Total $totalXmlFiles -ObjectName $xmlFile.Name
                            }
                            try {
                                Write-Log "[Get-CredentialExposure] Reading XML: $($xmlFile.FullName)"
                                $xmlContent = Read-CredentialXml -Path $xmlFile.FullName
                                $fileName = Split-Path $xmlFile.FullName -Leaf

                                # Extract GPO GUID from SYSVOL path for linkage resolution
                                $fileGpoGUID = $null
                                $fileGpoName = $null
                                # Three-valued like every other GPO check: $null when the
                                # linkage could not be resolved, @() when it resolved and this
                                # policy is linked nowhere. The row is then emitted either way
                                # below - "Not linked" is a statement about where a plaintext
                                # password applies, not an absence.
                                $fileLinkedOUs = $null
                                $fileGpoGUID = Get-GPOFileGUID -File $xmlFile -IncludeUnread
                                if ($fileGpoGUID) {
                                    $fileGpoGUID = $fileGpoGUID.ToUpper()
                                    $fileGpoName = if ($gpoNameMap[$fileGpoGUID]) { $gpoNameMap[$fileGpoGUID] } else { $fileGpoGUID }
                                    if ($null -ne $gpoLinkage) {
                                        $fileLinkedOUs = @()
                                        if ($gpoLinkage.ContainsKey($fileGpoGUID)) {
                                            $fileLinkedOUs = @($gpoLinkage[$fileGpoGUID])
                                        }
                                    }
                                }
                                # A credential found outside a GPO folder has no linkage
                                # question at all, which is why the row is suppressed for it
                                # rather than printed as Unknown.
                                $fileLinkedOUsDisplay = $fileLinkedOUs
                                if ($fileGpoGUID -and $null -eq $fileLinkedOUs) {
                                    $fileLinkedOUsDisplay = 'Unknown - linkage could not be resolved'
                                }

                                # The analysis itself - see Find-XmlFileCredential.
                                foreach ($result in @(Find-XmlFileCredential -XmlContent $xmlContent -FilePath $xmlFile.FullName -FileName $fileName -FileTime $xmlFile.LastWriteTime)) {
                                    $credObj = $result.Credential
                                    if ($fileGpoName) { $credObj | Add-Member -NotePropertyName 'GPOName' -NotePropertyValue $fileGpoName -Force }
                                    if ($fileGpoGUID) { $credObj | Add-Member -NotePropertyName 'LinkedOUs' -NotePropertyValue $fileLinkedOUsDisplay -Force }
                                    $credObj | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'GPPCredential' -Force
                                    $credObj | Add-Member -NotePropertyName '_adPEASContext' -NotePropertyValue $result.Context -Force
                                    $gppRows.Add([PSCustomObject]@{ Object = $credObj; Class = $result.Class })
                                }
                            }
                            catch {
                                Write-Log "[Get-CredentialExposure] Error parsing $($xmlFile.Fullname): $_"
                                Register-SYSVOLFileGap -Path $xmlFile.FullName -ErrorRecord $_
                            }
                        }
                        if ($totalXmlFiles -gt $Script:ProgressThreshold) {
                            Show-Progress -Activity "Scanning SYSVOL for GPP credentials" -Completed
                        }
                    }

                    # ===== Part 1b: Passwords in Administrative Template registry values =====
                    # Registry.pol is binary and no other pass reads it for credentials. A
                    # template that writes a password value puts it there in clear text.
                    foreach ($polFile in $polFiles) {
                        try {
                            $polHive = if ((Get-GPORelativePath -Path $polFile.FullName) -match '^Machine\\') { 'HKLM' } else { 'HKCU' }
                            $polRecords = @(Parse-PRegRecords -PolFilePath $polFile.FullName -Hive $polHive)
                            foreach ($credObj in @(Get-RegistryPasswordCredential -Records $polRecords -FilePath $polFile.FullName)) {
                                $polGpoGUID = Get-GPOFileGUID -File $polFile -IncludeUnread
                                if ($polGpoGUID) {
                                    $polGpoGUID = $polGpoGUID.ToUpper()
                                    $credObj | Add-Member -NotePropertyName 'GPOName' -NotePropertyValue $(if ($gpoNameMap[$polGpoGUID]) { $gpoNameMap[$polGpoGUID] } else { $polGpoGUID }) -Force
                                    # Three-valued, as above: unresolved is not linked nowhere.
                                    $polLinkedOUs = 'Unknown - linkage could not be resolved'
                                    if ($null -ne $gpoLinkage) {
                                        $polLinkedOUs = @()
                                        if ($gpoLinkage.ContainsKey($polGpoGUID)) { $polLinkedOUs = @($gpoLinkage[$polGpoGUID]) }
                                    }
                                    $credObj | Add-Member -NotePropertyName 'LinkedOUs' -NotePropertyValue $polLinkedOUs -Force
                                }
                                $display = Get-RegistryCredentialDisplay -Credential $credObj
                                $credObj | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'GPPCredential' -Force
                                $credObj | Add-Member -NotePropertyName '_adPEASContext' -NotePropertyValue ([string]$credObj.CredentialType) -Force
                                $gppRows.Add([PSCustomObject]@{ Object = $credObj; Class = $display.Class })
                            }
                        }
                        catch {
                            Write-Log "[Get-CredentialExposure] Error parsing $($polFile.FullName): $_"
                            Register-SYSVOLFileGap -Path $polFile.FullName -ErrorRecord $_
                        }
                    }

                    # ===== Part 2: Sensitive Information Search (script/config files) =====
                    if ($scriptFiles.Count -gt 0) {
                        Write-Log "[Get-CredentialExposure] Analyzing $($scriptFiles.Count) script/config file(s)..."

                        $totalScriptFiles = @($scriptFiles).Count
                        $currentScriptIndex = 0
                        foreach ($file in $scriptFiles) {
                            $currentScriptIndex++
                            if ($totalScriptFiles -gt $Script:ProgressThreshold) {
                                Show-Progress -Activity "Scanning SYSVOL for sensitive information" -Current $currentScriptIndex -Total $totalScriptFiles -ObjectName $file.Name
                            }
                            try {
                                Write-Log "[Get-CredentialExposure] Reading script/config: $($file.FullName)"

                                # Extract GPO GUID from SYSVOL path for linkage resolution
                                $fileGpoGUID = $null
                                $fileGpoName = $null
                                # Same three-valued handling as the XML branch above.
                                $fileLinkedOUs = $null
                                $fileGpoGUID = Get-GPOFileGUID -File $file -IncludeUnread
                                if ($fileGpoGUID) {
                                    $fileGpoGUID = $fileGpoGUID.ToUpper()
                                    $fileGpoName = if ($gpoNameMap[$fileGpoGUID]) { $gpoNameMap[$fileGpoGUID] } else { $fileGpoGUID }
                                    if ($null -ne $gpoLinkage) {
                                        $fileLinkedOUs = @()
                                        if ($gpoLinkage.ContainsKey($fileGpoGUID)) {
                                            $fileLinkedOUs = @($gpoLinkage[$fileGpoGUID])
                                        }
                                    }
                                }
                                $fileLinkedOUsDisplay = $fileLinkedOUs
                                if ($fileGpoGUID -and $null -eq $fileLinkedOUs) {
                                    $fileLinkedOUsDisplay = 'Unknown - linkage could not be resolved'
                                }

                                $fileContent = $null

                                if ($file.Extension -eq ".vbe") {
                                    try {
                                        $encodedContent = Read-CredentialScanText -Path $file.FullName
                                        $fileContent = ConvertFrom-VBE -EncodedScript $encodedContent
                                        Write-Log "[Get-CredentialExposure] Decoded VBE file: $($file.Name)"
                                    }
                                    catch {
                                        Write-Log "[Get-CredentialExposure] Failed to decode VBE file: $($file.Name)"
                                        Register-SYSVOLFileGap -Path $file.FullName -ErrorRecord $_
                                        continue
                                    }
                                }
                                else {
                                    $fileContent = Read-CredentialScanText -Path $file.FullName
                                }

                                # The analysis itself - see Find-ScriptFileCredential.
                                foreach ($result in @(Find-ScriptFileCredential -Content $fileContent -FilePath $file.FullName -FileName $file.Name -FileTime $file.LastWriteTime)) {
                                    $credObj = $result.Credential
                                    if ($fileGpoName) { $credObj | Add-Member -NotePropertyName 'GPOName' -NotePropertyValue $fileGpoName -Force }
                                    if ($fileGpoGUID) { $credObj | Add-Member -NotePropertyName 'LinkedOUs' -NotePropertyValue $fileLinkedOUsDisplay -Force }
                                    $credObj | Add-Member -NotePropertyName '_adPEASObjectType' -NotePropertyValue 'SYSVOLCredential' -Force
                                    $credObj | Add-Member -NotePropertyName '_adPEASContext' -NotePropertyValue $result.Context -Force
                                    $scriptRows.Add([PSCustomObject]@{ Object = $credObj; Class = $result.Class })
                                }
                            }
                            catch {
                                Write-Log "[Get-CredentialExposure] Error analyzing $($file.Name): $_"
                                Register-SYSVOLFileGap -Path $file.FullName -ErrorRecord $_
                            }
                        }
                        if ($totalScriptFiles -gt $Script:ProgressThreshold) {
                            Show-Progress -Activity "Scanning SYSVOL for sensitive information" -Completed
                        }
                    }
                }
            }

            if (-not $scanState.Accessible) {
                # On both cards: without SYSVOL neither part was searched, and a card that is
                # missing reads like one that had nothing to say.
                $skipText = 'SYSVOL access failed - credentials were not searched for'
                $skipClass = 'Finding'
                if ((Test-SysvolAccessible) -eq $false) {
                    $skipText = 'Skipped - SYSVOL not accessible'
                    $skipClass = 'Hint'
                }
                Show-Line $skipText -Class $skipClass
                Show-SubHeader "Searching for sensitive information in SYSVOL/NETLOGON..." -ObjectType "SYSVOLCredential"
                Show-Line $skipText -Class $skipClass
                return
            }

            # What a folder or file the scan account may not read could have held is said
            # above the headline, and keeps the verdict from being Secure: an unread folder
            # contributes no findings, exactly like a folder with nothing in it.
            Show-CredentialExposureResult -Row $gppRows.ToArray() -Noun 'credential(s) in Group Policy files' `
                -CleanText 'No GPP credentials found in SYSVOL' -FileFilter @('*.xml', 'Registry.pol')

            Show-SubHeader "Searching for sensitive information in SYSVOL/NETLOGON..." -ObjectType "SYSVOLCredential"
            Show-CredentialExposureResult -Row $scriptRows.ToArray() -Noun 'credential(s) or credential mention(s) in SYSVOL/NETLOGON scripts' `
                -CleanText 'No sensitive information found in SYSVOL/NETLOGON scripts' -FileFilter ($Script:CredentialScanExtensions + $Script:CredentialScanSysvolExtensions)

        } catch {
            Write-Log "[Get-CredentialExposure] Error: $_" -Level Error
            Show-Line "Error during check - credentials in SYSVOL and NETLOGON could not be evaluated: $(Format-adPEASError $_)" -Class Finding
        }
    }

    end {
        Write-Log "[Get-CredentialExposure] Check completed"
    }
}
