# What Invoke-adPEAS -NoSecrets withholds. Constant lookup tables, defined once when the
# module loads - not session state. The three placeholder texts are defined in
# adPEAS-FindingDefinitions.ps1, whose credential triggers read them and which loads first.

# A secret whenever it holds a value: a roasting hash, a password a check decrypted or read,
# an NT hash, a BitLocker recovery password, a script line found to hold a credential.
$Script:NoSecretsValueProperties = @(
    'KerberoastingHash', 'ASREPRoastingHash',
    'Password', 'MatchedLine',
    'ms-Mcs-AdmPwd', 'msLAPS-Password',
    'ntHash', 'previousNTHash', 'msDS-ManagedPassword',
    'msFVE-RecoveryPassword',
    'unixUserPassword', 'userPassword', 'msSFU30Password', 'sambaNTPassword', 'sambaLMPassword'
)

# Free text a human types into, judged as Get-PasswordInDescription judges it: the
# attributes that check reads, and the description of a Group Policy preference item.
$Script:NoSecretsFreeTextProperties = @($Script:CredentialTextBaseAttributes) +
    @($Script:CredentialTextExchangeAttributes) + @($Script:CredentialTextCloudAttributes) +
    @('itemDescription')

# Command lines, judged as Get-CredentialExposure judges a script line.
$Script:NoSecretsCommandProperties = @('Command', 'Arguments', 'Parameters', 'FullCommand')

function ConvertTo-NoSecretsObject {
    <#
    .SYNOPSIS
    The object as -NoSecrets shows it: every secret it carries withheld.

    .DESCRIPTION
    Show-Output hands every object through this while $Script:adPEAS_NoSecrets is set, before
    it is rendered or collected - the console, the text, HTML and JSON reports all get the
    same copy. The check has judged the object by then: a finding stays a finding, only the
    value is not shown.

    - A property in $Script:NoSecretsValueProperties that holds a value is replaced by
      $Script:NoSecretsWithheldText.
    - A free-text attribute that holds a password by the rules of Get-PasswordInDescription
      (Get-CredentialTextMatch) is replaced whole (user decision: the whole text, not the
      matched part) - by $Script:NoSecretsAssignmentText for an assignment, by
      $Script:NoSecretsMentionText for a mention. The credential triggers take each as the
      tier it stands for, so a report rebuilt from the JSON rates the row as the scan did.
    - A command line is replaced whole when it assigns a password the way
      Get-CredentialExposure finds one in a script line, or when Get-GPOScriptPaths found a
      credential in the parameters of the script.

    A value already withheld is left as it is, so an object can pass through twice.

    .PARAMETER Object
    The object a check shows.

    .OUTPUTS
    A copy with the secrets withheld, or the object itself when it carries none. The object
    passed in is never changed.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowNull()]
        $Object
    )

    if ($null -eq $Object -or $Object -is [string] -or $Object -is [System.ValueType]) { return $Object }

    $replacements = [ordered]@{}
    $parameterCredential = [bool]$Object.PSObject.Properties['scriptParameterCredential']
    foreach ($property in @($Object.PSObject.Properties)) {
        $name = [string]$property.Name
        $text = Get-NoSecretsText -Value $property.Value
        if ($null -eq $text) { continue }
        if ($text.StartsWith('(withheld by -NoSecrets', [System.StringComparison]::Ordinal)) { continue }

        if ($Script:NoSecretsValueProperties -contains $name) {
            $replacements[$name] = $Script:NoSecretsWithheldText
        }
        elseif ($Script:NoSecretsFreeTextProperties -contains $name) {
            $match = Get-CredentialTextMatch -Attributes @(@{ Name = $name; Value = $text }) -Label 'NoSecrets'
            if ($match.Tier -eq 1) { $replacements[$name] = $Script:NoSecretsAssignmentText }
            elseif ($match.Tier -eq 2) { $replacements[$name] = $Script:NoSecretsMentionText }
            # Not searched in full: it may hold one.
            elseif (@($match.Unchecked).Count -gt 0) { $replacements[$name] = $Script:NoSecretsWithheldText }
        }
        elseif ($Script:NoSecretsCommandProperties -contains $name) {
            if (($parameterCredential -and $name -in @('Parameters', 'FullCommand')) -or (Test-NoSecretsCommandLine -Text $text)) {
                $replacements[$name] = $Script:NoSecretsWithheldText
            }
        }
    }

    if ($replacements.Count -eq 0) { return $Object }

    $copy = $Object.PSObject.Copy()
    foreach ($name in $replacements.Keys) {
        $copy.PSObject.Properties[$name].Value = $replacements[$name]
    }
    return $copy
}

function Get-NoSecretsText {
    <#
    .SYNOPSIS
    A property value as one string, $null when it holds nothing.

    .DESCRIPTION
    The cast joins the values of a multi-valued attribute - or the bytes of an octet
    string - with a space, as Get-PasswordInDescription joins them.
    #>
    param($Value)

    if ($null -eq $Value) { return $null }
    $valueText = [string]$Value
    if ([string]::IsNullOrWhiteSpace($valueText)) { return $null }
    return $valueText
}

function Test-NoSecretsCommandLine {
    <#
    .SYNOPSIS
    Whether a command line holds a credential, by the script-line rules of
    Get-CredentialExposure.

    .DESCRIPTION
    A tier 1 assignment, or net use with a password - with or without a user, unlike the
    check, which reports a credential only with both: the password is the secret. A masked
    or bracketed value is none, as there, and neither is the * that has net use prompt for
    one. A bare mention ("-Credential $cred") is not withheld: a command names a credential
    parameter far more often than it carries one.
    #>
    param([string]$Text)

    foreach ($placeholder in @($Script:CredentialPlaceholderPatterns)) {
        if ($Text -imatch $placeholder) { return $false }
    }
    foreach ($pattern in @($Script:CredentialTier1Patterns)) {
        if ($Text -match $pattern.Pattern) { return $true }
    }
    if ($Script:CredentialNetUsePattern) {
        foreach ($match in [regex]::Matches($Text, $Script:CredentialNetUsePattern, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)) {
            $netUsePassword = $match.Groups['password'].Value
            if ($netUsePassword -and $netUsePassword -ne '*') { return $true }
        }
    }
    return $false
}
