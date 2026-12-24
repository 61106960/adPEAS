# The pattern tables of the free-text credential search, shared by Get-PasswordInDescription
# and Get-DeletedObjectAccess so the two cannot drift apart. Constant lookup tables, defined
# once when the module loads - not session state. The password tokens, the real-value
# lookaheads and the exclusion list are defined in adPEAS-FindingDefinitions.ps1, whose
# triggers colour the same attributes and which loads first.

# Tier 1: High-confidence patterns (password assignment with value)
$Script:CredentialTextTier1Patterns = @(
    @{ Pattern = $Script:CredentialTextPasswordToken + '\s*[=:]\s*["''][^"'']{3,}["'']'; Description = "Password-variant assignment (quoted)" }
    @{ Pattern = $Script:CredentialTextPasswordToken + '\s*[=:]\s*(?!["''])' + $Script:CredentialTextRealValue; Description = "Password-variant assignment (unquoted)" }
    @{ Pattern = 'pwd\s*[=:]\s*' + $Script:CredentialTextRealValue; Description = "Pwd assignment" }
    @{ Pattern = 'pw\s*[=:]\s*' + $Script:CredentialTextRealValue; Description = "PW assignment" }
    @{ Pattern = '\bpass\s*[=:]\s*' + $Script:CredentialTextRealValue; Description = "Pass assignment" }
    @{ Pattern = 'kennwort\s*[=:]\s*' + $Script:CredentialTextRealValue; Description = "Kennwort assignment (German)" }
    @{ Pattern = '\bparol[ae]?\s*[=:]\s*' + $Script:CredentialTextRealValue; Description = "Parola/parole/parol assignment (RO/LV/IT)" }
    @{ Pattern = $Script:CredentialTextForeignPasswordToken + '\s*[=:]\s*' + $Script:CredentialTextRealValue; Description = "Password assignment (FR/NL/ES/PT/PL/SV/DA/FI/CS)" }
    # The userinfo part of a URL, RFC 3986: scheme://user:password@host. Written
    # into a homepage or url attribute, or into a description, it is the
    # credential itself. A user name alone (user@host) or an empty password
    # (user:@host) does not match, and neither does a port (host:8080/).
    @{ Pattern = '[a-z][a-z0-9+.-]*://[^\s/:@]+:(?!\*+@)(?!<[^>]+>@)[^\s/@]+@'; Description = "Credentials embedded in a URL" }
)

# Tier 2: Lower-confidence patterns (generic credential mentions)
$Script:CredentialTextTier2Patterns = @(
    @{ Pattern = $Script:CredentialTextPasswordToken; Description = "Password-variant mention (EN/DE/NO/LU/EO)" }
    @{ Pattern = '\bparol[ae]?\b'; Description = "Parola/parole/parol mention (RO/LV/IT)" }
    @{ Pattern = '\bcred(ential)?s?\b'; Description = "Credential mention" }
    @{ Pattern = '\b(secret|token)\s*[=:]\s*\S{5,}'; Description = "Secret/token assignment" }
)

# A second, much narrower list beside $Script:CredentialTextExclusionPatterns. The two
# kinds of exclusion are not the same thing. That one describes the *sentence* - it reads
# like policy or help text - and that is a reason to distrust a bare mention, never a
# reason to ignore an assignment standing next to it. The ones here describe the
# *value*: the syntax is an assignment, but what was assigned is a row of
# asterisks or an angle-bracket placeholder. The assignment patterns already
# pass over such a value; this list keeps the mention beside it from becoming a
# hint, since "Password: ********" says only that a password exists. A value that names
# where the password is kept - "see KeePass" - is passed over as well and left a mention:
# it points at the vault.
$Script:CredentialTextPlaceholderPatterns = @(
    ($Script:CredentialTextPasswordToken + '\s*[=:]\s*\*+(?:\s|$)'),
    ($Script:CredentialTextPasswordToken + '\s*[=:]\s*<[^>]+>'),
    'pwd\s*[=:]\s*\*+(?:\s|$)',
    'pwd\s*[=:]\s*<[^>]+>',
    '\bpass\s*[=:]\s*\*+(?:\s|$)',
    '\bpass\s*[=:]\s*<[^>]+>',
    'kennwort\s*[=:]\s*\*+(?:\s|$)',
    'kennwort\s*[=:]\s*<[^>]+>',
    '://[^\s/:@]+:\*+@',
    '://[^\s/:@]+:<[^>]+>@'
)

# The attributes these patterns are run over - $Script:CredentialTextBaseAttributes,
# -ExchangeAttributes, -CloudAttributes and -UrlAttributes - are defined there as well.

function Get-CredentialTextMatch {
    <#
    .SYNOPSIS
    Decides whether the free-text attributes of one object hold a credential.

    .DESCRIPTION
    Two tiers. Tier 1 is an assignment with a value ("password=Secret123") or credentials in
    the userinfo part of a URL; tier 2 is a word that only mentions a password or a
    credential. Tier 2 is not applied to the link and path attributes, and policy or help
    wording ($Script:CredentialTextExclusionPatterns) and a masked or placeholder value
    ($Script:CredentialTextPlaceholderPatterns) keep a mention from counting - never an
    assignment.

    Every attribute is looked at and the strongest hit wins: a bare mention in description
    does not decide the object when info carries an assignment.

    A long text is searched under a time limit (Test-BoundedPattern). An attribute a pattern
    could not decide in time is named in Unchecked: without a hit it is not clean.

    .PARAMETER Attributes
    The values to examine, in the order they are to be looked at: hashtables with Name and
    Value, Value already joined to one string.

    .PARAMETER Label
    Names the object in the log lines.

    .OUTPUTS
    PSCustomObject with Tier (0 nothing, 1 assignment, 2 mention), Attribute (the name of
    the attribute that decided it, $null for tier 0) and Unchecked (the names of the
    attributes that were not searched in full).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [object[]]$Attributes = @(),

        [Parameter(Mandatory = $false)]
        [string]$Label
    )

    # Look at every attribute before reporting, and keep the strongest hit.
    # Stopping at the first hit would let a bare mention in description
    # ("password reset by helpdesk") decide the tier for the whole account,
    # and an actual assignment in info would never be examined.
    $bestTier = 0
    $bestAttrName = $null
    $unchecked = @()

    foreach ($attr in @($Attributes)) {
        if (-not $attr) { continue }
        $attrValue = [string]$attr.Value

        # Tier 1 is decided before the prose exclusions are consulted. Policy
        # wording and a real credential live in the same description all the
        # time - "Passwort muss geaendert werden. Passwort = Winter2024!",
        # "Password complexity required; password: Herbst2024" - and the modal
        # verb or the word "complexity" matches an exclusion.
        #
        # An exclusion says "this reads like policy text", which is a reason
        # to distrust a bare mention, never a reason to ignore an assignment
        # with a value next to it. So it only downgrades tier 2.
        $isTier1 = $false
        $undecided = $false
        foreach ($t1 in $Script:CredentialTextTier1Patterns) {
            $hit = Test-BoundedPattern -Text $attrValue -Pattern $t1.Pattern
            # The other assignment patterns may still find it.
            if ($null -eq $hit) { $undecided = $true }
            if ($hit) {
                $isTier1 = $true
                Write-Log "[Get-CredentialTextMatch] TIER1 match on $Label ($($attr.Name)): $($t1.Description)"
                break
            }
        }

        if ($isTier1) {
            # Nothing outranks a tier 1 hit, so stop looking.
            $bestTier = 1
            $bestAttrName = $attr.Name
            break
        }

        if ($undecided) {
            Write-Log "[Get-CredentialTextMatch] Not searched in full on $Label ($($attr.Name)): $($attrValue.Length) characters"
            $unchecked += [string]$attr.Name
            continue
        }

        # A link mentions what it links to; that is not a credential.
        if ($Script:CredentialTextUrlAttributes -contains $attr.Name) { continue }

        # A masked or bracketed value is not a credential, and the mention
        # beside it only says that a password exists - after tier 1, so that
        # a masked value does not hide a real assignment next to it.
        $isPlaceholder = $false
        foreach ($phPattern in $Script:CredentialTextPlaceholderPatterns) {
            $hit = Test-BoundedPattern -Text $attrValue -Pattern $phPattern
            if ($null -eq $hit) { $undecided = $true; break }
            if ($hit) {
                $isPlaceholder = $true
                Write-Log "[Get-CredentialTextMatch] Placeholder value on $Label ($($attr.Name)): '$phPattern'"
                break
            }
        }
        if ($isPlaceholder) { continue }

        # No assignment here, so policy wording is what it looks like.
        $excluded = $false
        foreach ($exPattern in $Script:CredentialTextExclusionPatterns) {
            if ($undecided) { break }
            $hit = Test-BoundedPattern -Text $attrValue -Pattern $exPattern
            if ($null -eq $hit) { $undecided = $true; break }
            if ($hit) {
                $excluded = $true
                Write-Log "[Get-CredentialTextMatch] Excluded $Label ($($attr.Name)): matches exclusion '$exPattern'"
                break
            }
        }
        if ($excluded) { continue }

        # Check Tier 2 patterns (Hint)
        $isTier2 = $false
        foreach ($t2 in $Script:CredentialTextTier2Patterns) {
            if ($undecided) { break }
            $hit = Test-BoundedPattern -Text $attrValue -Pattern $t2.Pattern
            if ($null -eq $hit) { $undecided = $true; break }
            if ($hit) {
                $isTier2 = $true
                Write-Log "[Get-CredentialTextMatch] TIER2 match on $Label ($($attr.Name)): $($t2.Description)"
                break
            }
        }

        if ($undecided) {
            Write-Log "[Get-CredentialTextMatch] Not searched in full on $Label ($($attr.Name)): $($attrValue.Length) characters"
            $unchecked += [string]$attr.Name
        }

        # Remember the first tier 2 hit, but keep reading: a later attribute
        # may still hold an assignment.
        if ($isTier2 -and $bestTier -eq 0) {
            $bestTier = 2
            $bestAttrName = $attr.Name
        }
    }

    return [PSCustomObject]@{
        Tier      = $bestTier
        Attribute = $bestAttrName
        Unchecked = @($unchecked)
    }
}
