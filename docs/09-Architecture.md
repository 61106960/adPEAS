# Architecture

Technical architecture overview of adPEAS v2.

---

## Design Principles

### 1. Zero External Dependencies

adPEAS uses only built-in .NET Framework classes:

- `System.DirectoryServices.Protocols.LdapConnection` - Unified LDAP operations (queries and modifications)
- `System.DirectoryServices.Protocols.SearchRequest` - LDAP search operations
- `System.DirectoryServices.Protocols.ModifyRequest` - LDAP modify operations (Set-DomainObject)
- `System.DirectoryServices.ActiveDirectorySecurity` - ACL parsing and modification
- `System.Security.Principal` - SID handling
- `System.Security.Cryptography` - Kerberos crypto
- `System.Net` - Network operations

**Note**: adPEAS v2 uses a **unified LdapConnection architecture**. All LDAP operations (queries, schema lookups, modifications) use `System.DirectoryServices.Protocols.LdapConnection` instead of the older `DirectoryEntry`/`DirectorySearcher` pattern. This provides:
- Better LDAPS support (native SSL/TLS handling)
- Consistent behavior across all operations
- Support for Configuration and Schema partition queries
- Unified authentication handling

### 2. Standalone Deployment

The final product is a single .ps1 file:

- All modules combined during build
- No external files or dependencies
- Easy to transfer and execute
- Works on any Windows system with PowerShell 5.1+

### 3. Auth-Agnostic Architecture

Authentication is handled once at connection time. All subsequent operations are independent of the authentication method used.

### 4. Layered Design

Clear separation between data retrieval, security analysis, and output formatting.

---

## Module Architecture

```
+-------------------------------------------------------+
|                      adPEAS.ps1 (Main)                |
|                    Orchestration Layer                |
+---------------------------+---------------------------+
                            |
        +-------------------+-------------------+
        |                   |                   |
+-------v-------+   +-------v-------+   +-------v-------+
|    Helpers    |   |     Core      |   |    Checks     |
+---------------+   +---------------+   +---------------+
| Convert*      |<--| Get-Domain*   |<--| Security      |
| Ensure*       |   | Invoke-LDAP*  |   | Analyses      |
| Test-*        |   | Connect-*     |   | Findings      |
| Kerberos*     |   | Set-Domain*   |   |               |
+-------+-------+   +-------+-------+   +-------+-------+
        |                   |                   |
        +-------------------+-------------------+
                            |
                    +-------v-------+
                    |   Reporting   |
                    +---------------+
                    | Export-HTML*  |
                    | Convert-*     |
                    | Compare-*     |
                    +---------------+
```

Console and plain-text output are produced in Core by `Write-adPEASOutput` and the
`Show-*` functions, which also store every finding in the findings collection. The
Reporting layer (`Export-HTMLReport`, `Convert-adPEASReport`, `Compare-adPEASReport`)
turns that collection into the HTML and JSON outputs. The BloodHound collector lives in
its own layer under `src/modules/Collector`.

---

## Data Flow

```
1. User Input (Parameters)
         |
         v
2. Authentication (Connect-adPEAS)
         |
         v
3. LDAP Connection ($Script:LdapConnection)
         |
         v
4. Data Caching ($Script:LDAPContext)
         |
         v
5. Check Execution (Check Modules)
         |
         v
6. Finding Generation
         |
         v
7. Output Formatting (Show-* -> console) + Findings Collection
         |
         v
8. Reports: console/text live; HTML and JSON built from the collection
   (JSON cache is also rewritten after every module as a checkpoint)
```

---

## Module Hierarchy

### Call Hierarchy

```
Check Module
    |
    +-> Get-DomainUser / Get-DomainGroup / Get-DomainComputer / Get-DomainGPO
    |       |
    |       +-> Get-DomainObject
    |               |
    |               +-> Invoke-LDAPSearch
    |                       |
    |                       +-> $Script:LdapConnection (LdapConnection)
    |                       +-> Global Catalog connection (Get-DomainObject -GlobalCatalog)
    |
    +-> Get-RootDSE (the domain controller's rootDSE, e.g. its clock)
    +-> Get-ObjectACL (ACL analysis checks)
    +-> Get-CertificateTemplate / Get-CertificateAuthority (ADCS checks)
    +-> Get-DomainWriteAccess (what an account may write in the directory)
```

### Rules

1. **Check Modules**: Call Get-Domain* functions, Get-RootDSE, Get-ObjectACL, Get-CertificateTemplate, Get-CertificateAuthority and Get-DomainWriteAccess - never Invoke-LDAPSearch or a connection directly
2. **Get-Domain Functions**: Only call Get-DomainObject
3. **Get-DomainObject**: Only calls Invoke-LDAPSearch. The Configuration partition is read with `-SearchBase`, an object of another domain of the forest with `-GlobalCatalog`
4. **Invoke-LDAPSearch**: Uses `$Script:LdapConnection`, or the connection it is handed (the Global Catalog)
5. **Get-RootDSE**: One base search on the empty DN via `$Script:LdapConnection` - the rootDSE lies outside every naming context, which Invoke-LDAPSearch cannot search
6. **Set-DomainObject**: Uses `ModifyRequest` via `$Script:LdapConnection`

---

## Session Management

### Session Variables

| Variable | Type | Purpose |
|----------|------|---------|
| `$Script:LdapConnection` | LdapConnection | Used for ALL LDAP operations (queries and modifications) |
| `$Script:LDAPContext` | Hashtable | Session metadata (domain, server, auth info) |
| `$Script:LDAPCredential` | PSCredential | Stored credentials |
| `$Script:SIDResolutionCache` | Hashtable | SID to name cache |

### Unified LdapConnection Architecture

All LDAP operations flow through `$Script:LdapConnection`:

```
+-------------------------------------------------------+
|                    Connect-LDAP                       |
|                Creates LdapConnection                 |
+---------------------------+---------------------------+
                            |
                            v
+-------------------------------------------------------+
|           $Script:LdapConnection                      |
|        (System.DirectoryServices.Protocols)           |
+---------------------------+---------------------------+
                            |
        +-------------------+-------------------+
        |                   |                   |
        v                   v                   v
+---------------+   +---------------+   +---------------+
| SearchRequest |   | ModifyRequest |   |  Anonymous    |
| (Queries)     |   | (Set-*)       |   |  Bind Test    |
+---------------+   +---------------+   +---------------+
```

**Global Catalog Connection**: `Connect-LDAP -AsGlobalCatalog` creates a secondary connection to the Global Catalog (port 3268 for LDAP, 3269 for LDAPS). This is used internally by `ConvertFrom-SID` to resolve SIDs from foreign domains in the forest. The GC connection is cached in `$Script:GCConnection` and cleaned up by `Disconnect-adPEAS`. If the GC is unreachable, SID resolution falls back to a RID-based format.

### LDAPContext Structure

```powershell
$Script:LDAPContext = @{
    Domain              = "contoso.com"
    DomainDN            = "DC=contoso,DC=com"
    Server              = "dc01.contoso.com"
    Protocol            = "LDAP"           # or "LDAPS"
    Port                = 389              # or 636
    AuthMethod          = "Kerberos"       # or "NTLM", "SimpleBind", "WindowsSSPI", "Schannel"
    KerberosUsed        = $true
    Credential          = $null            # PSCredential, when one was supplied
    AuthenticatedUser   = "CONTOSO\john.doe"
    SchemaNamingContext = "CN=Schema,CN=Configuration,DC=contoso,DC=com"
    ConfigurationNamingContext = "CN=Configuration,DC=contoso,DC=com"
    DomainSID           = "S-1-5-21-..."
    AnonymousAccessEnabled = $false        # Security check result
}
```

---

## Authentication Flow

### Kerberos-First Design

```
+-------------------+
| Connect-adPEAS    |
| (Entry Point)     |
+---------+---------+
          |
          v
+-------------------+      Success      +-------------------+
| Invoke-Kerberos   |------------------>| Import-Kerberos   |
| Auth (TGT)        |                   | Ticket (PTT)      |
+---------+---------+                   +---------+---------+
          |                                       |
          | Failure                               v
          v                             +-------------------+
+-------------------+                   | Connect-LDAP      |
| NTLM bind         |                   | (Kerberos auth)   |
| (Fallback 1)      |                   +---------+---------+
|                   |                             |
+---------+---------+                             |
          |                                       |
          | Failure                               |
          v                                       |
+-------------------+                             |
| SimpleBind        |                             |
| (Fallback 2)      |                             |
+---------+---------+                             |
          |                                       |
          +-------------------+-------------------+
                              |
                              v
                    +-------------------+
                    | $Script:LDAP      |
                    | Connection        |
                    +-------------------+
```

### Authentication Methods

| Method | Kerberos Attempt | Fallback |
|--------|-----------------|----------|
| Windows Auth | SSPI (automatic) | N/A |
| PSCredential | TGT + TGS + PTT | NTLM bind -> SimpleBind |
| Username/Password | TGT + TGS + PTT | NTLM bind -> SimpleBind |
| NT Hash | TGT (RC4) + TGS + PTT | None |
| AES256 Key | TGT (AES256) + TGS + PTT | None |
| AES128 Key | TGT (AES128) + TGS + PTT | None |
| Certificate (PKINIT) | PKINIT + TGS + PTT | None |
| Certificate (`-ForcePassTheCert`) | None - Schannel/LDAPS client certificate | None |
| Kirbi | PTT | None |
| Ccache | PTT | None |

The three `-Force*` switches pin one method: `-ForceKerberos` (no fallback), `-ForceNTLM`
(password credentials only) and `-ForceSimpleBind`. Only password-based logins fall back;
hash, key, certificate and ticket logins stop at their own method.

---

## Output Architecture

### Unified RenderModel Pipeline

adPEAS uses a unified rendering pipeline where a single data model drives both Console and HTML output:

```
+----------------------------------------------------------+
|                    Check Module                          |
|           Returns structured finding objects             |
+---------------------------+------------------------------+
                            |
                            v
+----------------------------------------------------------+
|              Get-RenderModel (Model Builder)             |
|    - Object type detection (User/Computer/GPO/Cert)      |
|    - Attribute ordering and classification               |
|    - Delegates to AttributeTransformers per attribute    |
|    - Returns: { Primary, Extended, PostObject } model    |
+---------------------------+------------------------------+
                            |
              +-------------+-------------+
              |                           |
              v                           v
+---------------------------+  +---------------------------+
| Render-ConsoleObject      |  | Render-HtmlObject         |
| - ANSI color codes        |  | - HTML table rows         |
| - Prefix ([!],[+],etc.)   |  | - Severity CSS classes    |
| - Multivalue alignment    |  | - Tooltip integration     |
| - AlignAt column layout   |  | - Collapsible sections    |
+---------------------------+  +---------------------------+
              |                           |
              v                           v
+---------------------------+  +---------------------------+
| Write-adPEASOutput        |  | Export-HTMLReport         |
| - Console + Text file     |  | - Full HTML report        |
+---------------------------+  +---------------------------+
```

**Key components:**

| Component | File | Purpose |
|-----------|------|---------|
| `Get-RenderModel` | `Get-RenderModel.ps1` | Builds a renderer-agnostic data model from AD objects |
| `AttributeTransformers` | `AttributeTransformers.ps1` | Per-attribute transform functions (memberOf, UAC, SPN, etc.) |
| `Get-AttributeSeverity` | `AttributeTransformers.ps1` | Classifies attribute values by security relevance |
| `Render-ConsoleObject` | `Render-ConsoleObject.ps1` | Renders the model to colored console output |
| `Render-HtmlObject` | `Render-HtmlObject.ps1` | Renders the model to HTML table rows with tooltips |
| `Write-adPEASOutput` | `Write-adPEASOutput.ps1` | Low-level output (ANSI codes, file writing, prefixes) |

**RenderModel structure:**

```powershell
@{
    ObjectType = 'User'    # detected type; IsComputer is carried alongside
    Primary = @(           # the type's primary attributes, plus any other
                           # attribute promoted because its severity != Standard
        @{ Name; RowType; OverallSeverity; Values = @(
            @{ Display; Severity; FindingId; RawValue; Metadata }
        )}
    )
    Extended = @(          # Collapsible attributes (severity == Standard)
        # Same structure as Primary
    )
    PostObject = @(        # Post-object rows - full render rows, not just text;
                           # e.g. the KerberoastingHash / ASREPRoastingHash lines
    )
}
```

**When each renderer runs:** during a check, `Show-Output` builds the model, renders it to
the console, and stores it in the findings collection (`$Script:adPEAS_FindingsCollection`)
via `Add-Finding`. The HTML is **not** rendered at that point - `Export-HTMLReport` renders
it afterwards from the stored collection, and the same collection is what the JSON export
and the per-module checkpoints are written from. So the console and HTML branches do not run
side by side at check time; the HTML branch runs once, at the end, over everything collected.

### Semantic Output Functions

Check modules use semantic wrapper functions that delegate to the RenderModel pipeline:

```powershell
# Display AD object with all properties
Show-Object $user
# Internally: Get-RenderModel -> Render-ConsoleObject + Render-HtmlObject

# Display finding text
Show-Line "Finding text" -Class Finding
# Internally: Write-adPEASOutput with appropriate formatting

# Section headers
Show-Header "Analyzing Security"
# Internally: Write-adPEASOutput with Header class

# Sub-section headers
Show-SubHeader "Searching for accounts..."
# Internally: Write-adPEASOutput with SubInfo class
```

**Available Functions** (defined in `adPEAS-Messages.ps1`):
- `Show-Header` - Main section headers with decorative lines
- `Show-SubHeader` - Sub-section headers
- `Show-Line` - Single line output with optional styling
- `Show-KeyValue` - Key-value pairs with alignment
- `Show-Object` - AD object output via RenderModel pipeline
- `Show-Logo` - adPEAS logo display

---

## Check Module Pattern

All check modules follow a consistent pattern:

```powershell
function Get-SecurityCheck {
    [CmdletBinding()]
    param(
        [string]$Domain,
        [string]$Server,
        [PSCredential]$Credential
    )

    begin {
        Write-Verbose "[Get-SecurityCheck] Starting check"
    }

    process {
        # 1. Ensure connection
        if (-not (Ensure-LDAPConnection @PSBoundParameters)) {
            return
        }

        # 2. Display section header
        Show-SubHeader "Analyzing security configuration..."

        # 3. Query data using Get-Domain* functions
        $data = Get-DomainUser -LDAPFilter "(condition=*)" @PSBoundParameters

        # 4. Analyze and output findings
        foreach ($item in $data) {
            if ($item.IsVulnerable) {
                Show-Object $item
            }
        }

        # 5. Summary message
        if ($findings.Count -eq 0) {
            Show-Line "No issues found" -Class Note
        }
    }

    end {
        Write-Verbose "[Get-SecurityCheck] Check completed"
    }
}
```

---

## Security Considerations

### OPSEC Mode

`-OPSEC` is one rule rather than a list of checks: adPEAS connects to no host but the domain
controllers, and asks them for nothing but LDAP and SMB to SYSVOL and NETLOGON - no Kerberos
ticket beyond its own logon, no DNS query beyond finding them. Each check that follows it says
what it left out:
- Kerberoasting and AS-REP Roasting still list the affected accounts but do not request the tickets / extract the hashes
- Get-ADCSVulnerabilities and Get-ExchangeInfrastructure probe no web endpoint (Show-WebEndpointNotProbed names each host)
- Get-UNCWriteAccess reads SYSVOL and NETLOGON under the domain's name on the session's domain controller, and on a domain controller a path names by its own host name (`Get-DomainComputer -DomainController` decides), and reports every other path as not checked (Get-GPOScriptPaths, Get-LogonScriptPermissions, Get-GPOPermissions for a redirected policy folder). The same rule decides whether the GPO checks read what a redirected policy's folder holds (Get-GPOContentRedirect): read once for the session, so `-OPSEC` of Invoke-adPEAS, or of Get-GPOPermissions and Get-GPOScriptPaths for their run, holds for every GPO check
- Get-NetworkMap resolves names only from the AD-integrated DNS zones (no direct DNS lookups)
- The opt-in Invoke-ShareHunt does not run

Volume is not part of the rule: the checks that read every object (owners, descriptions,
outdated computers, LAPS, the BloodHound collection) run under `-OPSEC` too.

### NoSecrets Mode

`-NoSecrets` keeps every secret out of the output; the checks judge as without it.
- Get-KerberoastableAccounts and Get-ASREPRoastableAccounts take `-NoSecrets` and request no ticket
- `Invoke-adPEAS` sets `$Script:adPEAS_NoSecrets` for the scan, and `Show-Output` hands every object through `ConvertTo-NoSecretsObject` before it is rendered or collected - console, text, HTML and JSON get the same copy, the object of the check is not changed
- Withheld are the properties that are a secret whenever they hold a value (hashes, decrypted passwords, LAPS, BitLocker, Unix passwords, `MatchedLine`), free-text attributes that hold a password by the rules of `Get-CredentialTextMatch` (as a whole), and command lines that carry one
- The free-text placeholders are read by the credential triggers as the tier they stand for, so a report rebuilt from the JSON with `Convert-adPEASReport` rates the rows as the scan did

### Credential Handling

- Credentials are held in `$Script:LDAPContext['Credential']` (and the related auth-info state) for the life of the session
- Cleared on Disconnect-adPEAS
- Never written to disk
- Never logged in verbose output

### SID-Based Checks

All identity checks use SIDs, not names:
- Language-independent (works in any locale)
- Reliable (names can be duplicated)
- Faster (no name resolution needed for well-known SIDs)

---

## Performance Optimizations

### Caching

| Cache            | Purpose                         |
| ---------------- | ------------------------------- |
| SID Resolution   | Avoid repeated LDAP lookups     |
| LAPS Schema      | Check schema once per session   |
| Group Membership | Recursive membership resolution |

### LDAP Query Optimization

- Server-side filtering (LDAP filters, not client-side Where-Object)
- Paged results for large result sets via `PageResultRequestControl`
- Attribute selection for targeted queries (internal use only)
- Unified `LdapConnection` for both LDAP and LDAPS
- Configurable timeouts (Operation timeout, Send timeout)
- Support for all partitions (Domain, Configuration, Schema) via `-SearchBase`

---

## Error Handling

### Two-Level Approach

**Critical Errors** (script stops):
- LDAP connection failure
- Authentication failure
- No DC reachable

**Non-Critical Errors** (continue):
- Single object query failure
- Permission denied on specific object
- Timeout on single query

### Error Display

```powershell
try {
    # Operation
} catch {
    Write-Log "[FunctionName] Error: $_" -Level Error
}
```

---

## Navigation

- [Previous: Helper-Functions](08-Helper-Functions.md)
- [Next: Risk-Scoring-System](10-Risk-Scoring-System.md)
- [Back to Home](00-Home.md)