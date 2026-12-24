# Core Functions Reference

Reference documentation for adPEAS v2 core data retrieval functions.

---

## Overview

Core functions provide LDAP-based data retrieval and manipulation for Active Directory. They are the foundation for all security checks and can be used independently for custom operations.

### Query Functions

| Function | Purpose |
|----------|---------|
| [Get-DomainUser](#get-domainuser) | Query user accounts |
| [Get-DomainComputer](#get-domaincomputer) | Query computer accounts |
| [Get-DomainGroup](#get-domaingroup) | Query groups and membership |
| [Get-DomainGPO](#get-domaingpo) | Query Group Policy Objects |
| [Get-DomainObject](#get-domainobject) | Generic AD object query |
| [Get-ObjectACL](#get-objectacl) | Retrieve Access Control Lists |
| [Get-DomainWriteAccess](#get-domainwriteaccess) | What an account may write in the directory, and through which group |
| [Get-CertificateTemplate](#get-certificatetemplate) | Query certificate templates |
| [Get-CertificateAuthority](#get-certificateauthority) | Query certificate authorities |
| [Get-RootDSE](#get-rootdse) | Read the rootDSE of the domain controller (clock, naming contexts, functional levels) |
| [Invoke-LDAPSearch](#invoke-ldapsearch) | Low-level LDAP search engine |
| [Get-DomainDNSZone / Get-DomainDNSRecord](#get-domaindnszone--get-domaindnsrecord) | Query AD-integrated DNS zones and records |

### Modification & Creation Functions

For detailed documentation of `Set-*` and `New-*` functions (operations, attack techniques, cleanup), see [Set- & New-Module Reference](07-Set-Modules.md).

| Function | Purpose |
|----------|---------|
| [Set-DomainObject](07-Set-Modules.md#set-domainobject) | Modify AD objects (attributes and ACLs) — low-level base function |
| [Set-DomainUser](07-Set-Modules.md#set-domainuser) | Modify user accounts (password, SPN, delegation, etc.) |
| [Set-DomainComputer](07-Set-Modules.md#set-domaincomputer) | Modify computer accounts (RBCD, delegation, etc.) |
| [Set-DomainGroup](07-Set-Modules.md#set-domaingroup) | Modify groups (members, type, scope) |
| [Set-DomainGPO](07-Set-Modules.md#set-domaingpo) | Modify GPO attributes and links |
| [Set-CertificateTemplate](07-Set-Modules.md#set-certificatetemplate) | Modify certificate template settings |
| [Move-DomainObject](07-Set-Modules.md#move-domainobject) | Move or rename any AD object (ModifyDN) |
| [New-DomainUser](07-Set-Modules.md#new-domainuser) | Create new user accounts |
| [New-DomainComputer](07-Set-Modules.md#new-domaincomputer) | Create new computer accounts |
| [New-DomainGroup](07-Set-Modules.md#new-domaingroup) | Create new groups |
| [New-DomainGPO](07-Set-Modules.md#new-domaingpo) | Create new Group Policy Objects |

---

## Get-DomainUser

Retrieves user objects from Active Directory (wrapper for Get-DomainObject).

> **Note:** By default, attributes are returned in human-readable, converted format (e.g., timestamps as `DateTime`, UAC as flag names, SIDs resolved). Use `-Raw` to get the original LDAP values without conversion.

### Syntax

```powershell
Get-DomainUser
    [-Identity <String>]
    [-LDAPFilter <String>]
    [-SearchBase <String>]
    [-Properties <String[]>]
    [-SPN]
    [-AdminCount]
    [-Unconstrained]
    [-Constrained]
    [-RBCD]
    [-TrustedToAuth]
    [-DisallowDelegation]
    [-PreauthNotRequired]
    [-PasswordNotRequired]
    [-PasswordNeverExpires]
    [-PasswordMustChange]
    [-Enabled]
    [-Disabled]
    [-LockedOut]
    [-SmartcardRequired]
    [-AccountExpired]
    [-AccountNeverExpires]
    [-DESOnly]
    [-ReversibleEncryption]
    [-GMSA]
    [-ShowGMSADetails]
    [-ShowOwner]
    [-ResolveGroups]
    [-Raw]
    [-ResultLimit <Int>]
    [-Domain <String>]
    [-Server <String>]
    [-Credential <PSCredential>]
```

### Parameters

| Parameter | Type | Description |
|-----------|------|-------------|
| `-Identity` | String | User identity (sAMAccountName, DN, SID, or DOMAIN\user). Wildcards supported. |
| `-LDAPFilter` | String | Custom LDAP filter for special queries |
| `-SearchBase` | String | Alternative SearchBase (DN). Default: Domain DN |
| `-Properties` | String[] | Array of attribute names to return |
| `-SPN` | Switch | Return only users with Service Principal Names (Kerberoastable) |
| `-AdminCount` | Switch | Return only users with adminCount=1 (privileged accounts) |
| `-Unconstrained` | Switch | Users with Unconstrained Delegation (TRUSTED_FOR_DELEGATION flag) |
| `-Constrained` | Switch | Users with Constrained Delegation (msDS-AllowedToDelegateTo attribute) |
| `-RBCD` | Switch | Users with Resource-Based Constrained Delegation (msDS-AllowedToActOnBehalfOfOtherIdentity attribute) |
| `-TrustedToAuth` | Switch | Users with Protocol Transition / S4U2Self (TRUSTED_TO_AUTH_FOR_DELEGATION flag) |
| `-DisallowDelegation` | Switch | Users NOT allowed for delegation (NOT_DELEGATED flag set) |
| `-PreauthNotRequired` | Switch | Users with DONT_REQ_PREAUTH flag (AS-REP Roastable) |
| `-PasswordNotRequired` | Switch | Users with PASSWD_NOTREQD flag |
| `-PasswordNeverExpires` | Switch | Users with DONT_EXPIRE_PASSWORD flag |
| `-PasswordMustChange` | Switch | Users where pwdLastSet=0 (must change password at next logon) |
| `-Enabled` | Switch | Only enabled users (ACCOUNTDISABLE flag not set) |
| `-Disabled` | Switch | Only disabled users (ACCOUNTDISABLE flag set) |
| `-LockedOut` | Switch | Only locked out users (lockoutTime > 0) |
| `-SmartcardRequired` | Switch | Users with SMARTCARD_REQUIRED flag set |
| `-AccountExpired` | Switch | Users where accountExpires is in the past |
| `-AccountNeverExpires` | Switch | Users where accountExpires is 0 or never set |
| `-DESOnly` | Switch | Users with USE_DES_KEY_ONLY flag set (weak encryption) |
| `-ReversibleEncryption` | Switch | Users with ENCRYPTED_TEXT_PWD_ALLOWED flag set (security risk) |
| `-PasswordAgeDays` | Int | Users whose password was set at least N days ago (by pwdLastSet) |
| `-InactiveDays` | Int | Users who have logged on at least once but not within N days (by lastLogonTimestamp) |
| `-NeverLoggedIn` | Switch | Users that have never logged on |
| `-GMSA` | Switch | Return only Managed Service Accounts (MSA, gMSA and dMSA) |
| `-ShowGMSADetails` | Switch | Shows extended MSA/gMSA information (password access, rotation, SPNs). Use with -GMSA |
| `-ShowOwner` | Switch | Include Owner and OwnerSID properties on returned objects |
| `-ResolveGroups` | Switch | Adds `memberOfNested`: the primary group and every group reached through nesting, each with the group it was reached through, and the universal groups of other domains of the forest from the Global Catalog. One more query per account, two on the Global Catalog |
| `-Raw` | Switch | Return PSCustomObjects with the original, unconverted LDAP values (not DirectoryEntry objects) |
| `-ResultLimit` | Int | Limit the number of results returned. Default: 0 (unlimited) |
| `-Domain` | String | Target domain (FQDN) |
| `-Server` | String | Specific Domain Controller to query |
| `-Credential` | PSCredential | PSCredential object for authentication |

### Examples

```powershell
# Get specific user
Get-DomainUser -Identity "administrator"

# Every group of a user: memberOf plus memberOfNested (primary group and nesting)
Get-DomainUser -Identity "jdoe" -ResolveGroups

# Get all Kerberoastable users (with SPNs)
Get-DomainUser -SPN

# Get all privileged users
Get-DomainUser -AdminCount

# Get users with Unconstrained Delegation
Get-DomainUser -Unconstrained

# Get users with Constrained Delegation
Get-DomainUser -Constrained

# Get users with Protocol Transition (S4U2Self)
Get-DomainUser -TrustedToAuth

# Get users with Resource-Based Constrained Delegation
Get-DomainUser -RBCD

# Get AS-REP Roastable users
Get-DomainUser -PreauthNotRequired

# Get all gMSAs with details
Get-DomainUser -GMSA -ShowGMSADetails

# Get disabled accounts
Get-DomainUser -Disabled

# Get locked out users
Get-DomainUser -LockedOut

# Get users with password never expires
Get-DomainUser -PasswordNeverExpires -Enabled

# Get users from specific OU
Get-DomainUser -SearchBase "OU=Admins,DC=contoso,DC=com"

# Custom LDAP filter
Get-DomainUser -LDAPFilter "(description=*admin*)"

# Combine multiple filters
Get-DomainUser -SPN -Enabled -AdminCount
```

### Output Properties

Common properties returned:

- `sAMAccountName` - Login name
- `distinguishedName` - Full DN path
- `userPrincipalName` - UPN (user@domain.com)
- `objectSid` - Security Identifier
- `memberOf` - Group memberships
- `memberOfNested` - With `-ResolveGroups`: the groups `memberOf` does not list - the primary group (`Domain Users (primary group)`) and nested groups (`Server Operators (via Tier1)`). A universal group of another domain of the forest comes from the Global Catalog and names its domain (`Enterprise Admins (contoso.com, via Tier0)`). Each entry carries `Name`, `Membership`, `Via`, `Domain`, `DistinguishedName` and `SID`. Not found: domain local groups of other domains, and groups of other forests
- `userAccountControl` - Account flags
- `pwdLastSet` - Password last changed
- `lastLogon` - Last logon timestamp
- `servicePrincipalName` - SPNs (if any)
- `msDS-AllowedToDelegateTo` - Delegation targets

---

## Get-DomainComputer

Retrieves computer accounts from Active Directory (wrapper for Get-DomainObject).

> **Note:** By default, attributes are returned in human-readable, converted format (e.g., timestamps as `DateTime`, UAC as flag names, SIDs resolved). Use `-Raw` to get the original LDAP values without conversion.

### Syntax

```powershell
Get-DomainComputer
    [-Identity <String>]
    [-LDAPFilter <String>]
    [-SearchBase <String>]
    [-Properties <String[]>]
    [-OperatingSystem <String>]
    [-SPN]
    [-Unconstrained]
    [-Constrained]
    [-RBCD]
    [-TrustedToAuth]
    [-LAPS]
    [-Enabled]
    [-Disabled]
    [-HighValueSPN]
    [-KnownSPN <String>]
    [-ShowOwner]
    [-Raw]
    [-ResultLimit <Int>]
    [-Domain <String>]
    [-Server <String>]
    [-Credential <PSCredential>]
```

### Parameters

| Parameter | Type | Description |
|-----------|------|-------------|
| `-Identity` | String | Computer identity (name, DN, SID). Wildcards supported. |
| `-LDAPFilter` | String | Custom LDAP filter for special queries |
| `-SearchBase` | String | Alternative SearchBase (DN). Default: Domain DN |
| `-Properties` | String[] | Array of attribute names to return |
| `-OperatingSystem` | String | Filter by operating system (e.g. "Windows Server 2019", "*2016*"). Wildcards supported. |
| `-SPN` | Switch | Return only computers with Service Principal Names |
| `-Unconstrained` | Switch | Computers with Unconstrained Delegation (excludes Domain Controllers) |
| `-Constrained` | Switch | Computers with Constrained Delegation (msDS-AllowedToDelegateTo attribute) |
| `-RBCD` | Switch | Computers with Resource-Based Constrained Delegation (msDS-AllowedToActOnBehalfOfOtherIdentity attribute) |
| `-TrustedToAuth` | Switch | Computers with Protocol Transition / S4U2Self |
| `-LAPS` | Switch | Computers with LAPS enabled (Legacy or Windows LAPS) |
| `-DomainController` | Switch | Only domain controllers, writable and read-only (RODC); wider than a userAccountControl=8192 filter, which misses RODCs |
| `-Enabled` | Switch | Only enabled computers |
| `-Disabled` | Switch | Only disabled computers |
| `-PasswordAgeDays` | Int | Computers whose password was set at least N days ago |
| `-InactiveDays` | Int | Computers that have logged on at least once but not within N days |
| `-NeverLoggedIn` | Switch | Computers that have never logged on |
| `-HighValueSPN` | Switch | Computers running high-value services (MSSQL, Exchange, SCCM, CA, etc.) |
| `-KnownSPN` | String | Filter by specific service type. Valid values: `MSSQL`, `Exchange`, `SCCM`, `WSUS`, `ADFS`, `CA`, `SCOM`, `Backup`, `HyperV`, `RDP`, `WinRM`, `HTTP`, `FTP` |
| `-ShowOwner` | Switch | Include Owner and OwnerSID properties on returned objects |
| `-Raw` | Switch | Return PSCustomObjects with the original, unconverted LDAP values (not DirectoryEntry objects) |
| `-ResultLimit` | Int | Limit the number of results returned. Default: 0 (unlimited) |
| `-Domain` | String | Target domain (FQDN) |
| `-Server` | String | Specific Domain Controller to query |
| `-Credential` | PSCredential | PSCredential object for authentication |

### KnownSPN Values

| Value | Description |
|-------|-------------|
| `MSSQL` | SQL Server instances (MSSQLSvc/*) |
| `Exchange` | Exchange servers (excludes DCs) |
| `SCCM` | SCCM/MECM servers |
| `WSUS` | WSUS servers |
| `ADFS` | AD Federation Services |
| `CA` | Certificate Authorities |
| `SCOM` | System Center Operations Manager |
| `Backup` | Backup servers (Windows Backup, Veeam) |
| `HyperV` | Hyper-V hosts |
| `RDP` | RDP-enabled servers (TERMSRV/*) |
| `WinRM` | WinRM-enabled servers (WSMAN/*) |
| `HTTP` | Web servers (HTTP/*) |
| `FTP` | FTP servers (FTP/*) |

### Examples

```powershell
# Get specific computer
Get-DomainComputer -Identity "DC01"

# Get computers by OS
Get-DomainComputer -OperatingSystem "Windows Server 2019"
Get-DomainComputer -OperatingSystem "*Server*"

# Get computers with Unconstrained Delegation (excluding DCs)
Get-DomainComputer -Unconstrained

# Get computers with Constrained Delegation
Get-DomainComputer -Constrained

# Get computers with Resource-Based Constrained Delegation
Get-DomainComputer -RBCD

# Get computers with LAPS
Get-DomainComputer -LAPS

# Get all high-value targets
Get-DomainComputer -HighValueSPN

# Get SQL Servers only
Get-DomainComputer -KnownSPN MSSQL

# Get Exchange servers (enabled only)
Get-DomainComputer -KnownSPN Exchange -Enabled

# Get Certificate Authorities
Get-DomainComputer -KnownSPN CA

# Get Domain Controllers
Get-DomainComputer -LDAPFilter "(userAccountControl:1.2.840.113556.1.4.803:=8192)"

# Get computers from specific OU
Get-DomainComputer -SearchBase "OU=Servers,DC=contoso,DC=com"
```

### Output Properties

Common properties returned:

- `name` - Computer name
- `dNSHostName` - FQDN
- `operatingSystem` - OS name
- `operatingSystemVersion` - OS version
- `userAccountControl` - Account flags
- `ms-Mcs-AdmPwd` - LAPS password (if readable)
- `ms-Mcs-AdmPwdExpirationTime` - LAPS expiration (Legacy)
- `msLAPS-PasswordExpirationTime` - LAPS expiration (Windows LAPS)
- `msDS-AllowedToDelegateTo` - Constrained delegation targets

---

## Get-DomainGroup

Retrieves groups and their membership (wrapper for Get-DomainObject).

> **Note:** By default, attributes are returned in human-readable, converted format (e.g., timestamps as `DateTime`, UAC as flag names, SIDs resolved). Use `-Raw` to get the original LDAP values without conversion.

### Syntax

```powershell
Get-DomainGroup
    [-Identity <String>]
    [-LDAPFilter <String>]
    [-SearchBase <String>]
    [-Properties <String[]>]
    [-AdminCount]
    [-GroupScope <String>]
    [-GroupCategory <String>]
    [-ShowMembers]
    [-Recurse]
    [-ShowOwner]
    [-Raw]
    [-Domain <String>]
    [-Server <String>]
    [-Credential <PSCredential>]
```

### Parameters

| Parameter | Type | Description |
|-----------|------|-------------|
| `-Identity` | String | Group identity (sAMAccountName, DN, SID, or DOMAIN\group). Wildcards supported. |
| `-LDAPFilter` | String | Custom LDAP filter for special queries |
| `-SearchBase` | String | Alternative SearchBase (DN). Default: Domain DN |
| `-Properties` | String[] | Array of attribute names to return |
| `-AdminCount` | Switch | Only groups with adminCount=1 (privileged groups) |
| `-GroupScope` | String | Filter by Group Scope. Valid values: `DomainLocal`, `Global`, `Universal` |
| `-GroupCategory` | String | Filter by Group Category. Valid values: `Security`, `Distribution` |
| `-ShowMembers` | Switch | Returns the DNs of the direct members (the `member` attribute) instead of the group. Requires -Identity; with several matches, the first group |
| `-Recurse` | Switch | Implies -ShowMembers and returns every member instead: direct, nested at any depth, and accounts whose primary group is the group or a nested one. One object per member with `Name`, `ObjectClass`, `Membership` (`Direct`, `Nested`, `Primary group`), `Via`, `Domain`, `DistinguishedName` and `SID`. A member of another domain of the forest comes from the Global Catalog, opened only for one, and names its domain; a universal group there is followed to its members. Of a global group there only the accounts whose primary group it is, with a warning naming the group |
| `-ShowOwner` | Switch | Include Owner and OwnerSID properties on returned objects |
| `-Raw` | Switch | Return PSCustomObjects with the original, unconverted LDAP values (not DirectoryEntry objects) |
| `-Domain` | String | Target domain (FQDN) |
| `-Server` | String | Specific Domain Controller to query |
| `-Credential` | PSCredential | PSCredential object for authentication |

### Examples

```powershell
# Get specific group
Get-DomainGroup -Identity "Domain Admins"

# Get group by SID
Get-DomainGroup -Identity "S-1-5-21-*-512"

# Get all privileged groups
Get-DomainGroup -AdminCount

# Get global security groups
Get-DomainGroup -GroupScope Global -GroupCategory Security

# Get universal groups
Get-DomainGroup -GroupScope Universal

# Get distribution groups
Get-DomainGroup -GroupCategory Distribution

# Get the direct members (DNs)
Get-DomainGroup -Identity "Domain Admins" -ShowMembers

# Get every member: nested groups and primary group included, each with the group that holds it
Get-DomainGroup -Identity "Domain Admins" -ShowMembers -Recurse

# Get groups with specific text in description
Get-DomainGroup -LDAPFilter "(description=*admin*)"

# Get security groups only
Get-DomainGroup -GroupCategory Security
```

### Output Properties

Common properties returned:

- `name` - Group name
- `sAMAccountName` - Pre-Windows 2000 name
- `distinguishedName` - Full DN path
- `objectSid` - Group SID
- `member` - Direct members
- `memberOf` - Parent groups
- `groupType` - Group type flags
- `adminCount` - Privileged group indicator

---

## Get-DomainGPO

Retrieves Group Policy Objects with advanced analysis capabilities.

> **Note:** By default, attributes are returned in human-readable, converted format (e.g., timestamps as `DateTime`, UAC as flag names, SIDs resolved). Use `-Raw` to get the original LDAP values without conversion.

### Syntax

```powershell
Get-DomainGPO
    [-Identity <String>]
    [-LDAPFilter <String>]
    [-SearchBase <String>]
    [-Properties <String[]>]
    [-AppliedToOU <String>]
    [-Enabled]
    [-Disabled]
    [-ShowLinkedOU]
    [-ShowDangerousSettings]
    [-ShowPermissions]
    [-Raw]
    [-Domain <String>]
    [-Server <String>]
    [-Credential <PSCredential>]
```

### Parameters

| Parameter | Type | Description |
|-----------|------|-------------|
| `-Identity` | String | GPO identity (displayName, DN, or GUID) |
| `-LDAPFilter` | String | Custom LDAP filter for special queries |
| `-SearchBase` | String | Alternative SearchBase (DN) |
| `-Properties` | String[] | Array of attribute names to return |
| `-AppliedToOU` | String | Get the GPOs linked to a specific OU (DN format): what its own `gPLink` names, disabled links included - not what it inherits from a parent OU, the domain or a site |
| `-Enabled` | Switch | Only enabled GPOs (flags=0, all settings active) |
| `-Disabled` | Switch | Only fully disabled GPOs (flags=3, both Computer and User settings disabled) |
| `-ShowLinkedOU` | Switch | Return the OU/domain DNs the GPO is linked to (an array of DNs), **instead of** the GPO object; disabled links included, site links not. Requires `-Identity`; ignored (with a warning) without it |
| `-ShowDangerousSettings` | Switch | Analyze GPO for dangerous settings (scheduled tasks, scripts, registry, etc.) and add a `DangerousSettings` property |
| `-ShowPermissions` | Switch | Add a `DangerousPermissions` property (who can edit) |
| `-Raw` | Switch | Return PSCustomObjects with the original, unconverted LDAP values (not DirectoryEntry objects) |
| `-Domain` | String | Target domain (FQDN) |
| `-Server` | String | Specific Domain Controller to query |
| `-Credential` | PSCredential | PSCredential object for authentication |

### Examples

```powershell
# Get all GPOs
Get-DomainGPO

# Get specific GPO by name
Get-DomainGPO -Identity "Default Domain Policy"

# Get GPO by GUID
Get-DomainGPO -Identity "{6AC1786C-016F-11D2-945F-00C04fB984F9}"

# List the OUs/domain a GPO is linked to (returns DNs, needs -Identity)
Get-DomainGPO -Identity "Default Domain Policy" -ShowLinkedOU

# Get GPOs linked to specific OU
Get-DomainGPO -AppliedToOU "OU=Servers,DC=contoso,DC=com"

# Analyze GPOs for dangerous settings
Get-DomainGPO -ShowDangerousSettings

# Get GPO permissions (who can edit)
Get-DomainGPO -Identity "Default Domain Policy" -ShowPermissions

# Get enabled GPOs only
Get-DomainGPO -Enabled

# Get GPOs with specific text in name
Get-DomainGPO -LDAPFilter "(displayName=*Security*)"

# Full GPO analysis of one policy (-ShowLinkedOU is a separate call: it
# returns link DNs in place of the GPO, so it does not combine with these)
Get-DomainGPO -Identity "Default Domain Policy" -ShowDangerousSettings -ShowPermissions
```

### Dangerous Settings Detection

When using `-ShowDangerousSettings`, the function reads these SYSVOL preference/policy files from the GPO and reports what they set:

- **Scheduled Tasks** (`ScheduledTasks.xml`): immediate and scheduled tasks
- **Scripts** (`scripts.ini`): machine and user startup/logon scripts
- **Registry Settings** (`Registry.xml`): Run keys and other registry preferences
- **Group Membership** (`Groups.xml`): local group modifications
- **Service Configuration** (`Services.xml`): service accounts and startup types

A policy's folder is opened only where its path names the domain or an enabled computer of the domain, because opening it sends the session's credentials there. A policy that points to any other host is named in a warning as not checked.

It does not read security options (LAPS, password policy) or software-installation/file deployments here - those are covered by the dedicated checks.

### Output Properties

Common properties returned:

- `displayName` - GPO display name
- `name` - GPO GUID
- `distinguishedName` - Full DN path
- `gPCFileSysPath` - SYSVOL path
- `whenCreated` - Creation date
- `whenChanged` - Last modified date
- `DangerousSettings` - Security issues found (with -ShowDangerousSettings)
- `DangerousPermissions` - Edit permissions outside Tier 0 (with -ShowPermissions)

(With `-ShowLinkedOU` the function returns an array of link DNs instead of GPO objects.)

---

## Get-DomainObject

Generic function to retrieve any AD object. This is the base function used by all other Get-Domain* functions.

> **Note:** By default, attributes are returned in human-readable, converted format (e.g., timestamps as `DateTime`, UAC as flag names, SIDs resolved). Use `-Raw` to get the original LDAP values without conversion.

### Syntax

```powershell
Get-DomainObject
    [-Identity <String>]
    [-LDAPFilter <String>]
    [-SearchBase <String>]
    [-Properties <String[]>]
    [-ObjectClass <String>]
    [-Scope <String>]
    [-IsEnabled]
    [-IsDisabled]
    [-PasswordNeverExpires]
    [-PasswordNotRequired]
    [-PasswordMustChange]
    [-TrustedForDelegation]
    [-TrustedToAuthForDelegation]
    [-NotDelegated]
    [-HasSPN]
    [-AdminCount]
    [-LockedOut]
    [-SmartcardRequired]
    [-AccountExpired]
    [-AccountNeverExpires]
    [-PreauthNotRequired]
    [-DESOnly]
    [-ReversibleEncryption]
    [-ShowOwner]
    [-Raw]
    [-IncludeDeleted]
    [-GlobalCatalog]
    [-ResultLimit <Int>]
    [-Domain <String>]
    [-Server <String>]
    [-Credential <PSCredential>]
```

### Parameters

| Parameter | Type | Description |
|-----------|------|-------------|
| `-Identity` | String | sAMAccountName, DistinguishedName, SID, ObjectGUID, or DOMAIN\name. Wildcards supported. |
| `-ObjectClass` | String | Filter by specific object class (e.g., "user", "computer", "group", "organizationalUnit") |
| `-LDAPFilter` | String | Custom LDAP filter for special queries |
| `-Properties` | String[] | Array of attribute names to return |
| `-SearchBase` | String | Alternative SearchBase (DN). Default: Domain DN |
| `-Scope` | String | Search scope: Subtree (default), OneLevel, or Base |
| `-IsEnabled` | Switch | Return only enabled accounts (ACCOUNTDISABLE flag NOT set) |
| `-IsDisabled` | Switch | Return only disabled accounts (ACCOUNTDISABLE flag set) |
| `-PasswordNeverExpires` | Switch | Return only accounts with PASSWORD_NEVER_EXPIRES flag set |
| `-PasswordNotRequired` | Switch | Return only accounts with PASSWORD_NOT_REQUIRED flag set |
| `-PasswordMustChange` | Switch | Return only accounts where pwdLastSet=0 |
| `-TrustedForDelegation` | Switch | Return only accounts with TRUSTED_FOR_DELEGATION flag set |
| `-TrustedToAuthForDelegation` | Switch | Return only accounts with TRUSTED_TO_AUTH_FOR_DELEGATION flag set |
| `-NotDelegated` | Switch | Return only accounts with NOT_DELEGATED flag set |
| `-HasSPN` | Switch | Return only accounts with servicePrincipalName attribute set |
| `-AdminCount` | Switch | Return only accounts with adminCount=1 |
| `-LockedOut` | Switch | Return only locked out accounts (lockoutTime > 0) |
| `-SmartcardRequired` | Switch | Return only accounts with SMARTCARD_REQUIRED flag set |
| `-AccountExpired` | Switch | Return only accounts where accountExpires is in the past |
| `-AccountNeverExpires` | Switch | Return only accounts where accountExpires is 0 or never set |
| `-PreauthNotRequired` | Switch | Return only accounts with DONT_REQ_PREAUTH flag set (AS-REP Roastable) |
| `-DESOnly` | Switch | Return only accounts with USE_DES_KEY_ONLY flag set |
| `-ReversibleEncryption` | Switch | Return only accounts with ENCRYPTED_TEXT_PWD_ALLOWED flag set |
| `-PasswordAgeDays` | Int | Objects whose password was set at least N days ago |
| `-InactiveDays` | Int | Objects that have logged on at least once but not within N days |
| `-NeverLoggedIn` | Switch | Objects that have never logged on |
| `-ShowOwner` | Switch | Include Owner and OwnerSID properties on returned objects |
| `-Raw` | Switch | Return raw LDAP values without conversions |
| `-IncludeDeleted` | Switch | Send the show-deleted control, so deleted objects and the Deleted Objects container are returned as well - as far as the account may list and read them |
| `-GlobalCatalog` | Switch | Ask the Global Catalog of the forest instead of the session's domain controller - for an object of another domain of the forest. Without `-SearchBase` the whole forest is searched; only the partial attribute set comes back. Returns nothing when no Global Catalog is reachable |
| `-ResultLimit` | Int | Limit the number of results returned. Default: 0 (unlimited) |
| `-Domain` | String | Target domain (FQDN) |
| `-Server` | String | Specific Domain Controller to query |
| `-Credential` | PSCredential | PSCredential object for authentication |

### Examples

```powershell
# Get domain root object
Get-DomainObject -Identity "DC=contoso,DC=com"

# Get any object by SID
Get-DomainObject -Identity "S-1-5-21-1234567890-1234567890-1234567890-500"

# Get objects by object class
Get-DomainObject -LDAPFilter "(objectClass=organizationalUnit)"

# Get all OUs
Get-DomainObject -ObjectClass organizationalUnit

# Get configuration objects
Get-DomainObject -SearchBase "CN=Configuration,DC=contoso,DC=com"

# Get schema objects
Get-DomainObject -SearchBase "CN=Schema,CN=Configuration,DC=contoso,DC=com" -LDAPFilter "(lDAPDisplayName=servicePrincipalName)"

# Get enabled accounts with SPN
Get-DomainObject -HasSPN -IsEnabled

# Get accounts with weak delegation settings
Get-DomainObject -TrustedForDelegation

# Get accounts needing preauth (AS-REP Roastable)
Get-DomainObject -PreauthNotRequired

# Get the deleted objects this account may read
Get-DomainObject -SearchBase "CN=Deleted Objects,DC=contoso,DC=com" -Scope OneLevel -IncludeDeleted

# Read the certificate templates from the Configuration partition, descriptors as bytes
Get-DomainObject -SearchBase "CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=contoso,DC=com" -LDAPFilter "(objectClass=pKICertificateTemplate)" -Properties distinguishedName,nTSecurityDescriptor -Raw

# Read a group of another domain of the forest from the Global Catalog
Get-DomainObject -GlobalCatalog -SearchBase "CN=PKI Ops,OU=Groups,DC=child,DC=contoso,DC=com" -Scope Base
```

---

## Get-ObjectACL

Retrieves Access Control Lists for AD objects.

### Syntax

```powershell
Get-ObjectACL
    [-Identity <String>]
    [-DistinguishedName <String>]
    [-Trustee <String[]>]
    [-ExcludeTrustee <String[]>]
    [-Rights <String[]>]
    [-ExtendedRight <String[]>]
    [-DangerousOnly]
    [-WriteOnly]
    [-ExtendedRightsOnly]
    [-ExplicitOnly]
    [-AllowOnly]
    [-DenyOnly]
    [-IncludeObjectInfo]
    [-NoResolveGUIDs]
    [-NoResolveSIDs]
    [-Domain <String>]
    [-Server <String>]
    [-Credential <PSCredential>]
```

### Parameters

| Parameter | Type | Description |
|-----------|------|-------------|
| `-Identity` | String | Object identity (sAMAccountName, DN, SID). Default parameter set. |
| `-DistinguishedName` | String | DN of object to query (alternative to -Identity) |
| `-Trustee` | String[] | Filter ACEs to only show specific trustees (by name or SID) |
| `-ExcludeTrustee` | String[] | Exclude specific trustees from results |
| `-Rights` | String[] | Filter by specific AD rights. ValidateSet: GenericAll, GenericRead, GenericWrite, GenericExecute, CreateChild, DeleteChild, ListChildren, Self, ReadProperty, WriteProperty, DeleteTree, ListObject, ExtendedRight, Delete, ReadControl, WriteDacl, WriteOwner, Synchronize |
| `-ExtendedRight` | String[] | Filter by specific extended rights (e.g. "User-Force-Change-Password") |
| `-DangerousOnly` | Switch | Return only dangerous ACEs (GenericAll, WriteDacl, WriteOwner, etc.) |
| `-WriteOnly` | Switch | Return only write-related ACEs |
| `-ExtendedRightsOnly` | Switch | Return only extended right ACEs |
| `-ExplicitOnly` | Switch | Exclude inherited ACEs, show only explicit ones |
| `-AllowOnly` | Switch | Return only Allow ACEs (exclude Deny) |
| `-DenyOnly` | Switch | Return only Deny ACEs (exclude Allow) |
| `-IncludeObjectInfo` | Switch | Include target object information in output |
| `-NoResolveGUIDs` | Switch | Do not resolve GUIDs to names (faster) |
| `-NoResolveSIDs` | Switch | Do not resolve SIDs to names (faster) |
| `-Domain` | String | Target domain (FQDN) |
| `-Server` | String | Specific Domain Controller to query |
| `-Credential` | PSCredential | PSCredential object for authentication |

### Examples

```powershell
# Get ACL for domain root
Get-ObjectACL -Identity "DC=contoso,DC=com"

# Get dangerous ACLs only
Get-ObjectACL -DistinguishedName "DC=contoso,DC=com" -DangerousOnly

# Get ACL for specific user
Get-ObjectACL -Identity "administrator"

# Get only write permissions on an OU
Get-ObjectACL -DistinguishedName "OU=Admins,DC=contoso,DC=com" -WriteOnly

# Filter by specific trustee
Get-ObjectACL -Identity "Domain Admins" -Trustee "S-1-5-21-*-512"

# Get explicit (non-inherited) ACEs only
Get-ObjectACL -Identity "administrator" -ExplicitOnly -AllowOnly

# Fast query without GUID/SID resolution
Get-ObjectACL -Identity "DC=contoso,DC=com" -NoResolveGUIDs -NoResolveSIDs
```

---

## Get-DomainWriteAccess

Lists what an account may write in the directory: which objects, which right, and through which of its groups. Without `-Identity` it evaluates the account adPEAS is bound as; with `-Identity` any user, computer, managed service account or group - "what could this account do if I took it over".

### How it decides

The account's token is built first: its SID and `sIDHistory`, every group it reaches through member links, its primary group with that group's nesting, and Everyone, Authenticated Users and This Organization with the groups their foreign security principals are in (Pre-Windows 2000 Compatible Access, for one). SELF counts on the account's own object, OWNER RIGHTS on objects it owns.

Every ACE of every object searched is then read the way the access check reads it: in DACL order, the first ACE that carries a right for the node decides it (so an explicit Deny beats any Allow, an inherited Deny only an inherited Allow), an inherit-only ACE does not apply, an object ACE grants on the attribute, property set, extended right, validated write or class it names and nowhere else, a property set covers the attributes the schema puts in it, and the owner holds WRITE_DAC unless an OWNER RIGHTS ACE says otherwise.

For the bound account the domain controller is asked as well. It computes `allowedAttributesEffective`, `allowedChildClassesEffective` and `sDRightsEffective` for the requester with its real token, so for writable attributes, child classes and WriteDacl/WriteOwner its answer is the truth:

| Source | Meaning |
|--------|---------|
| `ACL, directory` | Found in the ACLs and confirmed by the domain controller |
| `ACL` | Found in the ACLs; extended rights and validated writes cannot be confirmed by the directory |
| `directory` | Granted according to the domain controller, explained by no ACE the token matched - a group in another domain, for example. `Via` is `(directory)` |

A right the ACL evaluation found and the directory contradicts is left out, and a warning says how many. A right on something the object cannot hold - an attribute its class does not have, a child class the schema does not allow below it - is set aside without a warning: the directory computes `allowedAttributes` and `allowedChildClasses` for the object, read only where a row was not confirmed. An object whose ACL the account may not read is still covered by the directory's answer. `-Verbose` names every right left out and every object without a readable ACL, and ends with a summary of what was read and reported.

### Default view and -All

The default view keeps every right over the whole object - Owner, GenericAll, GenericWrite, WriteDacl, WriteOwner, a write of every property, all extended rights, every validated write, every child class - and the single rights that are a known step to control: `member`, `servicePrincipalName`, `msDS-KeyCredentialLink`, `msDS-AllowedToActOnBehalfOfOtherIdentity`, `userAccountControl`, `altSecurityIdentities`, `scriptPath`, `gPLink`, the certificate template flags and others; User-Force-Change-Password and the replication rights; every validated write; creating users, computers, groups, managed service accounts, GPOs, DNS records and certificate templates. Each only on the classes it matters on - `member` on a group, resource-based delegation on a computer. A right the account holds on its own object through SELF is the default every account has and is left out. `-All` shows everything.

### Syntax

```powershell
Get-DomainWriteAccess
    [[-Identity] <String>]
    [-SearchBase <String[]>]
    [-LDAPFilter <String>]
    [-All]
    [-Domain <String>]
    [-Server <String>]
    [-Credential <PSCredential>]
```

### Parameters

| Parameter | Type | Description |
|-----------|------|-------------|
| `-Identity` | String | The account to evaluate (sAMAccountName, DN, SID, DOMAIN\name or UPN). Default: the bound account |
| `-SearchBase` | String[] | Subtrees to read. Default: the domain naming context and `CN=Public Key Services,CN=Services` of the configuration naming context |
| `-LDAPFilter` | String | Limits the objects read. Default: `(objectClass=*)` |
| `-All` | Switch | Every right, and rights held on the own object through SELF |
| `-Domain` | String | Target domain (FQDN) |
| `-Server` | String | Specific Domain Controller to query |
| `-Credential` | PSCredential | PSCredential object for authentication |

### Output

One object per object and right: `Object`, `ObjectClass`, `Right` (Owner, GenericAll, GenericWrite, WriteDacl, WriteOwner, WriteProperty, ValidatedWrite, ExtendedRight, CreateChild), `Target` (attribute, property set, extended right, validated write or class; `(every property)` and the like for a right over the whole object, with `except ...` when a Deny takes single nodes out), `Via`, `Source`, `DistinguishedName`.

GenericAll is every write right over the whole object - WriteDacl, WriteOwner, every property, every validated write, all extended rights, every child class. Delete rights are not writes; a principal that holds the write rights without all of them gets one GenericAll row with `without Delete, DeleteTree` or similar as its target, not five separate rows. An extended right on an attribute or property set is control access to it - the read of a confidential attribute - and is named after the attribute or set.

### Examples

```powershell
# What the account I am bound as may write
Get-DomainWriteAccess | Format-Table Object, Right, Target, Via, Source

# What jdoe could write once taken over
Get-DomainWriteAccess -Identity jdoe

# What the members of Helpdesk may do under one OU, everything included
Get-DomainWriteAccess -Identity Helpdesk -SearchBase "OU=Admins,DC=contoso,DC=com" -All

# Only the groups an account can add members to
Get-DomainWriteAccess -Identity jdoe | Where-Object { $_.ObjectClass -eq 'group' }
```

Not evaluated: group memberships in other domains, the SID history of groups, and an ACE naming a class the object derives from rather than its own class. Reading every security descriptor of a large domain takes time; narrow it with `-SearchBase` or `-LDAPFilter`.

---

## Get-CertificateTemplate

Retrieves certificate templates from ADCS.

> **Note:** By default, attributes are returned in human-readable, converted format (e.g., timestamps as `DateTime`, UAC as flag names, SIDs resolved). Use `-Raw` to get the original LDAP values without conversion.

### Syntax

```powershell
Get-CertificateTemplate
    [-Identity <String>]
    [-LDAPFilter <String>]
    [-Properties <String[]>]
    [-SearchBase <String>]
    [-ShowAll]
    [-EnrolleeSuppliesSubject]
    [-NoSecurityExtension]
    [-ClientAuthentication]
    [-ExportableKey]
    [-NoManagerApproval]
    [-EnrollmentAllowed]
    [-Export]
    [-ExportPath <String>]
    [-Raw]
    [-Domain <String>]
    [-Server <String>]
    [-Credential <PSCredential>]
```

### Parameters

| Parameter | Type | Description |
|-----------|------|-------------|
| `-Identity` | String | Template name (matched against cn, displayName or DN - not the OID) |
| `-LDAPFilter` | String | Custom LDAP filter for special queries |
| `-Properties` | String[] | Array of attribute names to return |
| `-SearchBase` | String | Alternative SearchBase (DN) |
| `-ShowAll` | Switch | Return every template; by default only templates published to a CA are returned |
| `-EnrolleeSuppliesSubject` | Switch | Filter for templates where enrollee supplies subject name (CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT) |
| `-NoSecurityExtension` | Switch | Filter for templates without szOID_NTDS_CA_SECURITY_EXT (ESC9/ESC10) |
| `-ClientAuthentication` | Switch | Filter for templates with Client Authentication or Smartcard Logon EKU |
| `-ExportableKey` | Switch | Filter for templates allowing private key export |
| `-NoManagerApproval` | Switch | Filter for templates not requiring CA manager approval |
| `-EnrollmentAllowed` | Switch | Filter for templates whose ACL grants an enrollment right |
| `-Export` | Switch | Export template settings as raw LDAP values (for backup/restore) |
| `-ExportPath` | String | Output **file** path for the exported template (a file name, not a directory) |
| `-Raw` | Switch | Return raw LDAP values without conversion |
| `-Domain` | String | Target domain (FQDN) |
| `-Server` | String | Specific Domain Controller to query |
| `-Credential` | PSCredential | PSCredential object for authentication |

### Examples

```powershell
# Get all certificate templates
Get-CertificateTemplate

# Get specific template
Get-CertificateTemplate -Identity "User"

# Get templates where enrollee supplies subject (ESC1 indicator)
Get-CertificateTemplate -EnrolleeSuppliesSubject -ClientAuthentication

# Get templates without security extension (ESC9/ESC10 indicator)
Get-CertificateTemplate -NoSecurityExtension

# Get templates allowing enrollment with exportable key
Get-CertificateTemplate -EnrollmentAllowed -ExportableKey

# Export template for backup (-ExportPath is a file, not a directory)
Get-CertificateTemplate -Identity "VulnTemplate" -Export -ExportPath "C:\backup\VulnTemplate.json"
```

### Output Properties

- `name` - Template name
- `displayName` - Display name
- `msPKI-Certificate-Name-Flag` - Name flags
- `msPKI-Enrollment-Flag` - Enrollment flags
- `pKIExtendedKeyUsage` - EKU OIDs
- `msPKI-Certificate-Application-Policy` - Application policies
- `nTSecurityDescriptor` - ACL (who can enroll)

---

## Get-CertificateAuthority

Retrieves AD CS Certificate Authorities (the Enrollment Services objects in the Configuration partition).

### Parameters

| Parameter | Type | Description |
|-----------|------|-------------|
| `-Identity` | String | CA name (optional; all CAs if omitted) |
| `-Properties` | String[] | Array of attribute names to return |
| `-Domain` | String | Target domain (FQDN) |
| `-Server` | String | Specific Domain Controller to query |
| `-Credential` | PSCredential | PSCredential object for authentication |

### Examples

```powershell
# All enterprise CAs
Get-CertificateAuthority

# One CA by name
Get-CertificateAuthority -Identity "contoso-CA01-CA"
```

---

## Get-RootDSE

Reads attributes of the rootDSE, the entry with the empty DN in which the domain controller of the session describes itself. It lies outside every naming context, so neither `Get-DomainObject` nor `Invoke-LDAPSearch` reaches it.

### Parameters

| Parameter | Type | Description |
|-----------|------|-------------|
| `-Properties` | String[] | The rootDSE attributes to read (required) |

Returns one property per attribute the domain controller returned: a string, or a string array for an attribute with several values. Values are text; the binary `tokenGroups` is not read here.

### Examples

```powershell
# The domain controller's clock (Generalized Time, UTC)
Get-RootDSE -Properties currentTime

# Its name and every naming context it holds
Get-RootDSE -Properties dnsHostName, namingContexts
```

---

## Invoke-LDAPSearch

The low-level LDAP search engine. All `Get-Domain*` functions build on it; call it directly only for what `Get-DomainObject` does not offer: `-CountOnly`, `-PageSize`, `-AdditionalProperties`, or a connection of your own (`-LdapConnection`).

### Parameters

| Parameter | Type | Description |
|-----------|------|-------------|
| `-Filter` | String | LDAP filter (required) |
| `-SearchBase` | String | Search base DN; defaults to the domain DN |
| `-Properties` | String[] | Attributes to return |
| `-AdditionalProperties` | String[] | Extra attributes added to the default set |
| `-Scope` | String | `Base`, `OneLevel` or `Subtree` (default `Subtree`) |
| `-PageSize` | Int | Page size for paged results (default 1000) |
| `-SizeLimit` | Int | Maximum results, 0 = unlimited |
| `-Raw` | Switch | Return unconverted LDAP values |
| `-CountOnly` | Switch | Return only the number of matches |
| `-IncludeDeleted` | Switch | Send the show-deleted control (1.2.840.113556.1.4.417) so deleted objects are returned |
| `-LdapConnection` | Object | Use a specific connection (e.g. a Global Catalog connection) instead of `$Script:LdapConnection` |

### Examples

```powershell
# Count matches only
Invoke-LDAPSearch -Filter "(objectClass=user)" -CountOnly

# Read the Configuration partition by explicit base
Invoke-LDAPSearch -Filter "(objectClass=certificationAuthority)" -SearchBase "CN=Configuration,DC=contoso,DC=com"
```

---

## Get-DomainDNSZone / Get-DomainDNSRecord

Read Active Directory-integrated DNS over LDAP. `Get-DomainDNSZone` lists the forward lookup zones; `Get-DomainDNSRecord` decodes the address records of one or more zones.

### Parameters

| Parameter | Type | Description |
|-----------|------|-------------|
| `-Zone` | Object[] | Zone(s) to read records from (`Get-DomainDNSRecord`); accepts the output of `Get-DomainDNSZone` |
| `-Domain` | String | Target domain (FQDN) |
| `-Server` | String | Specific Domain Controller to query |
| `-Credential` | PSCredential | PSCredential object for authentication |

### Examples

```powershell
# List the AD-integrated forward lookup zones
Get-DomainDNSZone

# Decode the records of every zone
Get-DomainDNSZone | Get-DomainDNSRecord
```

---

## LDAP Filter Reference

### Common Filters

| Purpose | Filter |
|---------|--------|
| All users | `(objectCategory=person)` |
| All computers | `(objectCategory=computer)` |
| All groups | `(objectCategory=group)` |
| Enabled accounts | `(!(userAccountControl:1.2.840.113556.1.4.803:=2))` |
| Disabled accounts | `(userAccountControl:1.2.840.113556.1.4.803:=2)` |
| Has SPN | `(servicePrincipalName=*)` |
| No pre-auth | `(userAccountControl:1.2.840.113556.1.4.803:=4194304)` |
| Unconstrained delegation | `(userAccountControl:1.2.840.113556.1.4.803:=524288)` |
| Domain Controllers | `(userAccountControl:1.2.840.113556.1.4.803:=8192)` |
| Password never expires | `(userAccountControl:1.2.840.113556.1.4.803:=65536)` |
| AdminCount=1 | `(adminCount=1)` |
| Locked out | `(lockoutTime>=1)` |
| Smartcard required | `(userAccountControl:1.2.840.113556.1.4.803:=262144)` |

### UserAccountControl Flags

| Flag | Value | Description |
|------|-------|-------------|
| ACCOUNTDISABLE | 2 | Account is disabled |
| PASSWD_NOTREQD | 32 | Password not required |
| NORMAL_ACCOUNT | 512 | Default account type |
| DONT_EXPIRE_PASSWORD | 65536 | Password never expires |
| SMARTCARD_REQUIRED | 262144 | Smartcard required for logon |
| TRUSTED_FOR_DELEGATION | 524288 | Unconstrained delegation |
| NOT_DELEGATED | 1048576 | Cannot be delegated |
| USE_DES_KEY_ONLY | 2097152 | DES encryption only |
| DONT_REQ_PREAUTH | 4194304 | No Kerberos preauthentication |
| TRUSTED_TO_AUTH_FOR_DELEGATION | 16777216 | Protocol transition (S4U2Self) |

### Combining Filters

```powershell
# Users with SPN (Kerberoastable)
Get-DomainUser -LDAPFilter "(&(objectCategory=person)(servicePrincipalName=*))"

# Enabled users not in Protected Users
Get-DomainUser -LDAPFilter "(&(objectCategory=person)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(!(memberOf=CN=Protected Users,CN=Users,DC=contoso,DC=com)))"

# Computers with LAPS (Legacy or Windows LAPS)
Get-DomainComputer -LDAPFilter "(|(ms-Mcs-AdmPwdExpirationTime=*)(msLAPS-PasswordExpirationTime=*))"
```

---

## Navigation

- [Previous: BloodHound-Collector](05-BloodHound-Collector.md)
- [Next: Set- & New-Modules](07-Set-Modules.md)
- [Back to Home](00-Home.md)