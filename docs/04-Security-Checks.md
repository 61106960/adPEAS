# Security Checks Reference

Complete reference of all security checks performed by adPEAS v2.

---

## Output Filtering (Noise Reduction)

Several security checks filter out high-privileged accounts from the output to reduce noise and focus on actionable findings. This is by design: Domain Admins and Enterprise Admins are **expected** to have rights like DCSync, GenericAll, or password reset capabilities - showing them would obscure the real security issues.

### Filtered Checks

The following checks filter high-privileged accounts by default:

| Check | What's Filtered | Override Parameter |
|-------|-----------------|-------------------|
| **Get-DangerousACLs** | Domain Admins, Enterprise Admins, SYSTEM with GenericAll/WriteDACL/WriteOwner/DCSync rights. In the second section, the principals that control a holder by design - Account Operators (without the switch counted in one line), the Exchange service groups, a grant to a member of an expected group | `-IncludePrivileged` |
| **Get-PrivilegedGroupMembers** | The expected holders in the ACL reviews of AdminSDHolder, the privileged groups and the privileged accounts - the default holders, Account Operators, the Exchange service groups. The members of the groups are listed either way | `-IncludePrivileged` |
| **Get-PasswordResetRights** | Privileged principals and the Exchange service groups with reset rights on OUs - by design | `-IncludePrivileged` |
| **Get-LAPSPermissions** | Privileged principals and the Exchange service groups that may read the LAPS password - Domain Admins may by default | `-IncludePrivileged` |
| **Get-GPOPermissions** | Group Policy Creator Owners, Domain Admins with GPO modification rights | `-IncludePrivileged` |
| **Get-ADCSVulnerabilities** | The expected writers of templates and PKI containers - Domain Admins, Enterprise Admins, an owner among them. A template with no other writer is no ESC4. Who may enroll and the rights on the CA objects are not filtered | `-IncludePrivileged` |
| **Get-AddComputerRights** | The principals expected to hold CreateChild on `CN=Computers` - the privileged groups. The default right of Account and Print Operators there is not listed even with the switch | `-IncludePrivileged` |
| **Get-BitLockerRecoveryKeyAccess** | Privileged principals with a delegated read of the recovery passwords - Domain Admins read them by default | `-IncludePrivileged` |
| **Get-DeletedObjectAccess** | Tier-0 principals and the Exchange service groups that may list the Deleted Objects container - Administrators may by default, Exchange setup grants it | `-IncludePrivileged` |
| **Get-DangerousOUPermissions** | Privileged principals and the Exchange service groups with write or control rights on OUs - by design | `-IncludePrivileged` |
| **Get-CredentialRoaming** | Privileged principals with a delegated read of the roamed credential attributes | `-IncludePrivileged` |
| **Get-WeakCertificateMapping** | Privileged accounts whose `altSecurityIdentities` only an Exchange service group may write - by design. Without the switch they are counted | `-IncludePrivileged` |

For **Get-GPOUserRightsAssignment** and **Get-GPOPointAndPrint**, `-IncludePrivileged` is an alias of `-IncludeDefaults`: it does not recolour privileged principals but adds the default rows the check otherwise leaves out (the documented Windows defaults, and the parts of the policy that were not hardened). A full scan passes its `-IncludePrivileged` on as that switch, so there the count of what was left out names `-IncludePrivileged`.

**Get-CriticalObjectACLs** has no such switch: Tier-0 principals are the expected holders of the objects it reads and are never listed.

### How Filtering Works

adPEAS uses a **SID-based classification system** that's language-independent (works in English, German, French, etc.):

1. **Test-IsPrivileged**: Classifies identities into categories:
   - `Privileged`: Domain Admins (-512), Enterprise Admins (-519), Schema Admins (-518), the built-in Administrator (-500), KRBTGT (-502), Domain Controllers (-516), the read-only DC groups (-498, -521), Key Admins (-526, -527), Administrators (S-1-5-32-544), SYSTEM (S-1-5-18) and Enterprise Domain Controllers (S-1-5-9)
   - `Operator`: Account, Server, Backup and Print Operators (-548 to -551), Cert Publishers (-517) and Group Policy Creator Owners (-520)
   - `BroadGroup`: Everyone, Authenticated Users, Anonymous Logon, Interactive, Network, Domain Users, BUILTIN\Users and BUILTIN\Guests
   - `Standard`: Regular users and groups

2. **Test-IsExpectedInScope**: Applies context-aware filtering based on the type of check:
   - Returns `Expected` for accounts that should have the right (filtered from output)
   - Returns `Attention` for technically expected but security-relevant (shown in yellow when `-IncludePrivileged`)
   - Returns `Finding` for accounts that should NOT have the right (always shown)

### Viewing All Results

To see all results including privileged accounts, use the `-IncludePrivileged` switch:

```powershell
# Shows only unexpected/dangerous findings (default)
Get-DangerousACLs

# Shows all findings including Domain Admins, Enterprise Admins (yellow highlighting)
Get-DangerousACLs -IncludePrivileged
```

### Checks Without Filtering

These checks intentionally show ALL accounts regardless of privilege level:

- **Get-KerberoastableAccounts** - Even admin accounts can be Kerberoasted
- **Get-ASREPRoastableAccounts** - Pre-auth disabled is dangerous for any account
- **Get-UnconstrainedDelegation** - Unconstrained delegation is risky regardless of account type
- **Get-ConstrainedDelegation** - Shows all delegation configurations
- **Get-InactiveAdminAccounts** - Purpose is to find inactive admin accounts
- **Get-AdminPasswordNeverExpires** - Purpose is to find admin accounts with this setting

### Privileged-Account Checks

Some checks look only at privileged accounts. The candidate set is built by `Get-PrivilegedAccountFilter`: an account counts when it is a member of a privileged group (nested membership included) **or** carries `adminCount=1`. This is wider than `adminCount` alone, because an operator group such as Group Policy Creator Owners never receives `adminCount`, and narrower in effect, because an account with a left-over `adminCount` but no current privileged membership is treated as orphaned.

| Check | Scope | Notes |
|-------|-------|-------|
| **Get-InactiveAdminAccounts** | privileged candidates, enabled only | `Test-AccountActivity` for inactivity; orphaned `adminCount` accounts, active or not, on a card of their own |
| **Get-AdminPasswordNeverExpires** | privileged candidates with password never expires | orphaned `adminCount` accounts are dropped (logged, not shown) |
| **Get-AdminReversibleEncryption** | **every** account with the reversible-encryption flag | `Test-IsPrivileged` marks the privileged ones; not scoped to `adminCount` |

**Note on orphaned adminCount:** When a user is removed from a privileged group, Active Directory does **not** automatically clear `adminCount=1`. These checks decide privilege by `Test-IsPrivileged`/group membership rather than by `adminCount`, so a left-over `adminCount` does not by itself keep an account in scope.

### Disabled Account Handling

adPEAS does **not** globally exclude disabled accounts. Most checks return both, because a disabled account can still be a risk: whoever can re-enable it gets whatever it carried.

The Kerberos checks are the exception, and they exclude disabled accounts for a reason that belongs to the protocol rather than to a preference: the KDC answers a request for a disabled principal with KDC_ERR_CLIENT_REVOKED, so there is no ticket to roast and no delegation to abuse while the account stays disabled.

Checks that ask the directory for enabled accounts only:

| Check | Why |
|-------|-----|
| **Get-KerberoastableAccounts** | The KDC issues no service ticket for a disabled principal, so there is no hash to crack |
| **Get-ASREPRoastableAccounts** | Same: no AS-REP for a disabled account. Expired accounts are left out as well, the KDC answers them the same way |
| **Get-UnconstrainedDelegation** | Delegation is performed by an account that can authenticate |
| **Get-ConstrainedDelegation** | As above, for both of its populations |
| **Get-ResourceBasedConstrainedDelegation** | As above |
| **Get-InactiveAdminAccounts** | Only enabled accounts — purpose is to find *active* admins who are not being used |
| **Get-LAPSPermissions** | Only enabled computers — LAPS passwords for disabled computers are not actionable |

A disabled account that carries an SPN, or delegation, is still worth knowing about the moment somebody can re-enable it - that is a question about who may change the account, which `Get-PasswordResetRights` and `Get-DangerousACLs` answer, and not one these checks can answer from a ticket they cannot get.

---

## Overview

adPEAS performs 50+ security checks organized into 10 categories. Every module runs by
default except **Shares**, which has to be asked for by name (`-Module Shares`): it opens
an SMB connection to every Windows computer of the domain, which is a decision for whoever
runs the scan. A full run also collects BloodHound data (the `Bloodhound` module); it is a
data collector rather than a security check, so it is not counted below.

| Module        | Checks | Description                               |
| ------------- | ------ | ----------------------------------------- |
| Domain        | 5      | Domain configuration, trusts, policies    |
| Creds         | 9      | Credential exposure vectors               |
| Rights        | 8      | ACL and permission analysis               |
| Delegation    | 3      | Kerberos delegation misconfigurations     |
| ADCS          | 2      | Certificate Services vulnerabilities (plus the standalone `Get-ADCSTemplate` query) |
| Accounts      | 12     | Privileged accounts and security settings |
| GPO           | 6      | Group Policy security                     |
| Computer      | 7      | Computer account security                 |
| Application   | 4      | Enterprise application infrastructure     |
| Shares        | 1      | Readable shares and the credentials on them (opt-in) |

---

## Domain Module

Analyzes domain-level configuration and security settings.

### Get-DomainInformation

**Purpose**: Retrieves basic domain information and functional level.

**What it checks**:
- Domain functional level
- Forest functional level
- Domain Controllers
- Sites with their subnets and domain controllers. Subnets assigned to no site (`siteObject` empty) follow in one object of their own, as a hint: a client in such a subnet maps to no site (Netlogon event 5807, `NO_CLIENT_SITE` in `netlogon.log`), so the DC locator does not prefer the domain controllers near it, and Group Policy linked to a site does not reach it
- What a deletion leaves behind in the forest: the tombstone lifetime (`tombstoneLifetime` on `CN=Directory Service`, 60 days when not set; below the 180 days of a new forest is a hint - a backup older than that can no longer be restored) and whether the Active Directory Recycle Bin is enabled (`msDS-EnabledFeature` on the Partitions container; disabled at forest functional level 2008 R2 or higher is a hint), with the deleted-object lifetime when it is
- Which service replicates SYSVOL: DFSR, FRS, or both while a migration has not reached Eliminated - read from the FRS replica set and the DFSR replication group of SYSVOL under `CN=System` and the global state in `msDFSR-Flags`. FRS is a hint: it is deprecated, and no domain controller from Windows Server 1709 on can be added to such a domain

**Security Impact**: Outdated functional levels may lack security features and indicate older, vulnerable DCs.

| Functional Level | Class |
|-----------------|-------|
| Windows 2000 to Windows 2012 R2 | Hint |
| Windows 2016, Windows 2025 | - |

Windows Server 2019 and 2022 brought no functional level of their own; a domain of them runs at Windows 2016.

**Usage**:
```powershell
Get-DomainInformation
```

---

### Get-DomainPasswordPolicy

**Purpose**: Analyzes the default domain password policy.

**What it checks**:
- Maximum password age (disabled = passwords never expire)
- Minimum password length (below 8 = weak)
- Password complexity requirement
- Account lockout threshold: 0 disables lockout (a finding), more than 10 attempts is a hint
- Reversible encryption setting
- Password history (`pwdHistoryLength`): 0 lets a user set the password a reset replaced at once - a hint; Microsoft's default remembers 24
- A policy's card takes the colour of its worst row: a minimum age of 0 or a lockout that ends within 10 minutes makes a policy a hint, and a fine-grained policy with such a row is listed as one "with a setting to review" rather than as properly configured
- Fine-Grained Password Policies: the same settings - length, complexity, reversible encryption, lockout threshold, duration and window, minimum and maximum age, password history - plus precedence and whom each policy applies to. A policy applies to the users and the global security groups it names; a universal, domain local or distribution group, a computer or an OU it names is accepted by the directory and has no effect (`notAppliedTo`), and a policy named only on such objects is not assessed
- Without Domain Admin rights the policies themselves cannot be read by default; they are found by name and by assignment instead - the listing of the Password Settings Container, which returns every policy without its attributes, `msDS-PSOApplied` on the users and groups a policy applies to, and `msDS-ResultantPSO` of the scanning account - with name and direct targets, but no settings

**Security Impact**: Weak password policies allow attackers to crack passwords more easily or use brute-force attacks without lockout.

**Usage**:
```powershell
Get-DomainPasswordPolicy
```

---

### Get-DomainTrusts

**Purpose**: Enumerates domain and forest trusts.

**What it checks**:
- Trust direction (Inbound, Outbound, Bidirectional)
- Trust kind: a forest trust (`isForestTrust`), a trust inside the forest (`isWithinForest` - parent-child, tree-root and shortcut trusts are not told apart), an external trust (neither), or a Kerberos realm (`trustType`)
- SID filtering status
- Selective authentication configuration
- The Kerberos encryption types allowed across the trust, from `msDS-SupportedEncryptionTypes` on the trust object - a trust without the attribute supports RC4 and no AES (KB4492348), and the 2026 change that made AES the default for accounts does not cover trusts. A trust without AES is a hint.
- The domain SID of the partner (`securityIdentifier` on the trust object)
- `trustAttributes` with every flag of MS-ADTS 6.1.6.7.9, among them `CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION` (tickets granted across the trust are trusted for delegation) and `DISABLE_AUTH_TARGET_VALIDATION`; a reserved bit is listed by its value, `UNKNOWN_0x...`, rather than dropped
- TGT delegation (`tgtDelegation`), on a trust another forest or domain extends to this one, outside the forest and without quarantine: with `CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION` (`netdom /EnableTGTDelegation:Yes`) a user of this domain who signs on to a host with unconstrained delegation over there hands it a usable TGT - a finding. The setting lives in the trusted domain, per trust (KB4490425), and is off by default since 2019
- On a trust the partner extends to this domain: when the password of its interdomain trust account `<flatName>$` was last changed. The trusting domain changes it about every 30 days; 90 days or more is a hint - the rotation has stopped, and a trust key extracted before stays valid.

**Security Impact**: External trusts may allow lateral movement. Bidirectional trusts to another forest or domain expose both sides; a trust inside the forest is two-way by design and not reported as such. SID filtering disabled enables SID history attacks. A trust without AES keeps RC4 in use across it; on a realm trust to MIT Kerberos with an administrator-chosen password, the trust key can be cracked offline from a referral ticket.

**Usage**:
```powershell
Get-DomainTrusts
```

---

### Get-LDAPConfiguration

**Purpose**: Checks LDAP security configuration on Domain Controllers.

**What it checks**:
- LDAP signing requirement. `LDAPServerIntegrity` 1 is what Group Policy writes for "None" -
  the value of an untouched Default Domain Controllers Policy - and counts as not required,
  like 0; only 2 requires signing
- LDAP channel binding enforcement
- A setting no policy sets on the domain controllers - no GPO at all, or one only on other OUs - leaves them on the OS default, which before Windows Server 2025 requires neither signing nor channel binding: a finding, as an explicit None or Never is. A value set in the registry of a domain controller rather than by a policy is not read
- `dsHeuristics` on `CN=Directory Service` - one string for the whole forest, which no GPO
  governs. Its characters that switch a protection off, or leave it unenforced, on every
  domain controller:
  - character 7: anonymous LDAP operations beyond rootDSE
  - character 8: anonymous calls to the NSPI address book interface
  - character 16: Account, Server, Print or Backup Operators excluded from AdminSDHolder
    protection, together with their members
  - character 21: the UPN, SPN or SPN alias uniqueness checks switched off
  - character 28: the authorization of each attribute when a user who is neither Domain Admin
    nor Enterprise Admin adds a computer object - a *Finding* when disabled (2), a *Hint* in
    audit mode (0, the default)
  - character 29: the implicit READ_CONTROL and WRITE_DAC of such a user on a computer object
    they own - rated like character 28; domain controllers from Windows version 26H1 block
    the rights in audit mode as well
  - character 31: search, modify or add of confidential attributes without an encrypted
    connection, which Windows Server 2025 domain controllers otherwise refuse - a *Hint*

  A character outside the values the specification defines is reported as unknown, not
  given a meaning - as is the value 3 of characters 28 and 29, which exists from Windows
  version 26H1 without a documented meaning.
- Anonymous SID/name translation (`LSAAnonymousNameLookup`) as deployed to the domain
  controllers, in a section of its own - a null-session control over RPC, not LDAP.
  `RestrictAnonymous` and `RestrictAnonymousSAM` are not read here: Microsoft documents both
  as without effect on domain controllers, and a domain controller refused anonymous SAM and
  share enumeration under every combination of them. Get-GPORegistrySettings reports them
  for the machines they reach.

**Security Impact**: Without LDAP signing, attackers can perform man-in-the-middle attacks. Anonymous access enables reconnaissance without credentials. An operator group outside AdminSDHolder protection keeps whatever rights are granted on it and its members, and those groups lead to the domain controllers. With the SPN alias check off, a principal that may write SPNs can claim a server's service for an account it controls. While the checks on computer objects only audit, whoever may create a computer account - with the default machine account quota, any domain user - sets attributes and permissions on it that its default security descriptor denies, and rewrites its DACL as its owner.

**Usage**:
```powershell
Get-LDAPConfiguration
```

---

### Get-SMBSigningStatus

**Purpose**: Checks the SMB signing configuration the policies deploy, on the domain controllers and on member computers.

**What it checks**:
- SMB signing requirement on DCs
- SMB signing enablement status
- Member servers and clients: unless a policy at the domain root or on a site requires server signing and wins there, the check shows what they get instead (the Windows default, or what a policy at the domain root or on their site sets) as a finding. A policy on an OU other than the Domain Controllers OU that requires it covers that OU only: the check names it under `requiredOn`, and the posture is a hint then, since whether any computer is outside those OUs is not known - `CN=Computers`, where a join puts a computer, takes no policy link. The domain controllers requiring signing does not change that: an SMB relay goes to the member server.

**Security Impact**: Without SMB signing, attackers can perform SMB relay attacks to capture and relay authentication.

**Usage**:
```powershell
Get-SMBSigningStatus
```

---

## Creds Module

Identifies credential exposure vectors.

### Get-LAPSCredentialAccess

**Purpose**: Tests if current user can read LAPS passwords.

**What it checks**:
- Actual read access to LAPS password attributes
- Which computers' LAPS passwords are accessible
- Encrypted Windows LAPS: the decryptor group named in each `msLAPS-EncryptedPassword` blob is compared with the bound account's groups, and the blobs it may open are decrypted on this machine
- On a domain controller the same for `msLAPS-EncryptedDSRMPassword`, the Directory Services Restore Mode password Windows LAPS backs up there; a readable one is listed with `msLAPS-Account` naming the restore mode administrator

Windows obtains the key itself. It asks a Domain Controller with the credentials of the Windows logon session: a Kerberos session of `Connect-adPEAS` imports its ticket there, so the key is requested as the bound account; after an NTLM bind Windows uses the logon's own credentials. It keeps the key in a per-user cache, from which later blobs open without asking at all - which is how a session bound as a standard user decrypted a blob protected for a group that user is not in (measured). Windows requests a key only on a domain member, of any domain - membership of the scanned domain is not needed. On a host in a workgroup it asks no Domain Controller and the decryption fails (measured with one blob and one authorized account: decrypted from a member of an unrelated domain over a Kerberos session, not from a workgroup host until that host was joined).

The check therefore decides by the bound account's groups and decrypts only where they name the blob's decryptor. If those groups cannot be read, the encrypted passwords are counted as not tested instead of decrypted. On a host in no domain it does not try.

A blob whose decryptor group the bound account is in but that was not decrypted here - Windows refused, or the host is in no domain - is still a password that account can read: its groups hold the SID the blob names, which is what a Domain Controller checks before it hands out the key. Those computers are listed with the reason on each, and rated by the account like a password that was read: a finding for an account that is not privileged, expected for one that is.

Every blob names its decryptor, and that part parses out without any right. Under each line about passwords that did not open, a `Decryptor` row per principal says whom a path to them has to reach. `Get-DomainComputer` shows the same in the value itself: `msLAPS-EncryptedPassword: [Encrypted for CONTOSO\LAPSReader - Updated: 2026-10-25 12:15:28]`, and each `msLAPS-EncryptedPasswordHistory` entry names the decryptor it was encrypted for - which need not be today's.

**Security Impact**: If the current user can read LAPS passwords, they can obtain local admin credentials for those computers, enabling lateral movement.

**Usage**:
```powershell
Get-LAPSCredentialAccess

# Only these computers, tested the same way
Get-LAPSCredentialAccess -Identity "WS001", "SRV-FILE01"

# Or piped in: one section for all of them, the names queried in batches.
# An empty pipeline tests nothing rather than the whole domain.
Get-DomainComputer -LDAPFilter "(operatingSystem=*Server*)" | Get-LAPSCredentialAccess
```

---

### Get-BitLockerRecoveryKeyAccess

**Purpose**: Tests which BitLocker recovery keys the current user can read from AD.

**What it checks**:
- Readable `msFVE-RecoveryPassword` on `msFVE-RecoveryInformation` objects (escrowed as child objects below each computer)
- The 48-digit recovery password, recovery/volume GUID and escrow time
- The computer each recovery key belongs to (derived from the parent DN)
- Whether recovery is escrowed at all: the schema class decides. Where the schema cannot be read and this account sees no recovery object, the state is said to be unknown - the objects are ACL-gated, so seeing none is no proof - and the delegations are read all the same

**How it works**: A single domain-wide, server-side filtered subtree query `(&(objectClass=msFVE-RecoveryInformation)(msFVE-RecoveryPassword=*))`. The presence filter is ACL-gated, so the DC only returns recovery objects whose password the current user is actually allowed to read — no per-computer enumeration. If BitLocker recovery escrow is not used in the domain (no `msFVE-RecoveryInformation` schema/objects), the expensive query is skipped and the result is cached for the session.

**Security Impact**: Reading a recovery key is often legitimate (recovery/helpdesk roles) and is reported as a *Hint*, not a Finding. A readable key lets the holder unlock the computer's BitLocker-protected volume offline (given physical access or a disk image), so unexpectedly broad read access can indicate over-permissive delegation on the computer OUs.

**Who else may read them**: A second section lists the principals holding a delegated read of `msFVE-RecoveryPassword` on the containers that hold computers (disabled computers included - a recovery password stays valid for its disk), via `Get-OUPermissions -CheckType BitLocker`. The schema ships the attribute confidential and grants the `msFVE-RecoveryInformation` objects to Domain Admins and SYSTEM only, so a read takes `ReadProperty` **and** `ControlAccess` on the same objects; both halves are combined per container, and the row says whether the right works today, is blocked by the confidential flag (a *Hint*, live the moment the flag is cleared), or cannot be decided because the schema could not be read. `ControlAccess` alone reads nothing and is not listed. An ACE set directly on one computer or recovery object is not seen. Privileged principals are hidden unless `-IncludePrivileged`.

**Usage**:
```powershell
Get-BitLockerRecoveryKeyAccess

# Also list privileged principals holding a delegated read
Get-BitLockerRecoveryKeyAccess -IncludePrivileged
```

---

### Get-CredentialRoaming

**Purpose**: Reports users whose DPAPI master keys and private keys are stored in Active Directory, and whether anybody can read them.

**What it checks**:
- Which user objects carry roamed credential material (`msPKIDPAPIMasterKeys`, `msPKIAccountCredentials`), and when that material last changed (`msPKIRoamingTimeStamp`)
- Whether those two attributes are marked confidential in the schema (`searchFlags` bit 7, `fCONFIDENTIAL`, value 128)
- Which principals hold a **delegated** read of the attributes on the containers that carry the material
- Whether any of the affected accounts, or any of the delegated principals, are privileged
- Not here: the policy that switches roaming on. It is a registry value in the user half of a GPO (`DIMSRoaming` under `Software\Policies\Microsoft\Cryptography\AutoEnrollment`, bit 0 is "Roam the user's Certificates and Keys"), and Get-GPORegistrySettings reports it. Until the first user in its scope has synchronised, that policy is the only trace and this check finds no material

**How it works**: Two server-side presence filters, `(msPKIDPAPIMasterKeys=*)` and `(msPKIAccountCredentials=*)`. The blob attributes themselves are deliberately **not** retrieved — only the account name, DN and timestamp travel. adPEAS has no use for the ciphertext, and writing base64-encoded DPAPI master keys into an HTML report would create the very exposure the check reports. Both attributes are also excluded from display centrally, so no other check can surface them either. Readability is then read once per forest from the two `attributeSchema` objects; the schema object names (`ms-PKI-DPAPIMasterKeys`) differ from the attribute names, so both are matched. The weaker of the two attributes decides, and a forest whose schema cannot be read is reported as *unknown* rather than as either verdict. Finally the containers holding those users are analysed for delegated read ACEs via `Get-OUPermissions -CheckType CredentialRoaming` — once per container, not once per user, since a container's DACL already carries what it inherits from above.

`msPKIRoamingTimeStamp` is a confidential 16-byte octet string, so a scan as an ordinary user never sees it. Measured on a Server 2019 domain controller, it holds two FILETIMEs: the first stayed at the account's first synchronisation, the second moved when a new certificate roamed, and a synchronisation without change rewrote neither. adPEAS shows the second as the time the roamed material last changed; a value of any other length is shown as its bytes.

**Security Impact**: The attributes hold ciphertext, not plaintext — a master key blob is sealed with a pre-key derived from the user's password **and** with the domain backup key, and the private keys are sealed with those master keys in turn. Material present is therefore a *Hint*: private keys are sitting in the directory where they need not be, and anybody who later obtains the user's hash or the domain backup key can use them. Material a low-privileged account can read is a *Finding*: without the confidential flag, readability follows the ordinary read ACEs of the user object, so in a default domain every authenticated user harvests the roamed material of every other user with a plain LDAP read. Combined with the domain backup key — which every domain administrator holds — that yields another user's private keys offline, and a roamed client-authentication certificate then authenticates as that user without their password. None of this constrains anybody with DCSync, a copy of `ntds.dit` or an AD backup.

**Delegated reads**: the confidential flag covers the blanket case; a delegated read is the one it says nothing about, and the one most likely to have happened by accident. Whether such a right is live depends on the schema, so the same ACE is a *Finding* in one forest and a dormant *Hint* in another:

| ACE grants | Attributes confidential | Verdict |
|---|---|---|
| `ReadProperty` | no | works today — Finding |
| `ReadProperty` | yes | blocked by the flag — Hint (live the moment it is cleared) |
| `ReadProperty` + `ControlAccess`, or `GenericAll` | either | works today — Finding |

A `ControlAccess`-only ACE scoped to one of the attributes counts as a grant: the `ReadProperty` half usually needs no delegation at all, because the default ACL already gives every authenticated user a blanket read of all properties. An *unscoped* `ControlAccess` ACE ("all extended rights") is not claimed here — that is `Get-DangerousACLs`' business. Reads covering only `ms-PKI-RoamingTimeStamp` are rated Low and drop out of a default report: a timestamp is a date, not a credential. Privileged holders are hidden unless `-IncludePrivileged`.

**Not covered**: an ACE set directly on a single user object, bypassing the container; and a delegation on a container whose users have never roamed anything — there is nothing there to read, and it becomes visible as soon as the first user synchronises.

**Usage**:
```powershell
Get-CredentialRoaming

# Also list privileged principals holding a delegated read
Get-CredentialRoaming -IncludePrivileged
```

---

### Get-CredentialExposure

**Purpose**: Detects credential exposure in SYSVOL, NETLOGON scripts, and Group Policy Preferences.

**What it checks**:
- GPP passwords in SYSVOL XML files (cpassword attribute, encrypted with the AES key Microsoft published in MS-GPPREF)
- AutoAdminLogon passwords in Registry.xml (plaintext)
- Passwords in the free text of preference items: the Description on an item's Common tab, the description of a scheduled task itself (General tab), and the description a Local Users and Groups item writes to the local account or group, read field by field with the patterns of the script scan - not the whole file, where every empty `cpassword=""` would read as a mention
- Hardcoded credentials in NETLOGON/SYSVOL scripts and configuration files (.bat, .cmd, .ps1, .psm1, .psd1, .vbs, .vbe, .kix, .txt, .ini, .inf, .conf, .cnf, .config, .json, .yml, .yaml, .reg, .vnc, and in SYSVOL/NETLOGON only the JScript and Windows Script File logon scripts .js and .wsf - a custom `-Path` and `Invoke-ShareHunt` leave them out, as a web share's .js code is full of `password:` keys) and in the two comment files of a policy: GPO.cmt, the comment of the policy itself as the Group Policy Management Console shows it, and comment.cmtx, the comments on its settings - both readable by every authenticated user. Files are decoded by their byte order mark, and UTF-16 without one (as GPO.cmt is written) is recognised. Not GptTmpl.inf - every one names the password policy - and not Registry.pol, which is parsed for password values on its own
- VNC passwords, decrypted: in VNC viewer connection files (.vnc, with the host they name), in the .ini of UltraVNC and TightVNC, and in the registry values a policy deploys for RealVNC, TightVNC, TigerVNC and UltraVNC (REG_SZ or REG_BINARY). Every VNC installation encrypts the password with the same published DES key, so the stored value is the password
- Passwords in Windows answer files (unattend XML, recognised by its root element): the administrator, local account, automatic logon and domain join passwords, with values hidden by Windows SIM decoded
- Net use commands with embedded passwords
- VBScript Encoded (.vbe) files (automatically decoded)
- Custom UNC paths or local directories (standalone mode)

**Detection Tiers**:

| Tier | Severity | Pattern Examples |
|------|----------|-----------------|
| Tier 1 (High Confidence) | Finding | GPP cpassword, `password=Secret123`, `net use ... /user:admin pass`, PSExec with `-p`, connection strings |
| Tier 2 (Lower Confidence) | Hint | Generic mentions of `password`, `credential`, XML password elements |

**Security Impact**: GPP passwords use a published Microsoft AES key and VNC passwords a published DES key; both are trivially decryptable. Credentials in SYSVOL scripts are readable by all authenticated domain users.

**The account behind a credential**: GPP passwords, AutoAdminLogon values and `net use` credentials carry an `accountInAD` row. It says whether a domain account of that name exists, whether it is enabled and privileged, and whether its password was changed after the file was last written. Variables, local and built-in accounts, names qualified with another domain or a computer, and the accounts of a `Groups.xml` (local accounts by definition) are named as such instead of being looked up. Without a directory session the row is left out.

**Usage**:
```powershell
# Domain-based scan (SYSVOL/NETLOGON)
Get-CredentialExposure

# Scan custom UNC path (requires separate Connect-adPEAS session or -Credential)
Get-CredentialExposure -Path "\\server\share"
```

---

### Get-PasswordInDescription

**Purpose**: Detects directory objects with potential credentials in their free-text attributes.

**What it checks**:
- The free-text attributes of every object class: `description`, `info`, `comment`, `adminDescription`, `wWWHomePage`, `url`, `scriptPath`, `homeDirectory`, `profilePath`, `extensionAttribute1`-`15` and `msDS-cloudExtensionAttribute1`-`20`
- High-confidence password assignments (e.g., `password=Secret123`) and credentials in a URL (`https://svc:Secret123@host`)
- Lower-confidence credential mentions for manual review - not in the link and path attributes, where a link to a password reset page or a share named after a team mentions the word and holds nothing

**Security Impact**: Administrators sometimes store passwords directly in the description or info attributes of AD objects. These attributes are readable by all authenticated domain users, exposing credentials to anyone with basic domain access.

**Detection Tiers**:

| Tier | Severity | Pattern Examples |
|------|----------|-----------------|
| Tier 1 (High Confidence) | Finding | `password=Secret123`, `pwd: admin`, `kennwort=pass`, `Passwort: Winter2024` |
| Tier 2 (Lower Confidence) | Hint | Generic mentions of `password`, `credentials`, `secret=...` |

**Exclusion patterns** filter false positives from password policy text, help text, and placeholders.

**Usage**:
```powershell
Get-PasswordInDescription
```

---

### Get-DeletedObjectAccess

**Purpose**: Tests which deleted objects the current user can read, whether they still hold credentials, and who else may list them.

**What it checks**:
- Every deleted object the current user can list in the Deleted Objects container of the domain, found by its well-known GUID and read with the show-deleted control (`1.2.840.113556.1.4.417`)
- Whether the current user reads them as a member of Administrators, or through a delegation on the container - the latter is a *Hint*
- The free-text attributes `Get-PasswordInDescription` reads, with the same patterns (shared through `Get-CredentialTextMatch`), and the Unix password attributes `Get-UnixPasswordAccounts` reads
- The principals outside Tier 0 that may list the container: an ACE that applies to it and grants List Contents, generic read or full control, and its owner and whoever may change its permissions or take its ownership - each may grant itself the rest

**Security Impact**: With the AD Recycle Bin enabled, a deleted object keeps every attribute in the Deleted Objects container until its deleted object lifetime ends - 180 days by default. A password typed into the description of a service account outlives the account, and no check that reads live objects sees it any more. By default only SYSTEM and Administrators may list the container (measured: a domain user sees its DN and nothing else); Microsoft documents granting List Contents and Read Property on it to let a team view deleted objects. A deleted object keeps its security descriptor, so whoever may list the container reads of each object what its own ACL allows. A broad group holding the right is a *Finding*, any other principal a *Hint*.

**Not covered**: The container's ACL is readable by administrators only by default; run as an ordinary user, the check says so. Restoring a deleted object takes Reanimate-Tombstones on the naming context head - reported by `Get-DangerousACLs` for the domain and `Get-CriticalObjectACLs` for the configuration partition. Whether the Recycle Bin is enabled, and the lifetimes, are reported by `Get-DomainInformation`.

**Usage**:
```powershell
Get-DeletedObjectAccess

# Also list Tier 0 and the Exchange service groups
Get-DeletedObjectAccess -IncludePrivileged
```

---

### Get-KerberoastableAccounts

**Purpose**: Finds accounts vulnerable to Kerberoasting.

**What it checks**:
- User accounts with servicePrincipalName attribute
- Account status (enabled, not krbtgt)
- Encryption types supported

**Security Impact**: Service tickets can be requested for any SPN and cracked offline. Weak passwords are cracked within hours. Output includes Hashcat-compatible hashes.

**OPSEC Note**: This check requests TGS tickets from the KDC. Use `-OPSEC` or `-NoSecrets` to list the accounts without requesting them.

**Usage**:
```powershell
Get-KerberoastableAccounts
```

---

### Get-ASREPRoastableAccounts

**Purpose**: Finds accounts vulnerable to AS-REP Roasting.

**What it checks**:
- Accounts with DONT_REQUIRE_PREAUTH flag
- Enabled and not expired (the KDC refuses an expired account like a disabled one)

**Security Impact**: AS-REP can be requested without credentials and cracked offline. Output includes Hashcat-compatible hashes.

**OPSEC Note**: This check requests AS-REP from the KDC. Use `-OPSEC` or `-NoSecrets` to list the accounts without requesting them.

**Usage**:
```powershell
Get-ASREPRoastableAccounts
```

---

### Get-UnixPasswordAccounts

**Purpose**: Finds accounts with passwords stored in Unix attributes.

**What it checks**:
- `unixUserPassword` attribute
- `userPassword` attribute
- `msSFU30Password` attribute
- `sambaNTPassword` attribute (Samba NT hash)
- `sambaLMPassword` attribute (Samba LM hash)

**Security Impact**: These attributes may contain passwords in cleartext or weak hash formats (DES, MD5). Samba NT hashes are directly usable for Pass-the-Hash attacks. Any domain user can read these attributes.

**Usage**:
```powershell
Get-UnixPasswordAccounts
```

---

## Rights Module

Analyzes Access Control Lists and permissions.

### Get-DangerousACLs

**Purpose**: Identifies dangerous permissions on the domain root object.

**What it checks**:
- DCSync rights (DS-Replication-Get-Changes + Get-Changes-All)
- GenericAll (Full Control)
- GenericWrite
- WriteDacl
- WriteOwner

**Security Impact**: Non-privileged accounts with these rights can escalate to Domain Admin through DCSync attacks or by modifying privileged objects.

**Who controls the holders** (second section): an account outside Tier-0 that holds DCSync, full control, WriteDacl, WriteOwner or ownership of the domain object - in a hybrid domain usually the `MSOL_` account of Entra ID Connect - is Tier 0 in all but name, and so is whoever controls it. The section reads the ACL of:
- each such holder (broad groups left out);
- for a holder group, every member down the nesting, nested groups included;
- for an account Entra ID Connect created, the server its description names (`running on computer ...`) - its sync engine stores the account's password.

Counted on each, inherited ACEs included: the owner, GenericAll, GenericWrite, WriteDacl, WriteOwner, unrestricted WriteProperty; on accounts all extended rights, the password reset, WriteProperty on `msDS-KeyCredentialLink` and `servicePrincipalName`; on computers also WriteProperty on `msDS-AllowedToActOnBehalfOfOtherIdentity` (by name or through `User-Account-Restrictions`) and `dNSHostName`; on groups WriteProperty on `member` and Self-Membership. Tier-0 and the holders themselves are left out. Account Operators hold full control over every account and group AdminSDHolder does not protect, by the default security descriptor of those classes: they are counted in one line - a hint while the group has members, a note while it is empty; `-IncludePrivileged` lists them per object instead of the line. The Exchange service groups (on a stock Exchange installation they hold the password reset and WriteDacl on every user) are listed only with `-IncludePrivileged`.

The DCSync row of an `MSOL_` account carries the Entra Connect server and tenant parsed from its description.

**Not covered**: a Deny ACE takes an Allow away only when one Deny for the same trustee, earlier in the DACL, covers all of its rights - several Deny ACEs together, or a Deny for a group the holder belongs to, are not counted; altSecurityIdentities and the property sets that contain it are not counted; a holder or a group member in another domain is named and not examined.

**Usage**:
```powershell
# Show non-privileged accounts with dangerous rights (default)
Get-DangerousACLs

# Include privileged accounts (Domain Admins, Enterprise Admins, etc.)
Get-DangerousACLs -IncludePrivileged
```

---

### Get-CriticalObjectACLs

**Purpose**: Finds principals outside Tier-0 that control the schema, the configuration partition, the partitions container, the RID Manager, the infrastructure object or a site.

**What it checks**:
- The schema naming context head, the configuration naming context head, `CN=Partitions` in the configuration naming context, `CN=RID Manager$,CN=System` and `CN=Infrastructure`
- Owner, GenericAll, GenericWrite, WriteDacl, WriteOwner and unrestricted WriteProperty on each
- The role transfer right of each object (Change-Schema-Master, Change-Domain-Master, Change-Rid-Master, Change-Infrastructure-Master) and all extended rights
- Reanimate-Tombstones on the configuration head - the right a restore of an object deleted from the configuration is checked against, certificate templates among them. By default only Enterprise Admins hold it there. Not on the schema head: schema objects cannot be deleted
- WriteProperty on `rIDAvailablePool` of the RID Manager
- WriteProperty on `gPLink` of every site - a GPO linked there reaches every computer of the site, domain controllers included
- Operator groups count as outside Tier-0

**Security Impact**: Schema control changes the default security descriptor of every new object in the forest; a role object under control moves its operations master role, and the RID pool can be exhausted.

**Usage**:
```powershell
Get-CriticalObjectACLs
```

---

### Get-DangerousOUPermissions

**Purpose**: Scans all OUs for dangerous permissions.

**What it checks**:
- GenericAll on every OU
- Password reset rights on OUs
- Account control modification rights
- Group membership modification rights
- Object creation rights
- Not the rights on the LAPS, credential roaming and BitLocker recovery attributes: Get-LAPSPermissions, Get-CredentialRoaming and Get-BitLockerRecoveryKeyAccess report them
- A delegation an explicit Deny ACE cancels is not reported as access; the note naming them counts only the rights that would have been reported - a write or control right of a principal that is not privileged - and an inherited pair once, not once for every OU it reaches
- Write access to `msDS-AllowedToDelegateTo` is a hint on its own: the domain controller accepts the write only from a principal that also holds SeEnableDelegationPrivilege, which Windows grants Administrators alone. Beside another dangerous right the principal stays a finding

**Security Impact**: Dangerous OU permissions enable attackers to reset passwords, modify group memberships, or create new privileged accounts within the OU.

**Usage**:
```powershell
Get-DangerousOUPermissions

# Also list the privileged principals and the Exchange service groups, as hints
Get-DangerousOUPermissions -IncludePrivileged
```

---

### Get-PasswordResetRights

**Purpose**: Identifies who can reset passwords on privileged OUs.

**What it checks**:
- Accounts with User-Force-Change-Password right
- Accounts with AllExtendedRights on user objects
- Scope of password reset permissions
- A delegation is a finding where it reaches a privileged account, and a hint where it reaches only ordinary ones - with `-IncludeAllOUs` too, which reads the privileged accounts as well to tell the two apart

**Security Impact**: Password reset rights on admin accounts enable immediate account takeover without knowing the current password.

**Usage**:
```powershell
Get-PasswordResetRights

# Also list the privileged principals and the Exchange service groups, as hints
Get-PasswordResetRights -IncludePrivileged
```

---

### Get-AddComputerRights

**Purpose**: Analyzes "Add Computer to Domain" permissions.

**What it checks**:
- `ms-DS-MachineAccountQuota` attribute (default: 10)
- ACLs on CN=Computers container
- GPO User Rights Assignment (SeMachineAccountPrivilege)

**Security Impact**: Creating rogue computer accounts enables RBCD attacks. Attackers can add a computer they control and configure delegation to compromise other resources.

**Usage**:
```powershell
# Show non-privileged accounts with add computer rights (default)
Get-AddComputerRights

# Also list the principals expected to hold CreateChild on CN=Computers, as hints
Get-AddComputerRights -IncludePrivileged
```

**Parameters**:

| Parameter | Description |
|-----------|-------------|
| `-IncludePrivileged` | Also list the principals expected to hold CreateChild on `CN=Computers` - the privileged groups - as hints. The default right of Account and Print Operators there is not listed either way |
| `-IncludeInactive` | Also list the `SeMachineAccountPrivilege` assignments of policies that are not linked or not enabled |

---

### Get-GPOUserRightsAssignment

**Purpose**: Compares the Windows user rights a GPO assigns against the set Windows ships, and reports the difference.

**Why a comparison**: the `[Privilege Rights]` section of `GptTmpl.inf` is absolute, not additive. The principals a GPO lists for a right become the complete set of holders on every computer the policy reaches. The GPO's list and the documented default list therefore describe the same thing, and the difference between them is what matters — in both directions.

**What it checks**:
- The `[Privilege Rights]` section of `GptTmpl.inf` in every GPO
- **Holders beyond the Windows default** — the escalation risk, reported at the right's own tier. Privilege-escalation/credential privileges (SeDebug, SeBackup, SeRestore, SeTakeOwnership, SeImpersonate, SeAssignPrimaryToken, SeCreateToken, SeTcb, SeLoadDriver, SeEnableDelegation, SeSyncAgent, SeManageVolume, SeSecurity, SeRelabel, SeTrustedCredManAccess) are Findings; logon rights (RDP / service / batch / interactive logon, change system time, shutdown) are Hints
- **Default holders the GPO removes** — reported as a Note. Usually deliberate hardening, occasionally a service about to break
- Rights granted to broad principals (Everyone, Authenticated Users, Domain Users) — escalated to Finding regardless of tier
- The correct baseline for the machines the policy reaches: domain controllers and member computers have different defaults, and a policy reaching both is measured against the union
- **A holder written without a domain** (`Administrator` rather than `DOMAIN\Administrator`): a member computer looks the name up in its own accounts first. Where the directory answers it with the domain's Administrator, Guest, DefaultAccount or WDAGUtilityAccount and the policy reaches member computers, the holder is the member's own built-in account and is shown as `Administrator (local account)` - beyond the default and rated at the right's tier, but not the domain's Tier 0 account. A policy that reaches only domain controllers means the domain's account; any other name without a domain is read as the domain account it resolves to
- Whether the GPO currently applies at all (disabled half, no link)
- Maps each finding to the affected OUs / domain-wide scope via GPO links
- **Rights the table does not judge** — every other right a GPO assigns, such as `SeNetworkLogonRight` (Access this computer from the network), is counted in one Note line and listed with `-IncludeUnknown`. The five deny rights are not counted: Get-GPOLogonRestrictions evaluates them

**Why not a filter on the holder**: an identity filter — hide privileged SIDs, operator groups, service identities — fails in both directions. `Backup Operators` holding `SeDebugPrivilege` is not a Windows default and is a clean path to SYSTEM, and an identity filter hides it because the group looks privileged. Meanwhile which principals hold a right by default depends on the right, not on how privileged the holder looks.

**Baseline gaps are visible, not guessed**: a right whose default set is not established carries no baseline, and the finding says so. `SeServiceLogonRight` is that case — what holds it depends on which products are installed — and the check falls back to an identity filter for that one right.

**Security Impact**: A single GPO can grant a low-level privilege (e.g. SeDebugPrivilege → SYSTEM, SeBackupPrivilege → read SAM/NTDS) across every computer it applies to — a direct, often domain-wide privilege-escalation and lateral-movement path. `SeMachineAccountPrivilege` is covered separately by Get-AddComputerRights; the `SeDeny*` rights take access away and are evaluated by Get-GPOLogonRestrictions.

**Usage**:
```powershell
# Show the assignments that depart from the Windows default (default)
Get-GPOUserRightsAssignment

# Show every assignment, including the ones matching the default
Get-GPOUserRightsAssignment -IncludeDefaults
```

**Parameters**:

| Parameter | Description |
|-----------|-------------|
| `-IncludeDefaults` | Also report assignments that match the Windows default |
| `-IncludePrivileged` | Alias of `-IncludeDefaults`; `Invoke-adPEAS -IncludePrivileged` passes it on |
| `-IncludeUnknown` | List the assignments of rights the check does not judge, one object per policy file |

---

### Get-GPOLogonRestrictions

**Purpose**: Reports which logons Group Policy denies, to whom and on which machines — and whether the policies keep every tier-0 account and the local administrator accounts off member computers.

**Why separate from the user rights comparison**: a deny right grants nothing. It takes one kind of logon away from the principals it names and wins over every right that would allow it. Its presence is the hardening and its absence the gap, so "a holder beyond the Windows default" is the wrong question for it.

**What it checks**:
- `SeDenyNetworkLogonRight`, `SeDenyInteractiveLogonRight`, `SeDenyRemoteInteractiveLogonRight`, `SeDenyBatchLogonRight` and `SeDenyServiceLogonRight` in `GptTmpl.inf` of every GPO, per policy with the machines it reaches
- **Tier-0 accounts kept off member computers** — counted per account. Tier 0 are the enabled members of Domain Admins, Enterprise Admins, Schema Admins and the domain's Administrators, nested membership included, and the built-in Administrator; the same definition Get-ProtectedUsersStatus uses. A deny entry keeps an account off when it names the account or a group the account is a member of, so a domain that builds Tier 0 on its own group inside Administrators (`Tier0-Admins`) is credited for denying that group. The BUILTIN groups do not count there: on a member computer they are that machine's own groups. The verdict counts the accounts: `Keeps 3 of 7 tier-0 account(s) off member computers: local, remote desktop`. Secure. Microsoft, Best Practices for Securing Active Directory, Appendix F
- **Local administrator accounts kept off member computers** — `Local account and member of Administrators group` (S-1-5-114), `Local account` (S-1-5-113), the local `Administrator` account entered by its name, as Appendix H does, or `BUILTIN\Administrators` (S-1-5-32-544) - on a member computer that machine's own group, so the verdict adds that domain accounts in it are kept off too (`remote desktop (domain accounts in Administrators included)`). Secure
- **Lockouts** — a broad group denied (Everyone, Authenticated Users, Users, Domain Users, Domain Computers, NETWORK, INTERACTIVE), or tier-0 accounts denied a logon on domain controllers - there the BUILTIN groups are the domain's, so denying `BUILTIN\Administrators` locks out every tier-0 account in it. Hint. A broad group keeps no tier-0 account off in the count
- **Across the policies that apply**: a Hint naming the tier-0 accounts no policy denies the local or Remote Desktop logon on member computers (`No policy denies 4 of 7 tier-0 account(s) ...: adm-dc1, ...`), and one when none denies local administrator accounts the network logon there. Neither is the Windows default, which denies the Guest account alone. Where part of SYSVOL could not be read, the absence is reported as a Note instead
- Policies that are not linked or disabled are named, and do not count towards the conclusions
- **How many member computers a conclusion holds for**: the enabled computers that are no domain controller, counted below the links of the policies - a domain link reaches all of them, an OU that blocks inheritance stops a link that is not enforced. Secure only where every member computer is reached; otherwise a Hint with the count (`on 40 of 52 member computers`) and a Note on the rest. A link on a site is not counted - which site a computer sits in is not in the directory

**Not evaluated**: which of several policies setting the same right wins on a machine, a machine's own local policy, and the security filtering and WMI filter of a policy when the member computers are counted.

**Security Impact**: A tier-0 account that may sign in to every workstation leaves credentials wherever a support call takes it, and one compromised workstation is then one call away from the domain. A local administrator password shared across machines opens every one of them over the network once it is taken from one.

**Usage**:
```powershell
Get-GPOLogonRestrictions

# Also list the policies that reach no machine
Get-GPOLogonRestrictions -IncludeInactive
```

---

### Get-LAPSPermissions

**Purpose**: Identifies who can read LAPS passwords.

**What it checks**:
- Read permissions on `ms-Mcs-AdmPwd` (Legacy LAPS)
- Read permissions on `msLAPS-Password` (Windows LAPS)
- Non-privileged accounts with LAPS read access

**Security Impact**: Non-privileged accounts with LAPS read access can obtain local administrator passwords for computers, enabling lateral movement.

**Usage**:
```powershell
Get-LAPSPermissions
```

---

## Delegation Module

Identifies Kerberos delegation misconfigurations.

### Get-UnconstrainedDelegation

**Purpose**: Finds accounts with unconstrained delegation.

**What it checks**:
- User accounts with TRUSTED_FOR_DELEGATION flag
- Computer accounts with unconstrained delegation (excluding DCs)

**Security Impact**: Accounts can impersonate any user to any service. Attackers can use print spooler coercion or similar techniques to capture TGTs and impersonate any domain user.

**Usage**:
```powershell
Get-UnconstrainedDelegation
```

---

### Get-ConstrainedDelegation

**Purpose**: Finds accounts with constrained delegation.

**What it checks**:
- `msDS-AllowedToDelegateTo` attribute
- Protocol transition capability (S4U2Self)
- Delegation whose target SPN points at a Domain Controller: an SPN a DC registered - `ldap/<DSA GUID>._msdcs.<forest>` and the replication SPN included - or one whose host is a name of a DC, an alias from a `HOST/` SPN included, whatever the service class

**Security Impact**: While more restricted than unconstrained, constrained delegation to a Domain Controller enables privilege escalation to Domain Admin. The service class in the SPN is not a limit: all SPNs registered to one host account share a single key, so a ticket issued for one service can be rewritten to another.

**Usage**:
```powershell
Get-ConstrainedDelegation
```

---

### Get-ResourceBasedConstrainedDelegation

**Purpose**: Finds Resource-Based Constrained Delegation (RBCD) configurations.

**What it checks**:
- `msDS-AllowedToActOnBehalfOfOtherIdentity` attribute
- Which accounts can delegate to which resources
- Entries that grant nothing - a descriptor that allows nobody, or an entry with generic rights only (`GA`), which the KDC does not honour - are reported as inert notes, not findings, on a Domain Controller too

**Security Impact**: RBCD can be exploited if an attacker can modify the `msDS-AllowedToActOnBehalfOfOtherIdentity` attribute on a computer object, enabling impersonation attacks.

**Usage**:
```powershell
Get-ResourceBasedConstrainedDelegation
```

---

## ADCS Module

Analyzes Active Directory Certificate Services.

### Get-CertificateAuthority

**Purpose**: Enumerates Certificate Authority infrastructure.

**What it checks**:
- CA servers and their configuration
- Published certificate templates
- Enrollment endpoints (HTTP, RPC)

**Security Impact**: Informational - provides an overview of the PKI infrastructure for further analysis. Identifies attack surface for ADCS exploits.

**Usage**:
```powershell
Get-CertificateAuthority
```

---

### Get-ADCSTemplate

**Purpose**: Lists all certificate templates and their configuration.

**What it checks**:
- Template name
- Enrollment permissions
- Extended Key Usage (EKU)
- Authentication capability settings

**Security Impact**: Informational - required to understand which templates might be vulnerable. Templates with Client Authentication EKU are particularly interesting.

**Usage**:
```powershell
Get-ADCSTemplate
```

---

### Get-ADCSVulnerabilities

**Purpose**: Identifies vulnerable ADCS configurations.

**What it checks**:

| ESC   | Vulnerability                                            |
| ----- | -------------------------------------------------------- |
| ESC1  | Template allows enrollee-supplied SAN + client auth      |
| ESC2  | Template allows any purpose EKU                          |
| ESC3  | Enrollment agent template abuse: a template with the Certificate Request Agent EKU, and a target template that requires an agent signature - or, where a non-privileged principal can obtain an agent certificate (Certificate Request Agent, Any Purpose or no EKU), any schema version 1 template that can log on, since version 1 accepts the request of any agent |
| ESC4  | Template with vulnerable ACLs                            |
| ESC5  | Vulnerable PKI container permissions                     |
| -     | Write rights on the CA object in the directory (`pKIEnrollmentService`), its owner among them - an owner holds WriteDacl implicitly |
| ESC8  | Web enrollment detection (HTTP/HTTPS + NTLM/EPA config)  |
| ESC9  | No security extension + client auth                      |
| ESC13 | Issuance policy linked to AD group, on a template whose certificate can log on |
| ESC15 | Schema v1 + enrollee-supplied subject (hint: the requester names any subject; a CA that is not on current updates also takes Application Policies out of the request) |

Two more are covered by other checks, because the misconfiguration does not live on a
template or a CA:

| ESC   | Vulnerability                                            | Check |
| ----- | -------------------------------------------------------- | ----- |
| ESC10 | Weak certificate mapping on the domain controllers - `StrongCertificateBindingEnforcement=0`, or the UPN bit in `CertificateMappingMethods` | `Get-GPORegistrySettings`, where Group Policy deploys them |
| ESC14 | Weak explicit mapping in `altSecurityIdentities`, and write access to that attribute on a privileged account | `Get-WeakCertificateMapping` |

**Deliberately not implemented**: ESC6 (`EDITF_ATTRIBUTESUBJECTALTNAME2`), ESC7
(`ManageCA` / `ManageCertificates`), ESC11 (`IF_ENFORCEENCRYPTICERTREQUEST`) and ESC16
(`DisableExtensionList`).

All four live in the registry of the CA host, under
`HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration`, and reading them needs
administrative access to that host - either remote registry as a local administrator, or
the `ICertAdminD2` RPC interface with `ManageCA`. adPEAS is built to run as an ordinary
domain user. A check that answers "cannot tell" in the normal case is worse than no check:
a quiet result reads as a clean domain. Where those rights do exist, Certipy reports all
four.

ESC12 (private key on a YubiHSM, extractable with shell access to the CA) is outside what
any directory scan can see.

**ESC5 Details**: Checks dangerous permissions on PKI container objects:
- `CN=Public Key Services` - Root PKI container
- `CN=Certificate Templates` - Allows creating/modifying templates
- `CN=Certification Authorities` - The root CAs every domain member puts into its Trusted Root store
- `CN=Enrollment Services` - Controls enrollment services
- `CN=NTAuthCertificates` - Controls trusted CAs for Kerberos
- `CN=AIA` - Controls the CA certificates published for chain building
- `CN=CDP` - Controls where revocation lists are looked up
- `CN=OID` - Controls issuance policies (ESC13-related)
- `CN=KRA` - Controls the key recovery agents
- each issuance policy object in `CN=OID` - write access to `msDS-OIDToGroupLink` links the
  policy to a group, and every certificate that carries the policy then logs on with that
  group's SID (ESC13). Active Directory accepts any empty universal group there, and Schema
  Admins and Enterprise Key Admins are empty in many forests. The row names the templates
  the policy is on (`[on template: ...]`). A policy that no published template able to log
  on and open to an unprivileged enrollee carries is a *Hint*: the writer would also need
  write access to a template, which is reported as ESC4

Dangerous rights: GenericAll, WriteDacl, WriteOwner, GenericWrite, CreateChild, WriteProperty, and ownership of the object. If unprivileged users have these permissions, they can manipulate the entire PKI infrastructure.

**ESC13 Details**: A template is reported when a non-privileged principal may enroll, its
certificate can log on (Client Authentication, Smart Card Logon, PKINIT Client
Authentication, Any Purpose or no EKU), and it carries an issuance policy that is linked to a
group. The KDC puts the group's SID into the ticket of a PKINIT logon with such a
certificate. The row names each linked group and whether it is privileged; a link to a
group that is not privileged is a *Hint*. A group that could not be judged - one the account
cannot read, or a universal group of another domain that the Global Catalog does not
return - stays a *Finding*. A template whose issuance policy an unprivileged account may
write is ESC13 as well, with an `IssuancePolicyWriters` row naming the writers: they set
the link themselves.

**NTAuth Store**: Every certificate in `CN=NTAuthCertificates` names an issuer trusted to issue a certificate that logs on as any account. An Enterprise CA publishes its own certificate there, so each entry gets an `EnterpriseCA` row: the Enterprise CA of this forest that holds it, an earlier certificate of one (renewed since), or none - a third-party, standalone or removed CA, which is a *Hint* to verify. Expired and SHA1/MD5-signed entries are hints as well, and the section says when more than one CA is trusted. An issuer added on a single machine with `certutil -enterprise -addstore NTAuth` is not in the directory and cannot be seen.

**Security Impact**: ADCS vulnerabilities can allow any domain user to obtain certificates for any other user, including Domain Admins, leading to full domain compromise.

**Usage**:
```powershell
# Findings only (default)
Get-ADCSVulnerabilities

# Also list the expected writers of templates and PKI containers, as hints
Get-ADCSVulnerabilities -IncludePrivileged
```

**Parameters**:

| Parameter | Description |
|-----------|-------------|
| `-IncludePrivileged` | Also list the principals whose write rights on a template (ESC4) or a PKI container (ESC5) are expected - the privileged groups and the defaults that hold them by design, an owner among them - as hints. A template whose writers are all of that kind is listed for them, counted as "with privileged writers only", and is no ESC4. Who may enroll and the rights on the CA objects are judged the same either way |

---

### Get-WeakCertificateMapping

**Purpose**: Finds explicit certificate mappings (`altSecurityIdentities`) that let a certificate authenticate as another principal - ESC14.

**What it checks**:
- Principals that carry a weak mapping - `X509:<I>Issuer<S>Subject`, `X509:<S>Subject` or `X509:<RFC822>mail@domain` (KB5014754). The strong forms name the serial number, the subject key identifier or the public key hash; the weak ones name what an attacker can put into a certificate of their own. The two issuer forms are told apart by their second tag: `<SR>` is strong, `<S>` weak. A weak mapping is a hint: domain controllers with the updates since September 2025 refuse it for Kerberos, and the patch level is not visible over LDAP; a Schannel service that maps by subject and issuer still accepts it
- Privileged principals whose `altSecurityIdentities` a non-privileged trustee may write - the mapping being added rather than found, which works whether or not a mapping is there today
- Writers that are Exchange service groups (Exchange Trusted Subsystem, Exchange Servers, Organization Management and the rest of `OU=Microsoft Exchange Security Groups`) are reported apart, as hints: Exchange setup grants them blanket rights on user objects

**Security Impact**: Anyone who can obtain a certificate whose subject or e-mail matches a weak mapping authenticates as that principal; on a template where the enrollee supplies the subject that is a single request. Write access to the attribute of a privileged account lets the writer map a certificate of their own to it.

**Usage**:
```powershell
Get-WeakCertificateMapping

# Also list the privileged accounts only an Exchange service group may write
Get-WeakCertificateMapping -IncludePrivileged
```

---

## Accounts Module

Analyzes privileged account security.

### Get-PrivilegedGroupMembers

**Purpose**: Lists members of privileged groups.

**What it checks**:
- Domain Admins members
- Enterprise Admins members
- Schema Admins members
- Administrators members
- Account Operators members
- Backup Operators members
- Server Operators members
- Print Operators members

**Security Impact**: Identifies all accounts with elevated privileges. Large numbers of privileged accounts increase attack surface.

**Groups AdminSDHolder does not protect**: SDProp resets the DACL of the protected groups (Microsoft's list: Account Operators, Administrators, Backup Operators, Domain Admins, Domain Controllers, Enterprise Admins, Enterprise Key Admins, Key Admins, Print Operators, Read-only Domain Controllers, Replicator, Schema Admins, Server Operators) from the AdminSDHolder template, which the check reads. Every other privileged group keeps its own ACEs, so the check also reads the DACL and the owner of each privileged group without `adminCount=1`, of every group nested into one, and of the Exchange groups in `OU=Microsoft Exchange Security Groups`. It reports who may write the `member` attribute (or every attribute), use the Self-Membership validated write, change the DACL or owner, holds full control, or owns the group - explicit and inherited ACEs alike - through the same identity gate as the AdminSDHolder analysis. A holder is a *Finding* where a group it can take over is worth the domain (DnsAdmins, ESX Admins, the Exchange groups, a group reached from a tier-0 group) and a *Hint* where every such group is operator-level (Group Policy Creator Owners, Cert Publishers, Remote Management Users, Hyper-V Administrators, a group nested into Backup Operators). The groups read, and any that could not be read, are one object at the head of the section. Account Operators control every unprotected group through the default security descriptor of the group class; that is said in one line - a *Hint* while Account Operators has members - rather than once per group. A group that was protected once keeps a stale `adminCount=1` and is not read - except where character 16 of `dsHeuristics` takes Account, Server, Print or Backup Operators out of AdminSDHolder protection: those groups, and the groups reached only through them, are read whatever their `adminCount` says, and the summary object names them. Groups in another domain are not read.

**Who may take over a privileged account**: the check reads the DACL and the owner of every privileged user and managed service account of the domain it found - computers are left to `Get-NonDefaultComputerOwners`, which reads the explicit entries on every computer object. It reports who holds full control, may change the DACL or the owner, may write every attribute, holds all extended rights or the password reset right, or may write `msDS-KeyCredentialLink` (shadow credentials), `servicePrincipalName` (targeted Kerberoasting), `altSecurityIdentities` (certificate mapping), `userAccountControl` or the User-Account-Restrictions set, `scriptPath`, or - on a group managed service account - `msDS-GroupMSAMembership`, and who owns the account; explicit and inherited ACEs alike, through the same identity gate. A holder is a *Finding* where an account it can take over is in a group worth the domain (a tier-0 group or one nested into it, DnsAdmins, ESX Admins) and a *Hint* where every one is in operator-level groups only (Group Policy Creator Owners, Cert Publishers, Backup Operators, ...). How many accounts were read, how many of them AdminSDHolder protects, and which could not be read are one object at the head of the section. On an account AdminSDHolder protects (`adminCount=1`) a right the AdminSDHolder template grants the same trustee is reported once, with AdminSDHolder; what is on the account beyond the template is reported. Key Admins and Enterprise Key Admins write `msDS-KeyCredentialLink` by design; Account Operators control every account AdminSDHolder does not protect through the default security descriptor of the user class, which is said in one line.

**Usage**:
```powershell
# The members of the privileged groups, and who may take them over (default)
Get-PrivilegedGroupMembers

# Also list the expected holders in the ACL reviews, as hints
Get-PrivilegedGroupMembers -IncludePrivileged
```

**Parameters**:

| Parameter | Description |
|-----------|-------------|
| `-IncludePrivileged` | Also list, in the ACL reviews of AdminSDHolder, the privileged groups and the privileged accounts, the principals whose rights there are expected - the default holders, Account Operators and the Exchange service groups - as hints. Without it they are counted. The members of the groups are listed either way |

---

### Get-SIDHistoryInjection

**Purpose**: Detects accounts with privileged SIDs in sIDHistory (SID History Injection attack vector).

**What it checks**:
- User and computer accounts with sIDHistory attribute set
- Privileged SIDs in sIDHistory (Domain Admins, Enterprise Admins, Administrators, etc.)
- Operator group SIDs (Account Operators, Backup Operators, etc.)
- Non-privileged SIDs as migration artifacts (optional)

**Security Impact**: SID History Injection allows attackers to add privileged SIDs to an account's sIDHistory, granting those privileges without being a direct member of the privileged group. This is a critical persistence and privilege escalation technique.

What decides is whether a migration can have written the entry. DsAddSidHistory copies the source principal's own SID, works only across forests, writes a well-known RID (Domain Admins, Enterprise Admins, Administrator) only into a principal with the same RID, and refuses well-known SIDs such as BUILTIN altogether.

| SID in sIDHistory | Class |
|-------------------|-------|
| Privileged SID of this domain, or a privileged well-known SID (BUILTIN\Administrators, Account Operators) | Finding |
| Well-known privileged RID of another domain of this forest | Finding |
| Well-known privileged RID of another forest on an object without that RID | Finding |
| Any other SID of this domain, or an unprivileged well-known SID | Finding (not a migration artifact) |
| Well-known privileged RID of another forest on the principal with the same RID | Hint (a migrated well-known group, or the built-in Administrator) |
| Any other SID of another domain | Hint, with `-IncludeNonPrivileged` (migration artifact) |

**Usage**:
```powershell
# Check for privileged SIDs only
Get-SIDHistoryInjection

# Include non-privileged SIDs (migration artifacts)
Get-SIDHistoryInjection -IncludeNonPrivileged
```

**Parameters**:

| Parameter | Description |
|-----------|-------------|
| `-IncludeNonPrivileged` | Also report accounts whose sIDHistory contains only non-privileged SIDs (domain migration artifacts). These are shown in a separate section as Hints. Without this switch, only accounts with privileged SIDs (Domain Admins, Operators, etc.) in sIDHistory are reported. |

**Output Properties**:
- `privilegedSIDHistory`: Formatted list of privileged SIDs found
- `privilegedSIDHistoryCount`: Number of privileged SIDs
- `sidHistoryNotFromSourceDomain`: Why no migration explains the entry
- `sidHistorySource`: The source domain of each foreign SID - a domain of this forest, a trusted domain, or neither

---

### Get-ManagedServiceAccountSecurity

**Purpose**: Analyzes security of (Group) Managed Service Accounts.

**What it checks**:
- gMSA password readers (who can read the managed password)
- Whether the scan account can read the managed password - if it can, the NT hash is shown
- A rotation interval above 90 days (`msDS-ManagedPasswordInterval`) and an `accountExpires` date
- Standalone managed service accounts
- Delegated Managed Service Account (dMSA, Windows Server 2025) links, read from the accounts a dMSA replaces: pairings outside a regular migration, links the account does not return, privileged accounts replaced by a dMSA, and migrations started or completed
- Who may use each dMSA (msDS-GroupMSAMembership) and who owns that descriptor, judged like a gMSA's password readers - only where the scan can read the dMSAs, which by default takes an administrator

**Security Impact**: Overly permissive gMSA password readers can obtain service account credentials. A dMSA paired with an account receives that account's group memberships and keys from the KDC, so a pairing outside a migration hands the account to whoever controls the dMSA.

**Usage**:
```powershell
Get-ManagedServiceAccountSecurity
```

---

### Get-ProtectedUsersStatus

**Purpose**: Identifies privileged accounts not in Protected Users group.

**What it checks**:
- Membership of privileged accounts in Protected Users group
- Which admin accounts are missing protection
- A disabled Tier-0 account outside the group is listed as a hint of its own and left out of the coverage: it logs on nowhere, but is unprotected the moment somebody enables it
- For a Tier-0 account linked to an authentication policy silo or a policy: whether it actually applies - enforced, audit only, no policy, half an enrollment, superseded by the silo, or exempt as the built-in Administrator

**Security Impact**: Protected Users group provides: no NTLM authentication, no delegation, no DES/RC4 encryption, Kerberos TGT limited to 4 hours. Accounts outside this group are more vulnerable to credential theft.

**Usage**:
```powershell
Get-ProtectedUsersStatus
```

---

### Get-AuthenticationPolicySilos

**Purpose**: Checks whether authentication policy silos and authentication policies restrict anybody, and who can change them.

**What it checks**:
- Enforcement of each silo, and of each policy assigned directly to accounts - in audit mode the KDC logs and refuses nothing; for a silo member the silo's flag decides
- Silos without a policy, or without an enrolled account
- Incomplete enrollment: an account listed as a member without the silo assigned, or assigned without being listed - the KDC applies a silo only with both (MS-KILE 3.3.5.4)
- The built-in Administrator in a silo or under a policy - Windows always exempts it
- Sign-on and service conditions (`AllowedToAuthenticateFrom/To`, shown as SDDL) that admit a broad group such as Domain Computers
- Write access to silos and policies for principals outside Tier 0
- TGT lifetimes, shown in minutes
- Where a condition is set: whether the domain controllers support claims and Kerberos armoring - "KDC support for claims, compound authentication and Kerberos armoring", read from the Registry.pol of the GPOs that reach them, with GPO precedence per value. Without it the KDC cannot evaluate the conditions; the client half of the setting is not read

**Security Impact**: Silos keep Tier 0 accounts off ordinary machines. A silo that restricts nobody looks like that protection without providing it, and whoever can write to a silo or a policy decides which restrictions apply - including none. Silos and policies live in the configuration partition and are readable by every domain user.

**Usage**:
```powershell
Get-AuthenticationPolicySilos
```

---

### Get-RODCPasswordReplication

**Purpose**: Checks which privileged accounts a read-only Domain Controller may cache, or has cached, the password of, and who administers it or may make itself its administrator.

**What it checks**:
- Each RODC's allow list (`msDS-RevealOnDemandGroup`) and deny list (`msDS-NeverRevealGroup`) against the token of every privileged account, primary group included - deny wins
- The privileged accounts whose secrets the RODC has received already (`msDS-RevealedUsers`)
- Whether the Denied RODC Password Replication Group is still on the RODC's deny list
- `managedBy` on the RODC's computer object: the principal named there is an implicit member of the RODC's Administrators group (MS-ADTS 6.1.1.3.2) - reported when it is outside Tier-0, a broad group as such
- Who may write that `managedBy` and so make itself the RODC's administrator: the owner, GenericAll, GenericWrite, a write of every property or of `managedBy`, WriteDacl and WriteOwner, outside Tier-0 - an explicit Deny of the write is honoured

**Security Impact**: An RODC stands where physical security is weakest, and every password it caches can be extracted from it. A privileged account it may cache is outside the Tier-0 boundary. Its administrator holds what it caches and the keys of its krbtgt account, with which tickets for every account its password replication policy allows can be signed.

**Usage**:
```powershell
Get-RODCPasswordReplication
```

---

### Get-InactiveAdminAccounts

**Purpose**: Finds privileged accounts that haven't been used, and accounts that keep `adminCount=1` without a privileged group.

**What it checks**:
- Enabled privileged accounts without a logon within the window - `-InactiveDays`: 90 days in a full scan (`Invoke-adPEAS -InactiveDays`), 180 when the check runs on its own - and those that never logged on (*Finding*)
- Enabled accounts whose `adminCount=1` no privileged or operator group explains - directly, nested or as the primary group - active or not, on a card of their own (*Hint*): they keep the AdminSDHolder ACL with inheritance disabled, so permissions delegated on their OU do not reach them

**Security Impact**: Inactive admin accounts are forgotten attack vectors. They may have weak/known passwords and can be compromised without detection.

**Usage**:
```powershell
Get-InactiveAdminAccounts
```

---

### Get-AdminPasswordNeverExpires

**Purpose**: Identifies privileged accounts with non-expiring passwords.

**What it checks**:
- Password expiration flag on privileged accounts
- Which admin accounts bypass password rotation
- Every account found is a hint, in two groups: a password older than `-PasswordAgeDays` or of unknown age, and a newer one - an account that requires a smart card as well: the password is no logon credential then, but the NT hash behind it rolls only when it expires, so a hash taken once stays valid for NTLM
- `pwdLastSet` 0 counts as unknown age: while the flag is set it forces no change at the next logon, the password keeps working and only its time is gone

**Security Impact**: Violates password rotation policies and increases exposure window. Compromised passwords remain valid indefinitely.

**Usage**:
```powershell
Get-AdminPasswordNeverExpires
```

---

### Get-AdminReversibleEncryption

**Purpose**: Finds every account whose password is stored with reversible encryption, and names the privileged ones.

**What it checks**:
- The reversible encryption flag (`ENCRYPTED_TEXT_PWD_ALLOWED`) on every user account
- Which of them are privileged - decided by `Test-IsPrivileged`, not by `adminCount`. A member of an operator group (Account, Server, Print or Backup Operators and the like) is named with its group as an operator, a step below the domain, not as privileged

**Security Impact**: Passwords can be decrypted from ntds.dit if an attacker obtains the database.

**Usage**:
```powershell
Get-AdminReversibleEncryption
```

---

### Get-PasswordNotRequired

**Purpose**: Detects enabled user and computer accounts with the PASSWD_NOTREQD flag set.

**What it checks**:
- Enabled user accounts with PASSWD_NOTREQD flag (UAC bit 32)
- Whether `pwdLastSet` is 0 - no password set, or reset to change at next logon - and whether the account is privileged, operator groups included
- Enabled computer accounts with the flag, and whether they have ever logged on: one that never did keeps the password it was created with
- Trust accounts carry the flag from the moment the trust is created; they are named in a note and not assessed

**Security Impact**: Accounts with the "Password Not Required" flag can bypass the domain password policy and may have an empty password. While the flag alone does not guarantee an empty password (a password may have been set later), it indicates a hygiene issue and potential attack vector.

**Usage**:
```powershell
Get-PasswordNotRequired
```

---

### Get-NonDefaultUserOwners

**Purpose**: Finds user accounts owned by non-default principals.

**What it checks**:
- User account owner attribute (nTSecurityDescriptor)
- Users owned by accounts other than Domain Admins

**Security Impact**: The owner of an object holds READ_CONTROL and WRITE_DAC on it implicitly, so it may rewrite the object's security descriptor - unless an OWNER RIGHTS (S-1-3-4) ACE on the object takes their place; such an owner is left out. If a low-privileged user owns a user account, they can grant themselves full control over that account, potentially leading to account takeover.

| Owner Type | Severity |
|------------|----------|
| Domain Admins | Expected (default) |
| Enterprise Admins | Expected |
| Regular user | Medium (privilege escalation risk) |
| Service account | Medium |

**Noise Reduction**: Exchange Health Mailboxes - the accounts in `CN=Monitoring Mailboxes,CN=Microsoft Exchange System Objects`, where Exchange creates them - are filtered by default as they are expected to be owned by the Exchange server that created them. An account elsewhere is reported whatever its name.

**Usage**:
```powershell
# Default (excludes Exchange Health Mailboxes)
Get-NonDefaultUserOwners

# Include Exchange Health Mailboxes
Get-NonDefaultUserOwners -IncludeHealthMailboxes
```

**Parameters**:

| Parameter | Description |
|-----------|-------------|
| `-IncludeHealthMailboxes` | Include Exchange Health Mailboxes in output |

**Output Properties**:
- `Owner`: Name of the account that owns the user object
- `OwnerSID`: SID of the owner

**Common Causes**:
- User created by a non-admin via delegation
- Ownership explicitly changed post-creation
- Migration artifacts

---

### Get-LogonScriptPermissions

**Purpose**: Finds the logon scripts accounts run that a principal beyond the administrators may change.

**What it checks**:
- The `scriptPath` of every enabled account; a relative path is resolved to `\\<domain>\NETLOGON\<path>`
- The NTFS permissions of each distinct script and of the folder it is in, read over SMB from the domain's own name and enabled computers of the domain - the same reader the GPO script check uses
- Writers beyond the administrators and privileged accounts, how many accounts run the script, and the privileged accounts among them by name

**Security Impact**: Windows runs an account's logon script at every logon of that account, as that account. Whoever may change the script runs code as every account that has it set - an administrator among them with the administrator's rights. NETLOGON is the scripts folder of SYSVOL, and its file permissions are nobody's GPO permissions.

A local path exists on each computer and is not read; a path that could not be read is listed with the reason. The share permissions are not read.

**Usage**:
```powershell
Get-LogonScriptPermissions

# Domain controllers only - scripts in NETLOGON are read, others listed as not checked
Get-LogonScriptPermissions -OPSEC
```

**Output Properties**:
- `logonScript`: The script, as a UNC path
- `logonScriptRisk`: Who may change it and what that reaches
- `logonScriptPermissions`: One `path: Identity (Rights)` row per principal beyond the administrators that may write the script or its folder
- `runByAccounts`: How many enabled accounts run the script
- `runByPrivilegedAccounts`: The privileged accounts among them, operators included

---

## GPO Module

Analyzes Group Policy security.

**Locating a reported GPO in SYSVOL**: every finding that comes from a Group Policy names
the policy the same way, whichever check produced it, so it can be opened without guessing:

- `GPOName` - the display name. Convenient, but not unique and not a path.
- `GPOGUID` - the policy's identifier, and literally its folder name under
  `\\<domain>\SYSVOL\<domain>\Policies\`.
- `GPOPath` - the full path to that folder, as the directory records it in
  `gPCFileSysPath`. Read from LDAP rather than assembled from the GUID, so that it is the
  same string in every section: `gPCFileSysPath` names the domain, while adPEAS reads
  SYSVOL through one specific domain controller, and the two spell the same folder
  differently.

Checks that report a **setting found inside** a policy add one more row:

- `SourceFile` - the file inside the GPO folder the setting was read from, relative to it,
  for example `Machine\Registry.pol` or
  `MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf`. The leading `Machine` or `User`
  matters: both halves of a policy carry files of the same name and they reach different
  targets.

So the full path to the evidence behind such a finding is `<GPOPath>\<SourceFile>`.

**Item-level targeting** (Group Policy Preferences): a Preferences item can narrow the
computers or users it reaches with filters of its own - a security group, an OU, a WMI query
and more. `Get-GPOScheduledTasks` shows them on the task. `Get-GPOLocalGroupMembership`
(`Groups.xml`), `Get-GPORegistrySettings` and `Get-GPOPointAndPrint` (`Registry.xml`) do not
read them: an item is reported as if it reached everything in the policy's scope.

Checks that report the **GPO object itself** - `Get-GPOPermissions`, the SMB and LDAP
signing checks, `Get-AddComputerRights` - have no `SourceFile`, because the policy is the
finding rather than a file inside it. They additionally show `distinguishedName`, which has
no counterpart among the setting-level findings. Under the hood these are native LDAP
objects and the three shared rows are relabelled for display only, so `displayName`, `Name`
and `gPCFileSysPath` keep their LDAP names as properties and in the JSON export.

One deliberate departure: the credential checks (`Get-CredentialExposure`) print the
complete path to the file as `FilePath` instead, because they also scan NETLOGON and a
caller-supplied `-Path`, where there is no GPO folder to be relative to - and for a finding
that does come from a GPO, that full path already contains the GUID.

**Dormant policies are held back by default**: a service provider who ships a library of
Group Policies and links a handful of them leaves the rest configured and applying nowhere.
Reporting their settings buries the policies that are live, so a finding whose policy is
not linked or not enabled is not listed. A count line gives the number and names how many
distinct GPOs it covers, and one card per reason names the policies held back:

```
[?] Analyzing LDAP Signing/Channel Binding via GPO (SYSVOL)... (Get-LDAPConfiguration)
[*] 4 finding(s) on 3 GPO(s) hidden - the policy is not linked
[+] Found LDAP security configuration in 2 GPO(s):
    ... the active findings ...

Group:       Dormant policies - not linked
Reason:      Linked nowhere, so the settings reach no machine until the policy is linked.
Count:       3 policies
Policies:    DC Hardening V2 {22222222-2222-2222-2222-222222222222}
             Member Server Baseline V2 {33333333-3333-3333-3333-333333333333}
             Workstation Baseline V2 {11111111-1111-1111-1111-111111111111}
```

**The count comes first, the cards after the findings.** After the `[?] Analyzing` line a
reader sees how many findings were held back and why, then `[+] Found ...` directly above the
policies actually reported - in the HTML report the line above the first object is the
headline of the card. The cards that name the held-back policies follow the findings. Run on
its own, the check closes the count line with `(-IncludeInactive to list)`; a full scan has no
such switch and leaves it off.

Each reason is one **card** - a grey object in the console, a collapsible card in the HTML
report, folded by default and sorted behind the real findings. One card per reason, not per
policy: sixteen held-back GPOs become two or three cards. The policies live inside the card,
one per line: display name, a space, GUID - both, because the name is what a reader
recognises and the GUID is the folder under `\\<domain>\SYSVOL\<domain>\Policies\` they need
in order to look. No column: GPO names vary so much in length that a fixed one leaves a wide
gap after a short name and none after a long one. The name is never truncated; a cut-off GPO
name is no longer findable in SYSVOL.

The count line counts findings and the card counts policies, which is why it names its unit
(`on N GPO(s)`) whenever the two numbers differ - ten registry values in one unlinked GPO are
one card line. Unlinked before disabled, since an unlinked policy is a cleanup candidate while
a disabled one is a switch somebody threw on purpose; within a card the policies sort by name,
so two runs against the same domain print the same thing. The list is not truncated - its
length is bounded by the number of policies in the domain, and cutting it off would leave
`-IncludeInactive` as the only way to learn the missing names, far more output than a cap saves.

**A configuration that exposes nothing is counted and named, not printed in full.** The same
reasoning in a second direction: adPEAS reports a right or a setting granted to somebody who
should not have it, so the opposite - a GPO that hardens - is worth a card and the policy
named, not a block per finding. It is the same card the dampening summary uses, in the same
place: the count line before the active headline, the card after the findings, grey, folded in
the HTML report. Both checks list them in full with `-IncludeDefaults`, which the count line
names when the check runs on its own; a full scan passes its `-IncludePrivileged` on as that
switch, and there the line names `-IncludePrivileged`:

```
[*] 10 assignment(s) only remove default holders - hardening, or a service about to break on 2 GPO(s) (-IncludeDefaults to list)

Group:       Assignments that only remove default holders
Reason:      Hardening more often than not, occasionally a service about to break - never a grant.
Count:       10 assignment(s) on 2 GPO(s)
Policies:    WSUS Baseline V1                    {44444444-4444-4444-4444-444444444444}
             DC Hardening V2                     {22222222-2222-2222-2222-222222222222}
```

- `Get-GPOUserRightsAssignment`: an assignment that only *removes* default holders. Nine of
  those printed as full blocks ahead of two real findings is how the rule was arrived at. An
  assignment that adds *and* removes keeps its `RemovedFromDefault` row - there the removals
  are the rest of that right's holder set, not a separate claim.
- `Get-GPOPointAndPrint`: a configuration whose verdict is *Hardened* or *controls no driver
  installation*. Printing one meant eight rows agreeing in green with the `Exploitability`
  line above them. The User Configuration case stays visible: Windows ignores it (KB2307161),
  so it is not an exposure either, but somebody hardened and it does not take effect - a
  different statement from a hardening that works.

As with the dormant cards, the count line counts findings while the card counts policies -
several rights in one GPO, or both halves of one Point and Print policy - so it names its unit
(`on N GPO(s)`) whenever the two numbers differ.

It is held back, not dropped. `-IncludeInactive` on the individual check lists the dormant
findings in full, greyed, with `LinkedOUs` and `GPOStatus` on the row saying why. The switch is
deliberately not available on `Invoke-adPEAS`, so the hint naming it appears only when a check
was called directly.

Three things worth knowing about where the line is drawn:

- It applies to checks that report a **setting inside** a policy. The credential checks are
  exempt: a `cpassword` in `Groups.xml` is readable by Authenticated Users whether the
  policy is linked or not, so linkage has no bearing on the exposure. `Get-GPOPermissions`
  is exempt too - who may edit a dormant policy still matters, because editing it and then
  linking it is a two-step path - and it shows `LinkedOUs` and `GPOStatus` anyway.
- "Not linked or not enabled" is read from the directory: no enabled link, or the relevant
  configuration half switched off. It is **not** an RSoP answer. A WMI filter that matches
  nothing, security filtering on the Apply Group Policy right, Enforced and block
  inheritance are all invisible, and a policy linked to an OU holding no computer counts as
  active.
- Nothing is held back when the linkage could not be read. An enumeration that failed
  answers unknown, and a finding is never demoted on missing information.

Suppressing a finding also keeps it out of the HTML report and the JSON export, so a scan
comparison will show such a finding as gone once someone disables a link.

**The comment of the policy**: a GPO finding carries `gpoComment`, the comment the Group Policy Management Console shows on the policy's Details tab - read from `GPO.cmt` in the policy's SYSVOL folder, one entry per line. It says what the policy is for, which no other row can. A policy without a comment, or whose `GPO.cmt` could not be read, has no such row. Every authenticated user can read that file; a password typed into it is reported by `Get-CredentialExposure`.

**The description of a preference item**: a finding that comes from a Group Policy Preferences item - a scheduled task, a local group, a registry item, a GPP password - carries the Description from the item's Common tab as `itemDescription`. A scheduled task also carries its own description from the General tab as `TaskDescription`. Both appear only where the box holds text, one entry per line.

**Reading `EffectiveSetting`**: where several GPOs configure the same thing, this row says
which of them decides the value, and why. It replaced a `True`/`False` called
`IsEffectiveSetting`, which could not express the answer - a `False` meant either "a
higher-priority policy overrides this one" or "this policy reaches no machine at all", and
those call for completely different work.

| Row reads | Means |
|-----------|-------|
| `Yes - wins precedence on the Domain Controllers OU` | Linked at or below the Domain Controllers OU and first in link order. This is the value the DCs run with. |
| `Yes - wins precedence at the domain root` | Linked at the domain root, with no Domain Controllers OU policy outranking it. |
| `Yes - wins precedence on its site` | Linked to the site a domain controller is in, and nowhere above a domain controller. Site policies are applied before the domain's, so it decides only what no domain or OU policy configures - unless its link is enforced. |
| `Yes - applies on its linked OUs; no precedence comparison there` | Linked to ordinary OUs and applies to the machines in them. The caveat is literal: adPEAS does not compare link order below the domain level, so two policies on the same OU with opposite values are both reported this way. |
| `Yes - applies below its links, but not on the domain controllers: ...` | Linked above a domain controller, but a container on the way blocks inheritance and none of its links is enforced. It applies to the other machines below its links. |
| `No - overridden by '<name>' (link order <n>)` | Configured, reaches machines, but another policy wins. Read the named policy to see what actually applies. |
| `No - the policy is linked nowhere` | Configured and linked to nothing. It changes nothing today, and is worth cleaning up or linking. |
| `No - every link is disabled` | Linked, but every link is switched off, so it reaches nothing either. `GPOStatus` says the same in its own row. |

`EffectiveSetting` weighs linkage, enforcement and link order. In the LDAP and SMB signing
checks it reads the domain controllers the way the `reachesDomainControllers` row does:
where their computer objects actually are, the site each is in, and the containers that
block inheritance. Whether the policy's computer configuration is switched off is a
separate question, answered by `GPOStatus`.

### Get-GPOPermissions

**Purpose**: Identifies who can modify Group Policy Objects.

**What it checks**:
- Write permissions on GPO objects
- Non-privileged accounts with GPO edit rights. Self and the extended rights are not among them: no validated write is defined for a policy object, and the one extended right that applies to it is Apply Group Policy, which decides who applies the policy, not who changes it
- Write access to each policy's folder in SYSVOL (`Policies\{GUID}`), the other half of a GPO
- GPO linkage to sensitive OUs
- Affected computer count (including Domain Controllers)
- Policies whose folder or `gpt.ini` is missing in SYSVOL on the domain controller read - a hint when the policy is linked, because a client that cannot open the `gpt.ini` of a policy in its scope aborts Group Policy processing (Event 1058); a note when it is not. A folder that is there but could not be read is reported as such, not as missing
- Folders in `SYSVOL\Policies` named for no policy object the account can read - left over from a deleted policy, or a policy hidden from the account by its security filtering (note)
- A policy that applies nowhere - nothing links it, or its links are disabled - while a broad group (Authenticated Users, Domain Users, Everyone, ...) may change it on the directory object or in its SYSVOL folder: the `oneLinkAway` row (hint) says that a single link applies whatever it then holds
- Policies whose `gPCFileSysPath` names a folder other than their own in the domain's SYSVOL (`\\<domain>\SYSVOL\<domain>\Policies\{GUID}`), on a card of their own. A client reads `gpt.ini` and the whole policy from the folder this attribute names, so whoever may write it decides what the policy applies - past the permissions of the policy object and of its SYSVOL folder. A finding when the policy is linked and not wholly disabled, a hint when it applies nowhere. Who may write the folder is read over SMB like a script path (see Get-GPOScriptPaths) and named in `contentWriters`; under `-OPSEC` a folder on another server is not read. A path to the SYSVOL share of one domain controller is the same folder, read from that server only: a hint where linked, a note where not. The other checks that read policy content - the GPO checks, LDAP and SMB signing, the Kerberos policy and the KDC armoring setting of authentication policies - read a redirected policy from that folder, where adPEAS may connect to it, rather than from its folder in SYSVOL; a policy whose folder could not be read - under `-OPSEC`, on a host adPEAS does not connect to, or a path that is no network path - is named in each of their sections, and none of them calls its result secure

**Security Impact**: GPO modification enables code execution on all computers where the GPO is linked. An attacker with GPO write access can deploy malware domain-wide.

**Usage**:
```powershell
# Show non-privileged accounts with GPO modification rights (default)
Get-GPOPermissions

# Also list the principals expected to hold write rights on a GPO, as hints
Get-GPOPermissions -IncludePrivileged
```

**Parameters**:

| Parameter | Description |
|-----------|-------------|
| `-IncludePrivileged` | Also list the principals expected to hold write rights on a GPO - the privileged groups and the defaults that hold them by design - as hints |
| `-OPSEC` | Connect to no host but the domain controllers: who may write the folder of a policy that points to another server, and what that folder holds, is not read |

**Output Properties**:
- `DangerousPermissions`: the principals with write rights on the policy object, and the rights
- `SysvolPermissions`: write access to the policy's folder in SYSVOL
- `GPOOwner`: the owner of the policy object
- `GPOStatus`: which halves of the policy are enabled
- `IsDomainWide`: linked at the domain head
- `LinkedOUs`: every link of the policy, disabled ones included
- `affectedComputerCount`, `affectedComputersNote`: the computers the links reach, and what the count cannot include - the computers of a linked site
- `oneLinkAway`: an unlinked policy a broad group may change
- On the card of a policy read from another folder: `GPOPath` (its `gPCFileSysPath`), `contentLocation` (outside the domain's SYSVOL, another folder in it, no network path, or the SYSVOL share of one domain controller), `contentWriters` (who may write that folder, or why it was not read), `linkState`, `GPOStatus`

---

### Get-GPOLocalGroupMembership

**Purpose**: Analyzes GPO-defined local group memberships.

**What it checks**:
- Local Administrators group additions via GPO
- Remote Desktop Users additions
- Other privileged local group modifications
- Every member added, by SID: a broad group (Everyone, Domain Users, ...) raises the assignment; a Tier 0 principal holds the group's rights already and is not marked; every other principal - a user, a group of the domain, an operator group - is marked in the colour of the target group (red for Administrators and the operator groups, yellow for Backup Operators, Remote Desktop Users and the like). An assignment that adds Tier 0 principals only is a *Note* - also one that replaces the group, a Restricted Groups `Members` list or a preferences item that deletes all members first, which removes every other member at each refresh and says so. A list that empties the group is rated as the group

**Security Impact**: GPOs adding users to local admin groups can provide persistent privileged access across many systems.

**Usage**:
```powershell
Get-GPOLocalGroupMembership
```

---

### Get-GPOScheduledTasks

**Purpose**: Rates the scheduled tasks Group Policy Preferences deploy (`ScheduledTasks.xml` in SYSVOL) by what each task starts and as which account.

**What it checks**:
- Every Exec action of a task - regular and immediate tasks, both file formats - and the account it runs as, from the Preferences item or from the task's own principal
- Tasks running as SYSTEM, LOCAL SERVICE, NETWORK SERVICE or a privileged account
- Programs started from a directory in which every user may change files (`C:\Temp`, `C:\Users\Public`, ...) or add files (`C:\ProgramData`, `C:\Windows\Temp`, ...) by Windows default, and a script or program the task hands its program as an argument from there (`powershell -File C:\Windows\Temp\x.ps1`). An argument that names no file the program runs - `del C:\Windows\Temp\*.log`, a log file - runs nothing from the directory and does not count
- UNC paths: whoever can write the share, or answer for its server name, controls what the task runs. Who may write the share is not read - a task's command line names shares as programs, arguments, copy sources and wildcards, and the read broke on too many of them - so a task on a share is a hint, unless its account makes it a finding
- A task that runs as a Tier 0 account is a finding. SYSTEM and the operator accounts make a task a finding where its program lies in a directory every user may write by Windows default; otherwise they make it a hint
- An account written without a domain (`runAs="Administrator"`): a member computer looks the name up in its own accounts first. Where the directory answers it with the domain's Administrator, Guest, DefaultAccount or WDAGUtilityAccount, the task runs as the member's own account and is shown as `Administrator (local account)`, not as a Tier 0 account - in a user task, which runs where its user logs on, and in a computer task of a policy that reaches member computers. A computer task of a policy that reaches only domain controllers runs as the domain's account
- `cmd.exe /c` lines with an unquoted program path containing a space, which cmd.exe splits at the first space. The program field of a task is not affected: the Task Scheduler quotes it itself
- **Item-level targeting** (`itemTargeting`): the conditions of the preference item - groups, OUs, computer names, WMI queries and the rest, one line per condition with its AND/OR and NOT. Shown, not evaluated: whether a computer matches is decided on the computer, and the texts say "the computers in scope its item-level targeting selects" rather than every computer in scope
- Tasks of policies that are not linked or not enabled are held back and summarized, and so are task items with the action Delete: they remove the task they name, nothing runs
- **When each task runs** (`Trigger`, one line per trigger): the time, the interval in days, weeks or months, the weekdays and months, a repetition with its interval and duration, a delay, a random delay and the end date - `Weekly on Monday, Friday, starting 2026-01-05 22:00 (client local time)`. A time without a zone is the clock of each client that runs the task and is marked so; a time with a zone is shown in the zone of the report. Both file formats are read; a v1 task (at least Windows XP) stores its time in UTC and says so. A disabled task or trigger is marked, a task without a trigger runs only when started by hand
- An **immediate task**, and a task whose trigger is its own registration, runs when the policy applies - and again at every Group Policy refresh, because preference items are rewritten at each refresh unless they are set to *Apply once and do not reapply*. The row says which

A password stored in a task (`cpassword`) is reported by `Get-CredentialExposure`.

**Console colours**: The program path (`Command`) is yellow on every task that runs, and red where a directory every user may write by Windows default makes the task a finding; it carries the card of a task that runs from a share as SYSTEM, an operator or a Tier 0 account. The account (`RunAs`) is red for a Tier 0 account, and yellow for an operator account and for SYSTEM, LOCAL SERVICE and NETWORK SERVICE. Every task rated a finding shows one of the two in red, so the headline is red only above a red row. The full sentence (`RiskReason`) is on the HTML card only.

**Security Impact**: A task runs on every computer the policy reaches. Whoever can replace what a SYSTEM task starts runs code as SYSTEM on all of them; for a task that runs as a privileged domain account, as that account - for a domain administrator, that is the domain.

**Usage**:
```powershell
Get-GPOScheduledTasks

# Also list the tasks of policies that are not linked or not enabled
Get-GPOScheduledTasks -IncludeInactive
```

**Parameters**:

| Parameter | Description |
|-----------|-------------|
| `-IncludeInactive` | Also list the tasks of policies that are not linked or not enabled |

---

### Get-GPOScriptPaths

**Purpose**: Detects Logon/Logoff/Startup/Shutdown scripts distributed via Group Policy.

**What it checks**:
- Startup/Shutdown scripts (run as SYSTEM in Machine context)
- Logon/Logoff scripts (run in user context)
- Scripts loaded from UNC paths (credential exposure risk)
- PowerShell scripts configured via psscripts.ini
- Who may write a script that runs from outside the policy's own folder - NETLOGON, SYSVOL outside a GPO folder, or a file share: the NTFS permissions of the file and of its folder are read over SMB from the domain's own name and enabled computers of the domain - by the DNS name the directory records, never by a short name, and never from an address or a host the domain does not know. SYSVOL and NETLOGON under the domain's own name are read on the domain controller the session uses: `\\<domain>` itself asks for a Kerberos ticket to `cifs/<domain>`, which no account carries. A principal beyond the administrators that may write them makes the script a finding and is named in `scriptPathPermissions`; a script in NETLOGON only administrators may change is a note, one on another server a hint (its administrators decide what runs). The share permissions are not read, and a local path is not read over the network.

**Security Impact**: GPO scripts execute automatically on target systems. Startup and Shutdown scripts run as SYSTEM, making them high-value targets for privilege escalation. Scripts loaded from UNC paths expose machine credentials on the network.

**Usage**:
```powershell
Get-GPOScriptPaths

# Domain controllers only - scripts outside SYSVOL and NETLOGON are listed as not checked
Get-GPOScriptPaths -OPSEC
```

**Output Properties**:
- `GPOName`: Name of the GPO deploying the script
- `GPOGUID`: The GPO's folder name under SYSVOL
- `GPOPath`: Full path to that folder
- `SourceFile`: The `scripts.ini` / `psscripts.ini` the entry was parsed from, relative to
  the GPO folder - not to be confused with `ScriptPath` below, which is the script that
  .ini points at
- `ScriptType`: Startup, Shutdown, Logon, or Logoff
- `ScriptPath`: Path to the script
- `Parameters`: Script parameters (if configured)
- `ExecutionContext`: SYSTEM or User
- `ScriptLanguage`: PowerShell, Batch, VBScript, etc.
- `HasUNCPath`: Whether the script is loaded from a network share
- `scriptRisk`: What the script's location is worth - the policy store, NETLOGON, a share or a local path, with who may change it or why that was not checked
- `scriptPathPermissions`: One `path: Identity (Rights)` row per principal beyond the administrators that may write the script or its folder (only present when there is one)

---

### Get-GPORegistrySettings

**Purpose**: Reports registry values a Group Policy deploys in a state that enables an attack.

**What it checks**:
- Every registry value a policy deploys, from all three places a policy writes one: Administrative Templates (`Registry.pol`), Group Policy Preferences (`Registry.xml`) and Security Options (`GptTmpl.inf`, section `[Registry Values]`)
- Against a fixed list of known dangerous settings (`adPEAS-RegistryKeys.ps1`): credential theft (WDigest, LM/NTLMv1, LM hashes, more cached logons than the default of 10, logon credentials delegated by CredSSP to any server, Credential Roaming switched on in the user half - `DIMSRoaming` with bit 0 set, which copies private keys and DPAPI master keys into the user objects), privilege escalation (AlwaysInstallElevated in both hives, UAC), Kerberos and certificates (Netlogon secure channel allow-list, ESC10, DES or RC4 among the allowed encryption types), switched-off defenses (Defender, LSA protection, Credential Guard, firewall, script block logging), remote access (RDP, WinRM unencrypted or with Basic authentication, unsolicited Remote Assistance), SMB, the UNC hardening of SYSVOL and NETLOGON taken back (`Hardened UNC Paths` with `RequireMutualAuthentication=0` or `RequireIntegrity=0`), LDAP client signing, LLMNR and legacy protocols, updates over HTTP or accepted from the intranet update server with any certificate in Trusted Publishers instead of Microsoft's signature alone (`AcceptTrustedPublisherCerts`) or without the TLS certificate pinning of the update server (`DoNotEnforceEnterpriseTLSCertPinningForUpdateDetection`), and Office macros enabled without a prompt (every Office version and application)
- AlwaysInstallElevated only with both hives at 1: set by one policy, or HKLM by one policy and
  HKCU by another whose user half is linked and enabled - reported on the HKLM policy, naming the
  other. Whether a user in scope of the one logs on to a computer in scope of the other is not
  checked. One half alone is not exploitable and not reported.
- Only values set to the dangerous state. A hardening value that is missing is not a finding: a policy that does not configure a setting does not weaken it. A Preferences item that deletes its value or is switched off deploys nothing

**Certificates deployed via GPO**: a card of its own lists every certificate the Public Key Policies deploy - the `Blob` values under `Software\Policies\Microsoft\SystemCertificates\<store>\Certificates`, from `Registry.pol` or a Preferences item, computer and user half: trusted roots, intermediate certification authorities, Trusted Publishers, Trusted People, untrusted certificates and the other stores. Each one shows its store, subject, issuer, validity, intended purposes, public key, signature algorithm and thumbprint. Most of the list is inventory without a verdict; a certificate is a hint where
- a certificate of a store that grants trust (trusted roots, intermediate certification authorities, Trusted Publishers) has an RSA or DSA key below 2048 bits, or another certificate signed it with MD5 or SHA-1 - the signature of a self-signed certificate over itself is not rated
- a certificate in Trusted Publishers is self-signed, such as the signing certificate WSUS creates for itself
- a certificate in the computers' Trusted Publishers is accepted as a signer of intranet updates, because a linked and enabled policy sets `AcceptTrustedPublisherCerts`; the row names that policy

A purpose the policy restricts in a certificate's properties ("Enable only the following purposes", "Disable all purposes") shows on `intendedPurposes` as what is left of the certificate's own, marked `(restricted by the policy)`; Windows applies it to every chain through a root or intermediate. A trusted root or intermediate certification authority left with no purpose (`None (disabled by the policy)`) is trusted for nothing and not rated. On a Trusted Publisher the restriction is shown, not weighed: chain building does not apply it to the end certificate that signs.

Certificates a computer imports itself or receives by autoenrollment are not in SYSVOL and not listed.

**What it does not judge**: every other value - the settings of applications, and Windows settings without a rule. The check counts them ("N further registry value(s) from M policies are not on the list of this check - not judged"), and its all-clear reads "No known vulnerable registry setting is deployed via GPO". Values another check judges are not counted: Point and Print (`Get-GPOPointAndPrint`), SMB signing (`Get-SMBSigningStatus`), LDAP signing and channel binding (`Get-LDAPConfiguration`), LAPS (`Get-LAPSConfiguration`), and string values named like a password (`Get-CredentialExposure`). `-IncludeUnknown` lists them, one object per policy file with a row per value - read them with someone who knows the applications. A full scan counts them only; run the check on its own to list them.

**Usage**:
```powershell
Get-GPORegistrySettings

# Also list the settings of policies that are not linked or not enabled
Get-GPORegistrySettings -IncludeInactive

# Also list every deployed value the check does not judge, per policy file
Get-GPORegistrySettings -IncludeUnknown
```

**Output Properties**:
- `GPOName`, `GPOGUID`, `GPOPath`, `SourceFile`: the policy and the file inside it
- `RegistryKey`: hive, key and value name
- `ConfiguredValue`: the value the policy writes
- `VulnerabilityName`, `RiskReason`: what the value enables
- With `-IncludeUnknown`, per policy file: `RegistryValues`, one row `hive\key\value = data` per value not judged, without a severity. Long strings are cut at 100 characters; a binary value of `Registry.pol` reads `(binary)`
- Per certificate deployed via GPO: `certificateStore`, `subject`, `issuer` (`Self-signed` where it is its own issuer), `validity`, `intendedPurposes`, `publicKey`, `signedWith`, `thumbprint`, and `updateSigning` where it is accepted as a signer of intranet updates

---

### Get-GPOPointAndPrint

**Purpose**: Reports the Point and Print printer driver policies deployed via Group Policy, and whether a non-administrator can install a printer driver - code that runs as SYSTEM - on the machines in scope.

**What it checks**: the combination, because no single value decides it:
1. `RestrictDriverInstallationToAdministrators` 1 or absent blocks the install, and nothing else matters - the default since the 2021-08-10 update, so a policy that suppresses the elevation prompt is inert on a patched machine
2. `RestrictDriverInstallationToAdministrators` 0 re-opens the install; `NoWarningNoElevationOnInstall` 1 or `UpdatePromptSettings` 1 or 2 then removes the elevation prompt (KB5005010) - any domain user installs a printer driver, and its code runs as SYSTEM
3. Approved-server restrictions (`TrustedServers`/`ServerList`, `InForest`, Package Point and Print) never compensate for a suppressed prompt; they are reported as the driver source

Also reported where a policy sets them: `RegisterSpoolerRemoteRpcEndPoint`, `CopyFilesPolicy` (any queue-specific file copied by the spooler), `DisableWebPnPDownload`, `DisableHTTPPrinting` and the Security Option "Devices: Prevent users from installing printer drivers" from `GptTmpl.inf`. Settings in User Configuration are shown and never scored as exploitable: Windows ignores Point and Print Restrictions in the user context (KB2307161). Only values a policy sets are reported - the Windows default is the secure one, so absence is never a finding. A configuration that exposes nothing - hardened, or controlling no driver installation - is counted and named rather than printed (see above).

**Usage**:
```powershell
Get-GPOPointAndPrint

# Also list the configurations that expose nothing
Get-GPOPointAndPrint -IncludeDefaults
```

**Parameters**:

| Parameter | Description |
|-----------|-------------|
| `-IncludeInactive` | Also list the findings of policies that are not linked or not enabled |
| `-IncludeDefaults` | Also list the configurations that expose nothing |
| `-IncludePrivileged` | Alias of `-IncludeDefaults`; `Invoke-adPEAS -IncludePrivileged` passes it on |

---

## Computer Module

Analyzes computer account security.

### Get-LAPSConfiguration

**Purpose**: Checks LAPS deployment status across the domain.

**What it checks**:
- Computers without LAPS configured
- LAPS schema presence vs. actual deployment

**Security Impact**: Computers without LAPS use shared or predictable local admin passwords, enabling pass-the-hash attacks for lateral movement.

**Usage**:
```powershell
Get-LAPSConfiguration
```

---

### Get-OutdatedComputers

**Purpose**: Finds computers running outdated operating systems.

**What it checks**:
Uses a central lifecycle database (`adPEAS-SoftwareLifecycle.ps1`) with EOL dates from Microsoft. Detection is dynamic — as dates pass, systems are automatically flagged.

| Operating System | End of extended support | Paid ESU until |
|-----------------|-------------------------|----------------|
| Windows XP | 2014-04-08 | - |
| Windows Vista | 2017-04-11 | - |
| Windows 7 | 2020-01-14 | 2023-01-10 |
| Windows 8 / 8.1 | 2016-01-12 / 2023-01-10 | - |
| Windows 10 | 2025-10-14 | - (the LTSB/LTSC editions have dates of their own) |
| Windows Server 2003 | 2015-07-14 | - |
| Windows Server 2008 (R2) | 2020-01-14 | 2023-01-10 |
| Windows Server 2012 (R2) | 2023-10-10 | 2026-10-13 |
| Windows Server 2016 | 2027-01-12 | - |

A computer past the end of extended support is a *Finding*. One inside a paid ESU window is a
*Hint*, with a row naming the day the ESU ends - it is patched only if the organisation bought
ESU. There is no "approaching" state: a system is flagged on the day its support ends.

Windows 11 is dated per release from its build. Enterprise and Education follow the longer schedule; Home, Pro, Pro Education, Pro for Workstations and SE the shorter one. A trademark sign in the name (`Windows Server(R) 2008`) is ignored. A Microsoft system the table cannot place - a Windows 11 build it does not list, or a Windows name it does not know, such as Small Business Server, Hyper-V Server or an Embedded edition - is counted and named instead of passing as supported. A system not made by Microsoft is not this check's subject.

**Security Impact**: End-of-life systems no longer receive security patches and are vulnerable to known exploits.

**Usage**:
```powershell
Get-OutdatedComputers
```

---

### Get-InfrastructureServers

**Purpose**: Identifies critical infrastructure servers.

**What it checks**:
- Domain Controllers
- Exchange Servers - the servers the Configuration partition names, forest-wide; those whose computer account is in another domain of the forest are named in a note
- MSSQL Servers (via `MSSQLSvc/` SPN)
- SCCM/ConfigMgr Servers
- SCOM Servers
- Entra ID Connect (Azure AD Connect)

**Security Impact**: Informational - identifies high-value targets for attackers. Compromise of these systems often leads to domain compromise.

**Usage**:
```powershell
Get-InfrastructureServers
```

---

### Get-NonDefaultComputerOwners

**Purpose**: Finds computers owned by non-privileged users, and explicit permissions on computer objects held outside Tier-0.

**What it checks**:
- Computer object owner attribute
- Computers owned by regular users instead of Domain Admins
- Whether the owner was changed after creation: an account created through `ms-DS-MachineAccountQuota` records its creator in `mS-DS-CreatorSID`, and the domain controller makes Domain Admins its owner, not the creator (measured). A non-default owner on such an account - the creator included - was set afterwards and is a *Finding* (*Computer Ownership Re-assigned After Creation*). An account created through a delegated create right keeps the creating account as owner and records no creator; that is the ordinary helpdesk join and stays a *Hint*
- Entries written on the computer object itself (not inherited) that give a principal outside Tier-0 full control, a generic write, a write on every attribute or on the DACL, the right to take ownership, all extended rights, the password reset right, or a write on `msDS-AllowedToActOnBehalfOfOtherIdentity`, `msDS-KeyCredentialLink`, `servicePrincipalName` or `dNSHostName`
- The entries the computer class writes for its creator, the owner, SELF and the operators are not reported; inherited entries are reported by the OU permission check where the delegation is defined

**Security Impact**: Computer owners can modify the object, potentially adding themselves to `msDS-AllowedToActOnBehalfOfOtherIdentity` and enabling RBCD attacks. An explicit write on that attribute or on `msDS-KeyCredentialLink`, a password reset right or all extended rights (which include reading the LAPS password) lead to administrative access to the computer the same way.

**Usage**:
```powershell
Get-NonDefaultComputerOwners
```

---

### Get-ComputerPasswordAge

**Purpose**: Finds active computers whose machine account password is not rotated.

**What it checks**:
- Enabled computers that logged on within the last 30 days (`-ActiveDays`) and whose machine account password is 90 days old or older (`-PasswordAgeDays`)
- A domain member and a Domain Controller change it every 30 days by default; one that does not has the change switched off (`DisablePasswordChange`), a non-Windows join tool that does not rotate, or is a clone
- Writable Domain Controllers are reported as a finding; read-only Domain Controllers, which replicate nothing out and hold only the secrets their password replication policy lets them cache, and other computers as a hint

**Security Impact**: A machine account key that does not change never ages out. Whoever extracted it once can forge service tickets to the host; a Domain Controller's key replicates every password hash of the domain.

**Usage**:
```powershell
Get-ComputerPasswordAge
Get-ComputerPasswordAge -PasswordAgeDays 60 -ActiveDays 14
```

---

### Get-ComputerInitialPassword

**Purpose**: Finds enabled computer accounts that no Windows client joined and whose password is still the one they were created with.

**What it checks**:
- Enabled computer accounts without `operatingSystem` and `dNSHostName` - a Windows join writes both, so these were never joined by a Windows client
- **Never set - empty password** (finding): `pwdLastSet` is 0 and `userAccountControl` carries `PASSWD_NOTREQD`, the way `dsadd computer` creates an account. It has no Kerberos keys, but logs on over NTLM with an empty password
- **Unchanged, in use** (hint): the password was set within five minutes of `whenCreated` and the account has logged on since (`lastLogonTimestamp`). Whatever uses it uses the creation password; an account a user created through `ms-DS-MachineAccountQuota` looks the same
- **Unchanged, never used** (hint): the same, never logged on - created in advance and never joined

**How the first password is chosen** depends on the tool: ADUC with *Assign this computer account as a pre-Windows 2000 computer* and `net computer /add` set the computer name in lowercase (Kerberos issues a ticket for it; NTLM refuses a workstation account), `dsadd computer` sets none, ADUC without that option and `New-ADComputer` set neither. The directory does not say which tool was used, so whether a password really is the default takes one logon attempt per account - which the check does not make; `Invoke-PasswordSpray -Auto -ComputerDefault` does, for the *Unchanged* accounts. A computer that joined normally is not reported even if its password never changes; that is `Get-ComputerPasswordAge`.

**Security Impact**: Anyone who knows or guesses the name of such an account gets a domain identity, together with whatever was granted to the account in preparation for the join.

**Usage**:
```powershell
Get-ComputerInitialPassword
```

---

### Get-NetworkMap

**Purpose**: Maps the IP subnets the active computers of the domain are in, and the OUs they sit in - which networks hold which systems, without a scan.

**What it does**:
- Takes the enabled computers with a logon in the last 30 days (`lastLogonTimestamp`, `-ActiveDays`). The attribute is replicated with a delay of 9 to 14 days by default, so a shorter window misses computers in use.
- Resolves their DNS name (`dNSHostName`), only below the domain's own DNS name: the computer account may write the attribute, and a name outside the domain is counted instead of looked up.
- Takes the addresses from the AD-integrated DNS zones the names fall in, read over LDAP from the connected domain controller (`Get-DomainDNSZone`, `Get-DomainDNSRecord`) - every address of a name, and no DNS query. A name not found there is resolved by a DNS query to the domain controller (the session's `-DnsServer`, else the domain controller's address) and to no other server.
- Shows one object per /24 subnet: the number of computers, how many of them are domain controllers, servers and clients, the most specific subnet Sites and Services defines for the addresses with its site ("Not in Sites and Services" where none contains them), and the OU or container of each computer as a DN with the number of computers from it. The computers themselves are not listed.
- Lists the subnets Sites and Services defines that hold no active computer, in one object after the /24s: networks the domain knows of and the computers do not show, such as a VPN pool, a DMZ or a floor of appliances. A defined subnet inside one of the /24s is left out, that /24 covers it.
- Counts what it could not map: names outside the domain, computers without a DNS name or without a usable IPv4 address (loopback, APIPA, multicast), and IPv6-only computers. IPv6 is not mapped.

A subnet with domain controllers is a hint - the Tier-0 network - and adds nothing to the risk score.

**Parameters**:
- `-ActiveDays <n>`: how recent the last logon must be (default 30)
- `-ExportTargets <file>`: writes the subnets to the file, one per line in CIDR notation - the /24s, then the defined subnets without an active computer - as the target list of a scanner (`nmap -iL`, or `Get-Content <file> | Invoke-PortScan`); an existing file is overwritten. A full scan writes no file.
- `-OPSEC`: no DNS query; computers the zones do not hold are counted and not mapped

**Usage**:
```powershell
Get-NetworkMap
Get-NetworkMap -ActiveDays 60 -ExportTargets .\subnets.txt
```

---

## Application Module

Analyzes enterprise application infrastructure.

### Get-ExchangeInfrastructure

**Purpose**: Enumerates Exchange Server infrastructure.

**What it checks**:
- Exchange Organization presence (msExchOrganizationContainer), its accepted domains and SMTP send connectors, and which parts of the configuration the account could not read
- Exchange servers, their roles, version and lifecycle state - from LDAP attributes and HTTP endpoint probing
- Virtual directories, external host names and SMTP listening ports, from the Configuration partition
- Hybrid deployment with Exchange Online (a service principal shared with the tenant)
- SMTP receive connectors that grant relay or sender rights to unauthenticated senders, and relay to every domain principal (a hint). On the three connectors Exchange setup creates on each server - Default, Client Frontend and Client Proxy - relay for Authenticated Users is how mail clients submit, and a note
- SMTP receive connectors whose authentication mechanism is ExternalAuthoritative: every host in the connector's remote IP ranges relays and may send as an internal sender without a credential. A finding when the ranges take every address or cannot be read, a hint when they are restricted. The mechanism is read from bit 0x20 of the connector's inbound security flag (measured); its permissions do not show it.
- Whether Exchange holds WriteDacl on the domain object (a member can grant itself the replication rights DCSync needs)
- Extended Protection for Authentication (EPA) status on Exchange web endpoints (EWS, MRSProxy, API, Autodiscover, OAB, MAPI, RPC), see [How the EPA probe works](#how-the-epa-probe-works)
- Exchange Trusted Subsystem group membership (high-privilege service accounts)
- Exchange Windows Permissions group membership (can have DCSync rights via WriteDacl on domain root). Expected members are the Exchange servers - recognised by their Exchange SPNs - and the groups directly in `OU=Microsoft Exchange Security Groups`; any other account, a computer account created under the machine account quota among them, is a finding
- Organization Management group membership (full Exchange admin control)
- The Exchange groups (also Exchange Servers, which finds servers by membership) are taken only from `OU=Microsoft Exchange Security Groups` or, under split permissions, `OU=Microsoft Exchange Protected Groups`, directly below the domain. Exchange creates them there with fixed English names, in the forest root domain; a group of the same name elsewhere is not one of them. In a child domain the check then asks the forest root for them through the Global Catalog instead of reporting the namesake

**Security Impact**: Exchange servers often have high privileges in AD. The "Exchange Windows Permissions" group has WriteDacl on the domain root by default, which can be abused for DCSync. "Exchange Trusted Subsystem" members can modify any Exchange object. Outdated Exchange versions receive no fix for pre-authentication flaws in their web endpoints. Missing EPA enables NTLM relay attacks against Exchange endpoints.

#### How the EPA probe works

The same probe serves Exchange and AD CS web enrollment (ESC8). A failed logon cannot
show whether an endpoint enforces Extended Protection - IIS rejects a logon without a
channel binding and a logon with a wrong password with the same `401` - so adPEAS logs on
with a real identity, three times, each over its own TLS connection:

| Logon | Reading |
|---|---|
| 1. with the TLS channel binding (control) | rejected: `[EPA: Undetermined]` - the identity cannot log on here |
| 2. without a channel binding pair | - |
| 3. with the binding of another channel | 2 and 3 rejected: `[EPA: Enabled]` (Required). 2 accepted, 3 rejected: `[EPA: Accept]` (Hint) |
| 4. with the correct binding, naming another host - only after 3 was accepted | rejected: `[EPA: Service binding]` (Hint). Accepted: `[EPA: Disabled]` (Finding) |

What IIS does in each mode, measured ("own SPN" = the client names this server):

| tokenChecking | correct binding | no binding pair | zero binding | foreign binding | correct binding, foreign SPN |
|---|---|---|---|---|---|
| Require | accepted | rejected | rejected | rejected | accepted |
| Allow (Accept) | accepted | accepted | rejected | rejected | accepted |
| None (Off) | accepted | accepted | accepted | accepted | accepted |
| Require + Proxy flag + SPN list | accepted | rejected | rejected | accepted | rejected |
| Allow + Proxy flag + SPN list | accepted | accepted | rejected | accepted | rejected |

With the Proxy flag - TLS ends at a proxy in front of IIS - the binding is not verified and
the SPN the client named is checked instead: service binding. It rejects every ordinary
relay (the relayed logon names the attacker) and the zero binding of a coerced Windows
client; it does not stop a victim whose name resolution the attacker controls and that
trusts the attacker's certificate for the server's name.

Plain HTTP has no channel to bind. Without the Proxy flag IIS takes every logon over HTTP,
whatever `tokenChecking` says (measured); with it, only service binding applies. AD CS
enrollment endpoints reachable over HTTP are therefore probed there too - a logon naming
this server, then one naming another host - and an HTTP line reads
`[EPA: Service binding]` or `[EPA: Disabled]`. An HTTP line that also offers Basic stays a
finding: the password crosses the wire in the clear.

A Windows client that has no channel to bind sends the zero binding, so `Accept` rejects
the relay of a coerced Windows machine or user; it only takes the logon of an NTLM client
that implements no channel binding. It is reported as a hint, not as ESC8 or an Exchange
relay finding. Microsoft recommends `Required`.

**Which account logs on.** In a scan, the probe logs on as the account of the session -
the password or NT hash given to `Connect-adPEAS`, or the current Windows logon for a
`-UseWindowsAuth` session - and only against Exchange servers and CAs of the session's own
AD. A session authenticated with an AES key, a certificate or a ticket has nothing to answer
an NTLM challenge with; its endpoints are reported as `[EPA: Undetermined]`.

**Under `-OPSEC`** the probe does not run - adPEAS connects to no host but the domain
controllers. Each CA and each active Exchange server is named as not probed, and an Exchange
server's version comes from the directory.

Run by hand, `Invoke-HTTPRequest -TestEPA` needs the identity named - one of:

```powershell
Invoke-HTTPRequest -ScanExchange -Uri mail.contoso.com -TestEPA -Credential (Get-Credential)
Invoke-HTTPRequest -ScanADCS -Uri ca.contoso.com -TestEPA -Username 'CONTOSO\alice' -Password 'P@ssw0rd'
Invoke-HTTPRequest -ScanADCS -Uri ca.contoso.com -TestEPA -Username 'CONTOSO\alice' -NTHash 32ED87BDB5FDC5E9CBA88547376818D4
Invoke-HTTPRequest -ScanExchange -Uri mail.contoso.com -TestEPA -UseSession       # the Connect-adPEAS session
Invoke-HTTPRequest -ScanExchange -Uri mail.contoso.com -TestEPA -UseWindowsAuth   # current Windows logon, or runas /netonly
```

Without one the call connects nowhere: it lists these forms and returns nothing. The
current Windows logon is never taken unasked: pointed at a host of another organisation, it
would hand that host the logon of the tester's own account. A user name without a domain logs on in the target's domain. The
result names the account in `EPAIdentity`. A logon through SSPI (`-UseWindowsAuth`) always
sends a binding, so it cannot tell `Required` from `Accept`; both read `[EPA: Enabled]`.

**Usage**:
```powershell
Get-ExchangeInfrastructure

# No connection to the Exchange servers: the directory only
Get-ExchangeInfrastructure -OPSEC
```

---

### Get-ExchangeRBACAssignments

**Purpose**: Reports who holds the Exchange management roles that grant access to mailbox content or allow self-escalation inside Exchange.

**What it checks**: Exchange keeps its Role Based Access Control model in the Configuration partition - every assignment is an `msExchRoleAssignment` linking a role to a principal, readable by any domain user. The check reads the assignments themselves rather than the membership of Organization Management, because a role can be assigned straight to a single user and never show up in a group. Roles reported:
- **Mailbox Import Export** - export the contents of any mailbox to a file
- **ApplicationImpersonation** - act as any mailbox over EWS
- **Role Management** - grant oneself any other Exchange role
- **Unscoped Role Management** - publish a role that runs arbitrary code
- **Mailbox Search** - search the contents of every mailbox
- **Active Directory Permissions** - change Active Directory ACLs through Exchange

An assignment on the role group Exchange ships it on is reported as expected; anything else is a finding. A **delegating** assignment (bit 49 of `msExchRoleAssignmentFlags`) does not grant the role but the right to assign it to others; Exchange setup creates those for Organization Management, so they are expected there and a finding anywhere else. Custom roles derived from one of the roles above carry a different name and are not matched.

**Security Impact**: These roles read or exfiltrate any mailbox, impersonate users, or escalate within Exchange - and Exchange itself often holds high privileges in AD. An assignment outside the expected role group is a path to mailbox content or to further escalation.

**Usage**:
```powershell
Get-ExchangeRBACAssignments
```

---

### Get-SCCMInfrastructure

**Purpose**: Enumerates SCCM/MECM infrastructure using LDAP queries against Active Directory.

**What it checks**:
- System Management container presence
- SCCM site codes and site hierarchy via `mSSMSSite` AD objects
- Management Points and site type determination (CAS / Primary / Secondary) via `mSSMSManagementPoint` objects with XML capabilities parsing
- SCCM server identification via SPNs (SMS*, SMSSQLBKUP*)
- PXE/WDS boot servers (connectionPoint, intellimirrorSCP objects)
- SCCM service accounts
- SCCM-related security groups

**Security Impact**: SCCM can deploy software to all managed systems. A Central Administration Site (CAS) controls the entire hierarchy and is a Tier 0 asset. PXE boot servers can be targeted for credential theft or OS deployment manipulation.

**Usage**:
```powershell
Get-SCCMInfrastructure
```

---

### Get-SCOMInfrastructure

**Purpose**: Enumerates SCOM infrastructure.

**What it checks**:
- SCOM management servers - computers with the Data Access Service SPN (`MSOMSdkSvc/*`), or named by it on the account the service runs as. A computer with the Health Service SPN (`MSOMHSvc/*`) alone is an agent and counted in a note, not listed
- SCOM service accounts - user accounts with those SPNs, and whether they hold privileged rights in the domain
- SCOM-related security groups - SCOM or OpsMgr as a word of its own in the name (`SCOM Admins`, `SCOM_Admins`, `SCOM2022 Readers`, `OpsMgrAdmins`, not `TeamsCommunicationsCom`), or `Operations Manager`

**Security Impact**: SCOM makes its service accounts local administrator on every monitored server. A privileged one turns the compromise of a management server into a compromise of the domain.

**Usage**:
```powershell
Get-SCOMInfrastructure
```

---

## Shares Module

Searches the shares of the domain's computers. **Not part of a default scan** - run it with
`-Module Shares`, or call `Invoke-ShareHunt` directly.

### Invoke-ShareHunt

**Purpose**: Finds the shares this account can read and searches them for credentials.

**Why it is not in a default scan**: it opens an SMB connection to every Windows computer
of the domain and reads files off the shares it finds. That is the loudest thing adPEAS
does, and a monitored network will notice it, so it is a decision for whoever runs the scan
rather than a default. `-OPSEC` skips it entirely.

**What it does**, in four steps, each bounded so a large domain finishes:

1. **The computers**: enabled Windows computers with a logon in the last 30 days
   (`-ActiveDays`), by `dNSHostName` - only a name below the domain's own DNS name, since
   the computer account may write that attribute itself. The active computers that do not
   run Windows by their `operatingSystem` - a Samba server, a NAS - are counted in a note,
   not contacted; name them with `-ComputerName` to search them. Or the computers named with
   `-ComputerName`, or anything piped in: a name, a list of them, or the objects a
   `Get-Domain*` function returns, which are read by their `dNSHostName`. A name given that
   way is not checked against the domain's DNS name - the caller named it on purpose. An
   empty pipeline searches nothing and does not fall back to the domain, so
   `Get-DomainComputer -OperatingSystem '*Server 2012*' | Invoke-ShareHunt` in a domain with
   no such computer sweeps nothing rather than everything.
2. **Who answers on port 445**: one sweep with a deadline per *block* of hosts rather than
   per host, so a few hundred dead addresses cost one timeout each block instead of one
   each.
   The shares are opened with the Windows logon of the process. A credential given to the session reaches them through the Kerberos ticket a Kerberos session injects; a session bound with NTLM or a simple bind authenticated LDAP alone, and a note says so.
3. **Their shares**, enumerated through `NetShareEnum` at level 1 - the level an ordinary
   account may call - in a runspace pool with one deadline for the whole pass, because a
   host that completes the TCP handshake and then stalls the RPC call would otherwise block
   for tens of seconds. Of those, the shares worth reading: disk shares only, without the
   shares Windows creates for itself (`-IncludeAdmin`) - told by the flag Windows sets on
   them, by name, and by the shape of a drive share - and without SYSVOL and NETLOGON, which
   `Get-CredentialExposure` reads with the policy each file belongs to (`-IncludeSysvol`).
   Each is probed for whether this account can list its root. A **hidden** share is
   searched: a dollar at the end of the name means not browsable, not administrative, and
   `Software$` or `Profiles$` is an ordinary share somebody kept out of the browse list.
4. **The readable shares**, walked breadth-first - the files that carry credentials sit near
   the top of a share - under four limits: depth 10 (`-MaxDepth`), 50000 files
   (`-MaxEntries`), 600 seconds per share (`-ShareTimeoutSeconds`) and 60 minutes for all
   of them together (`-MaxMinutes`). The first two defaults are generous on purpose: a small
   share is far below either, and a file server is the interesting case. Files over 1024 KB
   (`-MaxFileSizeKB`) are counted, not read. Directories named with `-ExcludeFolder` are
   skipped on every share, on top of the Windows directories that are always skipped
   (`Windows`, `WinSxS`, `Program Files`, `Program Files (x86)`, `ProgramData`,
   `$Recycle.Bin`, `System Volume Information`, `Recovery`, `PerfLogs`) - for the directory
   that turns out to be worth nothing and takes the budget anyway. Every candidate file is analysed by the same functions the SYSVOL scan uses, so a
   Group Policy Preferences password, a Winlogon value, an answer file, a VNC password, a
   `net use` line and a password assignment are found the same way here as there.

**What it shows while it runs**: the console carries one progress line through all six
phases - looking for the active computers, checking port 445 (with how many have answered so
far), enumerating shares, probing each share, collecting the files of each share, and
searching each file by name. There is no item threshold on the per-share phases: one share on
an unresponsive host can take as long as thirty on a healthy one, and what the display is for
is saying which host is being waited for. The search is counted over all the shares together,
because what a reader wants there is how much of it is done.

**Exports**: `-ExportShares <file>` writes the readable shares, one UNC path per line, to
work from or to feed another tool. `-ExportFindings <file>` writes the whole result as JSON:
the limits the run used, what it could not reach, every readable share with how far its walk
got, and every finding with its file and its decrypted value. The findings file is written
even when nothing was found - an empty result is a result, and the limits beside it are what
makes it comparable with the next run. **It carries the credentials in clear text**, because
that is what was found; treat it as the finding it is. Inside `Invoke-adPEAS -Outputfile` the
rows reach the ordinary Text, HTML and JSON report as well; the two parameters are what a
standalone call needs.

**`-ShareName`**: searches the shares of that name instead of whatever the computers offer,
and enumerates nothing - it goes straight to `\\<computer>\<name>`. That is shorter, and it
is the one way in where a server refuses `NetShareEnum` (Win32 5) but serves the share
itself, which is a common configuration. A name given there is searched whatever it is, so
`-ShareName C$` needs no `-IncludeAdmin` and `-ShareName SYSVOL` no `-IncludeSysvol`. Names
are literal - there is no listing to match a wildcard against, so give several names.

**`-ListSharesOnly`**: stops after the list of readable shares - no file is read and no
credential is searched for. The first pass over an unknown domain, where the list of shares
this account can reach is the answer to "where would I even look", and it comes back in the
time the sweep and the enumeration take. The report says that nothing was read, so the
absence of credentials is not mistaken for a result.

**What it says about what it did not cover**: every limit reached and everything left out is
counted - computers outside the domain's name or without one, hosts that do not answer,
hosts that did not list their shares and why, administrative and SYSVOL shares, shares it
may list but not read, files it could not read, and files over the size limit. A share whose
walk was stopped carries `notFullySearched` with the reason; a share without that row was
walked to its end. The all-clear is a note, never "secure": a share is read only as far as
this account and the limits allowed.

**Security Impact**: a password in a script or configuration file on a share is readable by
everyone who can read the share - usually far more people than the account it belongs to was
meant for - and unlike SYSVOL nobody reviews who that is.

**Usage**:
```powershell
Invoke-ShareHunt
Invoke-ShareHunt -ComputerName fs01.contoso.com, fs02.contoso.com -MaxDepth 8
Invoke-ShareHunt -ActiveDays 14 -MaxMinutes 20
Invoke-ShareHunt -ListSharesOnly
'fs01.contoso.com' | Invoke-ShareHunt -ListSharesOnly
Get-DomainComputer -OperatingSystem '*Server*' | Invoke-ShareHunt
Invoke-ShareHunt -ComputerName fs01.contoso.com -ShareName Finance
Invoke-ShareHunt -ShareName Finance, 'Profiles$'
Invoke-ShareHunt -ExportShares .\shares.txt -ExportFindings .\shares.json
Invoke-PortScan -Target 10.1.2.0/24 -Port 445 -PassThru | Invoke-ShareHunt
Invoke-ShareHunt -ComputerName fs01.contoso.com -ExcludeFolder Archive, 'Build Output'
Invoke-adPEAS -Module Shares
```

---

## Navigation

- [Previous: Authentication-Methods](03-Authentication-Methods.md)
- [Next: BloodHound-Collector](05-BloodHound-Collector.md)
- [Back to Home](00-Home.md)