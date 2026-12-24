# Changelog

All notable changes to adPEAS will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/).

---

## [2.16.2] - 2026-12-24

### Security

- **Control characters from a target no longer reach the terminal.** Names, descriptions,
  paths and server answers were printed as they came, so whoever may write a directory
  attribute or a policy file could put an escape sequence into it and overwrite or hide lines
  of the output. Console, text report, log and warnings now show such a character as `\x1B`.
- **`Get-DomainGPO -ShowDangerousSettings` opens a policy folder only where adPEAS may
  connect.** It opened the path a GPO names on any host, with the credentials of the session.
  It now follows the rule of the GPO checks: the domain's own name and its enabled computers,
  under `-OPSEC` SYSVOL and NETLOGON on the domain controllers only. A policy that is not read
  is named in a warning with the reason.
- **A manipulated JSON export no longer runs script in the HTML report.** A finding ID, title
  or object type in a file given to `Convert-adPEASReport` or `Compare-adPEASReport` could
  reach the page unescaped.
- **The HTML reports load and send nothing over the network.** Both reports carry a
  Content-Security-Policy, as a second line behind the escaping. It applies to reports written
  from this version on; `Convert-adPEASReport` writes a new one from an existing JSON export.
- **`Set-DomainGPO -Import` writes only inside the folder of its GPO.** A backup file edited by
  someone else could name a path outside it. Such a backup is now refused as a whole, before
  anything is written. The content of the files is still restored as the backup holds it.
- **The suggested commands that read a `ScheduledTasks.xml` resolve no external entity.** On
  Windows PowerShell 5.1 a prepared file could make them fetch a UNC path or a URL.
- **Long texts, large files and endless answers no longer stall a scan.** The credential search
  in free-text attributes has a time limit on texts over 2,000 characters; a text it could not
  search in full is reported as not checked, and withheld under `-NoSecrets`. An HTTP answer
  ends at 10 MB or 60 seconds. A policy file over 10 MB is reported as "too large to read".

### Fixed

- **A template name or an SPN with special characters finds the right object.**
  `Get-CertificateTemplate -Export` and `Invoke-Kerberoast -SPN` put the value into the LDAP
  filter unescaped: a parenthesis broke the search, an asterisk matched another object.
  `-SPN` therefore takes no wildcard any more. `Test-IsExchangeServer` escapes a DN or a name
  the same way.
- **SCCM management points are looked up by plain host names only.** Any other published name -
  a wildcard, a DN, `DOMAIN\name` - could have another computer taken for a management point
  and its rights on the System Management container left out of the report.

## [2.16.1] - 2026-12-22

### Removed

- **`Invoke-SMBAccess -RetryCount`.** The helper was to retry a failed share mount; it never
  did, because the error code of a failed mount did not reach the retry decision. What makes a
  mount fail in a domain - port 445 closed, a missing host or share, access denied, a credential
  conflict - is still there a moment later, so the retry goes instead of being repaired.
  Behaviour is unchanged; a script that passes `-RetryCount` gets a parameter error.

### Fixed

- **The network map and the port scan ask the domain controller, not the scanning computer's
  resolver.** `Get-NetworkMap` and `Invoke-PortScan -DomainComputers` look up computer names the
  AD-integrated DNS zones do not hold. A Windows-auth session records no DNS server, and such a
  name went to the resolver of the scanning computer, which answers its own name from its local
  adapters: a scan from a domain-joined laptop listed its virtual switches, host-only and mobile
  networks as subnets "Not in Sites and Services". Both now ask the session's DNS server, else
  the domain controller; where not even that has an address, the names are counted as not
  resolved. `-OPSEC` still sends no DNS query.
- **A username without a domain works where the NetBIOS name differs from the DNS name.**
  `Connect-adPEAS -Username user` prefixed the name with the first label of the DNS name, so for
  `corp.example.com` named `EXAMPLE` the SimpleBind fallback bound `CORP\user` and failed. It
  now binds `user@corp.example.com`, and the session credential that SMB and the EPA probe reuse
  carries the NetBIOS name read from the directory (`EXAMPLE\user`). `Test-RemoteAdminAccess
  -Username` qualifies a bare name the same way.
- **`Test-RemoteAdminAccess` tells why an SMB test failed.** With `-Credential` or `-Username`
  it read the wrong field of the error, so access denied and bad credentials came back as "SMB
  error (0x80004005)" and an unreachable path never fell back to WMI. An existing connection to
  the host under other credentials (error 1219) is reported as untested and falls back to WMI,
  which logs on with the given credentials.
- **A migrated built-in Administrator is no SID history injection.** A cross-forest migration
  writes the SID of the source forest's Administrator (-500) into this domain's Administrator,
  as it does for the well-known groups; `Get-SIDHistoryInjection` accepted that only for groups
  and reported the Administrator as an injection. It is now the hint that asks about SID
  filtering; the same SID on any other account stays a finding.
- **AD CS templates whose rights could not be read in full are no longer called unchecked.**
  Their own settings are judged all the same; the note now reads "enrollment or write rights
  undecided".

## [2.16.0] - 2026-12-18

### Added

- **Group Policy read from another folder is reported.** A client reads `gpt.ini` and the
  content of a GPO from the folder `gPCFileSysPath` names, not from the GUID folder in SYSVOL.
  Whoever may write that folder decides what every computer in the policy's scope applies,
  without any right on the policy. `Get-GPOPermissions` classifies every content path: the
  domain's own SYSVOL path is the default; the SYSVOL share of a single domain controller is a
  hint where the policy is linked - it fails where that server is down - and a note where not;
  anything else - another server or share, another folder in SYSVOL, no network path - is a
  finding where the policy is linked and not wholly disabled, and a hint where it applies
  nowhere (`GPO_CONTENT_PATH_REDIRECTED`). The card names the path and who may write the
  folder. The SYSVOL folder of such a policy is no longer judged in its place, and a SYSVOL
  folder another policy is read from is not called orphaned.
- **Every GPO check reads a redirected policy where its clients read it**: settings, scripts,
  scheduled tasks, local groups, user rights, logon restrictions, the loopback mode, the GPO
  comment and the credential scan. Another folder in SYSVOL comes from the SYSVOL listing, a
  share on another host is read over SMB - only under the domain's name or one of its enabled
  computers, files up to 10 MB. A folder that is not read is named in the coverage note of each
  GPO section. The credential scan still reads the policy's own SYSVOL folder as well, since a
  password there is readable either way. Under `-OPSEC` only SYSVOL and NETLOGON on the domain
  controllers are read; `Get-GPOPermissions` takes `-OPSEC` of its own.
- **`Set-DomainGPO` writes where a GPO's clients read it.** Every content change and the version
  bump go to the folder `gPCFileSysPath` names, and the console names a redirected folder;
  `-Export`, `-Import` and the `-Remove*` switches follow it. Before, a change to a redirected
  GPO landed in a SYSVOL folder no client reads, while the command reported success. A redirect
  to a path adPEAS cannot reach over SMB is refused.
- **Certificates deployed through Group Policy are listed.** `Get-GPORegistrySettings` shows the
  certificates the Public Key Policies deploy - from `Registry.pol`, computer and user half, and
  from Preferences registry items - on a card of their own: store, subject, issuer, validity,
  intended purposes, public key, signature algorithm and thumbprint. Most of it is inventory. A
  hint where a certificate in a store that grants trust (trusted roots, third-party roots,
  intermediate CAs, Trusted Publishers) has an RSA or DSA key below 2048 bits or was signed by
  another certificate with MD5 or SHA-1, where a certificate in Trusted Publishers is
  self-signed, and where a certificate in the computers' Trusted Publishers is accepted as a
  signer of intranet updates. Purposes the policy restricts ("Enable only the following
  purposes") are applied: `intendedPurposes` shows what is left, and a root or intermediate CA
  left with no purpose is not rated, since every chain through it fails. The reach to a domain
  controller is marked only on a certificate that carries a hint, so the EFS recovery agent
  certificate every Default Domain Policy deploys stays an inventory row.
- **Four more settings that take back a Windows protection.** `Get-GPORegistrySettings` reports:
  - UNC hardening of SYSVOL or NETLOGON switched off (`NetworkProvider\HardenedPaths`). Mutual
    authentication and integrity both at 0 is a finding: an attacker in the network path can
    answer for SYSVOL or NETLOGON with policy files and startup scripts of their own, which run
    as SYSTEM, unless the client requires SMB signing itself. One of the two at 0 is a hint. An
    entry for a whole server and a 0 for other shares are not judged.
  - `DoNotEnforceEnterpriseTLSCertPinningForUpdateDetection=1`: TLS certificate pinning for an
    https:// update server switched off - a hint.
  - `AcceptTrustedPublisherCerts=1` ("Allow signed updates from an intranet Microsoft update
    service location"): an update from the intranet update server passes when any certificate
    in Trusted Publishers signed it, not only Microsoft - a hint. Publishing third-party updates
    through WSUS needs it.
  - Credential Roaming switched on (`DIMSRoaming` bit 0, user half): a hint with its own card,
    `REGISTRY_CREDENTIAL_ROAMING`. `Get-CredentialRoaming` sees only material that has already
    roamed and points to it.
- **dsHeuristics: characters 28, 29 and 31.** `Get-LDAPConfiguration` reads
  AttributeAuthorizationOnLDAPAdd (28), BlockOwnerImplicitRights (29) and
  DisableConfidentialAttributeEncryptionRequirements (31). 28 and 29 at their default only
  audit - a hint; switched off (2) a finding; the undocumented 3 is shown as unknown. Character
  31 lifting the encryption Windows Server 2025 requires for confidential attributes is a hint.
- **Exchange receive connectors that trust remote hosts as internal.** A connector with
  `ExternalAuthoritative` treats every host in its remote IP ranges as an internal sender: relay
  to any domain, any internal sender address, no credential. The connector's DACL does not show
  it, only bit 0x20 of `msExchSMTPReceiveInboundSecurityFlag` does. Such a connector is a finding
  when its ranges take every address or cannot be read, and a hint when they are restricted
  (`EXCHANGE_SMTP_CONNECTOR_EXTERNALLY_SECURED`).
- **Subnets assigned to no site are listed.** `Get-DomainInformation` counted them but named only
  subnets under a site. A client in such a subnet maps to no site: the DC locator does not
  prefer the domain controllers near it, Group Policy linked to a site does not reach it, and
  the domain controllers log Netlogon event 5807. A hint with its own card,
  `SUBNET_WITHOUT_SITE`.
- **Checks name the policies they did not read.** LDAP signing, channel binding and null
  sessions, SMB signing, the Kerberos policy and the authentication policies show which policy
  files they could not read. A posture rated secure from the policies that were read becomes a
  note when one that was not read may override it.
- **`Get-DomainObject -GlobalCatalog` and `Get-RootDSE`.** `-GlobalCatalog` sends the query to
  the forest's Global Catalog with the caller's search base and scope; without a reachable
  Global Catalog it returns nothing rather than an answer from the session's domain controller,
  which would read as "not found". `Get-RootDSE -Properties` reads attributes of the rootDSE.

### Changed

- **ESC15 is a hint.** What holds on every CA is the subject: a schema version 1 template that
  lets the enrollee supply it issues a certificate in the name of any account or host, for the
  purposes its own EKUs allow - a web server template, a TLS certificate for any server name.
  Adding Client Authentication through Application Policies works only on a CA without current
  updates, which LDAP cannot tell apart; the card names it as that reservation. A template that
  is ESC1 as well stays a finding.
- **ESC9, weak explicit certificate mappings and the KDC certificate binding policies are
  hints** (user decision). Domain controllers with the Windows updates since September 2025
  require a strong certificate mapping for Kerberos and no longer read
  `StrongCertificateBindingEnforcement`; the paths stay open on a domain controller without those
  updates and over Schannel. adPEAS cannot read the patch level over LDAP. The Schannel UPN
  mapping card stays a finding. The ESC9 card describes the UPN swap on an account allowed to
  enroll and shows how to read `CertificateMappingMethods` on the domain controllers.
- **Cards explain the mechanism instead of naming bugs.** Coercion is named by its protocol
  (MS-RPRN, MS-EFSR, MS-DFSNM); vulnerability and bulletin numbers are gone from texts,
  references and links, and references and tools named after a fixed bug are removed. The
  Netlogon allow-list card explains that listed accounts may set up a secure channel without
  secure RPC; its FindingId is now `REGISTRY_NETLOGON_ALLOWLIST`, so a JSON report written before
  2.16.0 shows that row without its card. The ESX Admins card names the host setting
  `esxAdminsGroupAutoAdd` instead of a release to install.
- **A check that SYSVOL left blind says so as a hint in every check.** The user rights, logon
  restriction, LAPS policy and SeMachineAccountPrivilege checks said it as a note.
- **The HTML and JSON reports name every item of a list of unread objects** - SYSVOL folders and
  files, redirected policies, unread security descriptors, names without an address, logon
  scripts. The console and the text report still show ten and count the rest.
- **A certificate template shows one list of writers**, `DangerousACEs`, the one ESC4 is decided
  on (user decision). `templateACL` is removed: it left out writers of single attributes and
  Deny entries, so the two lists could disagree on the same card.
- **Every account `Get-AdminPasswordNeverExpires` lists is a hint**, old passwords included
  (user decision): a password that never expires is an indicator, not a weakness on its own.

### Fixed

- **Accounts with a comma in their name.** The nested-membership search double-escaped the
  comma of `CN=Doe\, Jane`, and the in-chain match then found no group, so every account named
  "Last, First" read as a member of no group and as unprivileged however it was nested -
  `Test-IsPrivileged` feeds 28 checks. Elsewhere such a name was cut at the comma: member rows
  showed "Doe\", the BloodHound collector filed the user under a parent that does not exist, so
  its OU had no Contains edge to it and a GPO linked there reached no one in the graph, the
  source of an inherited ACE was not found, the LAPS checks grouped the computer under a
  non-existent OU, and the BitLocker and Protected Users checks named it "Doe\".
- **Membership in the forest root's groups counts from a child domain.** Enterprise Admins,
  Schema Admins, Enterprise Key Admins and Enterprise Read-only Domain Controllers exist in the
  forest root only; from a child domain a member read as ordinary, its by-design rights were
  reported as findings, and the admin checks never selected it. Their members are read once
  through the Global Catalog, and a child domain's group in them is resolved in that domain.
- **The privileged account filter asks for the BUILTIN groups.** Members of
  BUILTIN\Administrators and the operator groups reached the admin checks only through
  `adminCount=1`, which is missing until AdminSDHolder runs and after someone clears it.
- **A built-in account named without its domain is the member computer's own.** A policy that
  names "Administrator" rather than CORP\Administrator means, on a member computer, its local
  account. User rights and scheduled tasks reported it as the domain's Tier 0 account; they now
  show "Administrator (local account)" where the policy reaches member computers.
- **A logon denied to BUILTIN\Administrators gets a verdict**: on domain controllers it locks
  out the tier-0 accounts (a hint), on member computers it keeps the local administrators off.
- **An owner an OWNER RIGHTS ACE restricts is not reported.** An OWNER RIGHTS ACE (S-1-3-4)
  replaces the owner's implicit READ_CONTROL and WRITE_DAC. Eleven checks reported such an owner
  as able to rewrite the DACL. The texts say the owner may rewrite the DACL, not that it holds
  full control.
- **An Allow that a Deny cancels completely is not reported as access.** The rule of
  `Get-OUPermissions` - one earlier Deny for the same trustee covering every right, the object
  type and the reach of the Allow - now applies to `Get-DangerousACLs`, `Get-CriticalObjectACLs`,
  `Get-AddComputerRights`, `Get-AuthenticationPolicySilos`, `Get-DeletedObjectAccess`, the
  Exchange permissions model and the SCCM container (`Get-ObjectACL -ExcludeDenied`). A partial
  Deny, or one through a group, leaves the finding.
- **The owner of a gMSA or dMSA membership descriptor is no finding.** That descriptor is an
  attribute value, not the access check of an object: owning it grants nothing (measured).
  `GMSA_MEMBERSHIP_OWNER` and `DMSA_MEMBERSHIP_OWNER` are removed.
- **Pre-Windows 2000 Compatible Access with a create right on the computer container is
  reported.** By default the group holds read rights only; its members are often Authenticated
  Users or Everyone, who could then create computer accounts without the quota.
- **Computer owners and creators.** A computer created through the machine account quota is
  owned by Domain Admins, not by its creator (measured), so a quota computer owned by its
  creator has been re-assigned and is rated so. `Get-NonDefaultUserOwners` no longer shows
  creator rows: a user object records no creator.
- **Privileged accounts with a never-expiring password and `pwdLastSet` 0 are reported.** With
  DONT_EXPIRE_PASSWD set the domain controller forces no change at the next logon, and the old
  password keeps working (measured). The row reads "Unknown - no time recorded".
- **AS-REP roastable accounts leave out expired accounts**, which the KDC refuses like disabled
  ones (measured). Kerberoasting keeps them: service tickets are still issued.
- **A Fine-Grained Password Policy counts only the targets it applies to** - users and global
  security groups, nested ones included. A policy named on a universal group such as Enterprise
  Admins, on an OU or on a computer applies to none of them (measured); such targets are listed
  apart (`notAppliedTo`), and a policy named only on them is reported as unassigned.
- **SHA-2 `userPassword` values are named for their digest**; the unsalted SHA-2 schemes are a
  finding like `{SHA}` and `{MD5}`.
- **The PASSWD_NOTREQD secure line leaves the trust accounts out**, which carry the flag by
  design and are listed in a note above it.
- **Credential Roaming.** `msPKIRoamingTimeStamp` is shown as the time of the last change instead
  of its bytes, and an administrator who finds no roamed material is told the domain is clean
  instead of "not checked".
- **LAPS.** The LAPS checks read the computer half of a policy only and report a policy they
  could not parse. The coverage card notes that a policy not read may back the password up to
  Entra ID.
- **AlwaysInstallElevated is reported when two policies set its two halves** - the common
  deployment: one policy sets HKLM, another HKCU.
- **SMB signing settles Require and Enable separately** in the GPO precedence. A policy that set
  only Enable above one that requires signing overrode the requirement.
- **Group Policy Preferences local groups name their action** (Create, Replace, Update); a
  Restricted Groups line that empties a group no longer claims it removes the local
  Administrator from every group.
- **A scheduled task's start time is one instant with its date**, so `-UTC` and the HTML time
  switch convert it.
- **`Set-DomainGPO` keeps the text of policy files without a byte order mark.** Read as ANSI on
  Windows PowerShell 5.1 and saved as UTF-8, every non-ASCII character came back double-encoded,
  and an item with such a name could not be removed. `-Import` reads a backup as UTF-8.
- **GPO writes work when adPEAS is sourced from another script.** `Set-DomainGPO`,
  `New-DomainGPO` and the version bump failed there midway with "The term ... is not
  recognized".
- **`Get-CertificateAuthority -Identity` or `-Properties` connects to the domain it is given**;
  it searched the current session instead.
- **ASN.1 object identifiers decode and encode correctly for every arc.** `2.23.140.1.1` read as
  `3.23.140.1.1`, and an application policy OID for `Request-ADCSCertificate` from 2.48 on was
  written wrong or refused.
- **A weak certificate mapping card shows each mapping once.**
- **Delegation to a domain controller is recognised by any SPN it registered**, an alias or the
  DSA GUID of its replication service included. Resource-based constrained delegation to a
  foreign or unidentifiable SID is a finding.
- **Exchange.** The SMTP extended rights are looked up by cn, so receive connectors no longer
  read "Unknown"; Exchange groups are taken only from the Exchange OUs - in a child domain a
  namesake group was taken for the Exchange one; with no server found the line reads "No
  Exchange server found in this domain".
- **SCCM** names site codes without a management point as a likely central administration site,
  instead of deriving a site type from the client installation code.
- **The null session section no longer rates RestrictAnonymous on domain controllers**, where it
  has no effect (measured). `Get-GPORegistrySettings` still reports it for the machines a policy
  reaches.
- **Times parse independently of the host's culture** (a Thai host read the year as 1483), and
  the krbtgt password age no longer drops out for a `pwdLastSet` of 0.
- **A card is ranked and filed by its own finding.** Every user-rights card was ranked as
  SeDebugPrivilege and every domain root ACL card as DCSync, whatever they carried. An
  unprotected tier-0 account is filed under its own remediation.
- **The domain and Kerberos headlines rise to a row a trigger colours**, such as a forest
  functional level below 2016 or a widened ticket lifetime.
- **Texts say what the checks do.** The computer password cards name their thresholds and
  parameters, three checks say what they could not evaluate when they fail, and the
  descriptions of the trust, domain and GPO registry checks promise only what they show.
- **The share hunt reads as many files as its limit allows**, the last one included.

## [2.15.0] - 2026-12-03

### Added

- **Who controls the accounts that can take over the domain.** `Get-DangerousACLs` has a second
  section. For every account outside Tier 0 that holds DCSync, GenericAll, WriteDacl, WriteOwner
  or ownership of the domain object - in a hybrid domain usually the `MSOL_` account of Entra ID
  Connect - it reads who may take that account over: its owner, and whoever holds full control,
  GenericWrite, WriteDacl, WriteOwner, the password reset or a write on `msDS-KeyCredentialLink`
  or `servicePrincipalName`, inherited ACEs included. A holder group is examined down to its
  members, and for an `MSOL_` account also the Entra Connect server its description names. On
  that server a write on `msDS-AllowedToActOnBehalfOfOtherIdentity` or `dNSHostName` counts too.
  A helpdesk group with the password reset on the OU of the `MSOL_` account is now a finding
  (`DOMAIN_TAKEOVER_HOLDER_CONTROL`). Account Operators, who control every unprotected account by
  default, are counted in one line, a hint while the group has members; the Exchange service
  groups are listed only with `-IncludePrivileged`. The DCSync row of an `MSOL_` account names
  its Entra Connect server and tenant.

### Fixed

- **Password spray missed a correct password an account must change.** `Invoke-PasswordSpray`
  read `KDC_ERR_KEY_EXPIRED` (23) as a failure, although the KDC sends it only after the
  pre-authentication checked out. An account whose password had expired or had to be changed at
  next logon - a shared default password, for example - was hit and then dropped. Such accounts
  are now valid: "password expired - change required", counted as "Valid, expired" and written to
  the output file, for plaintext passwords and NT hashes alike. The connection error for 23 says
  the credentials are valid.
- **Logon restrictions judged Tier 0 by Domain Admins alone.** `Get-GPOLogonRestrictions`
  credited a deny only for Domain Admins or a group Domain Admins is a member of; a Tier 0 built
  on its own group inside the domain's Administrators was not counted. Tier 0 now follows the
  definition `Get-ProtectedUsersStatus` uses and is judged per account through its token. The
  verdict reads "Keeps N of M tier-0 account(s) off member computers", and the conclusion names
  the accounts no policy denies.

## [2.14.0] - 2026-11-30

### Added

- **`-NoSecrets` keeps hashes and passwords out of the reports** (#18). `Invoke-adPEAS
  -NoSecrets` requests no Kerberoasting or AS-REP roasting ticket, so no hash is extracted; the
  accounts are listed and rated as before. Every credential a check finds - GPP, VNC, Winlogon,
  unattend and registry passwords, script lines, LAPS passwords, gMSA NT hashes, BitLocker
  recovery passwords, Unix passwords - is reported and rated as without the switch, its value
  `(withheld by -NoSecrets)` on the console and in the text, HTML and JSON reports. A free-text
  attribute or a command line that holds a password is withheld as a whole, and a report rebuilt
  from the JSON rates as the scan did. With `-OutputAppend` the findings kept from the previous
  run are withheld too; the BloodHound collection is left as it is. `Get-KerberoastableAccounts`
  and `Get-ASREPRoastableAccounts` take `-NoSecrets` on their own.
- **`Set-DomainGroup` changes the scope and adds members by SID.** `-SetScope
  Global|Universal|DomainLocal` converts through Universal where AD requires it and sets the
  group back when the second write is refused; `-AddMember` takes the SID of a trusted domain,
  and the domain controller creates the foreign security principal. A refused change names the
  membership rule of the target scope.

### Changed

- **`-OPSEC` is one rule instead of a list of checks** (#18): adPEAS connects to no host but the
  domain controllers and asks them for nothing but LDAP and SMB to SYSVOL and NETLOGON - no
  Kerberos ticket beyond its own logon, no DNS query beyond finding them. The checks that read
  every object - owners, descriptions, outdated computers, LAPS configuration, the BloodHound
  collection - run under `-OPSEC`, since they only read the directory. Scripts in SYSVOL and
  NETLOGON are read on the domain controllers, under the domain's name or a domain controller's
  own (logon scripts were skipped altogether); a script on any other server is listed as not
  checked.

### Fixed

- **`-OPSEC` logged on to CAs and Exchange servers.** The web enrollment of every active CA and
  the HTTPS endpoints of every active Exchange server were probed, up to four NTLM logons per
  endpoint. Under `-OPSEC` each host is named as not probed.
- **A refused Kerberoast ticket was reported as a missing TGT** (#18). Every failure of the
  Windows ticket request arrives under the same .NET text, which was read as "No valid Kerberos
  TGT in cache" - also for an SPN the KDC does not know (SSPI `0x80090303`) and for a KDC nobody
  could reach. The error now follows the SSPI status, says whether a TGT is in the ticket cache,
  and keeps the status and the SSPI message.
- **An empty Netlogon allow-list was a Critical finding.** "Domain controller: Allow vulnerable
  Netlogon secure channel connections" defined without an account (`=1,""`) lets nobody in; the
  security descriptor is read now, and a finding shows the SDDL and the accounts it allows
  (`AllowedAccounts`). Domain-relative SDDL aliases are resolved against the scanned domain, not
  the scanning host's.
- **Loading adPEAS overwrote the caller's variables.** After `Import-Module .\adPEAS.ps1`,
  dot-sourcing or `IEX`, `$sid`, `$name`, `$key` and a dozen others held values from adPEAS'
  lookup tables; they are left alone now. The attack steps of "Account Supports Only RC4 for
  Kerberos" lost the `$krb5tgs$23` hash prefix.

### Removed

- **The `-OPSEC` switch of `Get-PasswordInDescription`, `Get-NonDefaultUserOwners`,
  `Get-NonDefaultComputerOwners`, `Get-OutdatedComputers` and `Get-LAPSConfiguration`.** They run
  under `-OPSEC` now; a standalone call that still passes `-OPSEC` fails with a parameter error -
  drop the switch.

## [2.13.0] - 2026-11-28

### Added

- **TGT delegation across a trust is reported.** `Get-DomainTrusts` writes `tgtDelegation` on
  every trust another forest or domain extends to this one, where the setting has an effect
  (inbound or bidirectional, outside the forest, not quarantined). With
  `CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION` (`netdom /EnableTGTDelegation:Yes`) a user of this
  domain hands a usable TGT to every host with unconstrained delegation on the other side - a
  finding with its own write-up, `TRUST_TGT_DELEGATION_ENABLED`.
- **ESC13 finds writable issuance policies.** ESC5 reads each issuance policy object - an ACE on
  one policy, an inherit-only ACE of the OID container and the owner of a policy, none of which
  the container's ACL shows. Whoever may write `msDS-OIDToGroupLink`, `msPKI-Cert-Template-OID` or
  a template's `msPKI-Certificate-Policy` can link a policy to a group; the template is ESC13 then,
  with an `IssuancePolicyWriters` row.
- **ESC3 covers schema version 1 targets and Any Purpose agents.** A certificate with the Any
  Purpose EKU, or none, co-signs as an enrollment agent, and a version 1 template accepts any
  agent's request. Where a non-privileged principal can obtain an agent certificate, every
  version 1 template that can log on and is open to non-privileged enrollment is an ESC3 target.
- **A check that cannot finish says where it failed**: its error line ends in the function and
  line that raised the error, `[at ConvertFrom-LDAPAttribute, adPEAS.ps1:41482]` - the file name
  only, since reports are shared.
- **Item-level targeting of a scheduled task is shown** (`itemTargeting`): one line per
  condition with its AND/OR and NOT. Not evaluated - whether a computer matches is decided on the
  computer - and the texts say "the computers in scope its item-level targeting selects".
- **`Get-GPOLogonRestrictions` counts the member computers a conclusion holds for**: "Domain
  Admins are denied the local logon on member computers" is Secure only where the policies reach
  every enabled member computer - a domain link all of them, an OU that blocks inheritance stops a
  link that is not enforced. Otherwise a hint with the count, and a note on the rest.
- **`Get-LAPSCredentialAccess` reads the DSRM password** Windows LAPS backs up on a domain
  controller (`msLAPS-EncryptedDSRMPassword`), and its history.
- **`Get-DomainInformation` lists read-only domain controllers**, marked as such, and decodes the
  trust attributes `0x100`, `0x800` and `0x1000`; a reserved bit is named by its value.
- **The credential search knows more languages.** "wachtwoord", "mot de passe", "contrasena",
  "senha", "haslo", "losenord", "adgangskode", "salasana" and "heslo" with a value are found in
  descriptions and deleted objects. `Get-CredentialExposure` reads JScript and Windows Script File
  logon scripts (`*.js`, `*.wsf`) in SYSVOL and NETLOGON.
- **`Invoke-ShareHunt` counts the active computers that do not run Windows** - a Samba server, a
  NAS - in a note (`ComputersNotWindows` in the export), and says when the session's credential
  reached LDAP only: without a Kerberos session the shares are read as the Windows account adPEAS
  runs as.
- **New cards of their own**: orphaned `adminCount=1` accounts (`OrphanedAdminCount`), the
  privileged accounts that hand their TGT to hosts with unconstrained delegation
  (`DelegationExposedAccount`), explicit permissions on computer objects (`ComputerObjectACL`),
  one object per read-only domain controller in `Get-RODCPasswordReplication`, and the domain
  accounts of SQL Server, SCCM and SCOM as objects with the hosts their SPNs name.

### Changed

- **Every card has one headline as heavy as its heaviest object.** In the HTML report the line
  above a card's first object is its headline and the lines before it are fine print. Across all
  checks, what was not read or not listed now stands above the headline, the headline counts the
  objects under it, and no line stands between or after them; a second topic under the same
  sub-header is a card of its own with its own title and help.
- **The severity order is Finding > Hint > Secure > Note everywhere**: a card that holds one
  yellow item is yellow, where one secure line used to turn a card of hints blue.
- **A finding a check rates down stays down.** Where a check knows a finding is only a hint here -
  no issuer trusted for authentication, a machine inside its ESU window, an expected PKI holder,
  a dormant policy - the rows of that object are no longer coloured red under a yellow headline.
- **Severities that now follow from the state they rate:**
  - SMB server signing `Disabled` and `Optional` mean the same to SMB2 and SMB3: a hint on the
    row of a policy, a finding where they are in force on the domain controllers or weaken
    signing where they win.
  - LDAP signing and channel binding that no policy sets on the domain controllers are a finding:
    they keep the OS default, which before Windows Server 2025 requires neither. On the row of a
    single policy, "Not Configured" stays a hint.
  - A two-way trust inside the forest is no `TRUST_BIDIRECTIONAL` finding; parent-child and
    tree-root trusts are two-way by design.
  - A password reset delegation that reaches no privileged account is a hint
    (`-IncludeAllOUs` reads the privileged accounts to tell the two apart).
  - Write access to `msDS-AllowedToDelegateTo` alone is a hint: the domain controller accepts it
    only from a holder of SeEnableDelegationPrivilege.
  - The relay Exchange setup grants Authenticated Users on Default, Client Frontend and Client
    Proxy is a note - it is how mail clients submit.
  - A read-only domain controller whose machine password is not rotated is a hint of its own,
    not a DCSync credential.
  - A privileged account that requires a smart card is graded by the age of its password: its NT
    hash rolls only when the password expires.
  - A disabled Tier-0 account outside Protected Users is a hint of its own, outside the coverage.
  - A password policy card takes the colour of its worst row; a lockout threshold above 10 has a
    yellow row, and a fine-grained policy with such a row is listed "with a setting to review".
  - A broad group that may enroll is red only beside a red ESC row of the same template.
  - Group Policy Creator Owners is no longer expected on a GPO; IIS_IUSRS on
    SeImpersonatePrivilege is accepted on member servers; the default members of BUILTIN\Users
    count as covered where the default names Users.
  - A local group item that only removes members, and a local group replaced by Tier 0 principals
    only, are notes; a scheduled task registered disabled is a note that says what it would do.
  - A Windows LAPS policy that backs the password up to Entra ID is a hint, not "completely
    non-functional", where Active Directory has no LAPS schema.
  - `isTreatAsExternal` is a finding only where it weakens SID filtering - a forest trust this
    domain extends.
  - A member of an operator group with reversible encryption is named with its operator group,
    not under the card that calls the credential worth the domain.
- **`Invoke-adPEAS -InactiveDays` reaches the checks it is documented for**:
  `Get-InactiveAdminAccounts` and `Get-OutdatedComputers` measure against it - 90 days by default.
- **ESC13 needs a logon EKU.** The group's SID reaches a ticket only through a PKINIT logon, and
  the KDC refuses a certificate without an authentication EKU (measured).
- **ESC4 rests on a writer the scope does not expect.** With `-IncludePrivileged` the expected
  writers are listed as hints, and a template with no other writer is counted apart.
- **`Get-SCOMInfrastructure` lists management servers only**: a computer with the Health Service
  SPN alone is an agent and counted.

### Fixed

- **Checks stopped on any object with a `sIDHistory` value** with "A parameter cannot be found
  that matches parameter name 'SIDBytes'" (#17). The collector's `Convert-SidToString` replaced
  the attribute conversion's helper in the single-file build, since v2.5.0;
  `Get-SIDHistoryInjection` failed exactly when it had something to report.
- **A read that failed was reported as absent or clean.** Across more than twenty checks an empty
  or failed read closed on a Secure verdict or "not found": owners, PKI containers and templates,
  certificate mappings, gMSA membership, RODC lists, SCCM, Exchange servers and connectors, RBAC
  links, AD FS, the Guest account and sites, credential roaming, Unix passwords, privileged group
  members, BitLocker escrow and more. Each now says what was not read and gives no clean verdict
  over it; a SYSVOL folder that could not be read is named on every path, not only when nothing
  was found.
- **An inherited Deny cancelled any inherited Allow.** Windows evaluates a DACL in order, and an
  Allow the parent OU passes down precedes a Deny of the domain root. Delegations of that shape
  were dropped. The note on cancelled delegations counts only what would have been reported, and
  an inherited pair once.
- **A trusted forest's Domain Admins counted as this forest's.** A well-known RID made a principal
  privileged whatever domain issued it; the forest's domain SIDs are asked of the Global Catalog.
- **A name was resolved on the scan host first**: a bare "Administrator" in a task or user right
  became the scan host's own account. Only well-known SIDs are taken from the host now.
- **A folder name with brackets was read as a wildcard** in the SYSVOL cache, the credential scan
  and `-Path` mode, and the files beside the subfolders of `scripts\` were never listed. A UTF-8
  file without a byte order mark decoded as ANSI on Windows PowerShell 5.1.
- **A GPO whose computer configuration is disabled won the per-setting contest** for LDAP and SMB
  signing and the Kerberos policy; a policy overridden everywhere was listed as weakening SMB
  signing; a policy on one OU hid what the other member computers get.
- **A site link counted as reaching member computers only**, so a site policy that denies Domain
  Admins the logon locked them out of the domain controllers in that site unnoticed.
- **Members by the primary group of a nested group were missed** in five places, and Protected
  Users status never saw a domain controller, a gMSA or such a member of a Tier-0 group.
- **Owners of managed service accounts were not read**; `Get-NonDefaultComputerOwners` reads them
  now. The owner of the CA object is checked like an ACE holder. A non-default owner whose object
  could not be read back is named instead of dropped.
- **A computer or a DN containing "OU=Microsoft Exchange Security Groups" passed as an expected
  member of an Exchange group**, so a computer account created under the machine account quota in
  Exchange Windows Permissions stayed yellow.
- **Rights that grant control were missed**: WriteProperty through the User-Account-Restrictions
  property set (RBCD onto a computer), WriteDacl and WriteOwner on CN=Deleted Objects,
  CreateChild on the domain object, CreateChild for Authenticated Users on the computer container,
  and the domain controllers as targets of an altSecurityIdentities write.
- **Rights that grant nothing were reported**: an autoenrollment right alone, Self and the
  extended rights on a GPO (the `DANGEROUS_ACL_GPO_EXTENDED` card is removed), a variable or
  `Read-Host` as the value of a password assignment, and a command line that only deletes in a
  directory every user may write.
- **Scripts and tasks were judged at the wrong file**: a script run from a share or NETLOGON was
  taken for one inside the policy store; a group as the principal of a task counted as a
  privileged account; LOCAL SERVICE and NETWORK SERVICE were called SYSTEM.
- **Counts and names**: a LAPS password readable through two generations counted twice; the
  forest root was named as the parent of every domain; a CA object without a DNS host name was a
  bare line; an escaped comma cut OU and policy target names; `NET USE` in upper case went unseen;
  "Password: see KeePass" was a finding and "Password never expires" a mention; any account named
  HealthMailbox was left out of the owner check.
- **`Get-KerberoastableAccounts` skipped hash extraction** on a session of the logged-on Windows
  user.
- **Rows on real findings rendered grey** where a check did not set the property their colour
  comes from - LAPS reads, OU and password reset delegations, BitLocker and credential roaming
  reads, AdminSDHolder and CA objects.
- **Help and card texts described checks that do not exist**: ESC2, ESC14 under Full Enforcement,
  standalone CAs, client LDAP signing, "weaker than the domain default" for fine-grained policies,
  and fifteen switches `Get-Help` did not list.

### Removed

- `Get-DangerousOUPermissions -CheckType LAPS`: it dropped every LAPS finding and called the OUs
  clean. `Get-LAPSPermissions` reports those rights.

## [2.12.0] - 2026-11-22

### Added

- **`Invoke-adPEAS -UTC` shows a scan in UTC.** The console, the text report and the HTML
  report write every time as `2026-07-15 12:00:00 UTC`, to set a report beside tools that log
  in UTC. The switch applies to that one scan; `Get-DomainUser` and the other queries
  afterwards show local time again. `Convert-adPEASReport -UTC` rebuilds the reports of an
  earlier scan in UTC from its JSON export.
- **The HTML report switches between UTC and the scan host's local time.** A button beside
  "Times" in the header. "Local" is the zone of the host that ran the scan, with the offset of
  each value, on whichever machine the report is opened.
- **The JSON export records the scan's start and the scan host's time zone.** New fields
  `ScanStart`, `TimeZone` (the zone with its daylight saving rules) and `TimeDisplay`. The
  export is UTC throughout, texts included, whatever the scan showed.
- **Without `-Domain`, a credential connects to the computer's domain.** `-Domain` is now
  optional for `-Credential`, `-Username`/`-Password`, `-NTHash`, `-AES256Key`, `-AES128Key`
  and `-Certificate`: left out, the domain this computer is joined to is used, read locally
  rather than through the DC locator, so a computer in no domain is told exactly that.
  Windows authentication keeps the domain of the logged-on user; `-Kirbi` and `-Ccache` still
  require it.
- **The text report starts with `Scan started: <time>`**, which also separates one
  `-OutputAppend` run from the next.

### Changed

- **Every time names its zone beside the value:** `2026-07-15 14:00:00 UTC+02:00`, with the
  offset of that value. 2.11.0 named one offset in the report header, taken when the report
  was written, and every value from the other half of the year was an hour off against it; a
  screenshot of a single card named no zone at all. The "Time Zone" row of
  `Get-adPEASSession` is gone - the times say it themselves.
- **Times that showed as a bare date keep their minutes and zone** - certificate validity,
  the krbtgt password change, LAPS and gMSA expiry and the like - because the date itself can
  differ between zones. End-of-support dates stay calendar dates and are never converted.
- **A scheduled task time without a zone reads `(client local time)`**, as in
  `Daily at 03:00 (client local time)`: it is the clock of each client the task runs on, not
  a moment that can be converted.
- **`Convert-adPEASReport` names the original scan.** The console, the text report, the HTML
  header ("Scan Date", "Report Built") and the JSON it writes again carry the time of the
  scan instead of the time of the conversion, and the reports show the scan host's local time
  on whichever machine they are rebuilt.
- JSON exports from before 2.12.0 hold texts without a zone. Those texts do not switch in the
  HTML report, and comparing such an export with a new one reports those lines as changed
  once.

### Fixed

- **A second `Invoke-adPEAS` with connection parameters keeps its report.** Given connection
  parameters while the session of an earlier run was still open, the new connection cleared
  the run's setup along with the old session: the text report ended at the connection, the
  JSON held no findings and no HTML report was written. The first scan of a session was never
  affected.
- **`Invoke-adPEAS -Credential` without `-Domain` names its reason.** It ended in
  "CONNECTION FAILED - see error messages above" with nothing above it; a refusal at
  parameter binding now says why.
- **A report rebuilt from JSON rates ages as at the scan.** Ages were measured from the time
  a report was drawn: a January export rebuilt in June moved a password from hint to finding
  or called an account inactive that was active at the scan.
- **`Compare-adPEASReport` compares scans from different time zones.** It compares the UTC
  texts of both exports, so a scan in one zone and a scan in another no longer differ in every
  line that holds a time.
- **`Get-DomainUser -AccountExpired` and `Get-DomainObject -AccountExpired` return the expired
  accounts.** They returned none: the converted expiry was compared with a raw FILETIME read as
  ticks since year 1.
- **Durations keep their days.** Session duration, TGT time left and the clock skew of a
  `KRB_AP_ERR_SKEW` message counted hours of the day only; the skew read "-00:00:00".
- **An imported ticket no longer reports a clock skew.** Its age was taken for the skew, and
  every ticket older than five minutes was flagged.
- **kirbi ticket times are read as UTC.** They were read as local time: east of UTC an
  expired ticket counted as valid, west of UTC a valid one as expired.
- **KRB-CRED exports carry the KDC's times.** They wrote the moment of the export as authtime
  and "renewable for seven days" for a ticket issued without renew-till. Missing times are now
  derived from the known ones and written only when present.
- **Password policy ages are no longer rounded half to even.** A maximum age of 12 hours read
  "Disabled (Never expires)" and was rated as that weakness; 1.5 and 2.5 days both read
  "2 days".
- **Exchange is still supported on its last day of support**, as Windows already was.
- **`Set-DomainGPO` writes the start of an immediate task as GPMC does** (`%LocalTimeXmlEx%`),
  not as the operator's wall clock without an offset.
- **KeyCredentialLink entries from Entra ID keep their creation time.** They store it as
  `DateTime.ToBinary`, not as FILETIME.
- **`Invoke-ShadowCredentialOperation` names the zone of the creation time.** It printed the
  local time with " UTC" behind it.
- **A finding imported without a readable timestamp no longer stops the next export**, and
  PowerShell 7 keeps the zone of an imported timestamp.

## [2.11.0] - 2026-11-17

### Added

- **`adPEAS.exe`, a console executable.** A further way to run adPEAS, not a second code
  base: the executable is the Windows PowerShell console host with the readable build
  embedded, loaded into the global scope at start - the same as `Import-Module .\adPEAS.ps1`
  at a prompt. Prompt, tab completion, history and PSReadLine are the console host's own.
  Without arguments it stays at the prompt; with arguments (`adPEAS.exe Invoke-adPEAS -Domain
  ...`) it runs them like `powershell.exe -Command` and exits with their exit code. It needs
  Windows PowerShell 5.1 and carries the version and, with `-License`, the license of the
  build it comes from. It is published as a release asset only, not on `main`.
- **`Get-ComputerInitialPassword` finds computer accounts still on their creation password.**
  A computer account created in advance gets its first password from the tool that creates
  it: ADUC with "Assign this computer account as a pre-Windows 2000 computer" and
  `net computer /add` set the computer name in lowercase, `dsadd computer` sets none - an
  empty password that logs on over NTLM. A join replaces it, so the risk is the account that
  was never joined. The check selects enabled computer accounts without `operatingSystem` and
  `dNSHostName` and reports `Never set - empty password` (finding), `Unchanged, in use` and
  `Unchanged, never used` (hints). It reads only and makes no logon attempt.
- **`Invoke-PasswordSpray -ComputerDefault` tests that default password.** One Kerberos
  attempt per account, with the name in lowercase, without `$` and cut to 14 characters.
  With `-Auto` the accounts are the ones `Get-ComputerInitialPassword` reports as unchanged,
  under the same lockout protection as users; with `-UserList` the names given. Accounts that
  never had a password set are not tested - they have no Kerberos keys. A hit sets
  `logonCount` and `lastLogon`, a miss raises `badPwdCount`.
- **`Invoke-PasswordSpray` sprays NT hashes.** `-NTHash` and `-NTHashList` test an NT hash as
  the account's RC4 key (Overpass-the-Hash), exactly like a password. A KDC that refuses RC4
  still checks the RC4 pre-authentication: a wrong hash answers `KDC_ERR_PREAUTH_FAILED`, the
  right one `KDC_ERR_ETYPE_NOSUPP`. Accounts for which the KDC refuses RC4 whatever the key -
  Protected Users members among them - are found beforehand and left out, and an
  `ETYPE_NOSUPP` answer is confirmed with a random wrong hash before the hash is reported as
  valid. `-UserList` also takes one account name or a comma-separated list.
- **`Get-adPEASHelp` names every check by its command, and searches.** The Checks section
  lists each check by the command that runs it, per module, in scan order - read out of
  `Invoke-adPEAS`, so it cannot list a check the scan does not run. `Get-adPEASHelp -Search
  <word>` lists the checks and commands whose name, title, module or description match. The
  command list gained `Get-GPOLinkage`, `Get-LAPSGPOConfig`, `Build-CompletionCache` and the
  `ConvertFrom-*` decoders.
- **An encrypted LAPS password names its decryptor.** The blob names the principal it is
  encrypted for, and that part is readable without any right: `msLAPS-EncryptedPassword` now
  reads `[Encrypted for CORP\LAPSReader - Updated: ...]` (the SID where the name does not
  resolve), and each history entry names its own. `Get-LAPSCredentialAccess` puts a
  `Decryptor` row per principal under each line about passwords it did not open.
  `Get-LAPSPermissions` lists the decryptor the GPO configures (`ADPasswordEncryptionPrincipal`,
  Domain Admins by default).
- **`Get-LAPSCredentialAccess` takes pipeline input.** `Get-DomainComputer | Get-LAPSCredentialAccess`
  tests the computers piped in, in one run and in batched queries. An empty pipeline tests
  nothing and says so, rather than falling back to the whole domain.

### Changed

- **gMSA and dMSA no longer list the password readers twice.** The line "Non-privileged
  password readers: ..." repeated the `msDS-GroupMSAMembership` row, which already shows each
  reader coloured by its verdict.

### Fixed

- **Delegated LAPS read rights are recognised in every forest.** A LAPS attribute's
  schemaIDGUID is assigned by the forest that creates it, and adPEAS compared ACEs against a
  fixed table - where the GUIDs differed, only blanket reads (All Properties, GenericAll)
  were found. The GUIDs are now read from the schema once per session; `Get-LAPSPermissions`
  says so when they cannot be read, rather than reporting a clean result.
  `Set-DomainObject -ExtendedRight ReadLAPSPassword` writes Read Property plus Control Access
  on the attribute - a confidential attribute stays unreadable with Read Property alone.
- **A LAPS password the account may decrypt is reported, wherever it was decrypted.**
  `Get-LAPSCredentialAccess` decides by the bound account's token groups whether it may open
  a blob: they hold the SID the blob is encrypted for, which a domain controller checks
  before it hands out the key. Where Windows then did not decrypt it, the computer was only
  counted on a green note. Such computers are now listed and rated like a password that was
  read - a finding for an account that is not privileged, expected for one that is - with
  the reason on each.
- **LAPS decryption is not tried on a host outside any domain.** Windows requests the key
  only on a domain member; from a workgroup host every blob failed with
  `NTE_DECRYPTION_FAILURE`, whoever may open it. The check reads the join status once and
  names the host as the reason. From a domain member of any domain, a Kerberos session of
  `Connect-adPEAS` decrypts as the bound account.
- **A LAPS decryption is no longer credited to the bound account without its groups.**
  Whether Windows opens a blob depends on the logon session, not on the LDAP bind - a key
  cached for the Windows user opens it too. When the token groups cannot be read, the
  encrypted passwords are now counted as not tested instead of decrypted. A failed decryption
  reports Windows' own error code by name, instead of always "requires domain-joined system".
- **The encrypted-blob card no longer claims a failed decryption.** On the computer rows of
  the other checks and in `Show-Object` it described a decryption that was never attempted;
  it now describes the read right on the blob and who can open it.
- **A deleted principal is no gMSA reader and no RBCD delegate.** SIDs of the scanned domain
  that no longer resolve were findings - "non-privileged password access", "still holds the
  delegation" - though a SID is never issued again. The directory is now asked what such a
  SID stands for: an account that holds it in `sIDHistory` is judged as that account, and
  nothing at all is a deleted principal, shown as `<SID> (deleted)` - or, to an account that
  is not privileged, "deleted, or not visible to this account". gMSA and dMSA list stale
  readers on a hint line of their own; an RBCD entry of only deleted or inert principals is a
  note. A SID of another domain stays a finding.
- **Every directory time is local time, and the report names the offset.** `whenCreated`,
  `whenChanged` and several FILETIME values (`msLAPS-Updated`, the KeyCredentialLink times)
  came out in UTC without a marker, beside others in local time, and the BitLocker check
  printed local time with " UTC" behind it - one card showed the same moment an hour apart.
  All are local now; the HTML report, the diff report and the session summary name the
  offset once. Older JSON exports are read back the same way. Protocol times (Kerberos, NTLM,
  PAC) stay UTC.
- **`Show-Object` shows a raw binary attribute as one row.** A byte array fetched with `-Raw`
  vanished when it held two or more zero bytes, and was printed one row per byte otherwise.
  It is now one `[binary, N bytes]` row, coloured by its triggers - a readable
  `msDS-ManagedPassword` stays a finding.
- **A computer account without a password reads "Never set".** With `PASSWD_NOTREQD` and
  `pwdLastSet` 0, as `dsadd computer` creates it, its `pwdLastSet` row read "Never - must
  change at next logon", a user's box.

## [2.10.2] - 2026-11-15

### Added

- **`Invoke-HTTPRequest -TestEPA` logs on as an identity the caller names.** Run by hand, the
  EPA probe takes exactly one of `-Credential`, `-Username` with `-Password` or `-NTHash`,
  `-UseSession` (the account of the adPEAS session) or `-UseWindowsAuth` (the current Windows
  logon). Without one it lists these forms and connects nowhere - the current Windows logon is
  never sent to a host unasked. A user name without a domain logs on in the target's domain;
  the result names the account in `EPAIdentity`.

### Fixed

- **Extended Protection is measured with a real logon.** The probe sent random credentials in
  an NTLMv1-shaped message and read the 401 - but IIS answers every failed logon the same way,
  with or without a channel binding, so every Exchange and AD CS endpoint offering NTLM came
  out `[EPA: Undetermined]`. Its one shortcut, MsvAvFlags 0x02 in the challenge, is a client
  flag a Windows server never sends. The Exchange and AD CS checks now log on to each NTLM
  endpoint up to four times as the session's account, each over a TLS connection of its own:
  with the channel binding, without the binding pair, with a foreign binding and, where a
  binding went unverified, naming another host. The verdict is `Required`, `Accept`,
  `Service binding` or `Off`. The identity is the session's password or NT hash (own NTLMv2
  response, also for a `-ForceKerberos` session) or, for a `-UseWindowsAuth` session, the
  Windows logon through SSPI - which always sends a binding and reads `Required` and `Accept`
  both as `Enabled`. A key, certificate or ticket session has nothing to answer NTLM with; its
  endpoints stay undetermined.
- **Accept and service binding are hints, not relay findings.** IIS `tokenChecking` Allow
  (`[EPA: Accept]`) rejects the zero binding a Windows client sends without a channel, so a
  coerced Windows machine cannot be relayed; the Proxy flag with an SPN list
  (`[EPA: Service binding]`) refuses a logon made for another host name. Neither is reported
  as ESC8 or as the Exchange relay finding. Allow with Proxy had read as `Off`.
- **AD CS enrollment over plain HTTP is probed too.** Without a channel only service binding
  protects it; an HTTP endpoint reading `[EPA: Service binding]` is a hint instead of a
  finding, unless it also offers Basic.
- **Exchange OAB and REST API are probed.** `/oab/` and `/api/` were not checked at all; they
  are listed with their EPA state like the other endpoints.

## [2.10.1] - 2026-11-12

### Added

- **`Invoke-S4U`, S4U from a secret or a TGT, beyond the two fixed recipes.** It runs on
  the same core as `Invoke-ConstrainedDelegation` and `Invoke-RBCD` and adds what they could
  not do. Without `-TargetSPN` it performs S4U2Self alone: a ticket for the impersonated
  user to the service account itself, encrypted with that account's key, so
  `-AlternateService` (a full SPN here) turns it into a ticket to any service of the
  account - for a computer account, `cifs/<host>` as an administrator. `-Ticket` takes the
  service account's TGT as a .kirbi or ccache, file path or Base64, instead of a secret;
  account and realm come from the ticket. `-EvidenceTicket` takes a forwardable service
  ticket from the user to the service account in place of S4U2Self - constrained delegation
  without protocol transition, where the KDC's own S4U2Self ticket is not forwardable.
  `-ResourceBased` for RBCD, `-PTT`, and `-OutputKirbi`, which also writes each substituted
  ticket. A request that cannot be served fails before the first Kerberos request. Listed
  in `Get-adPEASHelp`, documented in docs/08.

### Changed

- **The documentation matches the current tool.** Every user-facing document under docs/
  was checked against the code: wrong parameters, outputs, error texts and examples are
  corrected, and the functions added since 2.0 are documented - the offensive helpers, the
  Set-module syntax tables, the authentication methods and the troubleshooting texts.

### Fixed

- **S4U2Self works against a domain controller.** The PA-FOR-USER checksum was computed as
  a bare HMAC-MD5 of the data. MS-SFU defines it as the keyed checksum -138 with key usage
  17, keyed with the TGT session key, and the KDC answered every S4U2Self with
  KRB_AP_ERR_MODIFIED - `Invoke-ConstrainedDelegation` and `Invoke-RBCD` had not worked
  against a real KDC.
- **RBCD written by adPEAS takes effect.** `Set-DomainComputer`/`Set-DomainUser -AddRBCD`
  and `Invoke-RBCD`'s auto mode wrote each principal with the generic bit GenericAll
  (`GA`). The KDC honours no generic bit in `msDS-AllowedToActOnBehalfOfOtherIdentity`, so
  the entry granted nothing and S4U2Proxy failed with KDC_ERR_BADOPTION. The entry now
  carries `0x000F01FF` (`CCDCLCSWRPWPDTLOCRSDRCWDWO`), the mask
  `Set-ADComputer -PrincipalsAllowedToDelegateToAccount` writes. An existing `GA`-only entry
  for the same principal is rewritten instead of being reported as already present.
- **S4U tickets are usable whatever keys the target has.** The KRB-CRED labelled the session
  key with the ticket's encryption type, so a target with RC4 keys only - which still gets
  an AES session key - received an unusable ticket. The SPN also went in as one name
  component without the ticket's flags and times, and `-AlternateService` rewrote the
  KRB-CRED but not the service name inside the ticket.
- **RBCD entries that grant nothing are reported as inert.** An entry with generic rights
  only names a principal and lets it delegate nothing, yet the check rated it like a working
  one - a broad group on it made the row a finding, a domain controller as the resource did
  the same - and the BloodHound collector drew an `AllowedToAct` edge for it. Such an entry
  is now shown as `<name> [inert: generic rights only]`, its principal is not assessed, a
  descriptor of such entries only is a note, and the collector draws no edge. A domain
  controller whose descriptor lets nobody delegate, inert or empty, is no longer reported as
  a delegation target.
- **`Set-CertificateTemplate -Import` no longer asks for `-Identity`.** The import restores
  the templates named in the backup file and never read `-Identity`, which was mandatory
  anyway; every other operation still requires it, with a clear message.
- **`Get-adPEASHelp` lists the commands that exist.** It offered `Invoke-S4U` while that was
  only a file name, and two internal back ends of `Set-DomainUser`/`Set-DomainComputer`;
  it also missed `Get-DomainWriteAccess`, `Get-DomainDNSZone`, `Get-DomainDNSRecord`,
  `Move-DomainObject`, `Get-Hash`, `Invoke-PortScan`, `Convert-adPEASReport` and
  `Compare-adPEASReport`.
- **`Connect-adPEAS` describes its NTLM path correctly.** It is an explicit NTLM bind on the
  LDAP connection; the help called it a logon impersonation. An example that bound via
  SimpleBind with an NT hash is replaced - SimpleBind takes a password.
- **`Get-DomainGPO -ShowLinkedOU` without `-Identity` warns** instead of being silently
  ignored.

## [2.10.0] - 2026-11-11

### Added

- **`Get-DomainWriteAccess`, what an account may write in the directory.** A Core function
  for the question an assessment keeps asking: which objects can this account change, with
  which right, and through which of its groups. Without `-Identity` it evaluates the account
  adPEAS is bound as; with `-Identity` any user, computer, managed service account or group.
  The token is the account's SID and sIDHistory, its groups through member links, its
  primary group with that group's nesting, and Everyone, Authenticated Users and This
  Organization with the groups their foreign security principals are in. Every ACE is read
  as the access check reads it: in DACL order, an inherit-only ACE does not apply, an object
  ACE grants on what it names - the object's own class included - a property set covers the
  attributes the schema puts in it, SELF counts on its own object and OWNER RIGHTS on
  objects it owns, and the owner holds WRITE_DAC unless an OWNER RIGHTS ACE replaces that.
  For the bound account the domain controller is asked as well
  (allowedAttributesEffective, allowedChildClassesEffective, sDRightsEffective, computed
  with the real token): a row it confirms is marked 'ACL, directory', one it contradicts is
  left out and counted, one only the directory knows is added. A right on something the
  object cannot hold - an attribute its class lacks, a child class the schema does not
  allow - is set aside. The default view keeps the rights over the whole object and the
  single rights that are a known step to control; `-All` adds everything else. Tab
  completion for `-Identity` and `-SearchBase`; documented in docs/06.
- **`Get-GPOLogonRestrictions`, which logons Group Policy denies, and to whom.** A deny
  logon right takes one kind of logon away and wins over every right that would allow it,
  so it belongs to neither side of the user rights comparison. The check reads the five
  deny rights from each policy's GptTmpl.inf and reports, per policy, what it denies to whom
  and whether it reaches domain controllers, member computers or both. Domain Admins - or a
  group Domain Admins is a member of - denied a logon on member computers, and the local
  administrator accounts (S-1-5-114, S-1-5-113, or the account by its name) denied there,
  are Secure. A broad group denied, or Domain Admins denied on domain controllers, is a
  lockout and a hint. Across the policies that apply, a hint says when none keeps Domain
  Admins off the local and Remote Desktop logon of member computers, and when none keeps
  the local administrator accounts off the network logon.
- **`Get-GPOUserRightsAssignment` counts the rights it does not judge.** They were dropped
  without a word. One note now counts them, and `-IncludeUnknown` lists them per policy
  file.
- **`Get-RODCPasswordReplication` names who administers a read-only domain controller.**
  The principal in managedBy on an RODC's computer object is an implicit member of that
  server's Administrators group, and of no other (MS-ADTS 6.1.1.3.2) - and administrator
  there holds every secret the server has cached and the keys of its krbtgt account. The
  check read each RODC's password replication policy, but neither who administers the
  server nor who may change that. It now reports a principal outside Tier 0 in managedBy, a
  broad group there as such, and every principal outside Tier 0 that may write managedBy
  and so make itself the administrator: the owner, GenericAll, GenericWrite or a write of
  every property, a write of managedBy itself, WriteDacl and WriteOwner. Inherit-only ACEs,
  ACEs scoped to another attribute or a child class, SELF, CREATOR OWNER and the RODC's own
  account do not count; an explicit Deny of the write cancels a write grant but not
  WriteDacl or WriteOwner. A managedBy that cannot be resolved and an ACL that cannot be
  read are said so instead of counting as clean.
- **`Get-GPOScheduledTasks` says when and how often each task runs.** The check saw that a
  task had a trigger, but not what the trigger said. The Trigger row now carries one line
  per trigger: the time, the interval in days, weeks or months, the weekdays and months, a
  repetition with its interval and duration, a random delay, the start and the end - read
  from both file formats. The trigger times of a v1 task are UTC by the file format and say
  so; a start boundary that is a preference variable such as `%LocalTimeXmlEx%` is shown as
  such. An immediate task, and a task whose trigger is its own registration, runs when the
  policy applies and again at every Group Policy refresh, because preference items are
  rewritten at each refresh - unless the item is set to apply once, which the line then
  names. A disabled task and a task without a trigger say so too.
- **GPO findings carry the comment of their policy.** The comment an administrator writes
  on a policy in the Group Policy Management Console says what the policy is for, which no
  other row of a finding can. It is kept in GPO.cmt in the policy's SYSVOL folder, readable
  by every authenticated user, and is now a gpoComment row on all eight GPO object types,
  one entry per line of the comment. A policy without a comment, a GPO.cmt that cannot be
  read and SYSVOL out of reach give no row: a comment changes nothing about where a policy
  applies, so it is never reported as unknown.
- **`Get-CredentialExposure` reads the comment of a policy.** `*.cmt` was not on its list -
  comment.cmtx, which holds the comments on single settings, was taken for the policy
  comment - and GPO.cmt is UTF-16LE without a byte order mark, which Windows PowerShell 5.1
  read as ANSI with a NUL after every letter, so no pattern could have matched. The files
  the scan greps are now decoded by their byte order mark, and UTF-16LE without one is
  recognised by its NULs; the SYSVOL scan, the custom path and `Invoke-ShareHunt` share the
  reader. A comment written mostly in a script beyond U+00FF, such as Cyrillic or CJK, is
  not recognised by the scan. The German "Passwort:" is an assignment now, next to
  "Kennwort:".
- **Group Policy Preference items carry their description and are scanned for
  passwords.** adPEAS read none of the free text an administrator writes on a preference
  item: the Description on its Common tab, a scheduled task's own description, and the
  description a local user or group item writes to the account. `Get-CredentialExposure`
  runs the patterns of a script line over each of these texts and names the item and the
  field a match came from; a GPP password finding shows the Description of its item.
  `Get-GPOScheduledTasks`, `Get-GPOLocalGroupMembership` and `Get-GPORegistrySettings` show
  the Description of an item, and a task its own description, as a row on the finding.

### Changed

- **Finding cards name NetExec instead of CrackMapExec and link their tools.** Three cards
  still named CrackMapExec, which NetExec replaced, and NetExec itself - named on ten
  cards - had no link. Four links of the tool map pointed to repositories that were gone
  or had moved (PingCastle, SharpGPOAbuse, PXEThiefy, ConfigManBearPig). The map now links
  46 tools the cards named without a link, among them bloodyAD, SharpSuccessor, pre2k, the
  potatoes and SharpDPAPI; tools built into Windows and descriptions such as "Manual
  review" stay plain text. Process Hacker is called System Informer, two "PowerSploit"
  privilege modules that do not exist became SeBackupPrivilege, and each tool keeps one
  spelling. Seventeen cards showed a Tools section holding a single "-"; it is hidden now.
- **The default TGS-REQ offers AES256, AES128 and RC4, in that order.** RC4 first gave
  every connection ticket an RC4 session key. Kerberoasting asks for RC4 explicitly and is
  unchanged.

### Removed

- **Kerberoast, AS-REP roasting and reversible encryption drop their summary lines.** Four
  lines counted, below the list of accounts, how many of them are privileged or in
  Protected Users. Each such account already carries a row with the reason, its own
  severity and its own card, and the section severity comes from those rows. A line
  carries no card, so in the HTML report it stood as plain text below the objects - "1 of
  them is/are privileged".

### Fixed

- **SMB signing on member servers is a finding when no policy requires it.** The posture
  of the member computers appeared only when every signing policy was linked to the Domain
  Controllers OU, and it was a hint once the domain controllers required signing. The HTML
  report ranks Secure above Hint, so the SMB signing card of a domain whose domain
  controllers required signing and whose member servers did not was blue - over the
  servers an SMB relay goes to. A domain-wide policy that set client signing alone made the
  posture disappear altogether. It is now shown whenever no linked and enabled policy
  outside the Domain Controllers OU requires server signing, and it is a finding. Its
  values are what a member computer in an OU without a signing policy of its own gets: the
  policies at the domain root and on its site, by precedence, or the Windows default. A
  policy that requires signing on an OU keeps the posture away; one that weakens signing
  is still listed on its own.
- **`Get-CredentialExposure` reads every form a VNC password is stored in.** A password
  longer than eight characters is stored as several DES blocks, and the pattern accepted
  exactly one: such a value fell through to a generic registry row that printed the whole
  blob as the password. Any whole number of blocks is decrypted now, and nothing is
  returned unless every character of the plaintext is printable. RealVNC Server stores a
  salted hash instead, from 6.11.0 on wherever its own encryption is enabled; such a value
  carries a hint of its own instead of being dropped or printed as a password - nothing is
  recovered from it, but it says that the machines the policy reaches run a VNC server
  that authenticates against one shared VNC password rather than a Windows account. The
  card for a password found in a script no longer claims VNC values, which it outscored and
  reported where no script held a password.
- **A version 4 certificate template's key settings are read, not printed.**
  msPKI-RA-Application-Policies holds the application policies an enrollment agent's
  certificate must carry below schema version 4, and in a version 4 template without
  CT_FLAG_USE_LEGACY_PROVIDER a string of name-type-value triplets that holds the
  template's key settings, with the policies, if any, nested inside (MS-CRTD). Such a
  template printed its whole triplet string as the value of its RAApplicationPolicies row.
  The value is now split by its shape: the policy row holds policies, resolved to their
  names, and disappears for a template that has none. The key settings get a row only where
  one of them is outdated - an MD2, MD4, MD5 or SHA1 request hash, DES, RC2 or RC4 as the
  symmetric algorithm, or a symmetric key below 112 bits - with a card that separates the
  request hash, which proves that the requester holds the private key, from the algorithm
  that wraps an archived private key. 3DES, which Windows writes wherever AES-256 was not
  chosen, is not reported. ESC3 detection is unaffected by either form.
- **`Get-OutdatedComputers` places Windows 11 LTSC machines on builds 26200 and 26300.**
  Both are the 24H2 platform with a feature enablement package on top, so they are LTSC
  2024 - the build number rises, the edition and its support date do not - and they were
  reported as an operating system the lifecycle table cannot place. The IoT Enterprise
  LTSC editions were dated with the Enterprise LTSC row of the same release, although they
  run on a ten-year lifecycle: Windows 11 IoT Enterprise LTSC 2024 is supported to
  2034-10-10, not 2029-10-09, and Windows 10 IoT Enterprise LTSC 2021 to 2032-01-13, not
  2027-01-12. They have rows of their own now.
- **`Get-GPOUserRightsAssignment` names a dropped default holder once.** A policy that
  reaches domain controllers and member computers is measured against both default sets,
  and every default holder it dropped came out twice in RemovedFromDefault.
- **`Get-AuthenticationPolicySilos` marks an empty result as a note.** The lines saying
  that no silo or policy is configured carried no marker, unlike every other check that
  finds nothing.

### Security

- **A pass-the-ticket session no longer falls back to the Windows logon running adPEAS.**
  After importing its tickets adPEAS bound with Negotiate and no credential. When Windows
  could not use the imported ticket - for instance because a VPN's DNS server answered for
  the domain - Negotiate fell back to NTLM with the credentials of the Windows logon
  running adPEAS: the tester's own account went to the target's domain controller, and
  adPEAS reported "Wrong username or password" for an account whose ticket the KDC had
  just issued. The Kerberos flow, PKINIT, Kirbi/Ccache import and the GC connection of such
  a session now bind with the Kerberos package alone (`Connect-LDAP -KerberosOnly`), which
  fails on the client and sends nothing; `-UseWindowsAuth` stays on Negotiate. A failed
  Kerberos-only bind is reported as "Kerberos ticket not usable" with its reason, and for
  LDAP error 82 with a hint at the system DNS. A Kerberos error without a KDC error code is
  no longer titled "Invalid credentials".

---

## [2.9.0] - 2026-10-28

### Added

- **`Get-DeletedObjectAccess`, a check of the Deleted Objects container.** With the AD
  Recycle Bin enabled, a deleted object keeps every attribute for its deleted object
  lifetime - 180 days by default - and no check that reads live objects saw it. Of the
  deleted objects the scanning account may read, the check reports those that hold a
  credential in a free-text attribute, with the patterns of `Get-PasswordInDescription`
  (now shared as `Get-CredentialTextMatch`), or a value in a Unix password attribute, on a
  card of their own: such an object cannot be edited, only recycled. It says whether the
  account reads deleted objects as a member of Administrators or through a delegation on
  the container - by default only SYSTEM and Administrators may list it, and a domain user
  sees nothing of it (measured). Where the container's ACL is readable, it names the
  principals outside Tier 0 that may list it, a broad group as a finding. Exchange setup
  grants Exchange Servers and Exchange Trusted Subsystem the right (measured); they are
  hidden like Tier 0 unless `-IncludePrivileged`.
- **`Get-CriticalObjectACLs` reads the head of the configuration partition.** Its
  inheritable ACEs reach the PKI containers, the sites and the partitions container below
  it, and Reanimate-Tombstones on it is the right a restore of an object deleted from the
  configuration - certificate templates and certification authorities among them - is
  checked against. adPEAS read neither; Reanimate-Tombstones was checked on the domain
  object alone. The check now reports an owner, full control, a write or DACL right, all
  extended rights or Reanimate-Tombstones there outside Tier 0. By default only Enterprise
  Admins and SYSTEM hold them, through full control (measured). The schema head is left
  as it was: schema objects cannot be deleted, so there is nothing to restore.
- **`Get-DomainObject` and `Invoke-LDAPSearch` can return deleted objects.** `-IncludeDeleted`
  sends the show-deleted control (1.2.840.113556.1.4.417). Without it the directory answers
  as if deleted objects and the Deleted Objects container did not exist - a base search on
  the container returns noSuchObject. What comes back is still subject to access checks:
  List Contents on the container, and read access on each deleted object.
- **`Get-AuthenticationPolicySilos`, a check of authentication policy silos and
  authentication policies.** adPEAS did not read either, so an account a silo confines
  looked the same as an unprotected one, and a silo that restricts nobody went unnoticed.
  The check reports a silo or directly assigned policy in audit mode, a silo without a
  policy or without an enrolled account, incomplete enrollment - the KDC applies a silo only
  to an account that is assigned to it and listed among its members (MS-KILE 3.3.5.4),
  and Windows accepts either half alone (measured) - the built-in Administrator, which
  Windows always exempts, sign-on and service conditions that admit a broad group such as
  Domain Computers, and write access to silos and policies outside Tier 0. Lifetimes are
  shown in minutes and conditions as SDDL. Everything lives in the configuration partition
  and is readable by a domain user (measured).
- **`Get-AuthenticationPolicySilos` reads whether the domain controllers support claims and
  Kerberos armoring.** A sign-on or service condition can only be evaluated by a KDC that
  knows the device a request comes from and its claims, which takes "KDC support for
  claims, compound authentication and Kerberos armoring" at Supported or above. Where a
  policy sets a condition, the check reads EnableCbacAndArmor and CbacAndArmorLevel from
  the Registry.pol of every GPO, decides the values in force on the domain controllers the
  way the LDAP and SMB signing checks do, and reports the level and the GPO it comes from -
  or, as a hint with a card of its own, that the domain controllers do not support it.
  The note that called this "not checked" is gone. The client half of the setting is per
  machine and is not read.
- **`Get-ProtectedUsersStatus` says whether a silo or policy applies to a Tier-0 account.**
  Protected Users and an authentication policy silo are two halves of one protection, and
  whether a silo applies cannot be read off the account. A Tier-0 account linked to a silo
  or a policy now carries a row each - enforced, audit only, no policy, not applied (half
  an enrollment), superseded by the silo, or exempt as the built-in Administrator. Nothing
  changes for an account without such a link, and without one the silos are not read.

- **The OU permission check knows delegated Managed Service Accounts (Windows Server 2025).**
  A dMSA receives the group memberships and keys of the account it is paired with, and its
  creator owns it - so whoever may create one turns write access to any account into that
  account's privileges and keys. The check printed such a delegation as a bare GUID and
  rated it Medium, like a user or a group (measured). It now names the class, rates it
  High like a computer, and the finding opens a card of its own. The CreateChild card says
  that "All Objects" includes the class wherever a domain controller runs Windows Server
  2025.
- **`Get-ManagedServiceAccountSecurity` checks delegated Managed Service Account links.**
  A dMSA names the account it replaces, and once that account names the dMSA back, a
  Windows Server 2025 KDC issues the dMSA tickets with the account's group memberships and
  hands over the account's keys. The links are read from the replaced account, because a
  domain user can read that one: the dMSA class grants Authenticated Users nothing by
  default, and measured as a domain user a dMSA returns its DN and no attribute. Reported:
  a pairing outside a regular migration - the account still enabled after completion, or
  no migration state at all - as a finding; a link the account does not return, and a
  privileged account replaced by a dMSA, as hints; migrations started or completed as
  notes. The section appears only where the schema has the dMSA class.
- **`Get-ManagedServiceAccountSecurity` checks who may use each delegated Managed Service
  Account.** msDS-GroupMSAMembership names who may request a dMSA's ticket, and after a
  migration that ticket carries the replaced account's group memberships. The check judges
  the descriptor the way it judges a gMSA's password readers - privileged accounts,
  operators and the hosts that run the service are expected, anyone else is a finding, a
  broad group a critical one - and reports an owner of the descriptor who is not
  privileged. The gMSA analysis moved into helpers both use; its output is unchanged. A
  domain user cannot read a dMSA, so the section appears only where the scan can.

### Removed

- **`Set-DomainUser -PasswordCantChange` and `-ClearPasswordCantChange`.** Both wrote the
  `PASSWD_CANT_CHANGE` bit (0x0040) into `userAccountControl`, where it has no effect:
  "User cannot change password" is a Deny ACE on the User-Change-Password right for
  Everyone and SELF. The switches never changed what they claimed to, and rebuilding them
  on the ACL was not worth it - the setting only stops an account from changing its own
  password, while a reset still works, so it has no use in an attack. A script that still
  passes either switch now fails with a parameter error instead of silently doing nothing.

### Fixed

- **`Get-PasswordInDescription` shows the attribute it names.** The check reads comment,
  adminDescription, the link and path attributes, extensionAttribute1-15 and
  msDS-cloudExtensionAttribute1-20, but the card's triggers covered description and info
  alone - and a row reaches the console only when a trigger colours it. So the line
  "Probable credential found in extensionAttribute5" stood over an object that did not show
  extensionAttribute5, and the reader had to look the value up elsewhere (measured). Every
  attribute the check reads now carries the card's triggers, the link and path attributes
  the assignment tier only, as in the check.
- **The Reanimate-Tombstones card describes the right as Microsoft does.** It said the
  right brings a deleted object back "bypassing the Active Directory Recycle Bin". It is
  the right every restore of a deleted object is checked against, a restore from the
  Recycle Bin included, and it restores nothing alone: the holder also needs write access
  to the deleted object and the right to create an object of its class in the container it
  is restored to (Microsoft, Restoring Deleted Objects). The card says so, says what comes
  back with the Recycle Bin enabled - the SID, the password and the group memberships -
  and names the event a restore logs (5138).
- **`Get-DomainUser -GMSA` finds delegated Managed Service Accounts (Windows Server 2025).**
  A dMSA derives from computer, not from the MSA class, and carries an objectCategory of
  its own, so neither the managed service account query nor the computer query found one.
  Every check that asks for managed service accounts - constrained, unconstrained and
  resource-based delegation, AS-REP roasting, the RODC password replication check and the
  BloodHound collector - was blind to dMSAs, although a completed migration copies the
  SPNs and delegation settings of the account it replaces onto the dMSA. Measured: on a
  schema without the class the added term matches nothing, costs nothing and raises no
  error.
- **A delegated Managed Service Account in a privileged group is reviewed like a gMSA.**
  `Get-PrivilegedGroupMembers` filed a dMSA as a computer - it derives from computer
  directly - so it was counted as one and left out of the ACL review of privileged
  accounts. It is counted as a dMSA now, reviewed, and a write to its
  msDS-GroupMSAMembership reads "may allow itself to use the account". The certificate
  mapping check's query for protected accounts also asks for the dMSA class: neither
  objectCategory=computer nor the MSA classes match one.
- **The OU permission headline counts only the OUs where the reported accounts hold
  rights.** It counted every OU with any finding, including those where only an Exchange
  service group holds rights - a group the check hides without `-IncludePrivileged` and
  lists on a line of its own with it. Exchange setup writes its ACEs high in the tree, so
  in a domain with Exchange one delegation on one OU read "in 5 OU(s) and 8 container(s)"
  (measured).
- **The risk score no longer lists modifiers for a locked-out account or an expired
  password.** The report script multiplied a card by 0.3 for `LOCKOUT` and by 0.7 for
  `PASSWORD_EXPIRED` in `userAccountControl`. The DC never stores either bit there - both
  are computed into `msDS-User-Account-Control-Computed` - so neither modifier ever fired,
  while the scoring documentation listed both. They are removed. The documentation also no
  longer lists `NOT_DELEGATED`, which the script deliberately does not apply.
- **A scan without Domain Admin rights names every Fine-Grained Password Policy.** It found
  the policies only through their assignments and said a policy assigned to nobody stays
  invisible. Measured as a domain user: a one-level search below the Password Settings
  Container returns the name of every policy, without its attributes - the one assigned
  to nobody included. The check now lists the container as well; a policy without a
  readable target reads "assigned to no user or group this account can read", which
  covers both a policy assigned to nobody and one assigned only to objects the account
  may not read. The settings stay unknown, as before.
- **A Fine-Grained Password Policy assigned to nobody no longer shows red rows.** The
  check names such a policy "assigned to no user and no group, and therefore not
  assessed", and its rows still hit the triggers of the domain policy: a weak, unassigned
  PSO printed its length, complexity, reversible encryption and lockout in red, and the
  HTML card read its severity and score from those rows. Its settings are now shown
  without a verdict.
- **`Set-DomainUser -PasswordExpired` and `-ClearPasswordExpired` change the password
  expiry.** Both wrote the `PASSWORD_EXPIRED` bit into `userAccountControl`, where the DC
  does not store it: it is computed into `msDS-User-Account-Control-Computed` from
  `pwdLastSet` and the maximum password age. `-PasswordExpired` changed nothing, and
  `-ClearPasswordExpired` read the stored value, so on an expired account it answered
  "already cleared". `-PasswordExpired` now sets `pwdLastSet` to 0. `-ClearPasswordExpired`
  reads the computed attribute and sets `pwdLastSet` to 0 and then to -1: the DC turns -1
  into the current time only over a 0, and answers -1 over an old timestamp with success
  while keeping the timestamp.
- **A gMSA password the scanning account can read is reported.** `Get-ManagedServiceAccountSecurity`
  asked for `msDS-ManagedPassword` with `Get-DomainUser -Identity <gMSA>` alone, whose
  base filter is persons that are not computers. A gMSA is a computer object, so the
  lookup matched nothing for every gMSA in every domain, and the check reported "Current
  user cannot retrieve any gMSA passwords" - as a secure configuration - to an account
  listed among the readers. It now searches the managed service accounts and shows the
  NT hash it reads.
- **The BloodHound export contains gMSAs and who may read their passwords.** A gMSA is a
  computer object with its own objectCategory, so neither the collector's user query nor
  its computer query found it: the export had no gMSA node, and none of the
  `ReadGMSAPassword` edges the collector builds from `msDS-GroupMSAMembership`. Managed
  service accounts - gMSA and standalone MSA - are now exported as users, the way
  SharpHound files them, with their edges.
- **A scan no longer aborts because the logged-on user has a TGT of its own.** The session
  check took the first unexpired TGT in the logon session's ticket cache. On a host whose
  own user acquires a TGT - domain-joined, or signed in to Entra ID - that one could come
  first, and the scan stopped with "Kerberos TGT client mismatch (TGT=<host user>,
  Expected=<scan account>)" while the scan account's TGT was in the same cache. It now
  judges the session by the scan account's TGT, from the session's realm.
- **The card of a decrypted Windows LAPS password shows the computer's attributes
  converted.** The computer comes from a raw query, and only its SID and GUID were
  converted: the card read `userAccountControl: 4096` and `pwdLastSet: 133839533787743374`.
- **Under PowerShell 7 every HTTPS endpoint read as not reachable.** Each HTTPS request -
  AD CS web enrollment, NDES, CEP/CES, the EPA probe, certificate submission over certsrv
  - accepted the server certificate through the script block `{ $true }`. PowerShell 7
  validates the certificate on a thread-pool thread, where a script block has no runspace
  to run in; the handshake failed, and the scan reported only the HTTP endpoints - a CA
  serving web enrollment over HTTP and HTTPS came out as `HttpsAvailable: False`, without
  the HTTPS endpoints and without their EPA result. Windows PowerShell 5.1 was not
  affected. The callback is now a compiled delegate that runs on any thread.

- **Dates read back from the JSON export are no longer shifted or raw.** Windows
  PowerShell 5.1 wrote a date into the export as `\/Date(<ms since 1970 UTC>)\/`, which
  drops whether it was local time, and pwsh 7 as an ISO string - which 5.1 then did not
  read as a date. A report rebuilt from the export (`-OutputAppend`,
  `Convert-adPEASReport`) therefore showed every logon and password time of a 5.1 scan
  shifted by the UTC offset, and 5.1 printed a pwsh 7 export's dates as
  `2022-04-26T17:01:58.8141482+02:00`. Both runtimes now write the same round-trip string
  and read it back as the date the live report showed. An export written by an earlier
  version is read correctly as well: its FILETIME and certificate dates in local time,
  `whenCreated`, `whenChanged` and `msExchWhenMailboxCreated` in UTC, as the live report
  shows them.
- **The JSON export no longer cuts a certificate's lists short.** A certificate's CRL
  distribution points, AIA and OCSP URLs lie one level deeper than the export's depth of
  5, so they were written as one space-separated string - silently under Windows
  PowerShell 5.1, with the warning "resulting JSON is truncated" after every module under
  pwsh 7.
- **A certificate's CRL, AIA and OCSP locations are read whole.** The certificate details
  shown for `userCertificate` and `cACertificate` cut each CRL distribution point at its
  first comma or space: an AD CS LDAP location such as
  `ldap:///CN=EXAMPLE-CA,CN=DC01,CN=CDP,CN=Public Key Services,...` came out as
  `ldap:///CN=EXAMPLE-CA`, and twice, because Windows prints it once as stored and once
  percent-encoded. The AIA and OCSP lists were always empty: they were parsed line by line
  from a rendering that is a single line. All three now hold the full URLs, each once.
- **An encrypted Windows LAPS password the scanning account can read is reported as
  readable.** `Get-LAPSCredentialAccess` only tries to decrypt `msLAPS-EncryptedPassword`
  when the account is a member of the principal the password is encrypted to, and it took
  that principal from the blob by looking for a binary SID. A real blob names it in its
  DPAPI-NG protection descriptor as text (`SID=S-1-5-21-...`), so the target was always
  empty, no decryption was ever attempted, and an account that could read every encrypted
  LAPS password was reported with "1 computer(s) have a LAPS password stored that this
  account may not read". The target is now read from the descriptor; the key encryption
  algorithm, a field that was never filled, is named as well.
- **The HTML card no longer prints raw objects among all attributes.** Three rows of the
  expandable attribute list showed what PowerShell makes of an object as a string:
  - `userCertificate` - `@{Subject=...; CRLDistributionPoints=System.Object[]; ...}`. Each
    certificate is now one line: `dc01.example.com - issued by EXAMPLE-CA, valid
    2026-09-29 to 2027-09-29 (Valid)`.
  - `msExchMailboxSecurityDescriptor` - `@{Owner=; ACEs=System.Object[]}`. It now shows
    the owner and one line per ACE, the rights named as Exchange names them:
    `Allow - NT AUTHORITY\SELF - FullAccess, ReadPermission` rather than
    `CreateChild,ReadControl`, which is what those bits mean in a mailbox descriptor.
  - `ActivityDetails` - `@{IsEnabled=True; IsActive=False; ...}`, the working object behind
    `activityStatus`. The row is gone; what it said is on the card already.

  The JSON export now keeps such an object as an object - it was written as an empty
  string - so a report rebuilt with `Convert-adPEASReport` shows the same lines. An
  attribute the report never shows, such as `nTSecurityDescriptor`, and pictures are still
  left out of the file.

---

## [2.8.0] - 2026-10-23

### Added

- **`Get-DomainUser -ResolveGroups` lists every group of an account.** `memberOf` holds
  only the groups whose `member` names the account: it never contains the primary group
  - Active Directory keeps that in `primaryGroupID` - and none of the groups those groups
  are nested in. The new switch adds `memberOfNested` with exactly those, each saying how
  it was reached: "Domain Users (primary group)", "Server Operators (via Tier1)". The
  nesting comes from one query per account with `LDAP_MATCHING_RULE_IN_CHAIN`, the
  primary group and its chain once per distinct primary group. The domain controller
  holds its own domain only, so the same is asked of the Global Catalog, which holds the
  universal groups of every domain of the forest: a group of another domain names it -
  "Enterprise Admins (contoso.com, via Tier0)" for an account of a child domain - and a
  group of the account's own domain that holds it only through such a group is found
  too. The Global Catalog connection is the one adPEAS already uses, on the session's
  domain controller or, failing that, the forest root. A nested privileged group is
  coloured like one in `memberOf`. Not found: domain local groups of other domains, whose
  members the Global Catalog does not hold, and groups of other forests.

- **`Get-DomainGroup -ShowMembers -Recurse` lists every member of a group.**
  `-ShowMembers` returns the DNs of the `member` attribute: the direct members only, and
  none of the accounts whose primary group the group is - Domain Users lists almost no
  one. `-Recurse` (which implies `-ShowMembers`) returns one object per member instead:
  direct members, the members of nested groups at any depth, and the accounts whose
  primary group is the group or one nested in it, each with `Membership` and the group
  that holds it in `Via` - "jdoe (via Tier1)", "svc (via Domain Users, primary group)".
  A foreign security principal is named by the account it stands for. The members and
  their links come from one `LDAP_MATCHING_RULE_IN_CHAIN` query on `memberOf`, and from
  the `member` attribute of every group of the chain: `memberOf` is not readable on every
  object - a domain user cannot read it on the foreign security principals of
  INTERACTIVE, IUSR or Enterprise Domain Controllers - and such a member would be
  missing. A member of another domain of the forest is looked up in the Global Catalog,
  opened only once the walk meets one: it names its domain - "Enterprise Admins
  (contoso.com)" in Administrators of a child domain - and a universal group there is
  followed to its members, back into the group's own domain too. Of a global group of
  another domain the Global Catalog holds no members, only `primaryGroupID`: the
  accounts whose primary group it is are listed, and a warning names the group. A member
  of another forest stays its foreign security principal. The help of `-ShowMembers`
  promised a formatted list with member types; it says what it returns now.


- **GPO findings say whether the policy reaches a domain controller.** In the seven GPO
  checks, each `LinkedOUs` entry that puts a domain controller in the policy's scope - the
  Domain Controllers OU, an OU above a domain controller, the domain root or the domain
  controller's site - is coloured as a hint, with a card saying what that means in the
  HTML report. Domain controllers are found where their computer objects are, and a
  container that blocks inheritance stops every link above it that is not enforced. A
  `reachesDomainControllers` row appears only where that could not be told - the domain
  controllers, the site of one or the security filtering could not be read; a link that
  reaches none is simply not coloured. The mark speaks of links and security filtering
  only; a WMI filter the policy names is shown in a row of its own. It is information and
  changes no severity.

- **Credentials found in SYSVOL say what their account is in the directory.** A new
  `accountInAD` row on every GPP password, AutoAdminLogon and `net use` credential says
  whether a domain account of that name exists, whether it is enabled, whether it is
  privileged and through which group, and whether its password was changed after the file
  was last written - which separates a password that may still work from one that is
  probably outdated. Names whose domain account is not the account they mean are named as
  what they are instead of being looked up: variables such as `%USERNAME%`, local and
  built-in accounts, names qualified with another domain or a computer, and every account
  in a `Groups.xml`, which sets local accounts on the computers. Without a directory
  session - a custom path scanned without `Connect-adPEAS` - the row is left out. It is
  information and changes no severity.

- **`Get-BitLockerRecoveryKeyAccess` says who else may read the recovery passwords.** The
  check answered for the account running the scan only, so a scan as an ordinary user
  ended with "No readable BitLocker recovery keys found" whatever a helpdesk group could
  read. A second section, *Delegated BitLocker Recovery Read*, now lists every principal
  holding a delegated read of `msFVE-RecoveryPassword` on the containers that hold
  computers - disabled ones included, since a recovery password stays valid for its disk -
  with the number of computers it reaches. The schema ships the attribute confidential and
  grants the recovery objects to Domain Admins and SYSTEM only, so a read takes
  `ReadProperty` and `ControlAccess` on the same objects; the two halves are combined per
  container, and the row says whether the read works today, is blocked by the confidential
  flag (a hint: live the moment the flag is cleared), or cannot be decided because the
  schema could not be read. Privileged principals are hidden unless `-IncludePrivileged`,
  which the check now takes and `Invoke-adPEAS` passes on. `Get-OUPermissions` has a new
  check type `BitLocker` for it; `Get-DangerousOUPermissions` leaves those rights to this
  check, as it does for LAPS and Credential Roaming.

- **`Get-ADCSVulnerabilities` judges the NTAuth store instead of only listing it.** Every
  issuer in `CN=NTAuthCertificates` may issue a certificate that logs on as any account.
  Each entry now carries an `EnterpriseCA` row - the Enterprise CA of this forest that
  holds the certificate, an earlier certificate of one that was renewed since, or none,
  which an Enterprise CA never leaves behind on its own: a third-party smart card CA, a
  standalone CA, or a removed one whose key may still exist. Such an entry, an expired
  one and one signed with SHA1 or MD5 is a hint, each kind is summed up in a line, and the
  section says when more than one CA is trusted. The Certificate Authorities are read
  once for this and the CA analysis; where they could not be read the row says Unknown.

- **`Get-PrivilegedGroupMembers` reads the DACL of the privileged groups AdminSDHolder does
  not protect.** It read the AdminSDHolder template, which SDProp writes onto the
  protected groups - and nothing read the groups SDProp leaves alone: DnsAdmins, Group
  Policy Creator Owners, Cert Publishers, the Exchange groups, and every group nested into
  a privileged group. A new section reports who may write their `member` attribute, use
  the Self-Membership validated write, change their DACL or owner, holds full control or
  owns them, with the same identity gate as the AdminSDHolder analysis. A holder is a
  finding where a group it can take over is worth the domain - DnsAdmins, ESX Admins, the
  Exchange groups, or a group reached from a tier-0 group - and a hint where every such
  group is operator-level: Group Policy Creator Owners, Cert Publishers, Remote Management
  Users, a group nested into Backup Operators. Which groups are unprotected is read from
  `adminCount`, not from a list - Microsoft counts Key Admins and Enterprise Key Admins
  among the protected groups. The groups read, and any that could not be, are one object
  at the head of the section. Account Operators control every unprotected group through
  the default security descriptor of the group class; that is said once, as a hint while
  Account Operators has members.

- **Who may write `msDS-KeyCredentialLink` is reported (Shadow Credentials).** No check
  asked it, although the card for a populated key credential said the ACL checks did.
  `Get-DangerousOUPermissions` now reports a delegated write of the attribute on an OU's
  users and computers; Key Admins and Enterprise Key Admins, which hold it by design for
  Windows Hello for Business, are rated as privileged and stay out of a default report.

- **AdminSDHolder is checked for the rights that take over the administrator accounts,
  and for its owner.** SDProp copies AdminSDHolder's descriptor onto every protected
  account as well as onto the protected groups, and the check asked only about full
  control and the member attribute. A write on `msDS-KeyCredentialLink`,
  `servicePrincipalName`, `altSecurityIdentities` or `userAccountControl`, the password
  reset right and "all extended rights" are now findings, each row saying what the right
  allows on every protected account, and a non-default owner of AdminSDHolder is named.
  The rows open a card of their own, which the member rows did not have. A trustee with
  several ACEs is reported once with all of its rights; the check used to keep the first
  ACE the descriptor returned, and the descriptor re-sorts them on load.

- **An account without Kerberos pre-authentication is said to make Kerberoasting possible
  without credentials.** Such an account lets anybody request service tickets in an
  AS-REQ, so with one of them every account with an SPN can be roasted by an attacker who
  holds no account at all. `Get-ASREPRoastableAccounts` names how many accounts that
  reaches, with a card of its own.

- **The Kerberos policy is read from the GPOs that set it.** `Get-DomainInformation` read
  the ticket lifetimes from the domain object, which does not carry them - so the row
  always said "Unknown" and the card for widened lifetimes could never appear. They now
  come from the `[Kerberos Policy]` section of the GPOs linked to the domain, per setting
  from the highest-ranked GPO that sets it; the service ticket lifetime and the tolerated
  clock skew are shown beside them, a lifetime of 0 is said to never expire, and every
  widened value is named in the verdict. The rows stay short: "10 hours (default)", "10
  hours (default, not set)" where no domain-linked GPO sets it, and a value off the
  default names the GPO that sets it - "12 hours (set by <GPO>)". The verdict names only
  the default each value is above, "EXTENDED - TGT lifetime above 10 hours".

- **Unconstrained delegation names the privileged accounts whose TGT those hosts
  receive.** A privileged user or managed service account that is neither marked
  "Account is sensitive and cannot be delegated" nor in Protected Users hands its TGT to
  a host with unconstrained delegation on every Kerberos logon to it.
  `Get-UnconstrainedDelegation` now lists those accounts after the hosts, as a finding
  with a card of its own, or says that every privileged account is protected - which
  still leaves a coerced domain controller's machine account, and the line says so.
  Protected Users counts from domain functional level Windows Server 2012 R2 on, the
  level at which it stops delegation.

- **Computer accounts with "Password Not Required" are reported.** `Get-PasswordNotRequired`
  asked for user accounts only. A computer account created ahead of its computer carries
  the flag until a computer joins the domain with it, and created as a "pre-Windows 2000
  computer" its password until then is the computer name in lowercase - a logon for
  anybody who can list the computer names. Enabled computer accounts with the flag that
  have never logged on are now a finding with a card of its own; one that has logged on
  is a hint.

- **New check `Get-ComputerPasswordAge`: active computers that do not rotate their machine
  account password.** A domain member and a Domain Controller change it every 30 days by
  default. An enabled computer that logged on within the last 30 days (`-ActiveDays`) but
  whose password is 90 days old or older (`-PasswordAgeDays`) has the change switched
  off - by policy, by a non-Windows join tool or as a clone - and its machine account key
  never ages out. Domain Controllers are a finding, since their key replicates the
  directory; other computers are a hint. It runs in the Computer module.

- **Computer accounts with the Domain Controller role that are not Domain Controllers are
  reported.** Whoever holds DS-Install-Replica on the domain object and may write a
  computer account's `userAccountControl` can set `SERVER_TRUST_ACCOUNT`, which moves the
  account's primary group to Domain Controllers and gives it their replication rights,
  without any server being promoted. `Get-InfrastructureServers` now also asks for
  computers whose primary group is Domain Controllers, compares every account with the
  role against the NTDS Settings objects in the configuration partition, and reports the
  ones without as a finding with a card of its own. Where the configuration partition
  cannot be read, it says so instead.

- **New check `Get-RODCPasswordReplication`: privileged passwords on read-only Domain
  Controllers.** For every enabled read-only Domain Controller it compares the allow list
  (`msDS-RevealOnDemandGroup`) and the deny list (`msDS-NeverRevealGroup`) with the token
  of every privileged account - recursive membership and the primary group, deny
  winning - and names the privileged accounts whose password the RODC may cache. It also
  names the privileged accounts whose secrets the RODC holds already
  (`msDS-RevealedUsers`), and a deny list that has lost the Denied RODC Password
  Replication Group. It runs in the Accounts module.

- **The Exchange Servers group is judged, and a role held through a group names its
  members.** `Get-ExchangeInfrastructure` read Exchange Servers only to find the servers;
  it now shows the group like the other Exchange service groups, so a member that is
  neither an Exchange server, a computer account, an Exchange group nor a privileged
  principal is a finding. Exchange Install Domain Servers, which setup puts into Exchange
  Servers from `CN=Microsoft Exchange System Objects`, counts as an Exchange group.
  `Get-ExchangeRBACAssignments` names the direct members of a group that holds one of the
  watched roles - for the role groups Exchange ships them on, such as Discovery
  Management with Mailbox Search, the membership is who actually holds the role.

- **SCCM-related groups name their members and report a broad group among them.**
  `Get-SCCMInfrastructure` counted the members of each group it finds by name and showed
  none of them. It now lists them - a foreign security principal by its resolved name -
  and asks once per group which of them is a broad group: Domain Users, Domain Computers,
  Authenticated Users or Everyone in such a group hands whatever SCCM access the group
  grants to every account they cover, a finding with a card of its own. What the group
  grants inside SCCM is not read; the site database records it, not Active Directory.

- **Passwords in registry values a GPO deploys are reported.** `Get-CredentialExposure`
  found the Winlogon password in a preference Registry.xml and nothing else a policy writes
  into the registry. It now reports every string value named like a password -
  `Password`, `ProxyPassword`, `ServiceAccountPassword`, `Pwd` - from Registry.xml and
  from the Administrative Template file Registry.pol, which no pass read for credentials,
  with hive, key, GPO and links and a card of its own. Numeric values such as
  `RequirePassword`, preference items switched off or deleting the value, and the
  Winlogon password, which keeps its own row, are left out.

- **New check `Get-CriticalObjectACLs`: control over the schema, the partitions container
  and the RID and infrastructure objects.** These four objects carry the schema, the
  naming contexts of the forest and two operations master roles, and no check read their
  ACLs. A principal outside Tier-0 - an operator group counts - that owns one of them,
  holds full control, write or DACL rights on it, holds the transfer right of the role it
  carries or all extended rights, or may write the RID pool of the RID Manager is a
  finding with a card of its own. It runs in the Rights module.

- **GPO links on sites and Block Inheritance on OUs are checked for who may set them.**
  `Get-CriticalObjectACLs` now also reads every site under `CN=Sites`: a principal outside
  Tier-0 that may write `gPLink` on a site can link a GPO that applies to every computer
  of the site, domain controllers included. The OU permission check reports a write on
  `gPOptions`, the other attribute the "Manage Group Policy links" delegation grants:
  whoever sets Block Inheritance on an OU switches off every non-enforced GPO linked
  above it, a security baseline at the domain included.

- **Explicit permissions on computer objects are reported.** `Get-NonDefaultComputerOwners`
  read the owner of every computer object and nothing else of its descriptor, so a
  write on `msDS-AllowedToActOnBehalfOfOtherIdentity` someone had put on a single
  computer - resource-based constrained delegation to it - went unreported, as did a
  shadow credential write, a password reset right or full control. It now lists, from the
  descriptors it already reads, every entry written on the object itself that gives a
  principal outside Tier-0 full control, a generic write, a write on every attribute or on
  the DACL, the right to take ownership, all extended rights (the LAPS password included),
  the password reset right, or a write on
  `msDS-AllowedToActOnBehalfOfOtherIdentity`, `msDS-KeyCredentialLink`,
  `servicePrincipalName` or `dNSHostName`. Inherited entries are left to the OU
  permission check, which reports them where the delegation is defined; the entries the
  computer class writes for its creator, the owner, SELF and the operators are not
  reported. `ConvertFrom-SecurityDescriptor` now carries `IsInherited`,
  `InheritedObjectType` and `PropagationFlags` on every ACE.

- **Who may take over a privileged account through its own DACL is reported.**
  `Get-PrivilegedGroupMembers` read the AdminSDHolder template and the DACL of the
  privileged groups it does not protect, but not the DACL of the privileged accounts: a
  password reset right on a DnsAdmins member, a key credential write on a managed service
  account in a privileged group or an OU delegation reaching an administrator whose
  account still inherits went unreported. A new step reads every privileged user and
  managed service account of the domain and reports, per principal and with the accounts
  it reaches, full control, a DACL or owner change, a write of every attribute, all
  extended rights, the password reset right, writes of `msDS-KeyCredentialLink`,
  `servicePrincipalName`, `altSecurityIdentities`, `userAccountControl`, `scriptPath` and
  `msDS-GroupMSAMembership`, and the owner - explicit and inherited entries alike. A holder
  is a finding where an account it can take over is in a group worth the domain, and a
  hint, under a yellow line of its own, where every one is in operator-level groups only,
  such as Group Policy Creator Owners. On an account AdminSDHolder protects, what the
  template grants is left to the AdminSDHolder step instead of being repeated per account.
  How many accounts were read, how many of them AdminSDHolder protects and which could not
  be read are one object at the head of the section. Account Operators, who control every
  unprotected account through the default security descriptor of the user class, are
  named once, in a short line. New card `PRIVILEGED_ACCOUNT_ACL`.

- **`Get-GPOScriptPaths` reads who may write a script that runs from outside the policy
  store.** A script in NETLOGON, in SYSVOL outside a GPO folder or on a file share follows
  the NTFS permissions of that file, not the GPO's, and the check said only that they
  were not checked. It now reads them over SMB. **This is a new outgoing connection: adPEAS
  connects, with the session's credentials, to the file servers such scripts name** - only
  to enabled computers of the domain, by the DNS name the directory records for them, or to
  the domain's own name; addresses and hosts the domain does not know are never contacted,
  and the new `-OPSEC` switch, which `Invoke-adPEAS -OPSEC` passes on, suppresses the
  connection entirely. A
  principal beyond the administrators that may write the script or its folder makes the
  script a finding in either context and is named in the new `scriptPathPermissions` row;
  a script in NETLOGON only administrators may change is a note, one on another server a
  hint, because that server's administrators decide what runs. A path that could not be
  read keeps its verdict and says why. The share permissions are not read.

- **New check `Get-LogonScriptPermissions`: logon scripts a principal beyond the
  administrators may change.** Windows runs the logon script an account's `scriptPath`
  names at every logon of that account, as that account, and nothing read who may change
  those scripts in NETLOGON. The check resolves the `scriptPath` of every enabled account,
  reads the NTFS permissions of each distinct script and of its folder over SMB with the
  same reader as the GPO checks, and reports a script a principal beyond the
  administrators may write - with the number of accounts that run it and the privileged
  ones among them by name. A local path is not read; `-OPSEC`, passed on by
  `Invoke-adPEAS -OPSEC`, reads nothing. It runs in the Accounts module.

- **The reach of a GPO takes its security filtering into account.** A computer applies a
  policy only if its token holds a principal granted the Apply Group Policy right on the
  policy object and none denied it; by default Authenticated Users hold it. The domain
  controller reach of the GPO checks and the `affectedComputerCount` of
  `Get-GPOPermissions` read the links alone, so a policy linked at the domain root but
  filtered to a group of file servers was said to reach the domain controllers and every
  computer. Both now read who may apply the policy - one query for every policy object
  per session - and judge each computer by its own SID, its primary group, the groups it
  is in (nested ones included, and the primary groups nested into a filter group), and
  Enterprise Domain Controllers for a domain controller. Such a policy's links are not
  marked as reaching a domain controller, and its computer count says why in
  `affectedComputersNote`; a principal that cannot be read makes the reach Unknown and the
  count a lower bound. Where the filtering is not known, the links decide as before.

- **The signing checks and the computer count read the reach of a GPO the way the GPO
  checks' domain controller reach does.** The precedence contest of `Get-LDAPConfiguration`
  and `Get-SMBSigningStatus` filed a policy by the name of the OU it was linked to and
  left site links out; `affectedComputerCount` of `Get-GPOPermissions` took every computer
  below a link, every computer of the domain for a root link. Both now go by where the
  domain controllers actually are, their sites and the containers that block inheritance,
  with enforced links passing a block. A policy on the site of a domain controller takes
  part in the contest - it decides what no domain or OU policy configures, and everything
  when its link is enforced; a policy whose links a block keeps from the domain
  controllers says so ("applies below its links, but not on the domain controllers")
  instead of deciding their values; a policy linked above a domain controller moved out of
  the Domain Controllers OU competes for it. The count leaves out the computers below a
  block and says how many in `affectedComputersNote`. When the domain controllers cannot be
  read, the contest goes by the names as before.

- **`Get-LDAPConfiguration` reads three more characters of `dsHeuristics`.** Only
  character 7, anonymous LDAP, was evaluated. Now also: character 8, anonymous calls to
  the NSPI address book interface; character 16 (`dwAdminSDExMask`), which takes Account,
  Server, Print or Backup Operators and their members out of AdminSDHolder protection in
  every domain of the forest - the row names the groups; and character 21, which switches
  off the UPN, SPN or SPN alias uniqueness checks of the domain controllers - with the
  alias check off, a principal that may write SPNs can claim a server's service for an
  account it controls (CVE-2021-42282). Each is a finding with a card of its own; a
  character outside the values the specification defines is reported as unknown. The
  section is now *Checking the directory service heuristics*, and its row, which carried
  the GPO type with the card title "LDAP Configuration GPO:" and no name, has a type of its
  own, *Directory Service Heuristics*: one object with a row per heuristic -
  `anonymousLDAPAccess`, `anonymousNSPIAccess`, `adminSDHolderExclusion`,
  `principalNameUniqueness` - and the raw `dSHeuristics`, also where the attribute is not
  set ("Not set"), which used to be a single sentence line. Each row is coloured: red with
  its card where the heuristic switches a protection off, green at the secure value. The
  sentence line per heuristic that said the same above the object is gone; the card of
  the type says which character each row reads.

- **`Get-DomainTrusts` reads the Kerberos encryption types of each trust.** A referral
  ticket across a trust is encrypted with the trust key in a type that
  `msDS-SupportedEncryptionTypes` on the trust object allows; the attribute was read
  nowhere. A new `trustEncryptionTypes` row names the types, and a trust that allows no
  AES is a hint - including one without the attribute, which supports RC4 and no AES
  (KB4492348); Microsoft's 2026 change to AES by default covers accounts, not trusts
  (CVE-2026-20833). The value is coloured and carries the card as its tooltip in the HTML
  report; the sentence row `trustKeyWeakness` that repeated it under the value is gone, and
  so is a line under all trusts counting them. The RC4 attribute bit keeps its meaning on a realm trust to MIT
  Kerberos without the attribute, where the row reads "RC4"; on any other trust the
  card says it is left over. The card *Trust Without AES for
  Kerberos* no longer claims offline cracking of an Active Directory trust key, whose
  password the domain controllers generate, nor that the trust has to be re-created: AES
  is switched on at the trust object.

- **`Get-DomainTrusts` shows the partner's domain SID and the age of the trust
  password.** `partnerDomainSID` comes from `securityIdentifier` on the trust object, which
  the data layer now decodes like `objectSid` instead of handing over bytes. On a trust the
  partner extends to this domain, `trustPasswordLastSet` says when the password of its
  interdomain trust account `<flatName>$` was last changed - one query for all of them.
  The trusting domain changes it about every 30 days; at 90 days or more the rotation has
  stopped, a trust key extracted before stays valid, and the trust is a hint: the date is
  coloured and carries the new card *Trust Password No Longer Rotated* as its tooltip in
  the HTML report, with no row or line beside it that repeats the age. A missing or
  unreadable account is said as such.

- **`Get-DomainPasswordPolicy` reads the password history and the five PSO settings it
  skipped.** `pwdHistoryLength` was not read: a history of 0 - a user can set the
  password a reset replaced at once - is now a moderate weakness with the card *Password
  History Disabled*, a value below Microsoft's default of 24 is said as such, and an
  unreadable one keeps the policy from reading as secure. Fine-grained policies now show
  `msDS-PasswordHistoryLength`, `-MaximumPasswordAge`, `-MinimumPasswordAge`,
  `-LockoutDuration` and `-LockoutObservationWindow` - all mandatory, none read before,
  so a policy that let the passwords of the admin group never expire was silent. The rows
  carry the names and texts of the domain policy, so its cards judge both.

- **`Get-DomainPasswordPolicy` finds Fine-Grained Password Policies without Domain Admin
  rights.** By default only Domain Admins may list the Password Settings Container or
  read a policy in it, so for every other account the section said "No Fine-Grained
  Password Policy found" whatever the domain held. The policies are now looked for where
  they are assigned: `msDS-PSOApplied` on the users and groups a policy applies to, and
  `msDS-ResultantPSO` of the scanning account. Each policy found that way shows its name,
  `appliesTo`, its privileged targets and `inEffectForThisAccount` where it is the policy
  that wins for the scanning account; `settings` reads "Unknown (readable by Domain
  Admins only)". With none found the line reads "No Fine-Grained Password Policy assigned
  to a readable user or group". A policy assigned to nobody, and an assignment on an
  object the account may not read, stay invisible - the card says so. The *Weaker Than
  the Domain Default* card no longer claims that any authenticated user can read a PSO.

- **`Get-DomainInformation` says what a deletion leaves behind in the forest.** Neither
  the tombstone lifetime nor the Active Directory Recycle Bin was read. `tombstoneLifetime`
  comes from `CN=Directory Service` - 60 days when the attribute is not set, at least 2
  (MS-ADTS 3.1.1.1.5.1); below the 180 days Microsoft sets in a new forest it is a hint,
  since a backup older than that can no longer be restored. `recycleBin` is read from
  `msDS-EnabledFeature` on the Partitions container: disabled at forest functional level
  2008 R2 or higher is a hint - a deleted object then keeps only a few attributes and
  comes back without its group memberships - and below that level it is said to be
  unavailable. With the Recycle Bin, `deletedObjectLifetime` shows how long a deleted
  object stays complete, marked "(not set, follows tombstoneLifetime)" where it takes the
  tombstone lifetime. The rows stay short - "60 days (not set) - below the 180-day
  default", "Disabled", "Not available (needs forest level 2008 R2)" - and the card of
  the domain information says what each lifetime bounds and what a missing Recycle Bin
  costs. Two
  new cards, *Active Directory Recycle Bin Not Enabled* and *Tombstone Lifetime Shorter
  Than 180 Days*.

- **`Get-DomainInformation` says which service replicates SYSVOL.** A new
  `sysvolReplication` row reads the FRS replica set and the DFSR replication group of
  SYSVOL under `CN=System` and the global migration state in `msDFSR-Flags`: *DFSR*,
  *FRS (not migrated to DFSR)*, or *FRS and DFSR (migration state Prepared)* while a
  migration has not reached Eliminated. FRS is a hint with the card *SYSVOL Still
  Replicated by FRS*: it is deprecated, and no domain controller from Windows Server 1709
  on can be added to such a domain (KB4025991) - the card says so, the row names the mode.

- **`Get-GPORegistrySettings` reports Group Policies that weaken SMB.** Four rules with the
  paths and values Microsoft documents: the SMBv1 server enabled (`SMB1=1` under
  `LanmanServer\Parameters`), the SMBv1 client driver left loadable (`mrxsmb10` start type
  2 or 3 - 4 disables it), SMBv2 and SMBv3 disabled on the server (`SMB2=0`), and
  unencrypted access to shares that require encryption (`RejectUnencryptedAccess=0`).
  Each is a hint with a card of its own; a policy that turns SMBv1 off is the
  recommendation and is not reported. Signing stays with `Get-SMBSigningStatus`. A new
  test files every rule of the table under the card it names - and found that the
  Credential Guard rule for the runtime key never reached its card; it does now.

- **`Get-SIDHistoryInjection` says where a SID of another domain comes from.** Whether
  the source domain still exists was never checked. A new `sidHistorySource` row names it:
  a domain of this forest - read through the Global Catalog, since a domain has no trust
  object for its siblings - a domain this domain trusts, or neither. A line counts every
  account that carries sIDHistory from a domain that is neither, whether or not
  `-IncludeNonPrivileged` was given, with the card *SID History From a Domain Neither
  Trusted Nor in the Forest*: the leftover of a migration, still added to the token at
  every logon and honoured by every ACL that names it. When the Global Catalog or the
  trusts cannot be read, the row says unknown and nothing is counted.

- **The card for 'Account is sensitive and cannot be delegated' names the condition it
  depends on.** It promised protection from every delegation attack. Before the fix for
  CVE-2020-17049 ("Bronze Bit") a service with constrained delegation could alter a
  ticket that was not valid for delegation and the KDC accepted it, so neither the flag
  nor Protected Users stopped that path; Microsoft enforces the fix on every domain
  controller since the July 13, 2021 update. The patch level is not readable over LDAP,
  so the card says so and links Microsoft's deployment guidance.

- **The card for SeEnableDelegationPrivilege no longer claims it bypasses the sensitive
  flag.** It said the holder bypasses 'Account is sensitive and cannot be delegated' and
  recommended that very flag as a second layer. The flag does not depend on who
  configured the delegation; the card now names whom the holder can impersonate - every
  account neither marked sensitive nor in Protected Users.

- **`Get-ExchangeInfrastructure` reads ms-Exch-SMTP-Accept-Authentication-Flag on receive
  connectors.** The permission decides whether a session's mail is treated as
  authenticated, and only the Exchange server permission groups carry it by default.
  Granted to an anonymous principal it was not read - the connector came out as
  "Anonymous submission only - expected". It is now the verdict *Unauthenticated mail
  treated as authenticated*, a finding with a card of its own: such mail reaches
  distribution groups that accept internal senders only and loses its external marking.

- **`Get-PrivilegedGroupMembers` reports the ESX Admins group.** VMware ESXi joined to the
  domain makes every member of a domain group named ESX Admins a full administrator of the
  host, matched by name alone (CVE-2024-37085) - and an administrator of the hypervisor
  owns the virtual machines on it, domain controllers included. Where the group exists, its
  members are listed with the other privileged groups, with the card *Member of ESX
  Admins*, and who may change it is read in the group ACL step.

- **`Get-InfrastructureServers` asks whether a SQL Server service account is privileged.**
  The domain accounts an instance runs under were listed without judging them. A sysadmin
  on the instance runs operating system commands as that account through `xp_cmdshell`,
  and the host keeps its password among the LSA secrets - so an account privileged in the
  domain hands the domain to whoever controls the instance or its host. Privileged ones,
  operators included, are now a finding with the card *SQL Server Running Under a
  Privileged Domain Account*, naming the group that makes each one privileged; an account
  whose privileges cannot be evaluated is named as unknown rather than counted as clean.

- **`Get-GPORegistrySettings` reports DsrmAdminLogonBehavior = 2.** With that value the
  Directory Services Restore Mode account - a domain controller's local administrator, its
  password checked against no password policy - logs on while the directory runs, over the
  network with its hash alone; Microsoft recommends against it, and it is a known way to
  keep access after the domain passwords were reset. A policy that deploys it is a finding
  with the card *DSRM Administrator Logon Allowed at Any Time via GPO*. 0, the default, and
  1, Microsoft's suggestion for a single or isolated domain controller, are not reported.

- **`Get-LAPSConfiguration` says whose DSRM password Windows LAPS manages.** Domain
  controllers are rightly left out of the coverage figures, and the report then said
  nothing about the one account LAPS can manage on them: the Directory Services Restore
  Mode account, set at promotion and checked against no password policy. The coverage
  section now ends with what the domain controllers themselves show - read from
  `msLAPS-PasswordExpirationTime` on each DC, not from the policy: which of them carry no
  Windows LAPS expiration time, which carry one that passed more than 30 days ago, or that
  all of them are managed. Notes, with the card *DSRM Password Not Managed by Windows
  LAPS*.

- **A SYSVOL file that could not be read or parsed is a gap in the result, not an empty
  file.** Folders the scan account may not open were already reported; a file inside a
  readable folder that could not be read - denied, locked, gone - or was read and could
  not be parsed - a truncated `Registry.pol`, a `Groups.xml` that is not XML - left a log
  line and nothing else, and the checks concluded over it. Every reader now records such a
  file: the content cache, the `Registry.pol` and `Registry.xml` parsers, and the checks
  that read on their own. The coverage note before a "nothing found" conclusion names
  them - "N SYSVOL file(s) could not be read or parsed - the result below is incomplete",
  with each path and whether it could not be read or not be parsed - and keeps the
  conclusion from being green. Each check is told only about the files it reads: a
  `Groups.xml` nobody could parse says nothing about the registry settings. An empty file
  is not a gap.

- **`Get-UnixPasswordAccounts` judges every value of a multi-valued attribute on its
  own.** `userPassword` and `unixUserPassword` may hold more than one value, and the check
  cast them to one string: the values were joined with a space and judged as one. A
  salted `{SSHA}` hash with the password itself beside it read as a salted hash, and the
  cleartext went unreported; two salted hashes side by side matched no hash shape and
  read as cleartext. Each value now gets its own line - "userPassword (2 of 2): Cleartext
  ..." - and the account its loudest verdict.

- **`Get-PasswordInDescription` reads the link and the cloud extension attributes.**
  `wWWHomePage` and `url` are searched with the other free-text attributes, and a new
  pattern finds credentials in the userinfo part of a URL - `https://svc:Secret@host` - in
  any of them; a password in a query string was already an assignment. Only those count in
  a link: a homepage pointing at the password reset portal mentions the word and holds
  nothing, so the mention tier does not apply there. `msDS-cloudExtensionAttribute1-20`
  run in a query of their own beside `extensionAttribute1-15`, because either set can be
  missing from a schema that has the other, and a filter naming an undefined attribute
  fails as a whole. The card is titled *Credentials Found in a Free-Text Attribute*.
  `scriptPath`, `homeDirectory` and `profilePath` are read the same way as the links: a
  UNC path carries no credentials of its own, so only an assignment or a URL with
  credentials typed beside it counts, and a share named after the password team is not a
  mention.

- **`Get-CredentialExposure` reads the files a credential is written into besides
  scripts.** GPO comment files (`.cmtx`), application and deployment configuration
  (`.config`, `.json`, `.yml`, `.yaml`, `.psd1`) and exported registry files (`.reg` - an
  AutoAdminLogon export carries `DefaultPassword` in clear) and setup information files
  (`.inf`, a `sysprep.inf`'s `AdminPassword` among them) are searched like the scripts, in
  SYSVOL and in a custom path. `GptTmpl.inf` is skipped by name: every one with a password
  policy names `MinimumPasswordAge`, which would put a mention on each of them, and
  `Registry.pol` is parsed for password values on its own.

- **Windows answer files are read for their passwords.** An `unattend.xml`,
  `autounattend.xml` or any XML whose root is `unattend` carries the built-in
  administrator's password, local accounts', the automatic logon's and the domain join
  account's. Windows SIM can "hide" the first three, which Microsoft says is not
  encryption - Base64 of the password with the setting's name appended - so they are shown
  decoded; the domain join password cannot be hidden at all. Each is a finding with the card
  *Password in a Windows Answer File*, and the local accounts are named `.\name`, so they
  are not looked up as domain accounts of the same name.

- **`Get-GPOUserRightsAssignment` evaluates seven more user rights.** A GPO granting
  `SeCreateSymbolicLinkPrivilege`, `SeAuditPrivilege`, `SeSystemEnvironmentPrivilege`,
  `SeCreateGlobalPrivilege`, `SeProfileSingleProcessPrivilege`, `SeSystemProfilePrivilege`
  or `SeDelegateSessionUserImpersonatePrivilege` beyond the Windows default passed without
  a word. Each default is taken from the Default values table of its Microsoft page -
  `SeSystemProfilePrivilege` includes `NT SERVICE\WdiServiceHost`, as the page's text
  says - and all seven are hints with a card of their own. Microsoft publishes no default
  for `SeDelegateSessionUserImpersonatePrivilege`, so its holders are listed through the
  identity filter rather than compared against a guess.

- **GPO findings name the policy's WMI filter and its loopback processing mode.** Two new
  rows beside `LinkedOUs`, in the seven GPO checks: `wmiFilter` names the
  filter and its WQL queries - a policy applies only where the query returns a result, so
  a filter can narrow it to no machine at all - or says the filter is missing from the
  directory, in which case a client applies the policy. `loopbackProcessing` says whether
  the policy switches user Group Policy loopback processing on, in Merge or Replace mode,
  which makes the user settings of the policies reaching its computers apply to everyone
  who logs on to them. Each row appears only for a policy that has one, and says
  *Unknown* where it could not be read whether the policy has one. Both are information
  and change no severity.

- **`Get-GPOPermissions` tells a missing policy folder from an unreadable one, and names
  orphaned folders.** A policy whose folder in SYSVOL does not exist used to be listed
  among the folders that *could not be read*. It is now reported as what it is, together
  with policies whose folder holds no `gpt.ini`: a client opens the `gpt.ini` of every
  policy in its scope before it applies any, and Event 1058 says what a failure does -
  "Group Policy processing aborted". A linked policy in that state is a hint (*GPO Without
  Its Folder or gpt.ini in SYSVOL*), an unlinked one a note, and a policy whose links could
  not be resolved counts as linked. Folders in `SYSVOL\Policies` named for no policy object
  the scan account can read are listed as a note (*SYSVOL Folder Without a GPO*) - left
  over from a deleted policy, or a policy hidden from the account. A policy whose
  `gPCFileSysPath` points elsewhere is not expected to have the folder.

- **An unlinked GPO a broad group may change says it is one link away.** A policy that
  applies nowhere - nothing links it, or its links are disabled - showed "Not linked" and
  0 affected computers, which reads as harmless. Where a broad group such as Authenticated
  Users or Domain Users may change it - rewrite the directory object or write its SYSVOL
  folder; deleting it does not count - the new `oneLinkAway` row says that a single link
  applies whatever the policy then holds, and the card *Unlinked GPO a Broad Group May
  Change* explains who can place that link. Where the links could not be resolved, no
  such claim is made.

- **`Get-GPORegistrySettings` reports seven more settings that take back a Windows
  hardening.** Each is a hint with a card of its own, read from `Registry.pol`,
  `Registry.xml` or the Security Options in `GptTmpl.inf`:
  - `RpcAuthnLevelPrivacyEnabled=0` - the print spooler RPC privacy hardening of
    KB4599464 (CVE-2021-1678) switched off again
  - `SetProxyBehaviorForUpdateDetection=1` - the update scan may fall back to the user's
    proxy, which matters with an `http://` update server
  - `MaximumPasswordAge` above 30 days - machine account passwords change less often than
    the default Microsoft recommends
  - `RestrictNullSessAccess=0` - null sessions reach every share and named pipe their
    permissions admit, not only the ones listed (on the existing null session card)
  - `EnableScriptBlockLogging=0`, for Windows PowerShell and PowerShell 7, in either half
    of a policy - an explicit 0 also suppresses the script blocks PowerShell otherwise
    logs by itself as suspicious
  - `ConsentPromptBehaviorAdmin=0` - administrators elevate without a UAC prompt
  - Schannel `Enabled` other than 0 for SSL 3.0 or TLS 1.0, server or client role

- **Objects of the Configuration partition are found by their DN.** `Get-DomainObject`
  looked for an object asked for by its distinguished name under the domain DN, and the
  Configuration partition is a naming context of its own that such a search does not
  enter. Against a real domain the Directory Service object, the Partitions container,
  the schema and every site came back as not found: `Get-DomainInformation` reported the
  tombstone lifetime and the Recycle Bin as unknown, `Get-LDAPConfiguration` said
  dsHeuristics could not be read, and `Get-CriticalObjectACLs` could not read the ACLs of
  the schema, the partitions container and the sites - all objects every domain user may
  read. Such an object is now read by a base search on its own DN. A search under a base
  that does not exist returns nothing again instead of an error: the not-found test
  missed the shape `System.DirectoryServices.Protocols` throws it in.

- **The Restricted Admin card is a hint, as its row is.** The registry table lowered
  `DisableRestrictedAdmin=0` to a Medium hint, and the card's description says so, but the
  card and the trigger on its row stayed a finding: the console printed the row yellow and
  the HTML report counted a red finding scored 50 for the same line. Both are a hint now,
  scored 30 like the other hints of the table.

- **An SMB access made from inside another one no longer ends the connection of the
  first.** `Get-GPOScriptPaths` reads who may write a script's UNC path while it reads
  SYSVOL, and that path can be on the very SYSVOL share it is reading. The inner access
  mounted the share a second time and removed it again, and for a drive mounted with
  credentials removing it cancels every connection to that share without a drive letter -
  the scan's own included, which then read on without the credentials it had mounted with.
  A call for a share an enclosing call already has mounted now runs on that mount, and a
  failure there no longer marks the share as unreachable for the rest of the session.

- **The anonymous LDAP row says what was measured.** In a fresh Windows PowerShell
  session the anonymous bind test never ran: it was the first code of the connection to
  create a `System.DirectoryServices.Protocols` type, the assembly was loaded only after
  it, and the error was read as a refused bind - so `Get-DomainInformation` printed a
  refused bind for a bind nobody tried. The assembly is loaded before the test now; a
  bind that was tried and refused reads "Refused", and a test the server never
  answered - a domain controller out of reach, a timeout, a connect error - is reported
  as "Not tested" instead of as refused, with a short reason in brackets: "(LDAPS)",
  "(global catalog)", "(no answer from the server)", "(test failed)". The error itself
  goes to the log. The finding pattern for an enabled anonymous bind is anchored, so no
  reason can colour the row.

- **A failed `Connect-adPEAS` leaves no session behind.** The connection creates its
  session context before the first network call and kept it when the attempt failed -
  with the credential it was trying, and with a connection already bound when only the
  check after the bind failed. Every check takes any context for a session, so a check run
  after a domain controller out of reach went ahead and failed with "The argument cannot
  be bound to the parameter DomainDN because it is an empty string" instead of saying
  there is no session. A failed attempt now disposes the connection, removes the hosts
  file entries it wrote and clears the context, as a disconnect does.

- **`Connect-adPEAS -License` keeps the license on a reconnect.** The license file was
  read before the previous session was cleaned up, and that cleanup clears the license -
  so a second `Connect-adPEAS -License` in the same window connected without it, and the
  report carried the default disclaimer. The license is read after the cleanup now.

- **Domain Admins are no "non-privileged account with DCSync rights".** The DCSync scope
  of `Get-DangerousACLs` left Domain Admins out of its expected identities on purpose,
  so an All Extended Rights ACE for them on the domain root came out as "Found 1
  non-privileged account(s) with DCSync rights". The built-in Administrator, Domain
  Admins and Enterprise Admins are members of BUILTIN\Administrators, which holds the
  replication pair by default, so an ACE naming them grants nothing they lack; they are
  expected now, by RID as on the domain root ACL, and shown with `-IncludePrivileged`.
  An ordinary account or group with the rights stays a finding.

- **The Exchange permissions model no longer reads a class-scoped ACE as PrivExchange.**
  Exchange setup gives Exchange Trusted Subsystem full control on the domain object
  scoped to the `msExchDynamicDistributionList` class - the right to create and delete
  such lists. `Get-ExchangeInfrastructure` ignored the scope and reported "Shared
  permissions - Exchange Trusted Subsystem can rewrite the domain DACL (PrivExchange)" for
  an organization whose Exchange Windows Permissions ACEs are inherit-only. An
  object-specific ACE is no longer counted as a DACL rewrite of the domain object or of
  its descendants, which is how `Get-DangerousACLs` already read it.

- **Exchange configuration the account cannot read is no longer reported as absent.**
  Measured with a domain user against an Exchange SE organization: the organization and
  its servers are readable, its accepted domains, connectors, virtual directories, role
  assignments and hybrid configuration are not - and the checks said "No SMTP receive
  connectors found", "No Exchange role assignments found" and "this organization appears
  to be purely on-premises". Every organization has an accepted domain and several hundred
  role assignments, and a server that transports mail has receive connectors, so these
  results now say the configuration is not readable by this account and the answer is
  unknown. The organization card carries a new `ConfigurationVisibility` row when no
  accepted domain is readable.

- **An Exchange 2019 known only from the directory is reported as out of support.**
  Exchange writes its version into the `serialNumber` of its server object as
  "Version 15.2 (Build 31544.4)", and from Exchange 2013 on the build carries an offset
  of 30000 - that value is build 15.2.1544.4, Exchange 2019 CU14. Read as written, every
  Exchange 2019 build lay above the Exchange SE boundary of 2562, so the server inventory
  and the Exchange check classified it as Exchange SE, supported, wherever no HTTP probe
  supplied the build. The offset is removed now; the Exchange organization's server card
  names the product instead of printing the raw value, and the inventory shows the build
  Microsoft publishes.

- **Windows Server 2025 has its support end date.** Its lifecycle was unpublished when
  the table was written, so `Get-OutdatedComputers` counted every Windows Server 2025
  machine - the domain controllers of a current domain among them - as a system it
  cannot assess. Microsoft has published extended support to 2034-11-14, and these
  machines are reported as supported.

- **A masked value no longer hides the password next to it.** `Get-PasswordInDescription`
  skipped a whole attribute as soon as a masked or placeholder value appeared in it, before
  looking for an assignment - so "pwd: Sommer2024, old: password=****" was not reported.
  A masked value is now recognized at the value itself, and only keeps the mention beside
  it from becoming a hint. The descriptions the Allowed and Denied RODC Password
  Replication Groups ship with ("can have their passwords replicated") are no longer a
  hint in every scan.

- **A credential mention is a hint on every row, not a finding.** The trigger behind
  `CREDENTIAL_IN_DESCRIPTION` used one pattern for both tiers and coloured any description
  or info containing a password word red - the hint objects of `Get-PasswordInDescription`
  among them, and any description in the report that said "passwords". An assignment with
  a value is a finding, a mention is a hint, and a masked value is neither, as the check
  rates them.

- **The print spooler's restricted service SID is named and expected.** The Default Domain
  Controllers Policy a Windows Server 2025 domain is created with grants Generate security
  audits to `RESTRICTED SERVICES\PrintSpoolerService` (`S-1-5-99-...`), and
  `Get-GPOUserRightsAssignment` reported it in every such domain as an unresolvable holder
  beyond the Windows default. The SID resolves by name now, any other SID under the
  restricted services authority by its authority, and the user right accepts it on domain
  controllers without expecting it in a domain created earlier.

- **SeSecurityPrivilege granted by a GPO is a hint throughout.** The right was moved to
  the hint tier - it destroys the record of an intrusion rather than enabling one - but
  its card stayed a finding scored 65. `Get-GPOUserRightsAssignment` printed a yellow
  object with red rows, and the HTML report counted a finding, for Exchange Servers
  holding the right on the domain controllers as Exchange setup grants it. The card is a
  hint scored 35 now, and every right's card and rows follow the table's tier.

- **A domain controller's TRUSTED_FOR_DELEGATION is rendered as expected again.** The
  test for a domain controller reads SERVER_TRUST_ACCOUNT off the object's
  `userAccountControl`, and the renderer handed it the row's flags as a string instead of
  the object. Every domain controller therefore showed a red TRUSTED_FOR_DELEGATION with
  the unconstrained delegation card - whose first remediation clears the flag - in the
  server inventory and wherever else a domain controller was printed. It is a hint with
  the card written for domain controllers now.

- **Exchange's Deny ACEs on AdminSDHolder are no longer said to hide the template.**
  Exchange setup denies Exchange Servers and Exchange Trusted Subsystem writing
  userCertificate, altSecurityIdentities and servicePrincipalName on protected accounts -
  hardening against a compromised Exchange server - and `Get-PrivilegedGroupMembers`
  listed both groups as Deny trustees that "can hide the template from the people who
  audit it". Only a Deny that keeps someone from reading the template's DACL, or from
  reading or listing the object as a whole, is listed now.

- **Users and computers with a non-default owner are a hint throughout.** Their cards
  are hints and the Owner row had been aligned to them, but `Get-NonDefaultUserOwners` and
  `Get-NonDefaultComputerOwners` still announced and filed the objects as findings - a red
  heading and object over a yellow row, in front of a card rated a hint.

- **Dates in object rows are written as yyyy-MM-dd HH:mm:ss.** A date without a
  transformer of its own was turned into text by PowerShell's invariant culture, so
  `pwdLastSet` and `lastLogonTimestamp` of every object read "07/04/2025 10:20:55" in the
  console, the text report and the HTML report - the 7th of April to most readers, for the
  4th of July. They go through the same formatter as every other date in adPEAS now.

- **Who may write altSecurityIdentities is read the way the access check reads it.**
  `Get-WeakCertificateMapping` counted any ACE with GenericAll, GenericWrite, WriteDacl or
  WriteOwner as the write, whatever the ACE was scoped to, read inherit-only ACEs as if
  they applied to the account, and ignored Deny ACEs. Measured on an Exchange SE domain,
  that made Organization Management, Exchange Servers and Exchange Trusted Subsystem
  writers on the RID 500 account and on krbtgt: their GenericAll is scoped to the
  `msExchDynamicDistributionList` class, the Exchange Servers grant is inherit-only, and
  Exchange setup denies Exchange Trusted Subsystem the attribute explicitly. An ACE scoped
  to anything but the attribute or its property set no longer counts, inherit-only ACEs
  are skipped, and an explicit Deny of the write cancels a grant that reaches it as a write
  - not one that can rewrite the DACL. The same reading decided ESC14 findings for
  delegations outside Exchange.

- **The OU permission checks count what they analysed.** `Get-PasswordResetRights`
  counted a protected administrator once per privileged group it belongs to - measured,
  one account was "5 privileged account(s) have inheritance disabled" - and then said "No
  OUs with privileged users found to analyze" about an account that sits in an OU. It
  counts accounts now and says that no other privileged account was found.
  `Get-DangerousOUPermissions`, `Get-PasswordResetRights` and `Get-LAPSPermissions`
  analyse containers such as CN=Users alongside organizational units and called all of
  them OUs ("12 analyzed OU(s)" for 4 OUs and 8 containers); they name both counts now.

- **The BloodHound export carries the real account flags and timestamps.** Measured on an
  export from Windows PowerShell 5.1: every account was enabled - the disabled Guest,
  krbtgt and test accounts among them - no account had a password that never expires or
  was AS-REP roastable, both domain controllers had `isdc` and `unconstraineddelegation`
  false, `pwdproperties` was 0 for a domain requiring complexity, and every `lastlogon`,
  `lastlogontimestamp`, `pwdlastset` and `whencreated` was -1. userAccountControl and
  pwdProperties arrive decoded into flag names, which the collector read as 0, and
  `[DateTime]::UnixEpoch`, which the timestamp conversion subtracted, exists in PowerShell
  7 only. The flags are read from their names now and the epoch is built.

- **Role transfer and takeover rights reach the checks that look for them.**
  `Get-ObjectACL -DangerousOnly` kept an extended right only as "ExtendedRight" or by the
  pattern DS-Replication, Force-Change-Password or All-Extended-Rights - but the right
  arrives under its resolved name, so an ACE granting Change-PDC, a role transfer,
  Migrate-SID-History, Reanimate-Tombstones or DS-Install-Replica was dropped before
  `Get-DangerousACLs` and `Get-CriticalObjectACLs` saw it. Both checks look for exactly
  these names, and neither could report one. They pass the filter now.

- **A class-scoped GenericAll on an OU is no WriteDacl or WriteOwner.** The OU permission
  analysis behind `Get-DangerousOUPermissions` limited GenericAll and GenericWrite to ACEs
  that name no ObjectType, but read WriteDacl and WriteOwner out of any ACE's mask.
  Exchange setup grants Exchange Trusted Subsystem GenericAll scoped to the
  `msExchDynamicDistributionList` class, inherited by every OU and container - measured,
  it was listed as WriteDacl and WriteOwner on all of them. Such an ACE grants creating and
  deleting objects of that class, which is what remains reported.

- **Only a grant for computers lets `Get-AddComputerRights` call a trustee a computer
  creator.** GenericAll on CN=Computers counted whatever class the ACE was scoped to, so
  Exchange's GenericAll on the `msExchDynamicDistributionList` class made Exchange Trusted
  Subsystem and Organization Management computer creators. GenericAll now counts like
  CreateChild: for all classes or for the computer class.

- **AD CS permissions are read the way the access check reads them.** `Get-ADCSTemplate`
  took every GenericAll for an enrollment right and every Deny of one for a Deny of
  enrollment, whatever the ACE was scoped to, read inherit-only ACEs as if they applied to
  the template, and let an inherited Deny win over an Allow written on the template - which
  dropped a principal, and its ESC findings, from a template it can enrol from. ESC4, the
  check of the CA's AD object and ESC5 on the PKI containers read GenericAll, GenericWrite,
  WriteDacl and WriteOwner out of any ACE's mask and counted inherit-only ACEs as well. An
  object ACE grants its mask on the attribute or class its GUID names only: a scoped
  GenericAll now counts as enrollment for the two enrollment rights, as a write of the
  attribute it names - for ESC4 one of the six template attributes - and on a PKI
  container as creating objects of the class it names, which the row says. Inherit-only
  ACEs are skipped; the delegation wizard's full control of certificate templates is
  reported by ESC4 on each template it reaches, no longer as GenericAll on the container.
  An explicit ACE is evaluated before every inherited one, and the row of an inherited
  Deny says that an Allow on the template overrides it.

- **A session bound through Kerberos knows its own account.** Only a connection opened with
  explicit credentials - the NTLM and simple bind fallbacks - looked the bound account up.
  Every Kerberos session, which is Windows authentication and every password, NT hash, AES
  key, certificate or ticket logon, asked LDAP "Who Am I?", got `DOMAIN\name` and kept the
  name only: no DN, SID, sAMAccountName or UPN. `Get-LAPSCredentialAccess` could therefore
  not tell whether the scanning account is privileged and reported an administrator's
  expected LAPS read as a finding, and `Get-adPEASSession` showed no SID. The account is
  looked up now, and only when the name belongs to the connected domain. The lookup reads
  objectSid as bytes: the attribute indexer of a search result returns a string for a SID
  whose bytes happen to be valid UTF-8, and the SID was lost.

- **`Get-CredentialExposure` decrypts VNC passwords.** RealVNC, TightVNC, TigerVNC and
  UltraVNC store the VNC password DES-encrypted with one key every installation shares, so
  the stored value is the password. The check now reads VNC viewer connection files
  (`.vnc`, with the host they name) and the `.ini` of UltraVNC and TightVNC, and the
  registry values a policy deploys for these products, of either type - TightVNC and
  TigerVNC keep the password as REG_BINARY, which was not read at all, and a RealVNC value
  was shown as the hex it is stored as. Each is reported decrypted, as a finding with its
  own card. `Parse-PRegRecords` hands the data of a REG_BINARY value on, and
  `Get-GPORegistrySettings` counts the VNC values as judged.
- **`Get-GPORegistrySettings` knows eleven more settings.** WinRM accepting or sending
  unencrypted traffic and Basic authentication; logon credentials delegated by CredSSP to
  any server (a server list entry `*` or `TERMSRV/*` under "Allow delegating default
  credentials" or its NTLM-only variant) as a finding; LLMNR switched on; more cached
  logons than the default of 10; unsolicited Remote Assistance offers; LDAP client signing
  switched off; DES or RC4 among the Kerberos encryption types; and Office macros enabled
  without a prompt (`VBAWarnings = 1`, every Office version and application) as a
  finding. Each has its own card and source. A rule can name a family of keys by pattern
  and every value of a key, and the numeric rules read a number Windows keeps as a string.
- **`Get-GPORegistrySettings` says what it does not judge.** The check compares the registry
  values a policy deploys against a fixed list of known dangerous settings, and every other
  value - an application's settings, a Windows setting without a rule - passed without a
  word, under the all-clear "No vulnerable registry settings deployed via GPO". It counts
  them now, over the policies that apply, in the line that opens the section like the
  other GPO checks' notes on what they hold back: "N further registry value(s) from M
  policies are not on the list of this check - not judged", and the all-clear speaks of *known*
  vulnerable settings. Values another check judges - Point and Print, SMB signing, LDAP
  signing and channel binding, LAPS, string values named like a password - are not
  counted, nor are values a policy deletes. The new switch `-IncludeUnknown` lists them,
  one object per policy file with a row per value and no severity, so that someone who
  knows the applications can read them.
- **A session bound as another account than the Windows logon says so - with Windows
  authentication only.** The session summary's "Local Identity" and "Identity Mismatch:
  DETECTED" rows could never appear: nothing wrote the two values they read. With
  `-UseWindowsAuth`, or a check that connects on its own, the bind uses the logon session's
  network credentials, and they belong to another account after a pass-the-ticket outside
  adPEAS or under `runas /netonly`; the summary names both accounts then, and
  `Connect-adPEAS -Quiet`, which shows no summary, warns with both. A password, NT hash,
  key, certificate or ticket file names the account itself and is never reported - while
  the rows were being wired up, every such login warned "Identity Mismatch Detected (see
  warning above)", with nothing above it.
- **The token groups of the session are read at all.** `Get-CurrentUserTokenGroups`, the
  fast path of the encrypted-LAPS check that compares the decryptor a blob names against
  the scanning account's groups, had never returned a SID from a real domain. It read
  tokenGroups off the account's own object, and `Invoke-LDAPSearch` did not know the
  attribute as binary: a SID that happened to decode as UTF-8 arrived as a string and
  every other one byte by byte - measured, three SIDs came back as one string and 56 loose
  bytes. It needed the account's DN as well, which no Kerberos session had. It reads the
  token of the connection off the rootDSE now (MS-ADTS 3.1.1.3.2.41), which also holds the
  account's own SID and the well-known groups of the logon. `Invoke-LDAPSearch` returns the
  three tokenGroups attributes as one SID per value, and without `-Raw` as SID strings.

- **`Get-adPEASSession` writes the session start as yyyy-MM-dd HH:mm:ss.** It read
  "10/18/2026 14:55:10" - the one date in the summary that did not go through the common
  formatter. The duration counts every hour: a session of 26 hours read "02:00:00".

- **The built-in Administrator is a Tier-0 account to `Get-ProtectedUsersStatus` in its
  own right.** The Tier-0 list holds RID 500 among the groups, and the check asked for it
  as a group - "Group not found" in every scan - so the account counted only through the
  groups it belongs to, and not at all once it belongs to none. It is read as the account
  it is now.

- **A GPO permission scoped to one attribute is no control of the GPO.**
  `Get-GPOPermissions` held that an ObjectType narrows the attribute rights only, so an
  ACE granting GenericAll, WriteDacl, WriteOwner or Delete beside it was reported as that
  right over the whole GPO - a write of the WMI filter link as full control. An object ACE
  grants its mask on the attribute or class its GUID names and nowhere else (MS-ADTS
  5.1.3.3.3): a scoped GenericAll now counts as the write of that attribute, with the
  attribute named and judged by whether it carries the policy content, and an ACE scoped
  to a child class counts as nothing. A Deny takes a right only from what it covers: a Deny
  of one attribute no longer cancels a write of every property, and an inherited Deny
  nothing from an Allow written on the GPO.

- **The BloodHound export draws an edge only for a right that holds on the object.** The
  collector read GenericAll, GenericWrite, WriteDacl and WriteOwner out of any ACE's mask
  and counted inherit-only ACEs. Measured on an Exchange SE domain, Exchange setup's
  GenericAll scoped to its `msExchDynamicDistributionList` class made 228 GenericAll edges
  each for Exchange Trusted Subsystem and Organization Management - a path from either to
  every privileged account that no access check grants. Those rights now come only from
  an ACE that names no ObjectType; scoped, the ACE is read as the write of the attribute it
  names (full control of servicePrincipalName is a WriteSPN edge). Inherit-only ACEs make no
  edge, AddSelf needs the validated write of member, and a Deny in
  msDS-AllowedToActOnBehalfOfOtherIdentity is no AllowedToAct edge. The other way round,
  GENERIC_ALL written as the single generic bit - SDDL "GA", the form impacket and Certipy
  write - matched no mask and became no edge at all. The measured export went from 4157 to
  3343 ACE edges.

- **An inherited Deny no longer cancels a delegation written on the object.** The Deny
  netting behind the OU permission checks and the privileged-group and privileged-account
  ACL rows let a Deny inherited from a parent cancel an Allow on the object itself. The
  access check evaluates every explicit ACE first, so that delegation is access, and it is
  reported again.

- **`Get-SCCMInfrastructure` reports only a write that reaches the management points.** Any
  ACE on the System Management container whose mask held a write right counted, whatever
  it was scoped to and whether it applied to the container at all. The container inherits
  what Exchange setup grants on every container of the domain - measured on CN=System:
  Exchange Windows Permissions may create users, computers, groups, OUs and contacts, and
  Exchange Trusted Subsystem may write single attributes - so every domain running both
  products listed those groups as able to publish a management point. Inherit-only ACEs no
  longer count, and an ACE scoped to a class counts only when the class is not one adPEAS
  can name; the SCCM schema classes are not in its tables, so a management point stays
  reported, with the class named.

- **NTFS write access reads the generic rights.** The SYSVOL and UNC write checks
  (`Get-GPOPermissions`, `Get-GPOScheduledTasks`) compared the raw rights of a rule against
  the write rights. An inherit-only entry keeps GENERIC_ALL and GENERIC_WRITE as the bare
  bits - measured, every default policy folder holds GENERIC_ALL as 0x10000000 for SYSTEM,
  Administrators and CREATOR OWNER - and those entries are the rights the files of a
  policy folder receive. A trustee holding one passed as unable to write. The generic
  rights are mapped to the file rights they stand for now, and an inherited Deny no longer
  takes a right from an Allow written on the file or folder.

- **New check `Get-NetworkMap`: the IP subnets of the active computers, and the OUs they
  sit in.** Which networks hold which systems is what an internal assessment asks first.
  The check takes the enabled computers with a logon in the last 30 days (`-ActiveDays`)
  and shows one object per /24 subnet: how many computers, how many of them domain
  controllers, servers and clients, the subnet Sites and Services defines for it with its
  site, and the OU or container of each computer as a DN with the number of computers from
  it. The computers themselves are not listed. After them, in one list, come the subnets
  Sites and Services defines that hold no active computer - networks the domain knows of
  and the computers do not show, such as a VPN pool or a DMZ. The addresses come from the
  AD-integrated DNS zones, read over LDAP by the new `Get-DomainDNSZone` and
  `Get-DomainDNSRecord` - every address of a name, no DNS query. A name not found there is
  resolved by a DNS query to the domain controller and to no other server, and not at all
  under `-OPSEC`. A `dNSHostName` outside the domain's own name is not resolved, since the
  computer account may write it; what could not be mapped is counted. A subnet with domain
  controllers is a hint that adds nothing to the risk score. `-ExportTargets <file>` writes
  both kinds of subnet one per line, as the target list of a scanner. The check runs in the
  Computer module of a full scan, without the export. `Invoke-LDAPSearch` reads `dnsRecord`
  as bytes.

- **New function `Invoke-PortScan`: a fast TCP connect scan from the system you are working
  on.** `Test-NetConnection` waits a full timeout for every port that does not answer;
  `Invoke-PortScan` starts the connections a block at a time (`-BatchSize`, 256) and gives
  each block one deadline (`-TimeoutMs`, 1000), so 254 hosts on the 16 default ports that
  drop every packet take about 20 seconds. Targets are addresses, networks up to a /16, ranges
  (`10.1.2.10-50`) and host names, given or piped in - also the objects of the
  `Get-Domain*` functions and the subnet list `Get-NetworkMap -ExportTargets` writes. A name
  is resolved once, all names at once with one deadline, before the scan. With
  `-DomainComputers` it scans the active computers of the domain at the addresses the
  AD-integrated DNS zones hold, as `Get-NetworkMap` does, and asks the domain controller for
  the rest; a call without any target is refused rather than turned into a scan of the
  domain. Every address
  is scanned once, however many targets stand for it; what is not scanned is named with
  the reason. Without `-Port`, the 16 ports that say whether a host can be reached for what
  comes next - 22, 80, 88, 135, 389, 443, 445, 636, 1433, 3389, 5985, 5986, 8080, 8443,
  9080 and 9443; any other is a `-Port` away. One
  object per address with open ports, `-ExportOpenPorts <file>` for a CSV with one row per
  open port (`IPAddress`, `HostName`, `Port`, `Service`) that `Import-Csv` reads back and
  that binds by `IPAddress` when piped on, and `-PassThru` for objects `Invoke-ShareHunt`
  takes from the pipeline. It is a
  function to call, not a module of the full scan. The sweep `Invoke-ShareHunt` uses,
  `Test-TcpPortReachable`, takes several ports now and keeps the answer for a socket that
  could not be opened in its place; the address lookup of `Get-NetworkMap` is a function
  of its own both use.

### Changed

- **A line in the HTML report reads like a note, and the lines that open a section are
  set apart.** On the console a line carries its marker (`[!]`, `[+]`, `[*]`, `[#]`) and
  reads as one of many; in the HTML report it was a whole sentence in severity colour,
  with the marker gone and nothing to tell a scope note from a result. On screen a line is
  now a strip: the console's marker in a badge, a severity bar, a muted background, the
  text in the normal colour. The lines a card opens with before the one that leads into
  its objects - computers not contacted, holders hidden, values not judged - go into one
  block of fine print above it. Which line leads in is decided by position, never by
  wording: where a check announces each object with a line of its own, the last line
  before the first object is that object's, and it stays directly above it. A card of
  lines alone keeps its lines as they are. Printed, a line keeps the console form, and the
  search finds and hides the block as one item, as it does an object.

- **Every object a check shows carries its severity into the JSON export and the report
  diff.** 109 places in 36 checks handed an object to the output without a class - among
  them every credential found in SYSVOL, every kerberoastable and AS-REP roastable
  account, every constrained delegation, every outdated computer and every dangerous ACL
  on the domain root. The console and the HTML card were unaffected, because they colour
  an object by its attributes, but the JSON export and `Compare-adPEASReport` filed all of
  them as `Standard`. Each object now has the class of the line that announces it -
  `Finding`, `Hint`, `Note` or `Secure` - and an unprotected Tier-0 account is a `Finding`
  even where the Protected Users coverage line above it is not. **The first
  `Compare-adPEASReport` run against a scan made with an earlier version therefore lists
  these objects once as a severity change (`Standard -> ...`).** That is the correction,
  not a change in the domain.

- **A populated `msDS-KeyCredentialLink` is information, not a Shadow Credentials
  finding.** Windows Hello for Business, FIDO2 keys and Entra hybrid join fill the
  attribute in normal operation; the card was a Finding with a base score of 60 and put
  that score on every such account. It is a note now, and its text says where the attack
  is reported: the write right on the attribute, which the ACL checks find. The row still
  lists each key with its source and, on a computer, how long after the account it
  appeared.

- **A GPO scheduled task that runs a local script or PowerShell as SYSTEM is a hint.** It
  was a finding with "check if script is modifiable" and "check command for injection
  vulnerabilities" - claims about permissions on the computers the directory does not
  show, and about an injection surface a static command line does not have. The rows say
  what was not checked. Risky directories, which the check can judge, stay findings.

- **A GPO linked to a site no longer claims to affect 0 computers.** Site membership
  follows the IP subnet a computer starts in, which the directory does not record per
  computer, so `Get-GPOPermissions` never counted a site's computers. Where a site is the
  only link the count reads "unknown"; beside OU links the number stands as a lower bound
  and a row next to it says so.

- **The domain password policy shows every `pwdProperties` flag.** Two of the six fed the
  verdict and the other four were never shown. `passwordProperties` now lists each of
  those four that is set, by name and meaning; MS-SAMR calls two of them reserved, and
  the row says so. Complexity and reversible encryption keep their own rows and are not
  repeated there, so a domain with none of the four set shows no `passwordProperties`
  row.

- **An unread lockout threshold or `pwdProperties` is no longer reported as disabled.**
  Both became 0 when the attribute did not arrive or could not be parsed, and 0 carries
  the hardest verdicts the password policy has: no account lockout, no complexity. The
  rows read "Unknown" now, as the minimum length and the maximum age already did, and
  count toward no weakness.

- **A password policy is not called secure over a value nobody read, and a Fine-Grained
  Password Policy nobody could read is not called weak.** With nothing weak among the
  values that were read, a domain policy whose minimum length, maximum age, complexity
  flags or lockout threshold did not arrive was a green "Found password policy:"; it is a
  note now. By default only Domain Admins may read a Password Settings Object, and every
  setting on it is a mandatory attribute - so a missing setting was not read, yet it
  printed "Disabled" and counted as a weakness, the precedence became 999 and the policy
  read as assigned to nobody. Those rows say "Unknown" now, a policy that could not be
  read in full is named as not assessed, and a value that does not parse no longer throws
  the whole section away. Where no policy comes back at all, the check no longer says "No
  Fine-Grained Password Policies configured" - by default that is the answer every account
  outside Domain Admins gets - and looks for them by assignment instead.

- **A Fine-Grained Password Policy names whom it applies to, and a privileged target is a
  finding only on a weak policy.** `appliesTo` counted its targets - "2 user(s)/group(s)"
  - and names them now, `appliesToPrivileged` names the privileged ones among them, and
  the weak policies are named on a line with the card *Fine-Grained Password Policy
  Weaker Than the Domain Default* instead of "1 FGPP weakness(es)". A policy assigned to
  nobody no longer counts as weak. A strong policy for Domain Admins - what Microsoft
  recommends - read as a finding with that card behind it; the row reads "PRIVILEGED -
  ..." and carries the card only when the policy is weak.

- **`Get-LAPSConfiguration` and `Get-OutdatedComputers` say when they could not finish.**
  Both wrote a failed query to the log only, so the section simply ended - a LAPS
  coverage figure that was never computed looked like a domain with nothing to report.
  They print "Error during check - ... could not be evaluated" now, as the other checks
  do.

- **`Get-GPORegistrySettings` reports AutoAdminLogon as Windows stores it.** The value is
  a String holding `1`, and the rule compared numbers only, so a GPO that switches on
  automatic logon the documented way was never reported. The rule reads the number out of
  the string now; the DWORD rules still ignore a string, because Windows does too.

- **`Get-CredentialExposure` reports every Winlogon password in a Registry.xml.** It kept
  one value of each name per file - the last - so a file that deploys two kiosk accounts
  reported one of them, and it looked only at files that also say `AutoAdminLogon`,
  although a GPO that deploys the user name and password while another GPO switches
  automatic logon on puts the password into SYSVOL all the same. Each `DefaultPassword`
  and `AltDefaultPassword` under the Winlogon key is now its own credential, with the user
  and domain name of its own set or collection.

- **Eight extended rights carried the GUID of another right, and six `Set-DomainObject`
  aliases wrote the wrong ACE.** The table that names an ACE's right had been written
  from memory; checked against MS-ADTS 5.1.3.2.1 now. `Migrate-SID-History` was the GUID
  of Update-Password-Not-Required-Bit, while the real right was filed as
  `Manage-Optional-Features` - so a Migrate-SID-History ACE on the domain object went
  unreported. `Send-As` was Send-To, Change-PDC was Change-Domain-Master,
  Change-Infrastructure-Master was Change-PDC, Change-Domain-Master was
  Do-Garbage-Collection, and `Recalculate-Hierarchy`, `Add-GUID` and
  `Validated-MS-DS-Behavior-Version` were wrong as well. **`Set-DomainObject -ExtendedRight`
  with `SendAs`, `MigrateSIDHistory`, `SIDHistory`, `SeizePDC`, `SeizeInfrastructure` or
  `SeizeDomainMaster` granted a different right than its name says**; each now writes the
  right it names.

- **`Get-DangerousACLs` reports only the role-transfer right that acts on the domain
  object.** Change-Rid-Master, Change-Infrastructure-Master, Change-Domain-Master and
  Change-Schema-Master apply to RID Manager$, CN=Infrastructure, CN=Partitions and the
  schema container, so an ACE for one of them on the domain object authorises nothing and
  was reported as a role-transfer right. Change-PDC is reported as before, and its card
  now speaks of the PDC emulator alone.

- **The card for write access to the domain root's GPO link no longer claims
  `gPOptions`.** The check reports `gPLink` only, and the card said "gPLink or gPOptions"
  and described blocked inheritance - which at the domain stops the site-linked policies
  alone and is not what the card is about.

- **A GPO script in NETLOGON is no longer said to be guarded by the GPO's permissions.**
  `Get-GPOScriptPaths` counted NETLOGON, and SYSVOL outside a GPO folder, as the policy
  store "where the GPO permissions decide who may change it". That folder's file
  permissions are no GPO's and are not read by the check. Such a script is now a hint when
  it runs as SYSTEM and a note when it runs as the user, says that its permissions were
  not checked, and carries the card for scripts outside the policy store.

- **SCCM and SCOM groups no longer carry the operator-group card.** Their member count
  shares its attribute name with the count on the Account, Backup, Print and Server
  Operators rows, and every SCCM or SCOM group with a member opened that write-up. The
  card now goes to the operator-group rows only.

- **A kerberoastable account without `msDS-SupportedEncryptionTypes` says so.** The
  attribute was simply missing from the row, and the card for it - the KDC then falls
  back to the domain default and RC4 stays available - fired only for a stored 0, which
  is not how the case occurs. The row now reads "Not configured" and carries that card.

- **The note about a gMSA that expires appears.** The account's `accountExpires` arrives
  as a date, and the check parsed it as a number, which a date never is - so a gMSA with
  an expiry date was never mentioned.

- **The trust account card no longer tells the reader to remove PASSWD_NOTREQD.** Windows
  sets the flag on every trust account, and the trust password is generated and rotated
  by the domain controllers; the card called that password possibly empty and named a
  `netdom` switch that does not exist. Its MITRE reference pointed at Kerberoasting.

- **`Get-AdminReversibleEncryption` describes what it checks.** It reports every account
  with reversible password encryption and names the privileged ones, while its help text
  and its report section still spoke of privileged accounts with `adminCount=1` only. A
  failed query now prints an error line instead of ending the section without a word.

- **Every check says when it could not finish.** In 35 checks - among them the
  Kerberoasting, AS-REP, delegation, trust, password policy, LDAP and SMB signing, GPO
  and ADCS checks - a failed query was written to the log only, so the section simply
  ended, which reads like a domain with nothing to report. Each prints "Error during check
  - ... could not be evaluated" now. In `Get-WeakCertificateMapping` a failed write-access
  analysis was followed by the green line "No non-privileged principal can write
  altSecurityIdentities on a privileged account"; it is an error line now, and the green
  line is printed only after an analysis that ran.

- **`Get-GPOLocalGroupMembership` recognises every broad group in a local group.** Its
  three parsers kept a private list of Everyone, Authenticated Users and Anonymous Logon
  plus Domain Users, so Domain Computers, Domain Guests, BUILTIN\Users, BUILTIN\Guests,
  Interactive and Network put into a local group by policy did not raise the assignment.
  They are recognised the way every other check recognises them now, and shown under
  their English names.

- **`Get-GPOLocalGroupMembership` judges every member it reports.** Only a broad group in
  `MembersAdded` was coloured, so a single account added to the local Administrators of
  every computer in an OU was plain text under a red headline, with no card - and a policy
  that adds Domain Admins to the local Administrators, the default, was a red "vulnerable"
  finding. Each member is now judged by SID: a broad group as before; a Tier 0 principal,
  which holds the group's rights already, stays uncoloured; every other principal - a user,
  a group of the domain, an operator group, a SID nothing resolves - is marked in the
  colour of the target group, with the new card *Account Added to a Privileged Local Group
  by Group Policy*. `TargetGroup` is coloured too - red for Administrators and the three
  operator groups, yellow for Backup Operators, Remote Desktop Users and the like - where
  such a member is added. An assignment that adds Tier 0 principals only is a note, unless
  it empties the group first. Power Users is rated like the other Users groups - a hint,
  and a finding with a broad member in it - rather than as a note, which is green and read
  as a secure state once its members were coloured. `Type` is no longer printed on the
  console - `Mode` says which mechanism wrote the assignment - and stays on the HTML card.

- **`Get-GPOScheduledTasks` no longer prints `RiskReason` on the console for a task on a
  share.** A task that runs as SYSTEM or a privileged account from a UNC path carried a
  sentence of several lines - "Task runs as SYSTEM and uses UNC path - whoever can write
  that share, or answer for its server name, controls what runs as SYSTEM ..." - that
  repeated `RunAs` and `Command`. The program path in `Command` carries the card now; the
  sentence stays on the HTML card.

- **`Get-GPOScheduledTasks` colours the program path and the account of every task.**
  `Command` was coloured by patterns on the path and stayed plain where a line started with
  `cmd.exe`, `powershell` or anything else the patterns did not expect; it is yellow on
  every task that runs now, and red where a directory every user may write by Windows
  default makes the task a finding. `RunAs` takes the colour of the account's privilege, as
  an identity does elsewhere: red for a Tier 0 account, yellow for an operator account and
  for SYSTEM, LOCAL SERVICE and NETWORK SERVICE. Every task rated a finding shows one of
  the two in red - the headline "Found ... scheduled task(s)" was red above rows that were
  all yellow.

- **A GPO scheduled task that runs from a share as SYSTEM, or as an operator account, is a
  hint.** Who may write the share is not read, so the finding claimed a risk nothing had
  looked at - the same reason a SYSTEM task that runs a local script is a hint. A task that
  runs as an operator account is a hint where nothing else is wrong, as an operator is
  elsewhere, and a finding where its program lies in a directory every user may write by
  Windows default, like a SYSTEM task. A Tier 0 account keeps a task a finding, from a
  share or not. The card *GPO Scheduled Task Runs as SYSTEM or a Privileged Account from
  UNC Path* is a hint now (score 25).

- **Two notes of `Get-GPOScheduledTasks` stay on the HTML card.** `gpoTaskUnquotedPath` -
  a paragraph saying that a program path with a space is quoted by the Task Scheduler and
  is not the unquoted service path hijack - was printed under every task it applies to,
  and so was `gpoTaskCmdUnquotedPath` where only administrators can create the file
  cmd.exe would start instead. Both are notes that say the shape is harmless here; they
  stay on the card, with their colour and write-up. `gpoTaskCmdUnquotedPath` is still on
  the console where it is a hint or a finding, shortened from a sentence of two lines that
  repeated the program to "cmd.exe splits the path at the space: D:\Apps\My.exe/.bat/.cmd
  runs if present - who may create it was not checked".

- **`Get-GPOScheduledTasks` no longer reports a task item that deletes its task.** An item
  with the action D removes the task it names from the computers in scope - nothing runs,
  and the account and the program in it are never used (MS-GPPREF 2.2.1.18). It was rated
  like a task that runs, in red with "Task runs as SYSTEM and uses UNC path". Such items are
  held back now, summed up in a line and a card naming their policies like a policy that
  is not linked, and listed with `-IncludeInactive`. `Action` is spelled out - Create,
  Replace, Update, Delete - instead of the letter, and an item without the attribute reads
  Update, its default, rather than Unknown.

- **A path in SYSVOL or NETLOGON under the domain's name is read on a domain
  controller.** A policy script or a logon script that runs
  `\\<domain>\SYSVOL\...` or `\\<domain>\NETLOGON\...` was read over that name, which asks
  for a Kerberos ticket to `cifs/<domain>` - and no account carries it: a domain member's
  DFS client turns the name into a domain controller first, adPEAS did not. From a
  computer outside the domain the read fell back to NTLM, and with a ticket instead of a
  password, or where NTLM is restricted, it failed - "Who may write there was not checked,
  because ... could not be read". Both shares are read on the domain controller the
  session uses now: every one holds them, with the same NTFS permissions. Other shares
  under the domain's name are namespaces whose servers need not be domain controllers and
  are read as before.

- **A Group Policy Preferences variable is no longer looked up as an account.** A
  preferences scheduled task that runs as the logged-on user names its account
  `%LogonDomain%\%LogonUser%`; `Get-GPOScheduledTasks` asked for its SID, and the lookup took
  `%LogonDomain%` for the NetBIOS name of a foreign domain and printed "Failed to resolve
  NetBIOS name '%LogonDomain%'" in the middle of the check. `ConvertTo-SID` answers nothing
  for a name with such a variable in it, without a query and without a warning.
  `Get-GPOLocalGroupMembership` reads the logged-on user of a preferences item under User
  Configuration - "Add the current user" (`userAction`, which it never read) or a member
  written as `%LogonDomain%\%LogonUser%` - as `Current user`, a broad member like Everyone:
  whoever logs on to a computer in scope is added to the group on it. "Remove the current
  user" is listed among the removed members.

- **No GPO check prints `SourceFile` on the console any more.** The file inside the policy
  a finding was read from - `Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf`,
  `Machine\Preferences\Groups\Groups.xml` - was a row of every GPO finding, beside
  `GPOPath`, which already says where the policy's files are. It is shown on the HTML card
  among the extended rows, for the registry settings, Point and Print, LAPS, user rights,
  scheduled tasks, scripts and local groups alike.

- **Two values of the BloodHound export came from the wrong place.** The domain's
  `dsheuristics` was read from the domain object, which never carries it, so every export
  said null; it is read from `CN=Directory Service` in the Configuration partition now.
  And the `ReadLAPSPassword` edge was keyed on the GUID of `msDS-ManagedPassword`, the gMSA
  password attribute: a LAPS read delegation produced no edge, and a right on a gMSA
  password produced a LAPS one. The edge now comes from control access on the LAPS
  password attributes.

- **More GUIDs that named another attribute, among them in commands the reader runs.**
  Checked against Microsoft's schema pages: `msPKIRoamingTimeStamp` carried a GUID that is
  not that attribute, so a delegated read of it was not recognised, and the
  `Set-DomainObject` read aliases `ReadUserPassword`, `ReadLMHash`, `ReadLMPwdHistory`,
  `ReadNTHash` and `ReadNTPwdHistory` named other attributes. Four cards had a wrong GUID
  in their remediation commands - **the dNSHostName card's last command granted SELF an
  unvalidated write on `displayName`**; it now checks that computers keep the validated
  write they hold by default. The scriptPath card filtered on a wrong GUID, the
  DNS-Host-Name-Attributes card offered the validated write as an extended right under a
  wrong GUID, and the encrypted-LAPS card now reads the attribute's GUID from the schema.

- **An OU delegation with `NoPropagateInherit` says how far it reaches.** Such an ACE
  stops one level down, at the direct children of the OU, and it read like a delegation
  on the whole subtree. Its rights now carry "(direct children only)", or "(this object
  and its direct children only)" where the ACE applies to the OU itself as well.

- **`Get-DomainComputer -LAPS` asks only for the LAPS attributes the schema defines.** The
  filter named both generations' expiration attributes, also in a domain whose schema
  has only Windows LAPS - every new installation. It is built from the schema answer
  the LAPS checks already share now, and asks for both only where that answer is
  missing. The fallback probe behind that answer asks each generation on its own, so a
  failing Legacy query can no longer hide Windows LAPS.

- **Exchange role assignments tell delegating from regular.** A delegating assignment
  does not give its holder the role, only the right to assign it, and Exchange setup
  creates one for Organization Management on practically every role. Counted as role
  holders, they made findings of every standard installation - ApplicationImpersonation,
  Unscoped Role Management and Mailbox Import Export on Organization Management. Those
  are shipped defaults now, and so is ApplicationImpersonation on Hygiene Management. A
  delegating assignment anywhere else is a finding on the card of the role it hands out.
  The distinction is bit 49 of `msExchRoleAssignmentFlags`, measured against
  `Get-ManagementRoleAssignment`; the "-Delegating" name suffix is cut at 64 characters.

- **The LDAP and SMB signing checks decide GPO precedence per setting.** Both elected one
  winning policy for the domain controllers and called every other policy overridden.
  But a policy that leaves a value unset does not override another policy's value for
  it: a Default Domain Policy that alone set channel binding to Never read as overridden
  by a Domain Controllers policy that only set LDAP signing - while its Never was what
  the domain controllers enforced. `EffectiveSetting` now names which of a policy's
  settings are in force and who overrides the rest, enforced links rank as Group Policy
  ranks them, and a new object below the policies shows what is in force on the domain
  controllers, value by value, with the policy each value comes from - one line per
  policy, "Default Domain Policy (channel binding)". It is coloured by its weakest value,
  and its card says that it is read from the policies: a value can stay on a domain
  controller after its policy stops applying.

- **The Exchange permissions model is determined in child domains too.** Exchange creates
  its groups once, in the forest root domain, and grants them their rights on every other
  domain object. `Get-ExchangeInfrastructure` looked for Exchange Windows Permissions and
  Exchange Trusted Subsystem in the domain it scanned, found neither in a child domain,
  and reported the model as undeterminable - while the WriteDACL ACE that decides it was
  on the domain object. Where the groups are missing, the check now asks the Global
  Catalog for them in the forest root and says where it found them; the group cards say
  that the group lives in the forest root instead of "not found".

- **A child domain of a forest prepared with Active Directory split permissions no longer
  reads as shared permissions.** Setup creates `OU=Microsoft Exchange Protected Groups` in
  the forest root only and moves Exchange Windows Permissions into it, so the lookup in
  the scanned domain never found the OU there and the `ADSplitPermissions` row said "Not
  enabled - shared permissions model"; the forest root lookup asked only `OU=Microsoft
  Exchange Security Groups` and missed the moved group. Both OUs are asked now, and where
  the forest root keeps Exchange Windows Permissions answers the question. The row also
  no longer says "holds no ACEs" while the domain object still carries them - Setup
  removes them from a domain only when that domain is prepared again.

- **A Credential Roaming row that says `PrivilegedAccount: No` no longer carries the
  privileged-account card.** The card "The Affected Account Is Privileged" hangs off any
  value of `PrivilegedAccount`, because the check it was written for sets that attribute
  on privileged accounts only; `Get-CredentialRoaming` writes Yes or No on every row, so
  every account and delegated principal that is not privileged was shown red with the
  claim that it is. A `No` now carries no card. The delegation rows call their column
  `PrivilegedPrincipal`: a privileged holder of a delegated read is the expected case
  there, and the card describes an aggravation.

- **A Credential Roaming delegation judges control access per container.** The two
  halves of the confidential-attribute read were combined over the whole principal, so
  control access delegated on one container made a read on another, which the
  confidential flag blocks, look readable today. The row's verdict is the strongest of
  its containers as before, and a container whose verdict differs from it now says so
  (`blocked by the confidential flag`).

- **An account that is a Domain Admin through its primary group is privileged.**
  `Test-IsPrivileged` read group membership through `member` links only, and
  `primaryGroupID` leaves none - so an account whose primary group is Domain Admins, or a
  group nested into a privileged one, came back as an ordinary account.
  `Get-AdminPasswordNeverExpires` and `Get-InactiveAdminAccounts` select their candidates
  by `primaryGroupID` on purpose and then dropped exactly those accounts again, and the
  ACL checks reported such an account as an unprivileged holder of rights. The primary
  group and its nesting now count for the privileged and operator tiers; the default
  primary group, Domain Users, still makes no account a broad-group member. Domain
  controller accounts, whose primary group is Domain Controllers, are privileged now too.

- **An Exchange role assigned through a role assignment policy is judged on its own.**
  `Get-ExchangeRBACAssignments` set the resolved assignee only for directory principals
  and never cleared it, so a policy assignment inherited the object of the assignment
  before it - and with it that account's privilege verdict. A high-value role on a
  policy that followed an assignment to an administrator was reported as a hint about an
  "already privileged" assignee instead of as a finding.

- **An ACE that names an object class for inheritance is no longer ignored on the object
  that carries it.** The class in an ACE (`InheritedObjectType`) says which children may
  inherit it; whether it applies to the object itself is decided by the inherit-only flag
  alone - the access check reads the object type and skips inherit-only entries, nothing
  else (MS-DTYP). Five places took a class as "children only" and dropped the entry:
  the domain root ACL in `Get-DangerousACLs`, the AdminSDHolder template in
  `Get-PrivilegedGroupMembers`, `Get-CriticalObjectACLs`, the container check of
  `Get-AddComputerRights` and the GPO-link rights on an OU. An entry such as "this object
  and descendant user objects" is full control over the domain object - replication
  rights of that shape are DCSync - and on AdminSDHolder it is copied onto every
  protected account. The wizard's "descendant objects only" forms are inherit-only and
  stay out. AdminSDHolder entries that are inherit-only but name no class were counted,
  and are not any more: they reach neither the template nor the objects SDProp copies it
  onto.

- **The anonymous LDAP card describes `dsHeuristics`.** `Get-LDAPConfiguration` raises it
  from character 7 of `dsHeuristics` alone, but the card still said "The GPO does not
  restrict anonymous LDAP binding" and recommended 'Network access: Do not allow anonymous
  enumeration of SAM accounts and shares', an SMB null-session setting that has no effect
  on LDAP. It now says what the character allows, which ACLs decide what an anonymous
  client can read, and how to set the character back; its title is *Anonymous LDAP
  Operations Allowed*, and its risk is a finding like the line that raises it.

- **Operator groups that `dsHeuristics` takes out of AdminSDHolder protection are read
  in the group ACL step.** `Get-PrivilegedGroupMembers` reads the DACL of the privileged
  groups AdminSDHolder does not protect and measures that by `adminCount`. Character 16
  of `dsHeuristics` excludes Account, Server, Print or Backup Operators and their members
  from the protection - but the `adminCount=1` SDProp set before stays, so exactly the
  groups whose DACL nobody resets any more looked protected, and the right granted on
  them since went unread. The step now reads `dsHeuristics`, records through which
  privileged group each group was reached, and reads a group whose every path runs
  through an excluded operator group, whatever its `adminCount` says; the section's
  summary names them.
  A group another protected group still covers stays out.

- **`msDS-SupportedEncryptionTypes` is decoded at the bits MS-KILE defines.** The Kerberos
  feature flags were read at 0x40-0x200 instead of 0x10000-0x80000, so the SHA-2 variants
  of AES (0x40, 0x80) were shown as "FAST-Supported" and "Compound-Identity-Supported",
  and a computer's 0x2001C lost its compound-identity flag. A value without any encryption
  type - only feature flags or the session-key bit - now reads "Not configured" beside
  them, which is what it means: the domain's default types apply. **The `-SK` bit no
  longer counts as AES**: it asks for AES session keys, and 0x24 - RC4 with AES session
  keys, Microsoft's recommendation for an account that has to keep RC4 - still encrypts
  the ticket with RC4. Counted as AES, such a kerberoastable account was neither "RC4
  without AES" on its card nor RC4-only in the report's scoring.

- **Pre-Windows 2000 Compatible Access announces its members in one line.** Every broad
  member had a line of its own - "NT AUTHORITY\Authenticated Users is a member" - directly
  above an object whose only row named the same member again. One line now says how many
  there are, as a finding when one of them is, and the objects follow.

- **SMB signing shows member servers and clients as an object of their own.** When every
  policy that sets SMB signing is linked to the Domain Controllers OU only, the check said
  so in a line - "Member Servers and Clients rely on OS defaults" - with no card behind it,
  so the HTML report carried it without the remediation of the SMB signing card. It is
  now the counterpart of the domain controller object: *In force on member servers and
  clients*, with both values as the policy rows read an unset value outside the Domain
  Controllers OU - "Not configured (not required before Server 2025)", and "Not
  configured (DC default: required)" on the Domain Controllers OU - and which policy
  decides them - "None (signing is set on the DC OU only)". What reading the policies
  cannot see, and what the two defaults are, is on the cards.

- **`Get-AddComputerRights` says who can use the machine account quota on the quota
  object.** The statement stood in the line above the object - "Any authenticated user
  can add computers - GPO '...' grants SeMachineAccountPrivilege:" - and its colon
  announced a row with the number alone, while the policy came two blocks later. The line
  now reads *Who can add computers to the domain*, and the object carries the quota,
  `whoCanAddComputers` and `privilegeGrantedBy`: the winning policy and the accounts it
  grants or restricts the privilege to, or the Windows default when no policy sets it.

- **`Get-AddComputerRights` names the policy that decides on the domain controllers.**
  The quota statement took the first policy marked effective, and a policy linked to an
  ordinary OU is effective there - so with one on a workstation OU that restricts
  `SeMachineAccountPrivilege` to Administrators ahead of it in SYSVOL, the report read
  "Only Administrators - no other account can use the quota" while the domain controllers
  policy granted the privilege to Authenticated Users. The privilege takes effect on a
  domain controller only, so the statement now rests on the policy that wins at the Domain
  Controllers OU and the domain root, or on the Windows default without one. A policy on
  an ordinary OU is no longer rendered green as the control, and the line announcing the
  policies is a hint where none decides for the domain controllers.

- **`Get-AddComputerRights` no longer says "No policy" about policies it did not read.**
  An empty result of the SYSVOL scan was taken for "no policy sets the privilege" - also
  where SYSVOL was not reached, where the scan broke off, and where part of SYSVOL could
  not be read. In a real domain the report said "No policy - the Windows default grants
  SeMachineAccountPrivilege ..." over a Default Domain Controllers Policy that carried the
  grant. `privilegeGrantedBy` now reads "Unknown - the policies in SYSVOL could not be
  read" or "Unknown - part of SYSVOL could not be read", with the SYSVOL coverage note
  above it, and `whoCanAddComputers` says the default it rests on: "Any authenticated user
  by default, up to the quota".

- **Nested group membership is found for names with umlauts.** The two LDAP filter
  escapers wrote every non-ASCII character as its UTF-8 bytes, an umlaut as `\c3\a4`.
  Measured on a domain controller, the in-chain match
  (`member:1.2.840.113556.1.4.1941:=`) finds nothing with that form and the groups with
  the character as it is. So an account with an umlaut in its name was a member of no
  group to `Test-IsPrivileged` - a Domain Admin read as an ordinary account, and its
  `adminCount` was flagged as left over from a former membership - and every in-chain
  query on a group with one, such as Domain Admins in a German domain ("Domänen-Admins"),
  returned nobody: in the privileged-account filter, the OUs of privileged users, the
  Protected Users and AS-REP checks, the group nesting and the GPO security filtering.
  Non-ASCII now goes into a filter as it is, which RFC 4515 allows; control characters,
  `*`, `(`, `)`, `\` and NUL are escaped as before.

- **Group Policy Creator Owners is tier 1, not tier 0.** The group creates policies, and
  edits and deletes the ones it created, but links none anywhere: that needs write access
  to `gPLink` on the container, which the group does not give, so its policies apply
  nowhere on their own. It was counted with Domain Admins, so rights the group itself holds
  - full control of an OU, a password reset right - passed as expected and went
  unreported. It is now an operator group like Cert Publishers: such rights are findings,
  its members are tier 1 in the report's scoring, and the checks on privileged accounts
  that include operators still cover them.

- **A time attribute that holds 0 says what that means.** `pwdLastSet: 0` was printed as
  the number - it is the "User must change password at next logon" box, and now reads
  "Never - must change at next logon", or "Never" where the password does not expire.
  `accountExpires` 0 or 9223372036854775807 reads "Never" instead of the number, and so do
  `lastLogon`, `lastLogonTimestamp` and `badPasswordTime` at 0; `lockoutTime` 0 reads "Not
  locked out". Display only - the checks read the values as before.

- **`Get-ProtectedUsersStatus` drops the `protectedUsersStatus` row.** Every account under
  "Found N unprotected Tier-0 account(s)" carried a red `NOT PROTECTED`, every one under
  "Protected Tier-0 accounts" a green `Protected` - what the line above them had already
  said. The card *Tier-0 Account Not in Protected Users* now hangs on `tier0Groups`, the
  row that says why the account is Tier-0: red on an unprotected account, green on a
  protected one, uncoloured on an excluded one.

- **`Get-PasswordNotRequired` drops the `passwordNotRequiredVerdict` row.** Each account
  carried a verdict - "Exempt from the password policy", "Has logged on - the flag is a
  leftover a domain join normally clears", "EMPTY - no password has ever been set" - that
  repeated the line its list is shown under. The verdict now colours the `PASSWD_NOTREQD`
  flag in `userAccountControl` instead: red on an account without a password ever set, on
  a privileged one and on a pre-created computer that has never logged on, which carries
  the *Pre-Created Computer Account* card there; yellow otherwise. On an account another
  check shows, the flag stays yellow as before.

- **An encryption type of 0 shows only where it matters.** `msDS-SupportedEncryptionTypes`
  stored as 0 - which Active Directory Users and Computers writes when the AES boxes on an
  account are cleared - read "Not configured" on any account, while an account without
  the attribute, which means the same, showed no row. The row now stays only on an account
  with a service principal name, where it is a hint with its card: a ticket for it may
  still be issued with RC4. Set types show on every account as before.

- **`Get-GPOUserRightsAssignment` drops the `BaselineUnknown` row.** For a right without a
  documented Windows default the object carried one long sentence saying the holders were
  filtered by identity instead of compared. Only two rights have none -
  `SeServiceLogonRight` and `SeDelegateSessionUserImpersonatePrivilege` - and the card of
  each, the tooltip of `GrantedBeyondDefault`, now says which holders that list leaves out.
  The separate *User Right Has No Documented Windows Default* card is gone with the row.

- **A check that fails inside SYSVOL no longer blinds the checks after it.**
  `Invoke-SMBAccess` ran a check's block inside its retry loop for the mount, so an
  exception in the block counted as a failed connection: the share was recorded as
  unreachable, and every later SYSVOL access in the session was skipped without a word -
  each SYSVOL-based check after the one that broke read nothing and reported on that. On
  the runspace path a network-type exception also ran the block a second time. The block
  now runs once, after the mount; an exception in it is handled as the caller's
  `-ErrorHandling` says, as before, and leaves the share usable. Only a failed mount marks
  the share as unreachable.

- **A Tier-0 account in `Get-ProtectedUsersStatus` shows the groups that make it one.**
  The account object carried `tier0Groups` and, for an account the metric leaves out,
  `excludedReason`, but the Tier-0 type had no row list of its own, so the account
  rendered as an ordinary user and both rows went to the collapsed block the console
  never prints. The list is now the user list with the Tier-0 groups after the group
  memberships, followed by the Protected Users status and the exclusion reason.

- **The Extended Protection probe no longer reads a verdict into a rejected logon.** EPA
  is probed with an NTLM logon that carries random credentials and no channel binding,
  and the 401 that comes back was split by the schemes it offered: "Negotiate,NTLM" read
  as EPA disabled, a bare "NTLM" as enabled. Measured against an Exchange SE server, the
  same valid account was accepted with the binding and rejected without it on EWS,
  MRSProxy, MAPI and RPC - EPA enforced on all four - and the 401 offered
  "Negotiate,NTLM": each of them was reported as `[EPA: Disabled]`. The random
  credentials are rejected whether or not EPA is enforced, so a rejection decides
  nothing, and neither does a dropped connection, which read as enabled. Such an
  endpoint now reads `[EPA: Undetermined]` instead of sharing `[EPA: Untested]` with
  one that was never probed. It stays a finding while it offers NTLM, and the Exchange
  and ESC8 cards say to read the state on the server. An accepted probe still decides:
  EPA is not enforced.

- **`adminCount: 1` is marked only where no membership explains it.** SDProp sets the
  attribute on the members of the protected groups and nothing clears it when a
  membership ends, but the row was a hint on every account that carried it - every
  Domain Admin in the colour of the orphaned account the card describes. It is marked now
  where no current membership in a protected group is found, directly, nested, through
  the primary group or in an operator group. The built-in Administrator and krbtgt count
  as protected in their own right, and a row from `Get-InactiveAdminAccounts` follows the
  orphan verdict it already prints. The card now describes the orphaned account: it keeps
  the AdminSDHolder ACL with inheritance off, and SDProp no longer maintains it. It used
  to say the opposite, that SDProp resets the ACL every hour.

- **The Exchange organization card names what this account cannot read.** When the
  organization's configuration is hidden, the card said so, and then the hybrid and
  receive connector sections each said it again in a line of their own with no card
  behind it in the report. The card now carries `NotReadable`, the parts that came back
  empty because of it: accepted domains, virtual directories, receive connectors (their
  permissions unknown, not clean), send connectors and the hybrid configuration (unknown,
  not absent). The two sections are left out in that case. A hybrid query that fails
  keeps its own section, and so does a readable configuration with a server but no
  receive connector.

- **No two checks announce the same section.** `Get-DomainInformation` and
  `Get-InfrastructureServers` both printed "Searching for Domain Controllers...", and
  `Get-InfrastructureServers` announced its Exchange inventory with the object type of
  the analysis in `Get-ExchangeInfrastructure`, which printed "Searching for Exchange
  servers...". The report titles a card by its header's object type, so it showed two
  cards "Domain Controllers" and two "Exchange Servers", each pair sharing one help
  text. The domain overview now lists *the Domain Controllers and their FSMO roles* under
  a type of its own. Its card no longer claims Global Catalog servers, which it never
  read. The inventory's Exchange section uses `ExchangeServerBasic` like its SCCM and
  SCOM sections, and the analysis is *Checking the Exchange servers and their web
  endpoints*.

- **A scan started right after loading adPEAS shows no second logo, and loading shows the
  license.** Loading prints the logo and the quick start, and `Invoke-adPEAS` opened every
  scan with the logo again, so a script or one-liner that loads adPEAS and starts a scan
  showed it twice. Loading now prints the license line under the logo as well - the
  licensee, or the default disclaimer - which only the scan used to print. While the
  import's logo, license line and quick start are still the last thing adPEAS printed,
  the scan writes its logo and license line to the text report only. After anything else
  - a connection, an earlier scan - or under another license, such as one handed to
  `Invoke-adPEAS -License`, the console shows both as before. The text report always
  starts with them.

- **LAPS coverage is one summary object.** `Get-LAPSConfiguration` reported its figures
  as loose lines: the active computers and what was left out, the protected ones by
  generation, whether their passwords rotate, the unprotected ones and the DSRM line. None
  of them had a card in the report, the DSRM line came after every object of the
  section, and one line read "1 computers". The section now opens with *LAPS deployment
  coverage*: `activeComputers`, `excludedFromCount`, `lapsProtected`, `lapsRotation`,
  `lapsUnprotected` and `dsrmPassword`, each row with the card of its finding. The
  machines whose password stopped rotating and the computers without LAPS per OU still
  follow, each announced in a line of its own. A domain without a LAPS schema gets the
  same summary.

- **`Get-CertificateTemplate -EnrollmentAllowed` filters.** It let every template with a
  descriptor through. The filter read the descriptor as lines of text, but it arrives as
  the object `ConvertFrom-SecurityDescriptor` builds, and the text test's answer was
  `($a -or $b).Count`, which is 1 whether the match succeeded or not. Its branch for
  `-Raw` would have passed them as well: it took the empty GUID of an ACE without an
  object type for All-Extended-Rights, and every template's DACL has such an ACE. The
  filter now asks the question `Get-ADCSTemplate` asks: whether an Allow on the template
  itself grants enrollment, autoenrollment, all extended rights or full control in its
  scope. `Get-TemplateEnrollmentRight` moved beside `Test-ACEAppliesToSelf` for that.

- **`Get-DomainGPO -ShowPermissions` reads the rights a principal actually holds.** It
  tested each right with a bare `-band`, which only asks whether two masks overlap.
  `GenericAll` is 0xF01FF and `GenericWrite` carries ReadControl, so the read and Apply
  Group Policy ACE that every GPO grants Authenticated Users overlapped both, and every
  GPO reported that group as holding GenericAll, rated Critical. The generic bit that
  attacker tooling writes (GA) overlapped none of the rights and was missed. Rights are
  now tested with `Test-ADRightsMask`. Inherit-only ACEs and an explicit Deny of the same
  trustee are taken into account. An ACE scoped to an attribute counts as a write of that
  attribute, and one scoped to a child class or carrying only WriteDacl or WriteOwner on
  an attribute counts as nothing.

- **`Invoke-LDAPSearch` returns a binary attribute as one byte array per value, whether
  or not it is on the list of binary attributes.** For a value that is not valid UTF-8
  the search result indexer returns `byte[]`, and the text path appended it with `+=`,
  byte by byte, so the values of a multi-valued attribute ran into one another. Measured
  on a domain object, `repsFrom` and `repsTo` came back as 484 loose bytes each and
  `dSASignature` as 40, and `auditingPolicy`, whose two bytes happen to be valid UTF-8,
  came back as two characters of text. One value that is not text now marks the whole
  attribute as binary, so all its values are read as bytes. The four measured attributes
  are on the list as well, because a value that decodes as text gives nothing else away.

- **Receive connector rights are read the way the access check reads them.** The
  connector's DACL was read without its Deny entries. A Deny of relay for ANONYMOUS
  LOGON therefore never reached the verdict, and the connector it hardens was reported
  as an open relay. An inherit-only ACE counted although it grants nothing on the
  connector, and an ACE scoped to an SMTP right counted by its GUID alone, whatever its
  mask held. A Deny now takes the right from an Allow of the same principal; an
  inherited Deny only does so from an inherited Allow. Inherit-only ACEs are skipped,
  and a scoped ACE needs the control access right.

- **`trustType` names what the trust partner is, and knows Entra ID.** The row read
  "Active Directory (Uplevel)" and "Windows NT (Downlevel)" - the bracket repeated the
  constant name of what the words before it already said. It reads "Active Directory"
  and "Windows NT" now. Value 5, a partner in Entra ID (MS-ADTS 6.1.6.7.15), was shown as
  "Unknown (5)" and reads "Entra ID"; the BloodHound export maps it back to 5.

- **SID filtering is a row of each trust, and no longer a claim about all of them.**
  `Get-DomainTrusts` closed with "No trust lets SID history from another domain reach
  this one" wherever no trust was a finding - also for a trust within the forest, where
  nothing is filtered and SID history from the other domain is honoured. The line is gone,
  as is its counterpart that counted the trusts where it is a finding. `sidFiltering` is
  shown on every trust instead, with a short value - "Not applied - within the forest",
  "DISABLED - QUARANTINED_DOMAIN not set", "Weakened - TREAT_AS_EXTERNAL", "Enabled -
  forest trust" - coloured where it is a finding or secure, and with the card as its
  tooltip. The sentence row `trustRisk` that repeated a finding under it is gone; the
  card of the trust type says what "within the forest" means.

- **A held-back policy reads as its name, a space and its GUID.** The `Policies` row of the
  dormant policy card put the GUID on column 45. GPO names differ so much in length that
  a short name left a wide gap, and a name of 39 characters or more ran into its GUID with
  no gap at all - "GLOBAL_Default Domain Controllers Policy{6AC1786C-...}".

- **The null session settings have a section of their own in `Get-LDAPConfiguration`.**
  `anonymousSamEnumeration` (RestrictAnonymous) and `anonymousSidNameTranslation`
  (LSAAnonymousNameLookup) are SMB and RPC controls, but they were rows of the LDAP
  section: a policy that set only one of them was listed as an LDAP configuration GPO
  with signing and channel binding "Not Configured", and the LDAP "In force on the domain
  controllers" block could read "decidedBy: Default Domain Policy (anonymous SID/name
  translation)" under two LDAP values nobody had set. The SYSVOL scan is shared; the two
  values are reported in *Analyzing null session settings via GPO (SYSVOL)* with their own
  policy rows, held-back policies and block of values in force, and the LDAP section shows
  only the policies that set LDAP signing or channel binding. An unset null session value
  in force is neutral - the domain controllers keep the OS default - where the LDAP block
  used to count it as secure.

- **Dangerous OU permissions show the strongest right per element.** `Get-OUPermissions`
  tests every right of an ACE on its own, so one "Full Control on descendant user objects"
  ACE was listed as GenericAll, GenericWrite, WriteDacl, WriteOwner and Reset Password, and
  the two ACEs the delegation wizard writes for "Create, delete, and manage user accounts"
  and its inetOrgPerson counterpart came out as eleven rights. `Get-DangerousOUPermissions`
  now leaves out a right another right of the same principal on the same OU contains, on
  an element that contains its own: GenericAll contains the rest, GenericWrite and
  WriteProperty on all properties the attribute and validated writes, and the same right
  on a larger class or reach the smaller one. A right that is not contained stays -
  creating objects in the OU beside full control on its children, a reset right on every
  class beside full control on users, or one that is the strongest on another OU. The
  analysis itself still reports every right, for the checks that need them.

- **Dangerous OU permissions name where a right is set, not every OU it reaches.**
  `affectedOUs` listed every OU a right turned up in, so one delegation high in the tree
  came out as every OU below it, with the place it was made in an `inheritedFrom` row at
  the end of the list. Each place is now one line: "(set here)", "(set here, inherited by
  N OU(s) below)", "(domain root, inherited by N OU(s))", or "(inherited, source not
  found)" for an OU whose inherited right has no source; the `inheritedFrom` row is gone
  where the source is known. The headline still counts every OU the right reaches. The
  source of an inherited ACE is the nearest parent with an explicit Allow ACE of the same
  trustee, the same object type and inheritance class, at least its rights and a reach
  this far down - the match used to be trustee and inheritance flag alone, so another
  delegation of the same trustee on a nearer OU was named. Where no source is found the
  domain root is no longer named in its place.

- **A policy that weakens SMB signing is shown as an object, with its OUs.**
  `Get-SMBSigningStatus` closed with "SMB signing is weakened by: <policy names>" - the
  names and nothing else, so a reader went back up through the policy rows for what each
  one sets and where it is linked. Each such policy is now an object under that line:
  `GPOName`, `GPOGUID`, `ServerSigning`, `ClientSigning` and `LinkedOUs`, coloured by its
  values and with a card that says what an OU-linked policy does to the computers below
  it.

- **`Get-CredentialExposure -Path` files a net use password under the script findings.**
  In custom path mode a password found on a `net use` line was tagged as a Group Policy
  Preferences credential and got that section's help text; the domain scan, and every other
  finding from a script in custom path mode, file it with the script findings.

- **`Get-CredentialExposure` reads each file through one analysis.** The domain scan and
  the custom path scan analysed every file inline, each with its own copy of the pattern
  lists. Both call `Find-XmlFileCredential` and `Find-ScriptFileCredential` now, and the
  pattern lists are defined once. The output is unchanged.

- **A credential card says who can read the file, not who can read SYSVOL.** Five cards -
  the Group Policy Preferences password, AutoAdminLogon, a password in a registry value a
  policy deploys, `net use` and a password in a script - stated the reach as a fact about
  SYSVOL: "readable by all authenticated domain users". The file is not always in SYSVOL. A
  policy copied onto a share, which is what a GPO backup is, carries the same `cpassword`
  and the same plaintext Winlogon values, and who may read it is then the share's
  permissions. Each card now carries the sentence the VNC and answer-file cards already
  used - readable by whoever can read the share the file sits on, which in SYSVOL and
  NETLOGON is every authenticated user - and still names SYSVOL as where such a file
  usually is.

- **New check `Invoke-ShareHunt`, in a new opt-in module `Shares`: the readable shares of
  the domain's computers, and the credentials on them.** `Get-CredentialExposure` reads
  SYSVOL and NETLOGON. The file servers, the deployment shares and the shares
  administrators make for themselves are where scripts and configuration files with
  credentials end up just as often, and unlike SYSVOL nobody reviews who may read them -
  and nothing in adPEAS looked there. The check takes the enabled Windows computers with a
  logon in the last 30 days (`-ActiveDays`), asks who answers on port 445, enumerates their
  shares, and searches the ones this account can read. Every candidate file goes through the
  same two functions the SYSVOL scan uses, so a Group Policy Preferences password, a
  Winlogon value, an answer file, a VNC password, a `net use` line and a password assignment
  are found the same way here as there; an XML file whose structure holds no credential is
  read as text as well, because an application's `settings.xml` keeps its password in an
  element no policy parser looks at, and XML off a share is parsed with DTD processing
  prohibited and no resolver. Bounded throughout: the port sweep has one deadline per block
  of hosts rather than per host, the share enumeration one deadline for the whole pass, and
  each walk a limit on depth, files, time and file size, with 60 minutes for all walks
  together. Everything left out is counted and said, and the all-clear is a note rather than
  "secure" - a share is read only as far as this account and the limits allowed.
  `-IncludeAdmin` and `-IncludeSysvol` widen it, `-ComputerName` replaces the domain query,
  and `-OPSEC` skips the check.

  The module is **not part of a default scan**: `Invoke-adPEAS -Module Shares` runs it. It
  opens an SMB connection to every Windows computer of the domain, which is a decision for
  whoever runs the scan rather than a default. `Resolve-adPEASModules` honours a new
  `$Script:adPEASOptInModules` for that, so the module is out of the default pass without
  being out of `-Module`.

  While it runs, one progress line carries through all five phases - looking for the active
  computers, checking port 445 with how many have answered so far, enumerating shares,
  probing each share, and searching each one by name. The two per-share phases have no item
  threshold: a single share on an unresponsive host can take as long as thirty on a healthy
  one, and the display exists to say which host is being waited for. `Show-Progress` takes
  an optional `-Status` for that, because "Testing 3 of 12" says the wrong thing about a
  block of hosts being swept.

  `-ListSharesOnly` stops after the list of readable shares: no file is read and no
  credential is searched for. That is the first pass over an unknown domain - the list of
  shares this account can reach is the answer to "where would I even look", and it comes
  back in the time the sweep and the enumeration take. The report says that nothing was
  read, so the absence of credentials is not mistaken for a result.

  `-ComputerName` now takes the pipeline as well, by value and by property name, with the
  aliases `Test-RemoteAdminAccess` uses - so a name, a list of names, or the objects a
  `Get-Domain*` function returns all work, the latter read by their `dNSHostName` rather
  than their short `Name`. The check collects the pipeline and then runs once: from
  `process{}` it would sweep the network, enumerate shares and print both its sections
  once per piped computer. An empty pipeline searches nothing and deliberately does not
  fall back to the domain - `Get-DomainComputer -OperatingSystem '*Server 2012*' |
  Invoke-ShareHunt` in a domain with no such computer would otherwise sweep every computer
  there is.

  **Fixed, in the same check:** every share whose name ended in a dollar was treated as an
  administrative one and kept out of the scan. A dollar makes a share hidden, not
  administrative - `Software$`, `Daten$` and `Profiles$` are ordinary file shares an
  administrator made, and on an assessment the more interesting ones, because whoever made
  them often took "not browsable" for "not reachable". The only way to reach them was
  `-IncludeAdmin`, which brings every `C$` in the domain with it. What counts as one of
  Windows' own shares is now the flag Windows sets on them (measured: `ADMIN$`, `C$` and
  `IPC$` all carry it), the names `ADMIN$`, `IPC$`, `print$` and `FAX$`, and the shape of a
  drive share such as `D$` - the latter two for a server that presents such a name without
  the flag.

  **Also fixed:** the phase that reads every file had no progress display at all, so the
  second section sat silent for as long as the walk had taken. It is counted now over all
  the shares together, with the file being read named - and the walk's own phase is called
  "collecting files" rather than "searching", which is what it actually does.

  **New `-ShareName`:** searches the shares of that name instead of whatever the computers
  offer, and enumerates nothing - straight to `\\<computer>\<name>`. Shorter, and the one
  way in where a server refuses `NetShareEnum` but serves the share itself. A name given
  there is searched whatever it is, so `-ShareName C$` needs no `-IncludeAdmin`. A named
  share that cannot be read is reported as "not there or cannot be read", because unlike a
  listed one it may simply not exist on that computer.

  **Two exports, and a way to skip a folder.** `-ExportShares <file>` writes the readable
  shares, one UNC path per line. `-ExportFindings <file>` writes the whole result as JSON:
  the limits the run used, what it could not reach, every readable share with how far its
  walk got, and every finding with its file and its decrypted value - written even when
  nothing was found, because an empty result is a result and the limits beside it are what
  makes two runs comparable. Inside `Invoke-adPEAS -Outputfile` the rows always reached the
  ordinary report; these two are what a standalone call needed and did not have.
  `-ExcludeFolder` skips a directory by name on every share, on top of the Windows
  directories that are always skipped - for the directory that turns out to be worth
  nothing and takes the budget anyway, which previously left only the time limit, and that
  cuts the walk off wherever it happens to be rather than where it is pointless.

  **The walk goes deeper by default:** `-MaxDepth` 5 to 10 and `-ShareTimeoutSeconds` 120 to
  600. A small share is far below either, and a file server is the interesting case.

---

## [2.7.0] - 2026-10-08

### Added

- **Credential Roaming check.** Detects users whose DPAPI master keys
  (`msPKIDPAPIMasterKeys`) and private keys (`msPKIAccountCredentials`) are roamed into
  Active Directory, whether that material is readable by every authenticated user, and
  whether a delegated read is granted on the containers that hold it. Presence is tested
  with light attribute reads only - the key blobs themselves are never fetched - and the
  schema is consulted only once material has actually been found.

- **Per-TLS-version LDAPS handshake diagnostics.** When an LDAPS (port 636) handshake
  fails, adPEAS now probes each TLS version individually and classifies the result from
  the exception chain rather than from localized message text, separating a transport that
  was reset (a middlebox tearing the connection down) from a protocol the server declined
  to negotiate. The report says which it was instead of simply retrying and reporting a
  generic failure.

### Changed

- **Dormant Group Policies are named, not just counted.** Findings on GPOs that reach no
  machine - unlinked, or disabled - are held back from the main results and summarized
  separately. That held-back material is now listed one line per policy (display name on
  the left, GUID on adPEAS's standard column), rendered as object cards, and printed
  *before* the active findings rather than after. This is applied consistently across every
  GPO check: LDAP configuration, SMB signing, local group membership, registry settings,
  scheduled tasks, script paths, Point and Print, user-rights assignment and
  add-computer rights.

- **GPO findings name the policy they come from,** carrying a per-finding reach verdict and
  resolving the effective setting per directory partition.

- **Point and Print reports a count of hardened configurations** instead of printing a
  green line for each one.

- **A user-rights assignment lists only what a GPO grants,** not what it hardens; an
  assignment that only removes default holders is held back rather than shown as a finding.

- **ESC14 findings are dampened when no NTAuth issuer is published,** since the
  misconfiguration cannot be reached without one.

- **The console sub-header names the check function** it belongs to.

- **Container and OU completion ranks the container that bears the typed name first.**

### Fixed

- **GPO linkage is now three-valued:** an *unresolved* linkage is told apart from *linked
  nowhere*. An unresolved linkage had been read as "not linked", which silenced several
  checks completely and could report an unlinked GPO as the effective setting.

- **Machine-local and well-known SIDs are resolved locally.** Service-account authorities
  (S-1-5-80/82/83/84/90/94/96, hashed from a name) and other well-known SIDs that carry no
  directory object are answered without a directory or Global Catalog query, which would
  otherwise fail or leak connection state.

- **Four incorrect values in the user-rights default baseline** were corrected against the
  documented Windows defaults.

- **A failed LDAPS handshake no longer retries, misleads, or hides its reason.**

- **An auxiliary Global Catalog probe no longer emits errors, retries, or leaks connection
  state** when it fails.

## [2.6.0] - 2026-10-04

### Added

- **`Move-DomainObject` moves and renames any Active Directory object.** An object's OU
  membership is its position in the directory tree, carried by its `distinguishedName` -
  no attribute holds it, which is why `Set-DomainObject` cannot relocate an object and
  this is a function of its own, built on LDAP ModifyDN. Moving and renaming are the same
  operation, so `-DestinationOU` and `-NewName` are each optional and may be combined in a
  single request. It works on any object class, including an organizational unit with its
  whole subtree. The object's `objectGUID`, `objectSID`, group memberships and Kerberos
  principal survive the move unchanged; what changes is which GPOs apply and which
  delegated ACLs reach it - the required `Create Child` on the target OU is the same right
  the `Get-AddComputerRights` and `Get-GPOPermissions` checks already report. Moves are
  validated before the write for a cross-domain target, a destination inside the object's
  own subtree, a missing target container, a `systemFlags` move or rename block, and the
  no-op case, each of which the directory would otherwise report with an error that points
  away from the cause. A rename escapes the name per RFC 4514, so a value containing a
  comma, a leading `#` or a trailing space is handled correctly.

- **Tab completion for organizational-unit and container parameters.** `-SearchBase`
  (across the `Get-Domain*` functions, `Set-DomainObject`, `Invoke-LDAPSearch` and
  `Get-CertificateTemplate`), `-OrganizationalUnit` (the `New-Domain*` functions) and
  `-DestinationOU` (`Move-DomainObject`) now complete to the domain's OUs and top-level
  containers, built lazily on first use and cached for the session. The completion matches
  on any part of the name rather than only a leading prefix, since a distinguished name
  begins with `OU=` or `CN=` while what the operator knows is the OU name, and
  `-SearchBase` additionally offers the Configuration and Schema naming contexts for
  partition queries. `-Identity` completion is unchanged in behavior but now serves
  `Move-DomainObject` as well.

## [2.5.1] - 2026-09-17

### Added

- **Whether Exchange can reach the domain is now answered directly.** In the shared
  permissions model Exchange setup places a WriteDACL entry for an Exchange group on the
  domain object, and a member of that group can rewrite the domain's own access control
  list to grant itself the replication rights DCSync needs. The generic ACL check sees
  that entry and drops it: every group under `OU=Microsoft Exchange Security Groups` is
  classified as an expected trustee on the grounds that Exchange permissions are by
  design, and expected trustees are skipped without `-IncludePrivileged`. For this one
  entry that reasoning does not hold, because Microsoft documents narrowing it with the
  inherit-only flag and removing it outright with AD split permissions.

  The check separates the entries that apply to the domain object from the inherit-only
  ones that only reach child objects of a named class, so the line the verdict rests on is
  visible next to the ones that look similar and are harmless. It also reports which
  permissions model the forest was prepared with.

- **SMTP receive connectors are judged by what they grant an unauthenticated sender.**
  Every verdict comes from the connector's own security descriptor - which `ms-Exch-SMTP-*`
  extended rights it grants ANONYMOUS LOGON or Everyone - and separates an open relay from
  a connector that merely lets an anonymous session submit mail. A connector that also
  permits an internal sender address is called out on its own, because mail arriving from
  a colleague's address that nobody sent passes every trust indicator a mail client has.

  The right GUIDs are read from the forest's own Extended-Rights container rather than
  carried in a table, so a schema that names them differently cannot make an open relay
  report as clean. A connector whose descriptor could not be read says so instead of
  counting as clean.

- **A hybrid deployment with Exchange Online is reported.** On-premises Exchange and the
  cloud tenant share one service principal, so administrative access to an on-premises
  server reaches the tenant through it - which changes what every other Exchange finding
  in the report is worth. Detected from the coexistence relationship the Hybrid
  Configuration Wizard creates.

- **Exchange management role assignments are read, not just the role groups.** A role can
  be assigned straight to a single user, and such an assignment appears in no group
  membership at all - so checking Organization Management was never enough. The new check
  reports who holds Mailbox Import Export, ApplicationImpersonation, Role Management,
  Unscoped Role Management, Mailbox Search and Active Directory Permissions, and tells an
  assignment Exchange ships from one somebody made. ApplicationImpersonation alone is one
  account with read and send access to every mailbox in the organization.

- **MRSProxy joined the endpoint probe.** Extended Protection is configured per virtual
  directory, so a server that enforces it on the EWS root can still leave the replication
  service inside that directory open to an NTLM relay. It appears in the endpoint list
  with its own authentication methods and its own Extended Protection verdict.

### Changed

- **`msDS-KeyCredentialLink` says when a key was last used.** The parser always read the
  approximate last-logon timestamp and the display always discarded it, so what reached a
  report was the device ID and the creation time. A key planted by an attacker and a key
  a user authenticates with every morning look identical that way; the last use is what
  separates them. The line now reads
  `<DeviceID> | created <ts> | used <date|never>`, and the device ID keeps its full length
  because that is the value handed back to `-RemoveDeviceID`.

### Fixed

- **An ordinary access control entry no longer reports as a delegation right.** The
  extended-rights table mapped `4828cc14-1437-45bc-9b07-ad6f015e5f28` to
  `Allowed-To-Act-On-Behalf-Of-Other-Identity`. That GUID is the schema identifier of the
  `inetOrgPerson` class, and resource-based constrained delegation is not an extended
  right at all but a write to `msDS-AllowedToActOnBehalfOfOtherIdentity`. Because GUID
  resolution consults extended rights before schema classes, every entry inherited to
  `inetOrgPerson` objects - they sit in the default domain DACL, and in the entry
  Microsoft's Exchange guidance narrows - was labelled with a delegation right that was
  never granted.

- **Object classes an extended schema adds are named instead of printed as a GUID.** A
  static table can only hold the classes the base schema ships, so an Exchange-extended
  forest produced raw GUIDs in access control entries - and two entries that differed only
  in their target class rendered as the same repeated line. Unknown class GUIDs are now
  resolved from the forest's own schema, once per session; a schema that cannot be read
  yields the GUID rather than a guess.

---

## [2.5.0] - 2026-09-08

### Added

- **Who can write to the SCCM System Management container is now reported.** Configuration
  Manager publishes its sites and its management points in
  `CN=System Management,CN=System`, and a client configured for Active Directory site
  discovery trusts what it finds there. Whoever can write to the container can publish a
  management point of their own, and every client that picks it up takes its policy - and
  the software that policy deploys - from a server the attacker controls.

  The container is one of the few things around SCCM that is created by hand before setup
  runs, by an administrator following a docs page that says to grant the site server Full
  Control; what else was granted along the way is what this reads. The check found the
  container and printed its path, and stopped there.

  Reported as `SCCM_SYSTEM_MANAGEMENT_ACL`. The site servers the check discovered are
  excluded - Full Control is what they are supposed to have - and so are SYSTEM, BUILTIN\
  Administrators, Domain Admins and Enterprise Admins. A privileged principal that is not
  one of those, an Account Operator say, is reported rather than cleared: publishing a
  management point every client trusts is not something it could already do. An unreadable
  security descriptor says so instead of passing as a clean one.

- **A SCOM service account with privileged rights in the domain is called out.** SCOM makes
  its action and SDK accounts local administrator on every monitored server by design, and
  lets an operator run a task on any agent. Domain privileges on top of that turn a
  management server compromise into a domain compromise, and management servers are rarely
  administered as Tier 0. The check listed the accounts and judged none of them; it now
  consults `Test-IsPrivileged` per account, by SID, and reports the privileged ones as
  `SCOM_PRIVILEGED_SERVICE_ACCOUNT` with the membership that makes them privileged.

- **The validation now checks that a finding definition can actually appear in a report.** A
  definition carries the whole write-up a reader gets - impact, attack path, remediation,
  references - and reaches a report through a `Triggers` block, a `-FindingId` on a line, or
  an ObjectType's `PrimaryFindingId`. Nine of them have none of the three: analysis that was
  written and never wired up, and nothing in the validation would have said so. Reported as
  a warning next to the existing unused-ObjectType warning.

  The ObjectType scan in the same step also recognises the `ObjectType = '...'` form now, so
  a check that drives several sections from one table is not reported as leaving its types
  unused.

- **LAPS passwords that stopped rotating are reported.** Coverage counted a machine as
  protected the moment the LAPS expiration attribute existed, which says nothing about
  whether the password behind it ever changed. An expiration time in the past means the
  client did not rotate when it was due - the CSE is broken, the policy no longer reaches
  the machine, or the machine has been off - and the local administrator password is as old
  as the day rotation stopped. If it leaked once it is still valid, which is precisely what
  LAPS exists to prevent, and the coverage figure said the machine was fine.

  `LAPS_PASSWORD_NOT_ROTATED` reports it, judged on the later of the legacy and the Windows
  LAPS expiration attribute so a machine migrated between the two generations is not
  reported for the attribute it stopped using. A 30-day grace period keeps a machine that
  was merely switched off for a fortnight out of the result.

- **AD FS is found and named.** The inventory looked for Entra ID Connect and not for the
  federation service next to it. An AD FS server holds the key its token-signing
  certificate is protected by, and whoever obtains that key can mint a SAML token for any
  federated user - Golden SAML - which is authentication into the connected cloud tenant
  that no on-premises password reset and no MFA at the identity provider revokes.

  Detected the way AD FS actually records itself: the DKM container under
  `CN=ADFS,CN=Microsoft,CN=Program Data`, whose presence says the federation service exists
  in this domain, plus computers registering `adfssrv/`. Reported as `ADFS_DKM_CONTAINER`.

- **A computer whose owner is not its creator is called out separately.** Owner means
  implicit WriteDACL, and on a computer that is `msDS-AllowedToActOnBehalfOfOtherIdentity`
  or `msDS-KeyCredentialLink` and local SYSTEM on the machine. But a workstation joined by a
  helpdesk technician leaves that technician as owner, which is ordinary and in a real
  domain accounts for most of the list - so the finding that mattered was buried in the ones
  that did not.

  `mS-DS-CreatorSID` records who created the account. Ownership that changed afterwards did
  not happen by itself, and it is now reported as `COMPUTER_OWNERSHIP_REASSIGNED`, with the
  creator resolved and named. Where no creator is recorded the check says so rather than
  implying the two match.

- **Disabled computer accounts are included in the owner check.** Ownership survives the
  disable: the owner can re-enable the account, set its password and take it over. The path
  is one step longer, not closed. Disabled accounts are marked rather than dropped, so the
  reader can weigh them.

- **Constrained delegation now says whether the target is a Domain Controller.** The check
  listed the accounts and left the delegation targets for the reader to judge, while the
  finding text told that reader to look for exactly what the check could have determined
  itself. Targets are now matched against the domain's Domain Controllers and an account
  that reaches one is called out separately, as `CONSTRAINED_DELEGATION_TO_DC`.

  **Matched on the host, never on the service class.** Restricting the service class is
  not a control: S4U2Proxy returns a ticket encrypted with the target host's account key,
  and every SPN registered to that account shares that key, so a ticket obtained for
  `time/DC01` can be rewritten to `ldap/DC01` and will decrypt. Delegation to any SPN on a
  Domain Controller is therefore worth as much to an attacker as delegation to LDAP, and
  the guidance that said otherwise was corrected in the same pass (see Fixed).

  If the Domain Controllers cannot be enumerated the check says so rather than reporting
  no DC target, which would read as a clean result.

- **Accounts carrying protocol transition without any delegation target are reported.**
  `TRUSTED_TO_AUTH_FOR_DELEGATION` with an empty `msDS-AllowedToDelegateTo` was invisible:
  the check filters on the presence of that attribute, which these accounts do not have.
  A second, server-side filtered query picks them up as
  `CONSTRAINED_DELEGATION_TRANSITION_NO_TARGET`. The flag alone still buys a forwardable
  S4U2Self ticket for any user against the account's own services, and set on its own it
  is more often a leftover or an attacker's groundwork than anything intended.

- **`Get-DomainComputer -DomainController`.** What counts as a Domain Controller is now
  defined once in the data layer instead of being spelled out per check.

- **A roastable account that holds privileged rights is called out separately.** Every
  kerberoastable or AS-REP roastable account hands out a hash to crack offline, but on a
  privileged one cracking it is a domain compromise rather than the compromise of a
  service - and both used to be reported alike. Both checks now consult `Test-IsPrivileged`
  per account (nested membership, cached per SID) and mark the account as
  `ROASTABLE_PRIVILEGED_ACCOUNT`. Operators count: an Account Operator can reset most
  passwords in the domain, which makes its own worth as much to whoever cracks it.

- **ESC10 is detected where it is deployed by Group Policy.** Both halves of ESC10 live in
  the registry of the domain controllers rather than on a template or a CA, which is why
  they belong to `Get-GPORegistrySettings` and not to the AD CS checks:

  | | value | why it is ESC10 |
  |---|---|---|
  | `Kdc\StrongCertificateBindingEnforcement` | `0` | the KDC skips the certificate's SID extension even when it is present, so every certificate maps by UPN alone |
  | `Schannel\CertificateMappingMethods` | bit `0x4` | UPN-based mapping for everything that authenticates through Schannel - LDAPS and any other TLS client-auth endpoint |

  The second needed a new `BitSet` match type: `CertificateMappingMethods` is a flag field
  (`0x1` subject/issuer, `0x2` issuer, `0x4` UPN, `0x8` subject), and an equality test would
  have missed every combination that carries the bit next to another one - which is how the
  value is normally written.

  Value `1` for the KDC is deliberately not reported. It is weaker than full enforcement and
  KB5014754 calls it transitional, but a certificate that carries a SID extension is still
  validated, so it is not the ESC10 primitive - and it is the value Windows shipped as the
  default.

  **This sees a value only where Group Policy deploys it.** A value set locally on a domain
  controller is invisible from the directory, and the finding says so rather than implying
  the domain is clean.
- **`Get-WeakCertificateMapping` - new AD CS check for ESC14, explicit certificate
  mappings.** `altSecurityIdentities` maps a certificate to an account directly, overriding
  the SID extension the CA writes into it. Active Directory accepts six formats and
  Microsoft classifies three as weak (KB5014754), because each names something an attacker
  can put into a certificate of their own:

  | | strong | | weak |
  |---|---|---|---|
  | issuer + serial | `X509:<I>…<SR>…` | issuer + subject | `X509:<I>…<S>…` |
  | key identifier | `X509:<SKI>…` | subject only | `X509:<S>…` |
  | public key hash | `X509:<SHA1-PUKEY>…` | e-mail address | `X509:<RFC822>…` |

  The check reports two different problems: principals that already carry a weak mapping -
  anyone able to enrol for a certificate with a matching subject or e-mail authenticates as
  them, and on a template where the enrollee supplies the subject that is one request - and
  privileged principals whose `altSecurityIdentities` a non-privileged trustee may write,
  which is ESC14 as originally described: the mapping being added rather than found.

  Write access is examined for privileged principals only. Mapping a certificate onto an
  account is an escalation when the account is worth reaching, and a domain-wide ACL sweep
  over every user would cost a great deal to answer a question that matters for a few.
  `altSecurityIdentities` is also added to the GUID table, so an ACE on it is named rather
  than shown as a bare GUID wherever ACLs appear.
- **`Get-GPOPointAndPrint` - new GPO check for Point and Print printer driver policies.**
  Installing a printer driver runs code as SYSTEM, so Point and Print decides who may
  execute code on every machine in a GPO's scope. The check reports the complete
  configuration of each GPO that deploys one and derives the verdict from the
  combination of values rather than from any single value, because no single value
  settles the question:
  `RestrictDriverInstallationToAdministrators` blocks the install unless it is
  explicitly `0`, and only then do `NoWarningNoElevationOnInstall=1` and
  `UpdatePromptSettings=2` make the install silent. That combination is
  PrintNightmare-style privilege escalation and is reported as Critical.
  Also reported: where drivers may come from (Package Point and Print, its approved
  server list, the legacy trusted-server and forest restrictions), the remote spooler
  RPC endpoint (`RegisterSpoolerRemoteRpcEndPoint`), queue-specific files
  (`CopyFilesPolicy`, CVE-2021-36958), driver download over HTTP
  (`DisableWebPnPDownload`, `DisableHTTPPrinting`), and the Security Option
  "Devices: Prevent users from installing printer drivers" read from `GptTmpl.inf`.
  Settings are collected from Administrative Templates (`Registry.pol`), Group Policy
  Preferences (`Registry.xml`) and `GptTmpl.inf`, and every entry lists the OUs,
  domains and sites its GPO is linked to.

- **The JSON export survives a scan that does not finish.** A scan wrote its findings once,
  at the very end. An unhandled error, a closed window or a killed process took the whole
  JSON with it - and the HTML report with it, since both are generated from the same
  in-memory collection. Only the text report was written as it went. The export now runs
  after every module, and writes atomically: beside the target, then swapped into place
  with `File.Replace`. That matters precisely because it now runs ten times instead of
  once - truncating the target and then writing would have multiplied the window in which
  a crash leaves a half-written file, making the failure worse rather than better.

  A partial file says so. The cache header carries `Complete` and `CompletedModules`, and
  both `Convert-adPEASReport` and `Compare-adPEASReport` warn when they read one. The
  comparison is where it matters most: every finding from a module that never ran shows up
  as resolved, which is the one result a reader acts on. A file without the flag counts as
  complete, since back then the export only ever ran at the end.

  `-OutputAppend` now seeds the collection before the first check rather than after it. It
  reads the previous run's export from exactly the path the checkpoints write, so at its
  old position it would have found this run's own data there and silently dropped
  everything the previous run collected. Seeding first also means an interrupted append
  run keeps the history it started from.

- **`-ExcludeModule` runs everything but the named modules.** Skipping one module meant
  naming the other nine. `-ExcludeModule` takes the complement, and combines with
  `-Module` as "these, minus those" - deliberately not mutually exclusive, since that
  reading is unambiguous and lets a saved `-Module` list be trimmed for a single run.

### Changed

- **Security descriptors are read in one query instead of one per object.**
  `Get-ObjectACL` reads exactly one object per call, so a check that needs the ACLs of many
  paid one LDAP round trip for each - a domain with 400 group policies paid 400 of them for
  data a single search returns. `Get-ObjectACL` now accepts a descriptor the caller already
  holds, so the caller asks once with `-Raw` and hands the bytes over per object. Everything
  after the read is the same code, so the analysis and its results are unchanged.

  `Get-GPOPermissions` prefetches every GPO descriptor in one query, and
  `Get-ADCSVulnerabilities` does the same for certificate templates, which it used to read a
  second time each because `Get-ADCSTemplate` returns the converted form and the ESC4
  analysis needs the raw bytes. Both keep the per-object read as a fallback, so a failed
  prefetch costs speed rather than findings.

  `Get-ProtectedUsersStatus` no longer re-reads the direct members of every Tier-0 group:
  the recursive `LDAP_MATCHING_RULE_IN_CHAIN` query above it already returns them, so only
  a member that query did not cover is looked up - in a normal domain, none.
- **An output path is no longer truncated at a dot that was never a file extension.**
  `-Outputfile` and `-OutputPath` are documented as taking a path without an extension,
  and one is dropped as a courtesy if the caller types it anyway, so that
  `-Outputfile report.html` does not produce `report.html.html`. The courtesy applied to
  anything `Path.HasExtension` recognised - which in a tool whose reports are usually
  named after the audited domain is the common case, not the exotic one. `.com`, `.local`
  and `.de` are indistinguishable from an extension, so `-Outputfile scan_contoso.com`
  silently wrote `scan_contoso.html`, and `scan_v1.2` became `scan_v1`.

  Only the three extensions adPEAS itself appends - `.html`, `.txt`, `.json`, in any
  casing - are dropped now. **This changes file names:** a caller who passes a base path
  ending in something dot-like now gets the file they asked for
  (`scan_contoso.com.html`), where before they got a shortened one. Scripts that hard-code
  the previously produced path need updating.

  The rule lived in three hand-written copies (`adPEAS.ps1`, `Convert-adPEASReport`,
  `Compare-adPEASReport`) and is now one function, `Get-adPEASOutputBasePath`.
- **LDAP attribute conversion moved out of `Invoke-LDAPSearch` into its own function,
  `ConvertFrom-LDAPAttribute`.** Every attribute of every object adPEAS reads passes
  through this conversion, and all 45 checks see only its output, never the raw value -
  yet it had no test coverage at all, because there was no way to reach it: exercising it
  meant calling `Invoke-LDAPSearch`, which needs a real
  `System.DirectoryServices.Protocols.SearchResponse`, and `SearchResultEntry` has no
  public constructor. It was 1422 lines inline in the result loop, 68 % of the file, 57
  conversion branches in three groups (13 multi-value, 18 `byte[]`, 26 string) and 153
  `Add-Member` calls. `Invoke-LDAPSearch.ps1` goes from 2087 to 449 lines; the call site
  is 12. The three `Convert-*` helpers the conversion uses moved with it - they were
  declared *inside* `Invoke-LDAPSearch`'s process block and were reachable from the
  conversion only through PowerShell's dynamic scoping, which works when
  `Invoke-LDAPSearch` is the caller and nowhere else. No behaviour change: the block was
  moved with two mechanical rewrites (`Add-Member` calls became assignments into the
  returned dictionary, the `continue` that ended each multi-value branch became a
  `return`), and equivalence was verified rather than assumed - the original block was
  lifted out of the previous commit, wrapped, and run against the extracted function over
  100 cases covering every branch, comparing canonically serialised output. New suite
  `LDAPAttributeConversion.Tests.ps1` (46 tests) now pins the conversion directly, and
  the RBCD decoding test calls the real function instead of lifting an AST fragment.
- **The two attribute-name lists the conversion consults for every value are built once
  instead of per attribute.** `$FileTimeAttributes` (14 entries) and
  `$GeneralizedTimeAttributes` sat inside the conversion branch, so they were rebuilt for
  every attribute of every object - a scan of 10.000 objects with 30 attributes each
  allocated both arrays 300.000 times for nothing. They are now script-level HashSets
  built at load time. Also removed: an unreachable branch that would have rendered the
  five domain policy intervals as "42 days" / "30 minutes". All five are listed among the
  FileTime attributes, so that branch claimed them first, `[DateTime]::FromFileTime`
  throws on a negative duration, and the raw interval falls through - which is what
  `Get-DomainPasswordPolicy` already documents and converts itself. Removed rather than
  made reachable, because reviving it would change the value of `maxPwdAge`, `minPwdAge`,
  `lockoutDuration`, `lockOutObservationWindow` and `forceLogoff` for every consumer.
  No behaviour change in either case, verified against the pre-refactor code.
- **The domain policy interval arithmetic is now one function,
  `ConvertFrom-ADInterval`.** The five interval attributes are stored as negative
  100-nanosecond deltas and reach a consumer as the raw interval string - deliberately,
  because the BloodHound export needs the raw number. Converting them is therefore each
  consumer's job, and two of them did the same three steps (absolute value, divide by a
  ticks-per-unit constant, catch the `Int64.MinValue` "never" sentinel) in four places
  each: 77 lines between `Get-DomainPasswordPolicy` and the collector's
  `Convert-ADIntervalToString`. Both now call the shared helper, which returns a
  `TimeSpan` - or `TimeSpan.Zero` when the attribute is 0, or `$null` for the sentinel;
  three states the callers act on differently, and collapsing two of them would turn "no
  lockout duration configured" into "locked forever". Formatting stays with the caller,
  because the report wants whole days and the export wants "42 days". No behaviour
  change: the password policy suite passes unchanged, its fixtures included. New suite
  `ADInterval.Tests.ps1` (43 tests) covers the helper and, for the first time,
  `Convert-ADIntervalToString` - the export formatter whose failure mode is silent, since
  anything it cannot read comes out as "Forever", which reads as a domain whose passwords
  never expire.
- **The sidebar derives its category filter through the same function as the sections, and
  encodes names the way the rest of the report does.** Clicking a category in the sidebar
  calls `filterByCategory('<slug>')`, and the script then shows the sections whose
  `data-category` matches - two separately written derivations of the same string, so a
  filter click finding anything at all rested on them staying identical. `Build-NavigationHtml`
  now calls `ConvertTo-CategorySlug`, the function the sections already use. It also
  encoded the category name with `[System.Net.WebUtility]::HtmlEncode` while everything
  else in the file uses the report's own `ConvertTo-HtmlEncode`; WebUtility escapes
  non-ASCII too, so a localized category name appeared as "Dom&#228;nen" in the sidebar
  and with the umlaut itself in its own section title, in the same UTF-8 document. And the
  sidebar took the findings as a second parameter that it never read - dropped, along with
  the pass over all findings the caller made to build it.
- **A finding card reports its section the way a reader sees it, and an untagged object
  card names a computer the same way a tagged one does.** Two small inconsistencies in the
  per-card content, both found while putting the first tests around it. The `section` field
  the report's "top actions" list displays was chosen by a guard that tested `CheckTitle`
  and then returned `Category`, so a card whose first finding named no check fell through
  to the lowercase id slug and the list showed "Accounts" and "accounts" next to each
  other - the list's own DOM fallback reads the section title, which is capitalised. And
  `Get-ObjectCardTitle` stripped the trailing `$` from a computer account name on the
  tagged path but not on the `[UNTAGGED]` one, so the same computer read differently
  depending on whether its check had declared an object type.
- **The HTML report is grouped into cards once instead of three times.** A report is built
  from one ordered list of findings by walking it and cutting it into cards at each
  SubHeader. That walk existed three times - in `Get-CardBasedCounts` (the numbers at the
  top and in the sidebar), in `Build-ScoringContext` (the `findingCards` array the
  JavaScript scoring reads) and in `Build-FindingSectionsHtml` (the cards a reader sees) -
  and the three did not agree on where a card ends. The counting walk ignored `Header`
  entirely, so content sitting between a header and the next subheader was added to the
  previous section's card: counted in the summary, rendered nowhere. The metadata walk
  closed a card on `Header` unconditionally while the rendering walk did so only inside an
  open section, so a group that never got a section produced a scoring entry but no card -
  and since a card looks up `findingCards[N]` by its own index, every card after that
  point read the next card's score and remediation text. Not reachable from a normal scan,
  where output always starts with a header, but reachable through `Convert-adPEASReport`,
  which reads findings back out of a JSON export. All three now consume
  `Get-FindingCardGroups`, so the alignment is structural rather than coincidental; the
  summary no longer counts items that are not rendered, and a section is emitted only when
  it actually holds a card.
- **`Secure` now outranks `Hint` everywhere in the HTML report - the summary counts, the
  card badge and the scoring metadata.** The ranking existed three times in
  `Export-HTMLReport.ps1`, as three near-identical loops: `Get-GroupSeverity` (feeds the
  counters at the top), `Build-FindingCardHtml` (the badge a reader sees) and
  `Build-FindingCardMetadata` (the severity the JavaScript scoring reads). All three
  ranked `Hint` above `Secure`, a documented divergence from the central ranking
  (`adPEAS-Types.ps1`'s `$Script:SeverityPriority` and `Get-RenderModel.ps1`'s
  `Get-MaxSeverityFromValues`, both `Finding > Secure > Hint > Note`), left as an
  intentional difference pending a decision. Decided: unify on the central ranking, so a
  section that is otherwise confirmed secure is not downgraded by a mere Hint elsewhere
  in it. The first attempt changed only `Get-GroupSeverity` and claimed to have changed
  the badge - it had not, and the result was worse than before: a group holding both a
  Secure and a Hint was *counted* as Secure while the card below it still rendered a
  Hint badge and scored as hint. All three now call `Get-GroupSeverity`, which derives
  its table from `$Script:SeverityPriority` instead of restating it, so there is one
  answer to "how severe is this group" rather than three. Visible effect: for a group
  holding both, the badge, the counter and the score all read Secure.
- **HTML report risk score: the account tier classification now matches the identity
  gate every check already uses.** `Build-ScoringContext` (the report's risk-scoring
  layer) classified an account's highest privileged group membership with its own
  inline regex, independently of `Test-IsPrivileged` (the identity gate every check
  module already uses to decide "is this account already known to be privileged").
  The two had drifted apart - not a documented decision, unlike the severity ordering
  above - and Group Policy Creator Owners (-520) and Key Admins/Enterprise Key Admins
  (-526/-527), each a direct path to domain takeover that adPEAS itself implements the
  full attack chain for (GPO -> SYSTEM code execution; `msDS-KeyCredentialLink` ->
  Shadow Credentials -> PKINIT -> UnPAC-the-Hash), scored only `tier2` instead of the
  `tier0` the identity gate already considered them. Decided: `Build-ScoringContext`
  now classifies every group through `Test-IsPrivileged` (the same central
  `$Script:PrivilegedRIDSuffixes`/`$Script:OperatorRIDSuffixes` tables in
  `adPEAS-SIDs.ps1`) instead of its own copy. Visibly raises the risk score of any
  account whose only privileged membership is one of those two groups, and correctly
  distinguishes the well-known BUILTIN Operator groups (Account/Server/Backup
  Operators, real SID `S-1-5-32-nnn`) from a same-looking but nonexistent
  domain-relative SID, which the old string-suffix regex could not tell apart.
- **Console attribute-column alignment is now computed in one place.** Every renderer
  aligns the value of an attribute line to a fixed column, but `Secure` (the only
  severity class with a background colour) could not use `.PadRight()` like every other
  class: colouring a `PadRight`-ed string tints the padding spaces too, so `Secure`
  computed its padding by hand instead - copy-pasted across four call sites in
  `Write-adPEASAttribute` (`Write-adPEASOutput.ps1`) and the multi-value row renderer
  (`Render-ConsoleObject.ps1`), each console and file output. Found while building the
  unit test suites: a name longer than the alignment column made the hand-rolled
  version throw (`' ' * negative`), already fixed with `[Math]::Max(0, ...)`; the
  duplication itself was left as a documented, unresolved design question. Decided: a
  new shared helper, `Get-adPEASAttributeAlignment -Name -Width`, returns the name, the
  padding spaces, and the two already joined as separate parts, so every caller builds
  on the same computation - the ones that colour name and padding together use the
  joined form, `Secure` uses the two parts separately. Internal refactoring only, no
  visible behaviour change.

- **Point and Print is no longer reported by `Get-GPORegistrySettings`.** Its two
  entries flagged `NoWarningNoElevationOnInstall=1` and
  `RestrictDriverInstallationToAdministrators=0` independently, each as High. Since the
  August 2021 update the first is inert on its own, which made a very common pre-2021
  legacy GPO a false positive, while the genuinely exploitable combination of both was
  under-rated and split across two findings. Both values are now evaluated together by
  `Get-GPOPointAndPrint`. A prompt suppression that is currently blocked by the default
  is reported as a latent risk instead of a vulnerability, and approved-server
  restrictions are reported as the driver source but never allowed to downgrade an
  exploitable configuration - a suppressed elevation prompt overrides them.
- **Group Policy Preferences `Registry.xml` parsing moved to a shared helper**
  (`Parse-RegistryXml`), alongside the existing `Parse-PRegRecords`, so both GPO
  registry checks read the same two delivery mechanisms through the same parsers.

### Fixed

Found while building the unit test suites, each reproduced before it was changed.

- **ESC5 findings now carry the ESC5 write-up.** The PKI container permission check worked
  and set `pkiContainersAffected` on every finding. `ESC5_PKI_CONTAINER_ACL` triggered on
  `Container` and `Rights`, two attribute names no check emits, so the definition could
  never fire and the findings attached to the generic `ACL_GENERICALL` and `ACL_WRITEDACL`
  texts instead. The reader was told somebody holds GenericAll on an object, where a text
  explaining that they can create an ESC1-vulnerable template from scratch, grant themselves
  enrollment on any template and poison the NTAuth store was sitting unused.

- **`StrongCertificateBindingEnforcement=1` deployed by Group Policy is reported.** Only 0
  was flagged, on the reasoning that 1 was the value Windows shipped as the default. It was,
  from May 2022 until the February 2025 update moved to full enforcement and made 2 the
  default. Compatibility mode validates the SID extension only when the certificate carries
  one - and a certificate without that extension is precisely what a template with
  CT_FLAG_NO_SECURITY_EXTENSION issues, which adPEAS already reports as ESC9. The value is
  therefore the second half of that attack's precondition, reported as
  `REGISTRY_ESC10_KDC_BINDING_COMPAT` at a lower severity than the 0 case.

- **ESC9 says what else has to be true.** The finding read "attacker can modify
  userPrincipalName and request certificate for any user", which also needs
  StrongCertificateBindingEnforcement to be 0 or 1 on the domain controllers. Where
  enforcement is 2 - the default since February 2025 - the template is a latent
  misconfiguration rather than a live path, and the text now says so and points at the
  registry findings that establish which it is.

- **An EKU OID no longer matches a longer OID that starts with it.** The template analysis
  tested `$ekuString -match '1\.3\.6\.1\.5\.5\.7\.3\.2'` against the joined EKU list.
  1.3.6.1.5.5.7.3.21 and .22 are the registered SSH client and server usages, and both were
  read as Client Authentication - the flag ESC1, ESC2, ESC3-TARGET and ESC9 all key off, so
  a template good for nothing but SSH was enough to raise one. `Test-EKUPresent` puts a
  digit-or-dot boundary on both sides, which leaves the parenthesised form
  "Client Authentication (1.3.6.1.5.5.7.3.2)" matching.

- **The reachability check reads a definition to its end.** The step added in the previous
  entry cut each definition at the first line that looked like a closing brace. Several
  definitions embed a whole remediation script in a here-string, and those scripts contain
  braces at exactly that indentation - so the scan ended mid-string and missed everything
  after it, including seven Triggers blocks. It now ends a definition where the next one
  begins. The corrected count is 216 of 231 definitions with a trigger and seven
  unreachable, not nine.

- **Both halves of the ESC14 check were deciding on a value that was never right.**
  `Get-WeakCertificateMapping` asked `[bool](Test-IsPrivileged -Identity $sid @connectionParams)`
  in two places. `Test-IsPrivileged` returns an object, and `[bool]` of any object is
  `$true`; the function also takes no connection parameters, so splatting Domain or Server
  into it threw and the surrounding catch turned that into "not privileged".

  Which way it was wrong depended only on how adPEAS had been invoked. Run against the
  current domain, every weak mapping was reported as sitting on a privileged principal, and
  in the second half every trustee looked privileged and was skipped - so the
  writable-altSecurityIdentities detection, the original ESC14, reported nothing at all.
  Run with -Domain or -Credential, no mapping was called privileged and no trustee was
  skipped, so SYSTEM and Domain Admins were listed as non-privileged writers.

  Neither showed up in the 306 AD CS tests, because none of them ran the check - only its
  classification helpers. It now has an end-to-end suite covering both halves.
- **The Exchange service groups are judged, not just listed.** Exchange Trusted Subsystem
  and Exchange Windows Permissions are supposed to hold Exchange servers and nothing else -
  Exchange Windows Permissions carries WriteDACL on the domain object in the shared
  permissions model, so an ordinary user in it can write itself a DCSync ACE, and Exchange
  Trusted Subsystem is a member of it. The check resolved every member with its own LDAP
  query and printed them all at Hint level, which answers "who is in this group" and never
  "who is in it that does not belong there".

  The judgement already existed: the member renderer runs `Get-ExchangeGroupMemberClass`,
  which clears Exchange servers, computer accounts, nested Exchange groups and privileged
  principals and flags the rest as `EXCHANGE_GROUP_LOW_PRIV_MEMBER`. It only runs on an
  object marked `_isExchangeGroup`, which three Rights checks set when an Exchange group
  turns up as the holder of a dangerous permission - and which the module whose subject
  these groups are did not. It now shows the group rather than its members one by one, so
  the classification runs and the query per member disappears with it.

- **An empty Exchange Windows Permissions group is reported.** Two of the three groups said
  "exists but has no members (unusual)"; this one had no such branch, so an empty group
  produced a section header and nothing after it - indistinguishable from not having been
  checked. All three now go through the same code.

- **`netbootserver` is no longer printed as a host name.** The attribute holds the
  distinguished name of the server object. It went into fields called `Name` and
  `PXEServer`, where it read as a name that resolves nowhere. The RDN is shown as the name
  and the DN stays beside it.

- **Two SCOM management servers without a DNS host name are both reported.** The
  deduplication compared `dNSHostName`, and two objects that both have none compare as the
  same machine, so the second was dropped. It keys on the distinguished name now, which
  every object has.

- **`MemberCount` is a number.** Both the SCCM and the SCOM group rows carried it as the
  string "3 member(s)", which the report cannot sort or compare - and which sorts 10 before
  2 when it tries.

- **`Set-DomainUser` and `Set-DomainComputer` could not read the userAccountControl they
  were about to change.** Every operation that flips a UAC bit - disable, enable, set or
  clear PASSWD_NOTREQD, PASSWD_CANT_CHANGE, DONT_REQ_PREAUTH, DONT_EXPIRE_PASSWORD,
  TRUSTED_FOR_DELEGATION and the rest, 32 places across the two functions - read the
  current mask with `[int]$Target.userAccountControl`.

  The attribute does not arrive as a number. `ConvertFrom-LDAPAttribute` replaces it with
  the decoded flag names before any caller sees it, and casting that array throws. The
  throw was caught by the surrounding handler and surfaced as the operation failing for
  some unrelated reason, so the functions worked against hand-built objects and failed
  against a real domain.

  The conversion now lives in one place, `ConvertTo-UACValue`, shared with
  `Test-AccountActivity`, which had the same defect in its other direction: it parsed the
  attribute numerically and fell back to a mask of zero, turning a disabled account into an
  enabled one. An unknown flag name is skipped rather than voiding the mask, so a future
  Windows flag next to ACCOUNTDISABLE cannot make an account look enabled.

- **The per-OU list of unprotected computers is capped.** `Get-LAPSConfiguration` joined
  every name in an OU into one field. A flat domain with thirty thousand machines in one OU
  put all thirty thousand names into a single string, in the console and again in the HTML
  report, and name twelve thousand says nothing name twelve did not. Fifty are named and
  the rest are counted; the exact number beside the row was always and stays exact.

- **`Test-AccountActivity` understands the userAccountControl it is actually handed.** It
  parsed the attribute as a number. Every object that came through `Invoke-LDAPSearch`
  carries it as the decoded flag names instead, because `ConvertFrom-LDAPAttribute` replaces
  the number with `@('WORKSTATION_TRUST_ACCOUNT', 'ACCOUNTDISABLE', ...)`. That form fell
  through to a mask of zero, so **a disabled account passed `-IsEnabled` and reported
  `IsEnabled = $true`**, and `PASSWD_NOTREQD` and `DONT_EXPIRE_PASSWORD` were never seen
  either.

  It stayed invisible wherever the LDAP query already filtered on the bit server-side, which
  is most callers. Where it did not - the infrastructure inventory, which asks for domain
  controllers and Exchange, MSSQL, SCCM and SCOM servers without an enabled filter and
  relies on this function for it - disabled machines were listed as live infrastructure.
  Both shapes are now read, and an unknown flag name is skipped rather than voiding the
  whole mask.

- **Domain controllers are out of the LAPS coverage figures.** A DC has no local SAM, so the
  built-in Administrator account LAPS manages everywhere else does not exist there. Legacy
  LAPS never touched a DC at all, and Windows LAPS reaches one only through the DSRM
  account, and only when `BackupDsrmPassword` is on. Counting them meant **every domain
  reported its own domain controllers as unprotected** and put `OU=Domain Controllers` in
  the list of exposed OUs - a finding no domain could ever clear.

  They are reported on their own terms instead, including whether a GPO configures DSRM
  password backup for them, which the LAPS GPO parser now reads. A failed lookup leaves them
  in the coverage figures and says so, rather than dropping real machines because one query
  did not answer.

- **Exchange is found in the Configuration partition, not by a group's membership.**
  Detection read the members of a group looked up by the literal string "Exchange Servers".
  That group is not a list of servers - Exchange puts service accounts in it too - it is
  not rename-proof, it cost one LDAP query per member, and it contradicted the function's
  own documentation, which promised SPN-based detection the code never did.
  Exchange records each of its servers as an `msExchExchangeServer` object under
  `CN=Services` in the Configuration partition; that list is authoritative and carries the
  build, which is what decides whether the server still receives patches. The SPN route,
  with domain controllers excluded, is the documented fallback.

- **`Get-InfrastructureServers` no longer loses one half of the AD FS evidence to the
  other.** The DKM container and the `adfssrv/` servers are independent findings, and a
  failing computer query used to discard a container that had already been found - the same
  reason each section already has its own error boundary, one level down.

- **The two Computer checks read their findings back in one query instead of one per
  finding.** `Get-OutdatedComputers` and `Get-NonDefaultComputerOwners` both work in two
  passes, and the second pass ran one LDAP round-trip per finding: a domain with three
  hundred end-of-life machines paid three hundred round-trips for data a handful of queries
  return. `ConvertTo-LDAPDNFilter` builds the batched filters, escaping every DN, so a name
  like `CN=Doe\, Jane (Contractor),...` cannot silently drop an object out of the report.

- **A trust's SID filtering verdict now reads the direction and the kind of trust, not one
  bit.** `Get-DomainTrusts` decided on `QUARANTINED_DOMAIN` alone: absent meant "SID
  filtering disabled". Three things decide it, and using only one produced a false positive
  on every correctly configured forest trust and on every trust pointing the other way,
  while missing the one attribute that really does weaken a forest trust.

  Direction. `trustDirection` 2 is outbound, which per MS-ADTS 6.1.6.7.12 means *this*
  domain trusts the partner and the partner's principals authenticate here. That is the
  direction the SID-history risk runs in. A purely inbound trust is the partner's exposure,
  not ours, and was being reported as ours.

  Which filter applies. An external trust carries `QUARANTINED_DOMAIN` by default and its
  absence means filtering was switched off - that part was right. A forest trust filters
  differently: it accepts SIDs from the trusted forest and rejects the rest, and normally
  carries no `QUARANTINED_DOMAIN` at all. Every healthy forest trust was therefore flagged.
  What actually weakens one is `TREAT_AS_EXTERNAL` (0x40), which downgrades it to external
  semantics so SIDs naming any domain of the trusted forest are honoured - and that flag
  was not looked at.

  Within-forest trusts were already excluded and still are: one forest is one security
  boundary. The verdict now goes out as `sidFiltering` on every trust, with `trustRisk` and
  a `Finding` severity only where the risk actually runs towards this domain, and a closing
  line that counts them.

- **LDAP channel binding is read from `Registry.pol`, not only from `GptTmpl.inf`.**
  `LDAPServerIntegrity` is a Security Option and lands in `GptTmpl.inf`, so the check found
  it. `LdapEnforceChannelBinding` has no Security Option UI at all - Group Policy carries it
  in `Registry.pol` - so a domain that enforces channel binding correctly was told every one
  of its domain controllers was potentially vulnerable. The false alarm was aimed precisely
  at the domains that had done the right thing. A GPO whose only LDAP setting lives in
  `Registry.pol` is now reported as well, instead of being read and dropped.

- **`Get-LDAPConfiguration` asks the data layer which computers are domain controllers.**
  It spelled out the `userAccountControl` bit filter itself. Now it uses
  `Get-DomainComputer -DomainController`, so the definition cannot drift from the rest of
  the checks.

- **A GPO linked to the Domain Controllers OU is recognised as reaching them.** Whether a
  GPO covers the domain controllers is now decided in one place,
  `Test-GPOCoversDomainControllers`, and two defects went with it. A link at or above the
  DC's own OU counts, not only a domain-wide link. And the ancestor test uses an ordinal
  `EndsWith` on an RDN boundary rather than `-like`: `-like` reads `[` and `]` as a
  character class, so an OU named `[Tier 0] Domain Controllers` - an ordinary tiering
  convention - matched nothing, and the GPO hardening LDAP on exactly those controllers was
  reported as not reaching them.

- **`Get-GPOUserRightsAssignment` was rebuilt around what Windows actually ships.** It used
  to decide by the identity of the holder: a right granted to a privileged SID, an operator
  group or a well-known service identity was hidden, everything else reported. That asked
  the wrong question and failed in both directions.

  It hid real findings. `Backup Operators` holding `SeDebugPrivilege` is not a Windows
  default and is a clean path to SYSTEM on every machine in scope - and it was suppressed,
  because the group is on the privileged list. It reported expected ones too, because which
  principals hold a right by default depends on the right and not on how privileged the
  holder looks.

  The check now compares. The `[Privilege Rights]` section is absolute, not additive: the
  principals a GPO lists become the complete set of holders on the machines it reaches. So
  the GPO's list and the documented default list describe the same thing, and the difference
  runs both ways - what the policy **adds** beyond the default is the escalation risk and
  the finding, what it **removes** is usually hardening and is reported as a note.

  Member computers and domain controllers have different defaults, so the comparison uses
  the ones for the machines the policy actually reaches: the Default Domain Controllers
  Policy is recognised by its GUID, a link at or below `OU=Domain Controllers` counts as
  well, and a policy reaching both is measured against the union.

  A right whose default set is not established is not guessed at. It falls back to the old
  identity filter and the finding says so, so the gap is visible rather than silently
  decided. `SeServiceLogonRight` is that case: what holds it depends on which products are
  installed.

  The defaults live in the new `adPEAS-UserRights.ps1`. They are the published Windows
  values, entered from documentation rather than measured against a live domain - a wrong
  row produces a false positive or a false negative, so they are worth a spot-check against
  real data. `-IncludePrivileged` survives as an alias of the new `-IncludeDefaults`.

- **No GPO check asked whether the policy it was reading actually applies.** A GPO carries
  two switches that decide that, and the five checks reading its settings consulted
  neither. The `flags` attribute disables half the policy or all of it, and
  `Get-DomainGPO` decodes it into `GPOStatus` - nothing read the result. The other is
  linkage: a GPO linked nowhere applies nowhere. A dangerous startup script in a policy
  whose computer configuration is switched off was reported exactly like one that runs on
  every boot.

  Findings now carry `GPONotEffective` naming the reason, and the half matters rather than
  just the switch: a user-side setting is unaffected by a disabled computer configuration.
  Nothing is suppressed - a disabled half is one click from being enabled, and the setting
  inside a forgotten policy is a cleanup candidate precisely because nobody looks at it. A
  linkage lookup that failed is reported as nothing rather than as "applies nowhere".

- **`Get-GPOScheduledTasks` could mistake an ordinary account for SYSTEM.** The SID tests
  are the reliable half and run first, but the name fallbacks behind them were unanchored:
  `LocalSystem` also matched an account called `svc-LocalSystemBackup`, and `\SYSTEM$`
  would take any domain account named SYSTEM for the machine account. Both would have
  filed a user task as running with full machine rights. All of them are anchored now.

- **The permission scans stopped at the organizational units.** `Get-DangerousOUPermissions`
  and the `-IncludeAllOUs` path of `Get-PasswordResetRights` asked for
  `(objectClass=organizationalUnit)` and nothing else. `CN=Users` and `CN=Computers` are
  containers, not organizational units, and in a great many domains that is where most
  accounts sit - everything nobody deliberately moved. A delegation granting GenericAll or
  password resets over `CN=Users` was invisible while the same delegation one OU further
  along was reported.

  The new `Get-PrincipalContainer` adds the containers directly under the domain root -
  one query, scoped to a single level, for the container class and for `builtinDomain`,
  which is what `CN=Builtin` is. The scope is deliberate: a subtree search would drag in
  the whole `CN=System` hierarchy and multiply the ACL reads that follow by the same
  factor. The default path of `Get-PasswordResetRights` was never affected, because it
  derives its scope from where the privileged accounts actually live.

- **`Get-AddComputerRights` looked at the wrong container, and only at explicit grants.**
  The container was assumed to be `CN=Computers`; after `redircmp` it is not, and the
  actual one is recorded in `wellKnownObjects` on the domain object, which is now read.
  `-ExplicitOnly` was dropped as well: a `CreateChild` grant inherited from the domain root
  lets its holder create computer accounts exactly as an explicit one does, and every such
  grant was discarded without a word.

- **`Get-LAPSPermissions` could not tell the two LAPS generations apart in its output.**
  The check works out per OU who reads the legacy attribute and who reads the Windows LAPS
  one, then reported every principal with the same flat label, `LAPS Password Read`. In a
  domain part way through the migration that is the difference between reading the password
  of the machines already moved and of the ones still on the legacy attribute. The label
  now names the generation, and a read on every property is reported as covering both.

- **Primary group membership was invisible everywhere.** An account whose `primaryGroupID`
  is `512` is a Domain Admin - the RID is in its token - but Active Directory does not
  write that relation into the group's `member` attribute, and the account carries no
  `memberOf` pointing back. `LDAP_MATCHING_RULE_IN_CHAIN` therefore cannot see it either.
  Setting the primary group is a known way to hold privilege out of sight of exactly the
  enumeration adPEAS performs, and `primaryGroupID` appeared in `src/` only to identify
  domain controllers - never as a membership relation.

  `Get-PrivilegedGroupMembers` now folds these accounts into the group they point at, with
  one query for all privileged groups rather than one per group, and labels them
  `(primary group)` rather than `(direct)`: the account is not in the member attribute, so
  it cannot be removed from the group and the fix is a different one.
  `Get-PrivilegedAccountFilter` gained the matching clauses, which costs no query at all -
  the RIDs are known and the attribute is indexed - so the three account checks that use
  it see these accounts too. `513` for a user and `515` for a computer are the defaults and
  are not privileged RIDs, so nothing ordinary matches.

- **`adminCount=1` was the definition of "privileged account", and it misses accounts.**
  Three checks - `Get-AdminReversibleEncryption`, `Get-AdminPasswordNeverExpires` and
  `Get-InactiveAdminAccounts` - drew their candidates from that attribute. AdminSDHolder
  sets it and never clears it, which two of the three already compensated for by verifying
  each candidate with `Test-IsPrivileged`. Nothing compensated for the other direction:
  AdminSDHolder protects a fixed list of groups, and adPEAS counts groups outside it as
  privileged - **Group Policy Creator Owners** (RID `-520`) above all, whose members can
  create and edit Group Policy and never receive `adminCount` at all. Propagation is also
  periodic, so an account added to Domain Admins within the last SDProp cycle is unmarked.

  The candidate set is now the union of membership in a privileged group, resolved through
  `LDAP_MATCHING_RULE_IN_CHAIN` so nested members count, and `adminCount=1`, which stays in
  as the catch-all for a group this build does not list. It is built once, in the new
  `Get-PrivilegedAccountFilter`, and cached for the session.

- **`Get-AdminReversibleEncryption` only looked at privileged accounts.** Reversible
  encryption means the cleartext password is recoverable from the domain controller, which
  is the same leaked credential on a service account as on an administrator - and whether
  anyone was told depended on the account's privilege rather than on its exposure. Every
  account carrying the flag is reported now, with the privileged ones marked as
  `PRIVILEGED_ACCOUNT_AFFECTED`. The domain-wide switch behind the same weakness is
  reported by `Get-DomainPasswordPolicy` and was never affected.

- **`Get-NonDefaultUserOwners` skipped disabled accounts.** Ownership carries WriteDacl
  implicitly, so whoever owns a disabled privileged account can grant itself the rights to
  enable it and set its password. The takeover path is the ownership; the account being
  disabled is a step in it rather than a reason to leave it out.

- **Policy wording in a description hid the password written next to it.** In
  `Get-PasswordInDescription` the exclusion list ran before the high-confidence patterns
  and skipped the whole attribute on a match. Since people write both in one sentence -
  "Passwort muss geaendert werden. Passwort = Winter2024!", "Password complexity required;
  password: Herbst2024" - the credential went unreported, silently. Measured against five
  realistic descriptions carrying an actual assignment, three were lost. The exclusions
  now only downgrade a bare mention, which is what the comment above them always claimed
  they did. The one exception is a separate, narrower list for masked and bracketed values
  (`Password: ********`): those describe the value rather than the sentence, so they still
  silence the attribute outright.

- **`Get-UnixPasswordAccounts` only looked at user objects.** The five password attributes
  are not confined to one object class, and the check asked `Get-DomainUser`, whose filter
  adds `(&(objectCategory=person)(objectClass=user)(!(objectClass=computer)))`. A
  Unix-integrated host with `unixUserPassword` on its computer account holds the same
  leaked credential and was invisible. It now asks `Get-DomainObject`.

- **`Get-UnixPasswordAccounts` printed the credential as decimal bytes.** `userPassword`,
  `unixUserPassword`, `msSFU30Password`, `sambaNTPassword` and `sambaLMPassword` are octet
  strings, so they arrive as `byte[]` and reached the report unconverted - a password came
  out as `83 111 109 109 101 114 50 48 50 52 33`. Showing what these attributes hold is the
  entire purpose of the check. They are now decoded as text, which covers cleartext, a
  crypt(3) hash and the hex form of an NT or LM hash alike; a value that is not printable
  text is rendered as hex rather than pushed through a decoder that would substitute the
  undecodable bytes and leave a hash no longer matching itself. Multi-valued attributes
  keep every value.

- **Every server with protocol transition was listed as a Domain Controller.** The DC
  query in `Get-InfrastructureServers` matched `userAccountControl` bit `16777216`, meant
  as `PARTIAL_SECRETS_ACCOUNT` to catch read-only DCs. `PARTIAL_SECRETS_ACCOUNT` is
  `67108864`; `16777216` is `TRUSTED_TO_AUTH_FOR_DELEGATION`. Any account configured for
  constrained delegation with protocol transition therefore appeared in the Domain
  Controller inventory. The filter moved into `Get-DomainComputer -DomainController` and
  now uses the right constant.

- **The advice on constrained delegation was wrong about what protects a Domain
  Controller.** Four finding definitions, the check's help text and the documentation all
  suggested that the danger lay in delegating to particular services - "ensure target
  services don't include sensitive services like LDAP on DCs". That reads as though
  `time/DC01` were safe. It is not: all SPNs registered to one host account share a single
  key, so a service ticket issued for one of them can be rewritten to another. Every text
  now says what actually holds - do not delegate to a Domain Controller at all - and the
  new detection matches accordingly.

- **The template loaders threw instead of falling back to the current directory.** Both
  `Get-HTMLTemplate` and `Get-DiffHTMLTemplate` look for their template files relative to
  `$PSScriptRoot`, then to the invocation path, then to the current location. The second
  step was written as `Split-Path -Parent $MyInvocation.MyCommand.Path`, which throws on a
  null argument rather than returning nothing - so a function defined in memory instead of
  dot-sourced from a file died there, and the third step was unreachable. Both now check
  the path before splitting it.
- **Three gaps in the AD CS checks, found by auditing them against the published ESC
  preconditions.**
  - **A template whose only authentication EKU is PKINIT was invisible.** The four OIDs the
    ESC1 precondition names are Client Authentication (`1.3.6.1.5.5.7.3.2`), Smart Card
    Logon (`1.3.6.1.4.1.311.20.2.2`), PKINIT Client Authentication (`1.3.6.1.5.2.3.4`) and
    Any Purpose (`2.5.29.37.0`). All but PKINIT were matched, so a template carrying it
    alone authenticated in the domain while adPEAS reported nothing. Every
    enrollment-driven check keys off this flag, so ESC1, ESC2, ESC3-TARGET and ESC9 were
    all blind to it.
  - **Manager approval never damped a finding.** `PEND_ALL_REQUESTS` holds every request
    until a certificate manager releases it. It was computed and displayed but never
    consulted, so ESC1/2/3/9/13/15 were reported at full severity on templates where no
    certificate can be issued without a person in the loop. It now damps the severity
    exactly as a required enrollment agent co-signature does - and, like that one, does not
    damp on a template that is also ESC4-vulnerable, because write access lets an attacker
    clear the flag before enrolling.
  - **ESC5 did not look at the AIA and CDP containers.** Both are named in the precondition
    alongside `CN=NTAuthCertificates`: write access to AIA publishes an attacker's own CA
    into the chain, write access to CDP decides where revocation is looked up. Neither was
    in the list, so the check could report the PKI containers as properly restricted
    without having read either ACL.
- **The certificate templates a CA publishes are listed one per line.** They were joined
  into a single comma-separated run, which on a CA publishing a dozen templates is the
  hardest form to read one name out of. The renderer already lays a multi-valued attribute
  out one value per line, the way `memberOf` and `WebEnrollmentEndpoints` appear on the
  same card; the list is now passed through as the list it is. Order is left as the
  directory returns it.
- **A user right assigned to nobody was reported as held by the next line of the file.**
  `GptTmpl.inf` writes rights out even when no principal holds them -
  `SeCreateTokenPrivilege =` with nothing after the `=` - and every default Domain
  Controllers Policy is full of them. The parser matched the `=` with `\s*`, which also
  matches a line break, so the capture ran on and took the whole following line as the
  principal list:

  ```
  [!] userRight:   SeCreateTokenPrivilege
      principals:  SeDebugPrivilege = *S-1-5-32-544
  ```

  Three dangerous rights were raised that way against values that are lines of the file,
  on every domain controller policy scanned. `Get-AddComputerRights` read
  `SeMachineAccountPrivilege` with the same construct and had the same defect.

  Both now match only horizontal whitespace around the `=` and stop the value at the line.
  A right assigned to nobody keeps no principal, so `Get-GPOUserRightsAssignment` raises
  no finding for it - a right nobody holds is not a dangerous assignment - while
  `Get-AddComputerRights` still lists the GPO, with an empty account list, because setting
  the right to nobody is a configuration worth seeing.
- **The BloodHound collector named its archive without saying where it put it.** The
  completion line printed `Split-Path -Leaf` of the output path - the file name alone -
  while the scan summary reports the text, HTML and JSON files with their full paths. With
  `-Outputfile` the archive is written beside the reports rather than into the current
  directory, so the one line that named it was the one that did not say where to look. It
  now prints the full path like the others.

  The path is also resolved once, up front, so the archive is written and reported under
  the same name: .NET file APIs resolve a relative path against the process working
  directory, which is not necessarily PowerShell's current location, so a relative
  `-OutputPath` could have placed the archive somewhere other than where the caller was
  standing.
- **Every GPO was reported as "NOT LINKED", and linking a GPO would have destroyed the
  existing links on the target.** `Invoke-LDAPSearch` rewrote `gPLink` for readability
  before any caller saw it:

  ```
  stored      [LDAP://cn={31B2F340-...},cn=policies,cn=system,DC=contoso,DC=com;0]
  delivered   GPO {31B2F340-016D-11D2-945F-00C04FB984F9} [Enabled]
  ```

  That drops the GPO's distinguished name and the link option digit, and turns one string
  into an array. Nothing displays `gPLink` - it is in no attribute list of any report - so
  the readability reached no one, while three callers that need the attribute itself were
  parsing a rendering of it:

  - `Get-GPOLinkage` reads `[LDAP://<dn>;<options>]` per entry. While it searched for a
    bare `{GUID}` the mismatch stayed hidden, because the rendering still contains one -
    but the options always read as 0, which is why every link was reported Enabled and
    never enforced. Once that pattern was corrected to require the real form, it matched
    nothing at all and every GPO came out "NOT LINKED": the Default Domain Policy and
    Default Domain Controllers Policy included, which are linked in every domain there is.
  - `Invoke-adPEASCollector` parses the same form, so BloodHound received no GPO link
    edges.
  - `Set-DomainGPO -LinkTo` prepends its new entry to the current value and writes the
    result back with a Replace modification. Handed the rendering, it would have replaced
    every existing link on the target OU with unparseable text.

  `gPLink` is now passed through unchanged. Rendering belongs where something is displayed,
  not in the layer that reads the directory.
- **Dates were read and written through the host's calendar, which broke Kerberos outright
  on some regional formats.** A custom date format string (`'yyyy-MM-dd'`,
  `'yyyyMMddHHmmss'`) is rendered with the current culture's calendar, and `ParseExact`
  with a `$null` provider reads with it. Windows ships cultures whose default calendar is
  not Gregorian, and there the same instant is a different year:

  | | en-US / de-DE | th-TH | ar-SA | fa-IR |
  |---|---|---|---|---|
  | written | 2026-03-09 | 2569-03-09 | 1447-09-20 | 1404-12-18 |
  | read back | 2026-03-09 | 1483-03-09 | throws | throws |

  The severe case was the Kerberos stack. `New-ASN1GeneralizedTime` produces the
  KerberosTime that goes on the wire, including the PA-ENC-TS-ENC `patimestamp` and the
  Authenticator `ctime` - the two fields a KDC checks against its own clock. On such a
  host adPEAS sent `25690309140500Z`, which reads as 543 years of clock skew:
  pre-authentication failed, and `-NTHash`, `-AES256Key` and `-Certificate`, which have no
  fallback, failed outright. The matching read path turned a KDC's Gregorian reply into
  the year 1483, or threw. Also affected: the DC clock-skew figure, Windows end-of-life
  dates behind the outdated-computer check, password ages behind the scoring, certificate
  validity, and every date in the HTML and text reports; and a scheduled task deployed via
  `Set-DomainGPO` got a `StartBoundary` 543 years out.

  Dates now go through a new `Format-adPEASDate`, and the places a machine reads spell the
  invariant culture out inline. `.claude/Test-Project.ps1` fails the build on a new
  culture-dependent date site, which is how the second ASN.1 encoder and four further
  sites were found after the first sweep had already been made.
- **Both offline report commands announced a report they had not written.** In
  `Convert-adPEASReport`, the "HTML report saved to: ..." line is printed a second time at
  the very end with `-Format All`, so it does not scroll away behind the text replay. That
  repeat was guarded on the output path having been *computed*, not on the export having
  *succeeded* - and the path is assigned before the attempt. A failed HTML export therefore
  produced a warning followed by a success line naming a file that does not exist. It is
  now gated on the export.
  `Compare-adPEASReport` had the same outcome by a different route:
  `Export-DiffHtmlReport` warned and returned when the diff template could not be loaded
  instead of throwing, so the caller's `try/catch` never fired and the success line right
  after the call ran anyway. It now throws, the way `Export-HTMLReport` reports the same
  condition.
- **A report that could not be built destroyed the report from the previous run.** When
  `Get-HTMLTemplate` returned nothing, `Export-HTMLReport` called `Write-Error` and
  returned. `return` leaves `process{}` but `end{}` still runs, and `WriteAllText` with a
  null string truncates the file to zero bytes - so the output path was left holding an
  empty document where an earlier report may have been. `Write-Error` is non-terminating
  as well, so neither caller's `try/catch` fired: `adPEAS.ps1` went on to log "HTML report
  generated" and kept the path in its summary. It now throws, which is what both callers
  already expect and what `end{}` itself does when the write fails.
- **`Invoke-PasswordSpray -Auto`'s lockout protection never ran, and the console said the
  domain had no lockout policy while spraying every enabled account.** Auto mode's whole
  purpose is to read the lockout threshold, check each account's `badPwdCount` and leave
  out the accounts that are one failed attempt away from being locked. It read the policy
  through `Get-DomainPasswordPolicy`, which is a check module: it hands its policy object
  to `Show-Object` and returns nothing to a caller. The threshold was therefore always
  `$null` -> 0, the `badPwdCount` filter was skipped entirely, and the run continued into
  the "no lockout policy configured" branch - a message that reads like a property of the
  domain rather than a failed read. Verified by driving the check with a policy of
  threshold 5 and watching `$null` come back. The policy is now read off the domain
  object directly (which also stops a whole report section, fine-grained policy scan
  included, from being rendered into the middle of the spray output), the intervals go
  through `ConvertFrom-ADInterval`, and the two cases are now told apart: a domain that
  really has no lockout policy is sprayed in full and said so, while a policy that cannot
  be read **aborts the run** - the new `-Force` switch is the deliberate override.
- **Every early exit in `Invoke-PasswordSpray`'s `begin` block failed to stop the run.**
  `return` inside `begin{}` ends the block, not the function: `process{}` and `end{}` run
  on regardless. All eleven abort paths - no password given, both `-Password` and
  `-PasswordList`, no LDAP connection, no users found, no safe users left, and now the
  unreadable lockout policy - therefore fell through to the summary in `end{}`, which
  computes `($endTime - $startTime)` on a `$startTime` that was never assigned. The
  caller got its real error followed by an unrelated `op_Subtraction` one. The aborts now
  set a flag that `process{}` and `end{}` honour.

- **An ACE granting full control via the SDDL generic bit (`GA`, `0x10000000`) - the
  form `Invoke-RBCDOperation` itself writes, and the shape any real full-control grant
  in a DACL actually takes - was invisible to `Get-OUPermissions.ps1` (used by
  `Get-LAPSPermissions`, `Get-PasswordResetRights`, `Get-DangerousOUPermissions`) and to
  `Get-PrivilegedGroupMembers`'s AdminSDHolder check.** Both tested the raw
  `$ACE.ActiveDirectoryRights` with `-band [ActiveDirectoryRights]::X`, but the
  directory maps a generic bit (`GA`/`GR`/`GW`/`GX`) to its object-specific mask only at
  access-check time (MS-ADTS 5.1.3.2) - a stored ACE keeps the bit exactly as written,
  and `[ActiveDirectoryRights]::GenericAll` itself already **is** the mapped `0xF01FF`,
  not the raw `0x10000000` bit. A `-band` test against a GA-only ACE therefore failed
  every right it was asked about, not just `GenericAll` - the ACE was completely
  invisible to the check, not merely misclassified. `Get-DangerousACLs`,
  `Get-GPOPermissions` and `Get-AddComputerRights` were already unaffected: all three go
  through `Get-ObjectACL`, whose `.Rights`/`.RightsRaw` (and its own `-DangerousOnly`/
  `-Rights` filters) already apply this mapping via `ConvertTo-ADRightsList`. Fixed with
  two new central functions in `adPEAS-GUIDs.ps1` - `ConvertTo-ExpandedADRightsValue`
  (the generic-bit mapping, extracted out of `ConvertTo-ADRightsList` rather than
  duplicated) and `Test-ADRightsMask -Rights -Has` (the predicate every raw
  `$ACE.ActiveDirectoryRights` test now goes through) - so every consumer shares one
  mapping instead of re-implementing it. Verified end to end with real SDDL descriptors:
  a `(A;;GA;;;<sid>)` ACE now produces the identical set of findings as the equivalent
  `0xf01ff` hex mask in both affected modules.
- **`Compare-adPEASReport` (scan-diff / `-Baseline`/`-Current`) silently dropped findings
  when two of them shared the same identity key, keeping only the last one.** The two
  scans were matched through a single hashtable keyed by `Get-FindingIdentity`
  (`identity -> finding`), so a second finding under an already-used key overwrote the
  first with no warning - and that key is not guaranteed unique by design: an Object
  finding adPEAS could not identify at all falls back to the literal key `unknown`
  (shared by every such finding from the same check), and the `Line` finding
  number-normalisation (`"Found 5 accounts"`/`"Found 3 accounts"` -> the same identity,
  intentionally) could not tell a count from a digit inside an account name, so
  `Credential found for User 'svc01'` and `'svc02'` collided too. Redesigned rather than
  patched, since neither cause could be fixed by tightening the key alone: the
  `Line` normalisation now leaves digits inside a quoted span untouched (that is where
  adPEAS puts account/computer names), and the diff itself no longer assumes a key is
  unique - the new `Get-FindingSetDiff` buckets findings by identity instead of mapping
  to a single slot, matches identical findings within a bucket first regardless of scan
  order, then pairs whatever is left as changed, and only reports a real add/remove when
  a bucket's size actually differs between scans. Nothing is silently dropped any more,
  and `Added`/`Removed`/`Changed`/`UnchangedCount` now sum to exactly the number of
  findings compared on each side - previously they counted distinct identities, which
  under a collision was less than the actual finding count with no indication why.
- **`Get-ObjectTypeTitle` silently corrupted a report card's title whenever the
  underlying AD object's name contained a `$`.** The `{Name}`/`{Context}`/
  `{DisplayName}`/`{CAName}`/`{DN}` placeholder substitutions used PowerShell's
  `-replace` with the untrusted AD name as the *replacement* argument -
  `-replace`'s replacement text is a regex replacement pattern, not a literal string,
  so `$1` in a name is read as a backreference (resolving to nothing, and swallowing
  whatever followed it) and `$$` collapses to a single `$`. An ordinary AD computer
  account's trailing `$` was already safe (not a valid backreference shape), which is
  presumably why this went unnoticed, but any other `$`-containing name was not. This
  is `Export-HTMLReport.ps1`'s only source for a finding's card title, so the
  corruption reaches an actual report. Fixed with literal `.Replace()` - the exact
  treatment the function's own generic `{propertyName}` fallback loop, a few lines
  below, already uses for this same reason (with a comment naming it); the fix here
  is extending that same treatment to the five named placeholders above it, which had
  been missed.
- **`Get-CurrentUserTokenGroups` returned an empty list, every time, for any user whose
  `tokenGroups` held exactly one SID** (a lone-group account, or one in only its
  primary group) **- the gate `Get-LAPSCredentialAccess`'s optimized Windows LAPS path
  uses to decide whether the current user can locally decrypt a given computer's
  password.** `byte[]` is itself an array, so `$tokenGroupsAttr -is [array]` - meant to
  distinguish "one SID" from "several" - was `$true` either way; a lone SID's raw bytes
  fell into the "already a list" branch and were iterated byte by byte, none of which
  passed the inner `-is [byte[]]` check, so the account's only group membership was
  silently dropped. Fixed with `-is [byte[]]`, the check that actually distinguishes
  the two shapes. Two related defects surfaced fixing this:
  - The same function's four return statements had the `Object[]`-vs-`byte[]` defect
    documented below for the PAC module, in the shape it takes for a list of *strings*
    rather than bytes: a bare `return` of an *empty* SID list collapses to `$null`
    (not empty), and of a list with *exactly one* SID collapses to that bare string
    (not a one-item array) - "`return $lines` vs. `return ,$lines`", an already-named
    recurring pattern in this codebase's test notes. Fixed with a leading comma on all
    four.
  - This function's own call to `Invoke-LDAPSearch` is, uniquely among every call site
    in this codebase, a plain assignment rather than the `@(Invoke-LDAPSearch ...)`
    wrapping every other caller uses. A Base-scope self-lookup (what this function
    queries) always returns exactly one result, which `Invoke-LDAPSearch`'s own bare
    `return $OutputObjects` unrolls to that bare entry rather than a one-item array; a
    bare `PSCustomObject` has no synthetic `.Count`, so this function's own connection
    guard silently always read `$null -gt 0` as false and never got past it. **Fixed by
    adding the same `@(Invoke-LDAPSearch ...)` wrapping every other call site already
    uses - not by touching `Invoke-LDAPSearch` itself.** That was tried first and
    reverted: every one of `Invoke-LDAPSearch`'s ~40 other call sites relies on its
    return staying bare specifically *because* they wrap the call in `@(...)`, and `@()`
    around a call that emits its whole result as a single (comma-forced) pipeline
    object wraps that single object as the sole element of a *new* array instead of
    collecting its actual entries - `@(Invoke-LDAPSearch ...)[0]` would silently become
    the entire result set rather than the first row. `Invoke-LDAPSearch`'s bare return
    is therefore deliberate, not an instance of the wider defect below - see
    `LDAPSearchReturnContract.Tests.ps1` for the full account, including the general
    rule this leaves for future changes to any function fixed elsewhere in this pass:
    before comma-forcing a return, check whether any real caller wraps the *call site*
    in `@(...)` - if one does, it depends on the unroll, and the fix belongs at the
    caller instead.
- **`New-DiamondTicket`'s encryption-type mismatch error named the wrong (generic)
  cipher label.** `$etypeNames.ContainsKey($ticketEType)` was always `$false`:
  `$ticketEType` comes from `Read-ASN1Integer`, which returns `[int64]`, and
  `Hashtable.ContainsKey([int64]18)` never matches `[int32]`-keyed entries even for
  the same numeric value - a non-generic `Hashtable` compares by CLR type, not just
  value. An operator handed the wrong krbtgt key got "you need the krbtgt etype 18
  key" instead of "...the krbtgt AES256-CTS key". Purely cosmetic - the actual
  mismatch *detection* a few lines below (`-ne`, which does coerce numeric types) was
  already correct - but the entire point of the message is telling the operator which
  key to go get. The identical defect was already fixed at its other two occurrences
  in this codebase (`Invoke-Kerberoast.ps1`, both carrying a comment naming this exact
  cause); only this third occurrence had been missed. Fixed with the same `[int]` cast
  used at the other two sites.
- **The same `Object[]`-instead-of-`byte[]` return defect documented below for the PAC
  module (Golden/Silver/Diamond Ticket) also runs through the entire rest of the
  Kerberos stack: the ASN.1 DER encoder every AS-REQ/TGS-REQ/KRB-CRED byte stream is
  built from (`Kerberos-ASN1.ps1`), the crypto primitives that produce every
  NT-Hash/derived key/RC4-HMAC and AES-CTS ciphertext (`Kerberos-Crypto.ps1`), PKINIT's
  DH nonce/SHA-1/SHA-256/CMS-signature helpers, and one call site each in
  AS-REP-Roasting, Kerberoasting, ticket forging, and the main Kerberos auth flow.**
  Sweeping for the exact `return [byte[]](...)` shape already fixed in the PAC module
  found it in another 30 places across `Kerberos-ASN1.ps1` alone; chasing why a bare
  `return $variable` relay of an *already-correctly-typed* value still broke (it does -
  even a `[byte[]]`-typed parameter, a `New-Object byte[]`, or a `List[byte].ToArray()`
  unrolls to `Object[]` on a bare return, not just a fresh literal) turned up 9 more
  there, then the same pattern throughout `Kerberos-Crypto.ps1`, `Invoke-PKINITAuth-
  Native.ps1`, `Request-ADCSCertificate.ps1`, and one relay each in
  `Invoke-ASREPRoast.ps1`, `Invoke-Kerberoast.ps1`, `Invoke-TicketForge.ps1`, and
  `Invoke-KerberosAuth.ps1`. A further sweep for `return $variable[range]` - array
  slicing produces `Object[]` independent of the source array's element type, so it
  needed the leading comma *and* an explicit `[byte[]]` cast, unlike a plain variable
  relay - found 6 more in `Kerberos-Crypto.ps1` alone, including both ticket-decryption
  confounder-stripping functions (RC4-HMAC and AES-CTS) that every parsed AS-REP/TGS-REP
  goes through. A `return $a + $b` sweep found the mirror image: `Encrypt-RC4HMAC` and
  `Encrypt-AESCTS` - the functions that build every encrypted PA-DATA blob adPEAS
  actually sends to a KDC - had the same defect from the opposite direction, a fresh `+`
  concatenation returned bare. In total, about 70 return statements across 9 files.
  Confirmed via a live loopback UDP/TCP round-trip that this is inert for the one traced
  live-network path (`Invoke-ASREPRoast`'s raw `NetworkStream.Write`/`UdpClient.Send`
  calls both tolerate an `Object[]` argument through PowerShell's own
  single-applicable-overload coercion) - same latent-not-live risk as the PAC module: it
  only bites the first caller that hands a result to an overload-ambiguous .NET method
  instead of a typed parameter or an explicit cast. Fixed the same way throughout: a
  leading comma on every affected return, with an explicit `[byte[]]` cast added
  wherever the value is `Object[]` independent of the return statement itself (a fresh
  array literal, a `+` concatenation, or a range slice).
- **`New-ASN1Integer` threw `InvalidCastException` for any negative value** - its numeric
  encoding path unconditionally cast to `[uint64]` before checking the sign, and
  `[uint64](-138)` throws rather than wrapping. This is not a theoretical input:
  `Request-ServiceTicket.ps1`'s S4U2Self checksum construction calls
  `New-ASN1Integer -Value ([int32]-138)` (the well-known HMAC-MD5 checksum type KDCs use
  for S4U2Self), so every constrained-delegation/RBCD abuse path that reaches an
  S4U2Self request crashed before a single byte reached the wire. Fixed by routing
  negative values through `BigInteger`, which already returns the minimal
  two's-complement byte representation DER requires (verified against `-1`, `-127`,
  `-128`/`-129` at the one/two-byte boundary, `-138`, `-1000`, and a value outside
  `Int32`'s range).
- **`Get-NTHashFromPassword` explicitly supports a blank password
  (`[AllowEmptyString()]` on `-PlainPassword`, for `PASSWD_NOTREQD` accounts) but handed
  the resulting empty byte array to `Get-MD4Hash`, whose `-Data` parameter was
  `Mandatory` without `[AllowEmptyCollection()]` and rejected it outright.** Every
  NT-Hash computation for a blank-password account threw before any Kerberos code ran.
  Fixed by adding `[AllowEmptyCollection()]`; MD4's own padding already handles a
  zero-length message correctly (confirmed against the RFC 1320 empty-string vector).
- **Every structure builder in the PAC (Golden/Silver/Diamond Ticket) module returned
  `Object[]` where it documented, and its callers assumed, `byte[]`.** A bare
  `return [byte[]]$array` - even with the explicit cast right there - still hands the
  caller `Object[]`: PowerShell unrolls a fresh array element-by-element through the
  function's output stream and re-collects the pieces generically on the other side. All
  21 structure-building functions in `Kerberos-PAC.ps1` had this, including
  `ConvertTo-FlatByteArray`, whose own docstring states solving exactly this problem as
  its reason to exist ("PowerShell's += operator on arrays creates Object[] instead of
  byte[]. This function properly flattens ... into a single byte[]") - it wasn't, for any
  caller across a function boundary.
  Confirmed inert for every current caller: `Build-PAC` already defensively re-casts
  every builder call with `[byte[]](...)` (with a comment naming this exact problem), and
  everything one level up the call chain - `Complete-PACSignatures -PACData`,
  `Read-KerbValidationInfo -Data`, `New-EncTicketPart -PACData` - declares a
  `[byte[]]`-typed parameter, which PowerShell's parameter binder coerces correctly
  regardless of what it receives. The risk was latent, not live: it only bites a caller
  that passes the result straight into a .NET method with more than one applicable
  overload rather than into a typed PowerShell parameter or an explicit cast -
  `System.IO.BinaryWriter.Write` is exactly that shape, and is exactly what broke this
  session's own test fixture for a different file (`NTLM-HTTP.ps1`) two fixes ago. Fixed
  with a leading comma on each return statement, which stops the unrolling; three
  functions needed an explicit `[byte[]]` cast alongside the comma as well, because the
  value at the return statement was itself built fresh there (an array literal, or a `+`
  concatenation of two `byte[]` arrays - which independently produces `Object[]` before
  the return statement is even reached).
- **`LDAP_NO_SUCH_OBJECT` (error 32) was classified as an error by
  `ConvertFrom-LDAPError`/`Get-ExceptionErrorInfo`, but as the expected, non-error case by
  `ConvertFrom-HResult`'s equivalent entry (`0x80072030`) for the identical condition** -
  the two tables disagreed about the same LDAP result code. Confirmed to be inert today:
  the search path that matters (`Invoke-LDAPSearch`, "the SearchBase does not exist")
  decides this independently through `Test-LDAPErrorNotFound`'s own HResult check, and
  `Connect-LDAP.ps1`'s bind-time category switch maps both the old and the corrected
  category to the same outcome. Aligned so a future caller of the plain-integer path gets
  the same answer the HResult path already gives.
- **A zero-length AV_PAIR in an NTLM Type2 (Challenge) message was decoded as one bogus
  character instead of an empty string.** `Read-NTLMAvPairs`, part of the EPA/NTLM-relay
  detection stack, sliced a value with `$offset..($offset + $avLen - 1)`. For `$avLen`
  of `0` PowerShell reads that as the two-element descending range
  `@($offset, $offset - 1)`, not an empty one, so an empty `NbDomainName` or similar
  pulled in one stray byte from each side of the intended (empty) slice; at offset `0`
  the trailing `-1` means "last element of the array" in PowerShell, so the corruption
  could reach into unrelated bytes at the far end of the buffer. Guarded on
  `$avLen -gt 0` now. The empty-array branch of that guard needed a leading comma of its
  own: an `if`/`else` assignment routes each branch's output through the normal success
  stream, and an empty array written there unrolls to zero objects, so
  `else { [byte[]]@() }` assigned `$null` rather than an empty array and broke every
  string decode downstream on exactly the input the guard was meant to make safe.
  `Read-NTLMAvPairs`, `Read-NTLMType2Message` and `New-NTLMType3Message` also rejected
  `$null`/empty input at their parameter binders ahead of the guards their own bodies
  already had for it - `AllowEmptyCollection`/`AllowEmptyString`/`AllowNull` added so a
  computer's own explicit handling of that input is reachable.
- **`New-RandomEPAIdentifier`'s suffix characters were not drawn uniformly.** Same
  modulo-bias defect as `New-SafePassword` earlier in this list, for the same reason (256
  is not a multiple of the 36-character alphabet) - not a secret, so the bias itself risks
  nothing, but it would have been inconsistent to fix it in one file and leave the
  identical pattern in the next.
- **PKINIT certificate authentication found the wrong identity, or none at all, on
  German-locale Windows.** `Connect-adPEAS -Certificate` and `Get-CertificateInfo` both
  read which UPNs and DNS names a certificate's Subject Alternative Name carries from
  `X509Extension.Format($false)` and a regex over the English labels
  (`"Principal Name=..."`, `"DNS Name=..."`). `Format()` renders through the OS's
  installed crypt32 language resources, not through .NET's thread culture - confirmed by
  overriding `CurrentUICulture` and observing no change in the output - so on de-DE
  Windows it produces `"Prinzipalname="` and `"DNS-Name="` (the DNS label differs too,
  by more than word order). Neither regex ever matched. A certificate whose only SAN
  entry was a UPN reported zero identities: `Connect-adPEAS` fell back to authenticating
  as the CN, silently using the wrong principal, or failed outright if the CN did not
  resolve to an account, and `Get-CertificateInfo` printed no usage hint at all. Fixed
  by decoding the extension's raw DER bytes instead of its formatted text -
  `ConvertFrom-SubjectAlternativeName` (new, in `Kerberos-ASN1.ps1`, reusing the
  existing generic ASN.1 primitives) - which reads identically regardless of the host's
  language, since a DER `GeneralName` is a `CHOICE` keyed by a context tag, not by
  whatever label a formatter chooses to print. The otherName UPN case is filtered by its
  own type-id OID (`1.3.6.1.4.1.311.20.2.3`) rather than assumed, since a certificate can
  carry other otherName types.
  Two further defects in `Get-CertificateInfo` came out of the same investigation.
  A PKINIT-capable certificate with no SAN extension at all never reached its own CN
  fallback - it was nested one level too deep, inside the `if ($sanExt)` block it needed
  to run without. And a V2-only certificate template's OID was extracted from a
  `"Template=([0-9.]+)"` regex over the same kind of locale-dependent `Format($false)`
  string (`"Vorlage="` on de-DE), so `TemplateName` stayed empty for every V2-only
  template on a German-locale host; it is now read from the extension's own DER bytes
  (`CertificateTemplateInformation`'s first field is simply the template OID).
- **An ECDSA certificate's key size was reported as blank.** `X509Certificate2.PublicKey.Key`
  only ever resolves an RSA key on .NET Framework; for ECDSA it returns `$null` rather
  than throwing, so the surrounding `try`/`catch` never caught it and
  `Get-CertificateInfo` printed `"ECC ( bit)"`. Fixed by reading the key through
  `ECDsaCertificateExtensions.GetECDsaPublicKey()`, the API meant for this, alongside the
  existing RSA path.
- **A GPP `Registry.xml` with no byte order mark was decoded wrongly on Windows
  PowerShell 5.1.** `Parse-RegistryXml` read the file with `Get-Content` and no
  `-Encoding`, which falls back to the ANSI code page on 5.1 - the runtime adPEAS ships
  for - and to UTF-8 on PowerShell 7. A deployed path such as `C:\Geraete\setup.exe` with
  an umlaut came back with the umlaut split into two characters, so the value reported was
  not the value deployed. The file is loaded through `XmlDocument` now, which honours the
  encoding declared in the XML prolog on both hosts. Its `XmlResolver` is cleared as well,
  which changes nothing measurable - .NET already refused external entities and did not
  fetch external DTDs on either host - but states the intent for a file that comes off
  SYSVOL.
- **`REG_MULTI_SZ` from a `Registry.pol` was reported as one string with null characters
  in it.** Only the trailing nulls were trimmed, not the separators between the entries,
  so a server list reached the console and the report as `srv01<NUL>srv02<NUL>srv03`. The
  entries are joined with `, ` now. In the same parser, `REG_DWORD_BIG_ENDIAN` was read in
  the machine's byte order, turning a stored `1` into `16777216`.
- **A ticket or certificate file whose name contains square brackets could not be read.**
  `ConvertFrom-Base64OrFile` tested for the file with `Test-Path -Path`, which reads
  brackets as a wildcard character class, so `admin[1].kirbi` did not match itself and a
  valid ticket was reported as "neither a valid Base64 string nor an existing file path".
  The `Resolve-Path` one line further down already used `-LiteralPath`. Windows PowerShell
  5.1 also printed a raw "illegal character in path" error next to the returned result
  whenever the input held a character no path may contain; that is suppressed now, since
  the function answers through its result object.
- **`Export-adPEASFile` wrote text with a BOM on Windows PowerShell 5.1 and without one on
  PowerShell 7.** `Out-File -Encoding UTF8` means different things on the two hosts.
  `Request-ADCSCertificate` writes a JSON key file through that branch, and a BOM in front
  of a JSON document breaks a strict parser. Text now goes through
  `[IO.File]::WriteAllText` like the JSON branch, so both write UTF-8 without a BOM on
  either host. The directory and overwrite checks were switched to `-LiteralPath` for the
  same reason as above, and a filename that the sanitizer empties out entirely - `(temp)`,
  say - is now refused with that reason instead of silently targeting the parent
  directory.
- **`Search-Value` read square brackets in the search pattern as a wildcard character
  class.** Searching for `[Backup]` matched every value containing any one of `B`, `a`,
  `c`, `k`, `u` or `p` - nearly every object in a domain - with nothing in the output to
  say why, and an unbalanced bracket such as `svc[1` threw a `WildcardPatternException`
  once per property per object. Brackets are escaped now and mean themselves; `*` and `?`
  keep working, which is what "wildcard search" in the help refers to. `-Exact` and
  `-Regex` together, which used to let `-Exact` win silently, is now refused.
- **`Test-AccountActivity -IncludeDetails` dropped every object on a second pass.**
  `Add-Member` refuses to overwrite an existing member, so annotating the same object
  twice - chaining two calls, or handing the same objects to another check - wrote an
  error and emitted nothing at all, because `-PassThru` never ran. The annotation is
  written with `-Force` now, so a second pass refreshes it. The help for
  `-PasswordAgeDays` also claimed the threshold was exclusive while the code has always
  included a password exactly N days old.
- **One LAPS password in 256 lost its update timestamp.** Whether an
  `msLAPS-EncryptedPassword` blob carries the 16-byte header was decided by testing the
  first byte for `0x30`, the ASN.1 SEQUENCE tag. With a header present that byte is the
  low byte of the upper FILETIME DWORD, which advances roughly every seven minutes and is
  therefore effectively random - so one password update time in 256 was read as a
  headerless CMS blob. Those hosts reported no update time at all, and the CMS metadata
  scan ran across the header bytes as well. The header is now recognised by its own
  contents: a plausible FILETIME, or a size field that fits what follows it.
  `ConvertFrom-LAPSEncryptedPassword` also threw on an empty attribute value instead of
  returning `$null`, ahead of its own guard for exactly that case.
- **`New-SafePassword` did not draw uniformly from its alphabet.** A random byte was
  mapped with a plain modulo, and 256 is not a multiple of the alphabet size (81 with
  special characters, 62 without), so the first characters of the set came up about a
  quarter more often than the rest - measured over 200,000 draws. Replaced with rejection
  sampling. The documented character set also omitted `~`, which the generator has always
  used.
- **An ACE carrying a generic access right was displayed with an empty rights field.**
  An ACE may hold GENERIC_ALL (`0x10000000`), GENERIC_READ, GENERIC_WRITE or
  GENERIC_EXECUTE instead of the specific mask; the directory maps them at access-check
  time (MS-ADTS 5.1.3.2). None of those bits matches any member of the
  `ActiveDirectoryRights` enum - whose `GenericAll` is already the mapped `0x000F01FF` -
  so the decomposition produced no names and `-ShowACE` printed nothing at all in the
  Rights column. A resource-based constrained delegation descriptor is written exactly
  that way (`O:BAD:(A;;GA;;;<sid>)`), including by adPEAS's own `Invoke-RBCDOperation`,
  so the most permissive ACE there is came out blank. The mask is now mapped first.
- **A resolved extended right was glued onto the right beside it.** Replacing the generic
  `ExtendedRight` label filtered the list with `Where-Object` and appended with `+=`.
  When exactly one other right survived the filter, the result collapsed to a string and
  `+=` concatenated: an ACE with ReadProperty and ExtendedRight rendered as
  `ReadPropertyDS-Replication-Get-Changes`.
  Both defects existed in two copies, in `Get-ObjectACL` and in `ConvertTo-FormattedACE`.
  The decomposition now lives once, in `ConvertTo-ADRightsList`.
- **`ConvertTo-AccessRules` threw on an empty attribute value** instead of returning
  `$null`: an empty array unwraps to `$null`, and the line reporting the unexpected type
  called `GetType()` on it. It also answered `$null` for a valid descriptor that arrived
  as `Object[]` rather than `byte[]`, which is what a plain `return` of a byte array
  produces.
- **A `userParameters` blob with exactly one Terminal Services setting was reported as a
  single letter.** `ConvertFrom-TSProperties` returned its lines with a plain `return`,
  which unrolls a one-element array to a bare string. `Invoke-LDAPSearch` tests
  `.Count -eq 1` - which is also true for a string - and then takes `[0]`, so the
  attribute value became `T`. `ConvertFrom-TSClientLicense` returned the same shape and
  is fixed alongside, though it always emits at least two lines and never hit it.
- **`RECONNECT_SAME` led the `CtxCfgFlags1` flag list instead of closing it.** Its mask
  was written as `0x80000000`, and PowerShell reads a hex literal that fills the sign bit
  as a negative `Int32`. The `-band` still matched, because both sides widen to `Int64`
  and the low 32 bits agree, but the key sorted below every other flag in a list the code
  documents as ascending.
- **The DES key from `Primary:Kerberos` was never read.** `supplementalCredentials` holds
  the Kerberos keys in two properties with two different layouts:
  `Primary:Kerberos-Newer-Keys` is a `KERB_STORED_CREDENTIAL_NEW` with a 24-byte header
  and 24-byte entries, `Primary:Kerberos` a `KERB_STORED_CREDENTIAL` with 16 and 20
  (MS-SAMR 2.2.10.4/2.2.10.5/2.2.10.7). The fallback that reads the second one used the
  first one's layout, which put every field eight bytes past where it lives - `KeyType`
  landed on `KeyLength`, the test for DES-CBC-MD5 never matched, and the fallback
  returned nothing. Silently: a key that is not found looks exactly like a key that is
  not there.
- **An entry declaring a zero-length key produced two bytes of the blob as if they were
  key material.** The key was sliced with `$Data[$offset..($offset + $length - 1)]`, and
  a length of zero makes that range count backwards - PowerShell reads `5..4` as
  `@(5, 4)`. The bounds check in front of it cannot catch that, because `offset + 0` is
  always inside the blob. Both parsers now share one extractor that copies the bytes
  instead of slicing.
- **A single empty property discarded the credentials next to it.** A property value of
  zero length was stored as `$null`, the first consumer that touched it threw, and the
  outer `catch` reported the whole `supplementalCredentials` attribute as unparseable -
  so the AES keys beside it were lost as well.
- **`WDigestHashes` was not always an array.** It came back as a bare string when exactly
  one of the 29 slots was set and as `$null` when the blob was too short, though the
  documented output is an array; indexing the string yields characters.
  `ConvertFrom-SupplementalCredentials` also refused an empty or null blob at the
  parameter binder, ahead of its own guard for exactly that case.
- **`Invoke-Kerberoast` left the caller's credential in session state.** The splat table
  it builds in `begin{}` carries the `PSCredential` and was never torn down, so it
  outlived `Disconnect-adPEAS`. It is cleared in `Clear-SessionState` now, along with the
  two other run-state variables that were missing there.
- **gMSA passwords were never extracted at all in the built artifact.**
  `ConvertFrom-ManagedPassword` called `Get-NTHashFromPassword -Password`, naming the
  parameter of a second function of that name defined in the same file. `Kerberos-Crypto.ps1`
  defines the same name with a `-PlainPassword` parameter and is concatenated later in the
  build, so its definition won: the call failed to bind, the outer `catch` swallowed the
  error, and the function returned `$null`. Every group managed service account password
  in a real scan produced nothing. The duplicate definition is removed.
- **The NT hash of a gMSA password was computed from a mangled string.** The hash was taken
  from the decoded password rather than from the bytes in the blob. A gMSA password is 256
  bytes of randomness read as 128 UTF-16 code units, so about one unit in 32 falls in the
  surrogate range and almost none of them pair up - with 128 units, roughly 98 percent of
  real passwords contain at least one. Decoding those to a .NET string turns every unpaired
  surrogate into `U+FFFD`, and a hash of the round-tripped string is not the account's NT
  hash. It is now computed over the exact bytes, which is also what removed the need for
  the duplicate hash function. The plaintext is still returned for display and is still
  lossy for those passwords, which is unavoidable in a string and is why the hash may not
  be derived from it.
- **A Shadow Credential's device id was reported as a byte-reversed hex string.**
  `ConvertFrom-KeyCredentialLink` sliced each LTV entry out of the blob with a range
  index, which returns `Object[]` rather than `byte[]`. `BitConverter` coerces that, so
  the timestamps came out right, but the GUID constructor does not: the DeviceId entry
  threw, its catch fell back to a hex dump, and a device that is
  `a1b2c3d4-1111-2222-3333-444455556666` was printed as
  `d4c3b2a1111122223333444455556666`. The display string exists precisely so an operator
  can pass that value to `-RemoveDeviceID`, and the reversed form matches no device, so
  the removal quietly does nothing. `Invoke-ShadowCredentialOperation` parses the same
  structure and already cast correctly; the shared helper now does the same, using
  `Array::Copy` rather than a slice, and a plain assignment rather than one out of an
  if-expression - the latter enumerates the result and would undo an explicit cast.
  The structure comment also claimed a two-byte entry identifier; MS-ADTS 2.2.20 defines
  one byte, which is what the code has always read.
- **A disabled GPO link was reported as an active one, and enforcement was never seen.**
  A `gPLink` entry holds the GPO GUID and its option digit at opposite ends of a
  distinguished name - `[LDAP://cn={GUID},cn=policies,cn=system,DC=...;2]`.
  `Get-GPOLinkage` searched for both with one pattern that required the `;2` to follow the
  closing brace directly, so it never matched, the options fell back to `0`, and every
  link came back as `Enabled` with `IsEnforced` false. Five checks - LDAP configuration,
  SMB signing, GPO permissions, add-computer rights and user rights assignment - filter on
  `LinkStatus -ne 'Disabled'` before they report, so a policy whose link an administrator
  had switched off was still reported as applying; and enforcement, which decides
  precedence between containers, was invisible. Link order was wrong for the same reason,
  because a disabled link was counted as one that applies. Each entry is now parsed as a
  unit.
- **A recovered GPP password could be a password nobody has.** `ConvertFrom-GPPPassword`
  decrypted with `PaddingMode::Zeros`, which leaves PKCS7 padding in the output, and then
  cleaned that up by filtering the decoded characters down to `U+0020-U+007E` and
  `U+0080-U+00FF` on the assumption that "GPP passwords are ASCII-safe". They are not: a
  euro sign, a tab, or any Cyrillic, Greek or CJK character was dropped without a word,
  so `P@ss<euro>w0rd` was reported as `P@ssw0rd`. This is the one output an operator
  authenticates with, and a quietly wrong credential costs a failed logon against an
  account that may be monitored. The padding is now removed on the bytes - PKCS7 by its
  length marker, zero padding in UTF-16 code units, because every ASCII character already
  ends in a zero byte - and the decoded string is returned unfiltered. Round-tripped
  against both padding schemes, which GPP files carry both of. The example in the
  function's own documentation was also wrong and now states what it actually returns.
- **One finding without a timestamp cost the reader the whole imported report.**
  `Import-FindingsFromCache` parsed the timestamp of every finding with an unguarded
  `[datetime]::Parse`, which throws on a missing value. The findings it reads come from a
  JSON file written by some other run of adPEAS - an older version, a partial export, a
  hand edit - so a single entry missing that field ended the import for all of them. The
  timestamp is informational here; the scan date the report shows comes from the cache
  metadata. It is now read the same way `Compare-adPEASReport` already reads the export
  date: guarded, and with the invariant culture, since the export writes the round-trip
  format and must not be read through the reader's local settings.
- **The worst password policy was the one the risk scoring could not read.**
  `Build-ScoringContext` pulls the minimum password length, the maximum password age and
  the account lockout threshold back out of the strings `Get-DomainPasswordPolicy`
  formatted for display, by matching the first run of digits. For the value zero that
  check renders the word "Disabled" - or "Disabled (Never expires)" - which carries no
  digits at all, so the field stayed unset and the scoring above it read "unknown"
  instead of "off". Zero is the dangerous setting in all three: no minimum length,
  passwords that never expire, and no lockout at all, which is the precondition password
  spraying needs. A new `ConvertTo-PolicyNumber` maps the word back to the number.
- **A report converted from a JSON export could end with an exception.**
  `Convert-adPEASReport` reads findings back out of a JSON file rather than from the
  running scan, so a file written by an older version - or edited by hand - can be missing
  the `Category` property. Three grouping loops guarded on `Category -ne 'Unknown'`, which
  is true for a missing value, and two of them then called `.ToLower()` on it. The result
  was not a wrong line in the report but a crash that ended the whole conversion. A
  finding without a category has no check context, which is what "Unknown" already meant,
  and it is now skipped the same way.
- **A directory object could inject script into the generated HTML report.** The report
  embeds three JSON documents as JavaScript literals inside a `<script>` block, and one of
  them - the scoring context - is built from the scan findings, so it carries group names
  and distinguished names out of the audited directory. Windows PowerShell escapes the
  less-than sign as a `\u` sequence in `ConvertTo-Json` output precisely so that embedded
  JSON cannot close the
  surrounding tag, and `Repair-JsonUnicodeEscapes` converted every such escape back to a
  raw character on the premise that they "display literally in HTML". They do not: a
  JavaScript parser reads these documents and `\uXXXX` is an ordinary escape there, so the
  un-escaping changed nothing a script sees and everything the HTML parser sees. An object
  named `CN=</script><img src=x onerror=...>` ended the script block in the report a
  consultant hands to a customer. The function is replaced by `Protect-JsonForScriptBlock`,
  which escapes in that direction instead and is idempotent across both PowerShell
  versions. It also removes a second transformation that collapsed four backslashes to two
  in the raw JSON, which is one escape level and silently turned every UNC path in a
  tooltip from `\\server\share` into `\server\share`.
- **A long attribute name ended an object's console output with an exception.** The Secure
  class is the one branch that computes its padding by hand instead of using `PadRight`,
  and PowerShell throws on a negative repeat count rather than returning an empty string.
  An attribute whose display name was longer than the alignment column therefore aborted
  the rest of the object. Guarded in all four places that pad this way.
- **A creation date without a trailing `Z` was read as the year 1601.** A generalized time
  is 14 plain digits when the `Z` is absent, which `[long]::TryParse` accepts, so
  `ConvertTo-ActivityDate` parsed it as a FileTime and returned a date four centuries off
  without failing. `Add-ActivityStatus` dates never-logged-on accounts by `whenCreated`,
  so a brand new account was aged past every threshold and flagged as long abandoned -
  the exact false positive the guard there exists to prevent.
- **Access control entries silently disappeared when scanning a domain from outside it.**
  Four places read a DACL through the `.Access` property of `ActiveDirectorySecurity`.
  That property asks for the rules as `NTAccount`, so the scanning host has to resolve
  every SID to an account name - and it drops the entries it cannot resolve, without an
  error. Against a domain the host is not joined to, which is how this tool is normally
  used, that is every domain principal in the descriptor: the DACL came back holding the
  built-in identities alone, or empty, and no check above could tell an empty ACL from an
  unreadable one. `ConvertFrom-SecurityDescriptor` feeds `Get-ObjectACL`,
  `Invoke-LDAPSearch` and `Get-OUPermissions`, so this reached every ACL-based check; the
  other three sites were the AdminSDHolder analysis in `Get-PrivilegedGroupMembers`, the
  enrollment detection in `Get-CertificateTemplate` that ESC1, ESC2 and ESC3 depend on,
  and the RBCD parsing in the collector. All four now ask for
  `SecurityIdentifier`, which needs no name resolution and cannot drop anything, and
  resolve the display name through `ConvertFrom-SID` as CLAUDE.md requires.
- **A Domain Admin who was also a Backup Operator was reported as unprivileged.**
  `Test-IsPrivileged` is the identity gate nine checks use to decide whether a principal
  holding a dangerous right is already privileged. It tested Operator membership before
  privileged membership, and the first match won, so the lesser of two memberships
  decided the verdict. The same inversion applied to `sIDHistory`, where the check
  returned on the first entry that matched anything and so depended on the order the
  directory happened to return the attribute in. The highest privilege an identity holds
  now decides, in both places.
- **`Test-IsPrivileged` did nothing useful when used from the pipeline.** A value arriving
  through the pipeline is wrapped in a `PSObject`, and `-is [PSCustomObject]` is true for
  that wrapper whatever it holds. The AD-object branch was tested first, so every piped
  SID string fell into it, found no `objectSid`, and came back as `Unknown` - the
  `ValueFromPipeline` the function advertises silently did nothing.
- **A user principal name never resolved to a SID.** The UPN branch of `ConvertTo-SID`
  built its LDAP filter and then fell through to the shared result handling without ever
  running the query, so it returned `$null` and wrote that to the negative cache. UPN is
  a documented input format.
- **A distinguished name with a comma or parentheses in its RDN resolved to nothing.**
  `ConvertTo-SID` escaped DNs with a chain of `-replace` calls, but a `-replace`
  replacement string does not process backslash escapes: `'\\5c'` produced a literal
  double backslash and `'\\28'` a backslash followed by `\28`. Every escape was malformed,
  so `CN=Doe\, Jane (Contractor),...` built an invalid filter and matched nothing without
  an error. It now uses `Escape-LDAPFilterDN`, which also knows that a DN out of AD is
  already RFC 4514 escaped. The sAMAccountName and UPN filters in the same function are
  escaped as well, so an account name holding `(`, `)` or `*` can no longer close the
  filter early or turn an exact lookup into a wildcard search.
- **A delegation inherited from the Certificate Templates container was invisible.** The
  three AD CS access-control checks asked the descriptor for explicit ACEs only, so an
  ESC4 or ESC5 grant authored on the parent container never produced a finding, although
  it is exactly as exploitable as one written on the template. Every other read path in
  adPEAS already reads inherited ACEs.
- **An AD CS enrollment principal could be judged against another principal's SID.** The
  name list and the SID list are paired by index, but a SID was appended only when the ACE
  carried one, so a single principal without a SID shifted every later entry. That can
  rate an unprivileged group as privileged and silently suppress ESC1, ESC2 and ESC3 for
  the whole template.
- **One failing query in `Get-InfrastructureServers` ended the whole check.** All six
  sections shared a single try/catch, so an unreadable Exchange group took MSSQL, SCCM,
  SCOM and Entra ID Connect down with it and the report showed nothing for them, which
  reads exactly like a domain that has none of those. Each section now handles its own
  errors and says when its result is unknown rather than empty.
- **A password that could not be read was reported as readable.** `Get-LAPSCredentialAccess`
  and `Get-BitLockerRecoveryKeyAccess` trusted the ACL-gated presence filter and never
  looked at the value that came back, so an object returned without its secret was
  announced as a readable credential. The LAPS check reports Finding, the most severe
  verdict the tool has. Both checks now report only the entries that actually carry a
  value, and say separately how many secrets exist that the account may not read.
- **The Norwegian and Esperanto spellings of "password" were never matched.** The pattern
  `passw\S*` was documented as covering "passord" and "pasvorto", which it cannot: neither
  word contains "w". A Norwegian description with a real password in it was invisible, and
  the Norwegian terms in the exclusion list were unreachable for the same reason, so
  Norwegian policy prose was reported as a credential mention. One shared token now covers
  every spelling.
- **A credential mention in the description hid an assignment in the info attribute.** The
  first match ended the scan of the whole account, so an account was filed as a yellow
  mention while an explicit password one attribute away went unread. Both attributes are
  now read and the stronger hit decides.
- **An empty Exchange group was reported as having one member.** `@($null)` is a
  one-element array holding `$null`, so a group with no `member` attribute announced
  "Found 1 member(s)", looped once over a null DN, and could never reach its own
  "has no members (unusual)" branch. Affected Exchange Trusted Subsystem, Exchange
  Windows Permissions and Organization Management.
- **A disabled account lockout was rated one step below a short password.** A
  `lockoutThreshold` of 0 means an attacker may guess without limit against every account
  in the domain, which is the precondition password spraying needs. It now rates with the
  critical weaknesses instead of as a hint.
- **A within-forest trust was told its disabled SID filtering was a security risk.**
  Inside a single forest that is how trusts work. The trigger that was meant to suppress
  the finding only set the colour: a severity-only trigger contributes no finding id, so
  the general trigger still supplied the tooltip. The same applied to trust transitivity.
- **The NetBIOS domain name was thrown away when the domain object could not be read.**
  It is resolved from the crossRef at connect time and needs no domain object, but was
  only read inside that query's success branch, so a permissions problem turned a known
  value into "(not found)".
- **SCOM service accounts and security groups were introduced by the server help text.**
  Both sections announced themselves with the SCOM server object type although
  `SCOMServiceAccount` and `SCOMGroup` carry their own section titles and explanations.
- **The SCCM and SCOM checks never reported a single server.** Both looped with
  `foreach ($server in ...)` while declaring a `[string]$Server` parameter. PowerShell
  keeps that type constraint on the loop variable, so every directory object was coerced
  to its string form: in SCCM `distinguishedName` came back empty and the dedup guard
  never fired, in SCOM `dNSHostName` came back null and the duplicate comparison ran
  `$null -notin $null`, which is false. Both checks always printed "no servers found".
  This is the collision CLAUDE.md warns about.
- **Read-only domain controllers were missing from the infrastructure inventory.**
  `Get-InfrastructureServers` filtered on `SERVER_TRUST_ACCOUNT` alone, but an RODC
  computer account carries `WORKSTATION_TRUST_ACCOUNT` plus `PARTIAL_SECRETS_ACCOUNT` and
  `primaryGroupID` 521. An RODC holds credentials and is a domain controller.
- **A current Windows Server was indistinguishable from a network printer.** The
  end-of-support dates for Windows Server 2019 and 2022 sat in a comment above the
  lifecycle table instead of in it, so both came back as "no lifecycle data" - the same
  answer the table gives for a Linux member or an appliance. They are now rows with the
  dates that were already written down beside them. Windows 11 and Windows Server 2025
  have no single published end date and are carried in a separate supported-without-date
  list rather than being given an invented one. `Get-OutdatedComputers` now closes with a
  count of the machines whose operating system it could not judge, so a clean result says
  how much of the estate it actually covers.
- **`Get-OutdatedComputers -InactiveDays` did nothing.** The parameter was declared,
  defaulted and documented, but never reached `Test-AccountActivity`. Passing it now works
  because `Test-AccountActivity` no longer turns an explicit window into an implicit
  "inactive only" filter when the caller asked for `-IncludeDetails`, which is a request to
  annotate every object rather than to filter.
- **The entire gMSA password-access analysis never ran.** In
  `Get-ManagedServiceAccountSecurity` the security descriptor was assigned from an
  if-expression, which routes the value through the output stream and enumerates it, so a
  `[byte[]]` arrived as `[Object[]]` and the `-is [byte[]]` guard on the next line was
  always false. Every domain was told its gMSA password access was properly restricted to
  privileged accounts, however many broad groups could actually read the passwords.
- **Every resource-based constrained delegation could disappear.** The decoder in
  `Invoke-LDAPSearch` read the `.Access` property, which is an extended type member
  registered by `Microsoft.PowerShell.Security`. Where that module is not loaded the
  expression is `$null` with no error and every RBCD target came back as
  "[SD present, no Allow ACEs]". It now uses `GetAccessRules`, and an unresolvable trustee
  keeps its SID instead of becoming an empty entry that nulls the whole attribute.
- **A domain without AD CS produced a phantom vulnerable certificate template.**
  `@($null)` is a one-element array holding `$null`, which the query-error filter kept, so
  the empty guard never fired and an all-null placeholder was analysed as a real template.
  With no extended key usage it read as Any Purpose plus Client Authentication.
- **A template enrollable through an All-Extended-Rights ACE was missed.**
  `ConvertFrom-SecurityDescriptor` spelled out a right name only for an ACE carrying an
  object type, so an ACE granting every extended right - Certificate-Enrollment included -
  stayed the bare word `ExtendedRight` and no consumer recognised it.
- **Windows LAPS read delegations were never detected.** `Get-OUPermissions` looks the
  `msLAPS-*` schemaIDGUIDs up in `$Script:PropertyGUIDs`, which held only the two legacy
  LAPS entries. Every comparison ran against `$null` and could never match, so a delegated
  read on a Windows LAPS password attribute produced no finding at all and only the
  "All Properties" fallback caught such a delegation. The static GUIDs were already present
  in the same file, in `$Script:ReadPropertyAliases`.
- **Anonymous LDAP binding was reported as restricted when it was allowed.**
  `Get-LDAPConfiguration` matched the `RestrictAnonymous` value name with `.*?=`, which also
  matched `RestrictAnonymousSAM`. In the usual DC baseline ordering the check read the SAM
  value instead. All three value names are now anchored.
- **Scheduled tasks running as a named privileged account were never rated privileged.**
  `Get-GPOScheduledTasks` called `ConvertTo-SID -Name`, but the function declares
  `-Identity`. The binding error was swallowed by the surrounding `catch`, so only a
  `runAs` already given as a raw SID reached the privilege check.
- **A failed SMB access was reported as a clean domain.** `Get-GPOUserRightsAssignment`
  had no branch for "SYSVOL answers but this scan could not read it" and fell through to
  its Secure message. Same for a failed AdminSDHolder read in `Get-PrivilegedGroupMembers`
  and for an aborted `Get-DangerousACLs` run, which produced no output at all.
- **A reported credential line was used as a wildcard pattern.** The duplicate suppression
  in `Get-CredentialExposure` compared with `-like "*$reported*"`, so a password containing
  `*` or `?` silently swallowed unrelated credentials found later in the same file.
- **The domain scan ignored PowerShell scripts.** `Get-CredentialExposure` scanned `.ps1`
  and `.psm1` in custom-path mode but not in SYSVOL, where logon scripts commonly are
  PowerShell today.
- **A quoted script path was mangled.** `Get-GPOScriptPaths` tested for an absolute path
  without stripping surrounding quotes, so a quoted path was rewritten as if relative and
  its language detection fell through to Unknown.
- **A privileged user with a comma in their name was skipped.** `Get-PasswordResetRights`
  derived the parent container with `^CN=[^,]+,(.+)$`, which splits on the escaped comma in
  a name such as `Doe\, Jane` and produced a DN that does not exist.
- **Restricted Groups entries keyed by group name were dropped.** Both
  `__Members` and `__Memberof` variants required the GptTmpl.inf `*` SID prefix, which is a
  detection gap on localized domains. Names are now resolved to a SID so every downstream
  comparison stays SID based.
- **The severity of a GPO scheduled task and of a GPO registry setting never reached the
  report.** Both checks computed a per-row severity and discarded it immediately before
  output, so a SYSTEM task on a UNC path rendered exactly like a benign one and a Critical
  AlwaysInstallElevated was announced in yellow. Rows now carry their class, the reason is
  a visible attribute, and results are ordered most severe first.
- **A GPO ACE granting only delete rights was reported without a label**, rendering as
  `CONTOSO\helpdesk ()`.
- **Domain Users kept a blanket read finding that Authenticated Users and Everyone were
  exempt from.** The OU identity gate consulted only the static well-known SID list, not
  the domain-relative RID list Domain Users belongs to.
- **The LAPS check over-detected.** `Get-OUPermissions` tested GenericAll with a bitwise
  overlap against a composite mask, so almost any harmless Allow right came back as an
  "All Properties includes LAPS" finding.
- **A machine account quota of 0 depended on an accident.** `Get-AddComputerRights` used a
  truthiness test that only worked because LDAP returns attribute values as strings.

- **The minified and ultra-compressed builds shipped code the build itself had mangled.**
  The minimization was regexes over the whole assembled file, which cannot tell code from
  the string literals the file is full of - and the file carries 251 KB of embedded report
  CSS, JavaScript and HTML. Proven with two probes put into that CSS, a `#sidebar {` line
  and a `<# ... #>` comment: both survived into `adPEAS.ps1` and both were deleted from
  `adPEAS_min.ps1` and `adPEAS_ultra.ps1`. The readable build, the one anybody would test,
  stayed correct while the shipped variants did not. Rewriting leading four-space
  indentation to a tab did the same inside every here-string: the ASCII logo shipped
  misaligned in the ultra and obfuscated variants, and the embedded report template
  differed between artifacts by 16 KB.

  Comments are removed by token now and logging calls by AST node, neither of which can
  see into a string, and the line-based steps skip lines inside a multi-line string
  literal - 8 % of the file. The build then proves it, comparing the embedded assets in
  all three text variants against the files they came from. The artifacts came out
  *smaller* than before, because a token knows a trailing comment is one and `^#` did not.

  Embedded assets are located by an explicit `#region BUILD:EMBED` marker rather than by a
  regex matched against the wording of a doc comment. Rewording that comment broke the
  match, and for the report-diff template the build only warned - so every artifact
  shipped the development version, which looks for a `templates/` directory beside itself
  and returns nothing.

  Code signing had never worked either. On Windows PowerShell 5.1, the runtime this
  project targets, `Get-PfxCertificate` has no `-Password` parameter, so a
  password-protected PFX killed the build before a single file was touched. Under
  PowerShell 7 it did sign, then reported "0/4 files signed successfully" and exited 0,
  because it tested whether the signature verifies on the build machine rather than
  whether one had been written - a self-signed or internal-CA certificate returns
  `UnknownError` while writing a perfectly good signature. The result is read back off the
  file now, a signature the host cannot chain is reported as such, and a build asked to
  sign that did not now fails.

- **S4U delegation attacks reported a real success as a failure.** `Invoke-S4UCore` handed
  `Build-KRBCred` the session key as its Base64 display string where raw bytes are
  required. Every successful S4U2Proxy exchange, in every mode, ended in a
  type-conversion exception: the Kerberos exchange had already succeeded, and the tool
  reported the whole attack as failed with an error that said nothing about what actually
  happened.

  RBCD Auto Mode had four more behind it, layered so that fixing the outer one exposes the
  next. The machine account was created without `-PassThru`, so the result was always null
  and every run threw before a computer was ever created; the result object was then read
  for a property it does not carry; the RBCD security descriptor was built by hand against
  a raw attribute parameter that has not existed since `-AddRBCD` replaced it in the
  v2.0.0 rewrite; and the cleanup path called a function that exists nowhere in this
  codebase, so every orphaned computer account from a failed configuration was silently
  left behind. Neither object's failure reason was ever read, so a real failure came back
  blank. Separately, resolving a Domain Controller without an active session passed a
  parameter `Resolve-adPEASName` does not have, which threw before the TGT was ever
  requested. All eight trace to the same rewrite, and were never caught because nothing
  had run this module since.

- **The `Set-Domain*` write helpers silently no-oped on writes that should have worked.**
  Five defects sat in `Set-DomainGPO` alone. Every `Add*` operation - scheduled task,
  local group member, logon and startup script, service, deployed file, firewall rule -
  builds its SMB scriptblock with `.GetNewClosure()`, which on real Windows PowerShell 5.1
  (and not under PowerShell 7, where this was tested) re-validates every captured variable
  against its attributes. An unbound `ValidateSet` parameter from an inactive parameter
  set holds `""`, which is not a member of its own set, so the closure itself threw and
  **every `Add*` operation was non-functional on the actual deployment target**. A local
  group member given by name was resolved through a `SecurityIdentifier` overload that
  does not exist, so that call threw too. A local variable silently clobbered the
  `-ItemName` parameter - PowerShell variable names being case-insensitive - so every
  name-matched removal searched for the wrong name. The GPO version bump passed a value
  outside `Invoke-SMBAccess`'s own `ValidateSet`, throwing after the AD write had already
  succeeded and discarding it. And SYSVOL permission mirroring shared one ACL object and
  one `Set-Acl` call between the owner change and the ACE mirroring, so a rejected owner -
  the near-universal case, since the account running this rarely holds
  `SeRestorePrivilege` for an arbitrary owner SID - discarded every mirrored ACE with it.
  `New-DomainGPO` had the same owner-poisons-ACEs bug and is fixed the same way.

  `Set-DomainObject`, the shared foundation the others delegate to, accepted
  `-ExtendedRight SelfMembership` as a `ValidateSet` value with no alias behind it: every
  such call failed at runtime with "Unknown ExtendedRight alias", a promise the
  `ValidateSet` made and the code never kept. It is implemented now, and deliberately
  distinct from the existing `AddMember`/`WriteMembers` aliases - Self-Membership lets a
  principal add only itself, not anyone. Four early-return paths also ignored `-PassThru`
  entirely, unlike every other failure path in that function, so a caller scripting
  against the result got a bare boolean with no message on exactly those failures.

  `Set-DomainComputer -ClearConstrainedDelegation` did not declare `-Principal`, although
  its own documented example removes a single SPN with it - every such call died in
  parameter-set resolution before the function ran. `Set-DomainUser`'s password parameters
  had no `[AllowEmptyString()]`, so `-PasswordNotRequired`, the switch whose entire
  purpose is the empty AD password, was unreachable. `Set-DomainGroup`'s security and
  distribution conversions read `groupType` without `-Raw` and then cast the resulting
  display string to an integer, so every conversion threw and reported a bogus failure
  before the bit math ever ran.

- **AD CS enrollment over RPC and HTTP lost errors and rejected valid input.** A
  connection failure while submitting a certificate request over HTTP - CA unreachable,
  refused, DNS failure - surfaced from the request-body write, which sat outside the
  `WebException` handler around the response. .NET does not connect for a POST until the
  request stream is opened, so the one place a connection error can appear was the one
  place not guarded: the caller crashed instead of receiving the `Status='Error'` result
  every other failure path here produces. Separately, an empty Base64 certificate string
  was rejected at the parameter-binding layer before the function's own "Empty Base64
  input" handling could ever run.

- **`Invoke-DCSync -Identity <GUID>` never reached the RPC call.** The GUID branch computed
  the target GUID and then passed a hardcoded `$null` for that parameter. The account name
  is null on this path too - a bare GUID never resolves to a sAMAccountName here - so the
  replication call received neither and always failed with "No user or GUID specified".
  Replicating a single account by objectGUID could never have worked. The log line and the
  error result also carried nothing identifying, for the same reason; both now fall back
  through account name, GUID and the raw `-Identity` value.

- **`Import-KerberosTicket` could not import a raw ticket.** Following the function's own
  example - raw ticket bytes plus a session key, mirroring what `Invoke-KerberosAuth`
  returns - hit a bare parameter-binding exception several calls deep inside the KRB-CRED
  builder instead of a message saying what to actually pass; the required realm and client
  name were never validated up front. Worse, the server name was splatted
  unconditionally, and splatting an unset parameter passes an explicit empty string, which
  overrides the `krbtgt` default rather than leaving it unset - and an empty ASN.1 general
  string is rejected outright. Importing a TGT without spelling out `-ServerName krbtgt`,
  the overwhelmingly common case, crashed. Both are fixed and the documented example
  corrected.

- **`-ForceKerberos` was silently ignored for a cross-domain NetBIOS credential.** When a
  username or credential carries a NetBIOS domain prefix that resolves to a different
  realm, `Connect-adPEAS` cannot discover a KDC for the NetBIOS name and falls through to
  NTLM or SimpleBind - and it did so regardless of `-ForceKerberos`, unlike every other
  Kerberos-failure path in that function. That broke the switch's documented contract
  ("fails completely, no SimpleBind/NTLM fallback") for exactly the credential shape most
  likely in a cross-domain assessment. `-ForceKerberos` combined with `-ForcePassTheCert`,
  which always uses Schannel and never Kerberos by design, also produced no warning at
  all, unlike the equivalent combinations with `-UseWindowsAuth`; it now warns the same
  way.

- **`-IgnoreSSLErrors` demanded an explicit argument despite its name.** It was declared as
  a `[bool]` with a `$true` default in `Connect-adPEAS`, `Connect-LDAP` and
  `Invoke-HTTPRequest`, and a `[bool]` parameter requires an argument no matter what it
  defaults to - so `Connect-adPEAS -IgnoreSSLErrors -UseLDAPS` failed with a missing
  argument error. All three are `[switch]` now, which behaves correctly across every call
  shape: the bare flag, no flag at all, `-IgnoreSSLErrors:$false` and
  `-IgnoreSSLErrors:$true`.

- Smaller corrections: the SMB failure message in `Get-CredentialExposure` was printed
  twice; pattern hits in custom-path mode were tagged with the wrong object type; two
  tier-2 credential patterns were unreachable behind a more generic one; a scheduled task
  without a name attribute was reported as `Properties`; the membership path in
  `Get-PrivilegedGroupMembers` used a stray `?` as its separator; broad SIDs were compared
  with a substring regex instead of equality; and `Get-DangerousOUPermissions` claimed
  "no dangerous OU permissions detected" when the domain had returned no OUs at all.

## [2.4.1] - 2026-08-28

### Added

- **LAPS configuration deployed via Group Policy is now analyzed and reported.**
  `Get-LAPSConfiguration` shows, per GPO and for both LAPS generations, the managed
  account name, password complexity, length, passphrase length and maximum age, and
  for Windows LAPS additionally the backup target, AD password encryption and the
  principal allowed to decrypt. These settings are readable from SYSVOL without any
  LAPS password permission, so they disclose the managed local administrator account
  and reveal misconfigurations before a single computer object is touched. Every
  entry lists the OUs, domains and sites its GPO is linked to.
  New findings: AD password encryption disabled (the password is stored in cleartext
  in `msLAPS-Password`), backup target disabled or set to Microsoft Entra ID only
  (nothing is escrowed to this Active Directory), password expiration protection
  disabled, weak password complexity, and LAPS settings in a GPO that is linked
  nowhere. The GPO analysis now also runs when the LAPS schema is absent - a GPO
  configuring LAPS without the schema extension is a critical misconfiguration that
  was previously invisible.
- **`Test-RemoteAdminAccess` accepts `-Username` and `-Password`** as an alternative
  to `-Credential`. `-Password` takes a plaintext string or a SecureString and allows
  an empty string. A bare username is resolved against the connected domain, because
  SMB and WMI would otherwise treat it as a local account on the target.
- **Windows LAPS plaintext passwords now expose `msLAPS-Account` and `msLAPS-Updated`.**
  The JSON in `msLAPS-Password` was parsed but only the password was kept, so the
  managed account name was dropped for plaintext LAPS while the encrypted path
  reported it.

### Fixed

- **A blank line in a multi-line attribute value silently dropped the whole object
  from the output.** An AD free-text field (`description`, `info`) containing a blank
  line or a trailing newline aborted rendering; the calling check caught the error as
  a generic warning, so the object was counted in the summary but never displayed.
  Affected every check. Values with CRLF line endings also no longer keep a stray
  carriage return in the display.
- **The LAPS GPO scan found nothing when the client could not reach the SYSVOL DFS
  path.** The scan built its path from `gPCFileSysPath` (the domain DFS namespace),
  while SMB authenticates against the domain controller hostname - a different target.
  The mismatch failed silently with an empty result and no error.
- **The Windows LAPS policy registry root was wrong**, so Windows LAPS GPO settings
  were never found. The correct GPO root is
  `Software\Microsoft\Windows\CurrentVersion\Policies\LAPS`.
- **`Registry.pol` was searched as text instead of parsed as the binary format it is.**
  The Type/Size fields contain embedded nulls that break a "read to the next null
  terminator" match, so the LAPS account name was never extracted correctly.

### Changed

- **Fewer SMB round-trips when scanning SYSVOL.** `Get-LDAPConfiguration`,
  `Get-SMBSigningStatus`, `Get-AddComputerRights` and `Get-GPOUserRightsAssignment`
  probed a constructed `GptTmpl.inf` path per GPO - one round-trip each for a file
  most GPOs do not have. They now use the shared cached SYSVOL listing, which is also
  what the LAPS GPO scan uses, so a single SYSVOL walk serves all GPO checks.
- **`Get-LAPSConfiguration` reports in a more logical order:** schema detection, then
  the GPO configuration, then deployment coverage.

## [2.4.0] - 2026-08-27

### Added

- **Server-side password-age and inactivity filters on `Get-DomainUser` and
  `Get-DomainComputer`.** Three new parameters build the LDAP filter directly
  instead of pulling all objects and filtering client-side: `-PasswordAgeDays <N>`
  (password last set at least N days ago), `-InactiveDays <N>` (logged in once but
  not within N days; never-logged-in accounts are excluded), and `-NeverLoggedIn`.
  Implemented centrally in `Get-DomainObject`.

### Fixed

- **HTML report generation aborted when a finding value contained a `$` followed by
  digits.** Template placeholders were substituted with `-replace`, whose replacement
  engine reads `$<n>` as a capture-group reference; a long digit run overflowed with
  "Capture group numbers must be less than or equal to Int32.MaxValue" and killed the
  whole report. All placeholder substitutions now use literal `.Replace()` (main report
  and comparison report).
- **BloodHound collector crashed with "cannot call a method on a null-valued
  expression" during OU/container collection.** After a disconnect/reconnect,
  `Clear-SessionState` reset the DN caches to an empty hashtable (which the lazy build
  guard treats as "already built") and left a sibling cache `$null`, so collection ran
  on a half-built cache. Caches are now reset to `$null`, the build guard requires both
  caches, and the consumers null-guard the lookup.
- **BloodHound collection failures now report their origin without `-Verbose`.** A
  failure previously showed only a generic message; the failing function and line are
  now surfaced.
- **Misleading Kerberos error for `KDC_ERR_ETYPE_NOSUPP` (etype 14).** The message
  always suggested using `-AES256Key`, even when an AES key was already used. It is now
  aware of the authentication method: with an AES key it points at a missing AES key on
  the account; with an NT hash it points at RC4 being disabled.
- **Cross-realm Kerberos failures are now explained precisely.** Authenticating as a
  user from a different realm than the target (over a trust) failed with a generic
  "ticket not usable" error. adPEAS does not chase cross-realm referrals; the message
  now says so and lists the fixes (OS DNS resolving both realms, an account in the
  target domain, or a plaintext password for NTLM).
- **`sIDHistory` display printed each SID twice** (e.g. `<SID> (FOREIGN) (<SID>)`). A
  SID is now shown once, resolved to a name only when a real name is available. The
  verbose "(SID History Injection risk!)" suffix was removed from the label (it is
  explained in the HTML tooltip).

## [2.3.2] - 2026-08-26

### Added

- **AD CS ESC3 second condition (enrollment-agent target templates) is now
  detected.** adPEAS flagged the template that *issues* an enrollment-agent
  certificate (ESC3 condition 1), but not the template that *requires* an agent
  co-signature and is the actual on-behalf-of target. A template with
  `msPKI-RA-Signature >= 1`, the Certificate Request Agent policy in
  `msPKI-RA-Application-Policies`, and client authentication is now reported as
  `ESC3-TARGET`. Severity reflects whether an agent certificate is obtainable in
  the domain. The RA attributes are now loaded and shown on the template.

### Changed

- **A required enrollment-agent signature no longer suppresses ESC findings
  outright.** A template gated by `msPKI-RA-Signature` is a barrier, not a fix.
  ESC1/2/9/13/15 on such templates are now reported with damped severity (unless
  the agent certificate is freely obtainable, or the template is also
  ESC4-writable) rather than hidden entirely.

### Fixed

- **Objects whose DN contains `(`, `)` or an escaped comma silently vanished
  from all output.** A distinguished name such as `CN=Doe\, Jane (Contractor),...`
  was interpolated raw into LDAP filters, where the parentheses are read as
  filter grammar and produce an invalid filter — the DC returned an error and no
  object. Every DN placed into a filter is now RFC 4515 escaped (`Get-DomainObject`,
  `Set-DomainObject`, `Get-DomainGPO`, certificate templates, privileged group
  membership, shadow-credential reads, GPO linking).
- **The same DNs broke identity resolution before the query even ran.** The
  cross-domain parser split `DOMAIN\user` on any backslash, so an RFC 4514
  escaped comma was misread as a domain separator. Distinguished names are now
  excluded from `DOMAIN\user` parsing.
- **The NetBIOS domain name was misdetected when it differs from the DNS label.**
  adPEAS derived it from the first DNS label instead of the true NetBIOS name. It
  is now resolved authoritatively from the Partitions crossRef at connect time
  and reused everywhere, fixing both the reported domain name and false
  cross-domain detection for local `DOMAIN\user` identities.
- **`InsufficientAccessRights` write errors gave misleading advice.** Every
  denied LDAP write (`0x2098`) suggested the "Create Computer Objects" OU
  permission, even for attribute writes like shadow credentials or RBCD. The
  message is now operation-specific and names the actual permission required.
- **Site subnets were not vertically aligned.** `Get-DomainInformation` rendered
  a site's subnets as one long comma-separated line that wrapped out of column
  alignment; they now print one per line like the other multi-value fields.

## [2.3.1] - 2026-07-28

### Fixed

- **Release artifacts could not be loaded by Windows PowerShell 5.1.** The
  standalone builds of v2.3.0 (`adPEAS.ps1`, `adPEAS_min.ps1`,
  `adPEAS_ultra.ps1`) aborted with four parser errors on the target runtime;
  only `adPEAS_obf.ps1` was unaffected, because its loader stub is pure ASCII
  and the payload travels as Base64. `Build-Release.ps1` used encoding defaults
  that differ between PowerShell versions: `Out-File -Encoding UTF8` writes a
  BOM in Windows PowerShell 5.1 but not in PowerShell 7+, and `Get-Content`
  without `-Encoding` falls back to the system ANSI code page in 5.1 for files
  that carry no BOM. A build produced under PowerShell 7 was therefore decoded
  as ANSI by 5.1, where an em dash inside a string literal became three
  characters — one of them a quotation mark that PowerShell treats as a string
  delimiter, which ended the string early and aborted parsing. The build now
  reads and writes UTF-8 explicitly so both PowerShell versions produce
  identical output, and the sources are pure ASCII so the defect cannot be
  reintroduced. **Users on PowerShell 5.1 must download the v2.3.1 artifacts —
  the v2.3.0 ones do not run.**

- **`msDS-ManagedPasswordId` was displayed as a meaningless constant.** The
  MS-GKDI KEY_ID blob of a gMSA was rendered from its first 16 bytes, which hold
  only Version, the `KDSK` magic, Flags and the L0 index — identical for every
  gMSA and carrying no account-specific information. The Root Key Identifier
  GUID lives at offset 24. The attribute now shows
  `RootKeyId: <guid>, L0/L1/L2: <n>/<n>/<n>`, so gMSAs derived from the same KDS
  root key can be correlated. This value is unrelated to the 64-character
  "GMSA ID" reported by tools such as NetExec — that one is an HMAC-SHA256 over
  the account and domain name, used to name the LSA secret on a member host.

## [2.3.0] - 2026-07-22

### Added

- **`Get-GPORegistrySettings` — new GPO check** that flags security-relevant
  registry values deployed via Group Policy which, *when actively set*, enable an
  attack (credential theft, lateral movement, privilege escalation, defense evasion).
  Only positively-set values are reported — absence of a hardening value is never
  flagged, because GPO/SYSVOL parsing cannot distinguish "not configured in this GPO"
  from "secure". Both delivery mechanisms are parsed from SYSVOL: Administrative
  Templates (`Registry.pol`, PReg binary format) **and** Group Policy Preferences
  (`Registry.xml`). The dangerous-value catalogue is centralised in
  `adPEAS-RegistryKeys.ps1` (`$Script:DangerousRegistryKeys`) and covers, among others:
  the Zerologon/OneLogon `VulnerableChannelAllowList` (Critical), `AlwaysInstallElevated`
  (Critical, only when **both** HKLM and HKCU are set), WDigest cleartext caching,
  `LocalAccountTokenFilterPolicy`/`EnableLUA` (remote pass-the-hash), RDP Restricted
  Admin, Point and Print (PrintNightmare), WSUS-over-HTTP, weak LM/NTLMv1, plus
  explicitly disabled defenses (Defender, LSA Protection, Credential Guard, SMB signing).
  Each finding is mapped to the affected OUs / domain-wide scope via GPO links and ships
  with an HTML report card and hover tooltip. Scope is GPO-deployed values only — values
  set locally on a host are out of scope by design (no Remote Registry; consistent with
  the LDAP+SMB, no-RSAT model). Inspired by OneLogon (https://github.com/rub-softsec/onelogon).

### Fixed

- **Silent fallback to a stale session when an explicit `-Credential` bind
  failed.** `Connect-LDAP` does not throw on a failed bind — it displays the
  reason (e.g. LDAP 49 invalid credentials) and returns `$null`, leaving any
  pre-existing session in `$Script:LDAPContext`/`$Script:LdapConnection` intact.
  `Ensure-LDAPConnection` discarded that return value (`| Out-Null`) and then
  reported *"Successfully connected"* using the stale context, so a command run
  with wrong/mistyped credentials (e.g. `Set-DomainUser -Credential …`) silently
  proceeded under the **previous** identity instead of failing. It now checks the
  `Connect-LDAP` return value and returns `$false` on failure, so the caller aborts
  with the real authentication error instead of operating as the wrong principal.

- **Consistent web endpoint reporting for ADCS/Exchange probes.** When a web
  endpoint probe ran against a reachable, active server but did not succeed (e.g.
  a CA's web enrollment endpoint blocked during a VPN scan), it silently produced
  no output — indistinguishable from "the service exposes no web endpoint". A
  central `Show-WebEndpointUnreachable` (`Core/adPEAS-Messages`) now emits a
  uniform Note for both ADCS and Exchange; inactivity-skipped servers stay silent.
  Additionally, HTTP/HTTPS availability is now tracked per endpoint
  (`AvailableHttp`/`AvailableHttps`) in `Invoke-HTTPRequest`, so HTTPS-only
  endpoints (ADCS CEP/CES, Exchange EWS/MAPI/RPC/PowerShell/ActiveSync) are no
  longer dropped from the endpoint list; global transport flags are derived
  additively so HTTP-only, HTTPS-only and mixed cases all render correctly.

- **Actionable error messages for directory write operations.** When a write
  (`New-DomainComputer`/`User`/`Group`/`GPO`, `Set-Domain*`, RBCD and Shadow
  Credential operations) is rejected by a Domain Controller — common after AD
  hardening — the LDAP `SendRequest` throws a `DirectoryOperationException` that
  PowerShell wraps, so the tester previously saw only the generic
  *"The server cannot handle directory requests."* with no LDAP result code and no
  AD sub-error. A new `Resolve-LDAPWriteError` decoder (`adPEAS-ErrorCodes.ps1`)
  unwraps the exception chain, extracts the LDAP `ResultCode` and the server-side
  extended sub-error (the 8-hex-digit prefix, e.g. `0000216D` =
  MachineAccountQuota exhausted/`0`, `00002098` = insufficient access rights), and
  emits a *"Likely cause: …"* hint. Falls back to the raw message when the failure
  is not a directory write, so no information is ever lost. `-PassThru` result
  objects now also carry `ResultCode`/`ResultName`.

- **`lockoutDuration` nonsensical value in the password policy check.** When a
  domain sets the account lockout duration to "until an administrator unlocks"
  (AD stores this as the `Int64.MinValue` / `0x8000000000000000` "never" sentinel),
  `Get-DomainPasswordPolicy` divided the sentinel instead of recognising it and
  printed `lockoutDuration: 15372286728.0913 minutes`. It now applies the same
  `Int64.MinValue` guard that `maxPwdAge` already had, to both `lockoutDuration`
  (→ *"Forever (manual unlock)"*) and `lockoutObservationWindow`. Normal values are
  unchanged. (Root cause is a latent mislabelling of the interval attributes as
  FileTime attributes in `Invoke-LDAPSearch`, left in place because the BloodHound
  collector deliberately relies on the raw passthrough.)

## [2.2.0] - 2026-06-21

### Added

- **`Get-GPOUserRightsAssignment` — new Rights check** that parses the
  `[Privilege Rights]` section of `GptTmpl.inf` in every GPO and flags sensitive
  Windows user rights assigned to non-privileged principals. Two tiers: privilege-
  escalation/credential privileges (SeDebug, SeBackup, SeRestore, SeTakeOwnership,
  SeImpersonate, SeAssignPrimaryToken, SeCreateToken, SeTcb, SeLoadDriver,
  SeEnableDelegation, SeSyncAgent, SeManageVolume, SeSecurity, SeRelabel,
  SeTrustedCredManAccess) → Finding; logon rights (RDP/service/batch/interactive,
  change system time, shutdown) → Hint. Rights granted to broad principals (Everyone,
  Authenticated Users, Domain Users) are escalated to Finding. Each finding is mapped to
  the affected OUs / domain-wide scope via GPO links; privileged principals, built-in
  operator groups and well-known service/builtin default holders are hidden unless
  `-IncludePrivileged`. Closes the gap vs. dedicated GPO parsers — adPEAS previously only
  detected `SeMachineAccountPrivilege` (via Get-AddComputerRights).

- **`Set-DomainGPO` — Backup/Revert for GPO modifications**, aligned to the
  `Set-CertificateTemplate -Export`/`-Import` idiom (operator-driven, no automatic
  backup — "the tester must know what they're doing"):
  - **`-Export <path>`** snapshots the full restorable GPO state to one JSON: AD
    attributes (`gPCMachineExtensionNames`, `gPCUserExtensionNames`, `versionNumber`,
    `nTSecurityDescriptor` as SDDL) plus a recursive base64 copy of the entire SYSVOL tree.
  - **`-Import <path>`** restores the GPO server-side: rewrites SYSVOL to the snapshot,
    deletes files injected after the backup, restores the extension attributes and
    version, and warns on security-descriptor drift.
  - **Surgical reverse switches** to remove a single injected payload by name without a
    JSON: `-RemoveScheduledTask`, `-RemoveLocalGroupMember`, `-RemoveService`,
    `-RemoveDeployedFile`, `-RemoveFirewallRule`, `-RemoveStartupScript`,
    `-RemoveLogonScript`. Each strips the corresponding Client-Side-Extension from the AD
    extension list when the last payload of that type is gone and bumps the GPO version.
  - Note: restores the GPO **definition** (server-side); effects a GPP already applied on
    clients are not auto-reverted (roadmap: `-ClientRevert`).

- **`Get-BitLockerRecoveryKeyAccess` — new Creds check** that lists the
  BitLocker recovery keys the current user can read from AD. BitLocker
  recovery information is escrowed as `msFVE-RecoveryInformation` child
  objects below each computer (not as a computer attribute); the check
  runs a single domain-wide, server-side filtered subtree query
  `(&(objectClass=msFVE-RecoveryInformation)(msFVE-RecoveryPassword=*))`.
  The presence filter is ACL-gated, so only readable keys are returned —
  no per-computer enumeration. A schema/feasibility check short-circuits
  (and is cached for the session) so domains without BitLocker escrow skip
  the query entirely. The owning computer name is derived from the parent
  DN without extra LDAP queries, and recovery/volume GUIDs are decoded for
  display. Reported as a *Hint* (yellow) since read access is often a
  legitimate recovery/helpdesk capability, with full HTML report card and
  hover tooltip.

### Fixed

- **HTML report card titles** — object cards whose title template referenced a
  custom property placeholder rendered it literally. The "GPO User Right" card
  showed `GPO User Right: {userRightName}` instead of the resolved right name
  (e.g. *Manage auditing and security log*). `Get-ObjectTypeTitle` now resolves
  any remaining `{propertyName}` placeholder from the matching object property,
  which also fixes the BitLocker Recovery Key card's `{ComputerName}` placeholder.

---

## [2.1.0] - 2026-06-06

### Added

- **`Request-ADCSCertificate` — ESC3 (enrollment agent)** via
  `-OnBehalfOf` / `-PFX` / `-PFXPassword`: enroll-on-behalf-of another
  user using an enrollment-agent certificate (PKCS#7 SignedData).
- **`Request-ADCSCertificate` — ESC13 / ESC15 (EKUwu)** via
  `-ApplicationPolicies` (raw OIDs or friendly names), injected through
  the `szOID_APPLICATION_CERT_POLICIES` extension.
- **`Request-ADCSCertificate` — retrieve pending requests** via
  `-RetrieveID` / `-KeyFile`; the private key is persisted when a request
  goes pending so it can be completed later.
- **`Request-ADCSCertificate` — new request controls**: `-SID` (with LDAP
  auto-resolution) / `-NoSID`, `-Method Auto/Web/COM`, `-CAName`, and
  `-Port` for a custom certsrv Web Enrollment port.

### Changed

- **Diamond Ticket now "recuts" from the genuine PAC** instead of
  rebuilding a synthetic one. It preserves the real identity/session
  fields, `PrimaryGroupId` and `UserAccountControl` from the base TGT and
  only appends the requested group(s), removing the synthetic fingerprints
  (default group set 512/513/518/519/520) that are a known IOC. Diamond
  without `-GroupRIDs` now injects only Domain Admins (512). Golden/Silver
  output is byte-identical to before.
- **`Invoke-TicketForge -PTT`** now warns when Windows cannot locate a KDC
  for the ticket's realm (host not joined, no `_kerberos._tcp.<realm>` SRV
  record), so `SEC_E_NO_LOGON_SERVERS` is not mistaken for an invalid
  ticket. Suggests an NRPT rule / ksetup mapping as the fix.

### Fixed

- **`New-DomainComputer` failed to create accounts via
  MachineAccountQuota** — the LDAP AddRequest set `dNSHostName` and
  `userPrincipalName` at creation time, which AD validated-writes reject
  ("A value in the request is invalid") for unprivileged MAQ creators,
  aborting the whole creation. These are now set best-effort after
  creation, so the account is always created.
- **`Request-ADCSCertificate` (COM/RPC) leaked a Base64 string** instead
  of decoding the issued certificate (now X509 / PKCS#7-aware), and the
  COM/RPC fallback is now reachable when `/certsrv/` web enrollment is
  absent.
- **Requester SID dropped from the issued certificate** — the SID is now
  also embedded in the SAN as a URL
  (`tag:microsoft.com,2022-09-14:sid:`) in addition to the NTDS CA
  Security Extension, so it survives CAs that strip the requester-supplied
  extension (matches Certipy).

---

## [2.0.5] - 2026-05-27

### Fixed

- **`Get-DomainUser` / `Get-Domain*` silently dropped attributes** (e.g.
  `objectSid`, `displayName`, `userPrincipalName`, `accountExpires`)
- **`terminalServer` / `userParameters` shown as raw byte arrays** — both
  are now decoded to readable text (TS per-user settings and Per-User CAL
  tracking token respectively)
- **`protocolSettings` (Exchange) shown as cryptic `§`-separated strings**
  — now rendered as `<Protocol>: enabled/disabled` per entry, dropping the
  per-user encoding/use-defaults flags that are noise for security review
- **ADCS certificate templates not rendered to console** — templates were
  collected but their attribute conversion never reached `Show-Object`
- **Certificate Authority common name shown under generic `displayName`
  label** — CA-specific name field now used
- **Groups falsely flagged as `INACTIVE`** — the activity check applied
  the user-only `lastLogonTimestamp` heuristic unconditionally; groups
  never log on, so they always tripped the heuristic
- **GPO findings with empty `LinkedOUs` rendered blank** — now shown
  explicitly as `Not linked`
- **Overpass-the-Hash (RC4) failed with AS-REP decryption error**
- **Relative file paths resolved against the process directory** instead
  of the current PowerShell location (`$PWD`)

---

## [2.0.4] - 2026-05-19

### Added

- **Resizable name column in HTML report** — drag the column divider per
  object card to widen/narrow the attribute-name column (Excel-style),
  e.g. for screenshots. Transient only, resets to default on reload.

### Changed

- **GPO/object attribute reordering in HTML report** now uses a dedicated
  drag handle (small grip at the left of each row) instead of making the
  whole row draggable, so row text stays selectable.

### Fixed

- **Umlauts garbled in GPO local group / scheduled task findings** — GPP
  `Groups.xml` / `ScheduledTasks.xml` are UTF-8, but were read with the
  ANSI code page (Windows PowerShell 5.1 default without BOM), mojibaking
  names such as "Domänen-Benutzer" → "DomÃ¤nen-Benutzer"
- **Inactive accounts shown as active** when the AD object had no
  `lastLogonTimestamp` (very old / never-used accounts, e.g. stale
  computers found via SPN) — activity status now falls back to
  `pwdLastSet` / `whenCreated`
- **HTML report card text could not be selected or copied** — finding and
  object card content is now freely selectable; selecting text no longer
  expands/collapses the card

---

## [2.0.3] - 2026-05-07

### Fixed

- **Crash on second `Invoke-adPEAS` call** — `op_Subtraction` error when
  running `Invoke-adPEAS` a second time in the same session.
  `Connect-adPEAS` cleared `$Script:StartTime` on reconnect, breaking the
  end-of-scan duration calculation
- **`-OPSEC` mode still listed Bloodhound** in the module overview
  (`Executing Modules: ..., Bloodhound`) even though collection was
  correctly skipped — confusing for users who couldn't tell at a glance
  whether BloodHound had run
- **GPO Local Group card** title showed "Local Group" placeholder instead
  of the actual group name
- **LDAP "Not Configured"** signing/channel-binding values were shown as
  Hint instead of Finding in GPO analysis
- **SMB Signing DC-only configuration** was shown as Hint even when
  server signing is Required — member servers fall back to OS defaults,
  so this should be a Finding
- **Certificate template ACL** was tagged as Primary finding even when
  the current low-privileged user had no write rights — now Primary only
  when actually exploitable by the running identity
- **`Connect-adPEAS` cache cleanup** on reconnect was incomplete — stale
  cached state from the previous session could leak into the new one

---

## [2.0.2] - 2026-04-16

### Added

- **Certificate template ACL** display in ADCS report — shows who has
  write/modify rights on each template (relevant for ESC4 context)

### Fixed

- **BloodHound CE v6.2 compatibility** — major collector overhaul to fix
  import errors:
  - Replace `LocalAdmins/RemoteDesktopUsers/DcomUsers/PSRemoteUsers` with
    `LocalGroups/UserRights/DumpSMSAPassword` (SharpHound v2.12 format)
  - `CARegistryData` moved to top-level field (was causing Neo4j Map{} errors)
  - `IsWebClientRunning` and `SmbInfo` correctly set to `null` in DCOnly mode
  - `serviceprincipalnames` guard against empty LDAP hashtable (`@{}`)
  - `HasSIDHistory` now a TypedPrincipal array instead of bool
  - `IssuancePolicy.GroupLink` now a TypedPrincipal instead of raw string
  - ADCS flags (`enrollmentflag`, `certificatenameflag`, `flags`) converted
    to strings as required by BH CE v6.2
  - ~50 missing Properties and top-level fields added across all 13 object
    types (users, groups, computers, domain, OUs, containers, GPOs, cert
    templates, enterprise CAs, root CAs, AIA CAs, NTAuth stores, issuance
    policies)
  - JSON output now compact by default; `PrettyPrint` opt-in
  - Missing helper functions `Convert-CAFlagToString`,
    `Convert-CertNameFlagToString`, `Convert-EnrollFlagToString` added
    (absence caused runtime crash on Enterprise CA collection)
  - `$sidHistoryTyped` now correctly built as TypedPrincipal array
    (was undefined — `HasSIDHistory` was always `null`)
  - Null-reference crashes on trust objects, OUs, and containers fixed
- **NTAuth Certificate / AIA CA** showed "Unknown" as name in PKI Trust
  Infrastructure card — now correctly resolves CN from Subject DN
- **BloodHound collection crash** on OUs/containers without `objectGuid`
- **Top Priority Action** click in HTML report now scrolls to card header

---

## [2.0.1] - 2026-04-16

### Added

- **GPO link order priority** — SMB signing and LDAP configuration checks now
  show which GPO is effectively applied (`IsEffectiveSetting`) based on GPO
  link order precedence (DC OU beats Domain-level)
- **HTML diff report** in `Compare-adPEASReport` for visual scan comparison
- **PublishedOn** property on certificate templates

### Changed

- **scriptPath** display for user accounts now shows with conditional severity

### Fixed

- GPO local group membership check not reporting findings
- Add-Computer severity now correctly distinguishes restricted scope
  (Administrators only → secure) from broad scope (Authenticated Users,
  Everyone → finding)

---

## [2.0.0] - 2026-04-02

Initial release of adPEAS v2 — a complete rewrite of adPEAS v1.

### Added

- **Unified LdapConnection architecture** replacing legacy DirectoryEntry/DirectorySearcher
- **Native Kerberos stack** — AS-REQ/AS-REP, TGS-REQ/TGS-REP, Pass-the-Ticket, all in pure PowerShell
- **Authentication methods** — Password, NT-Hash (OPtH), AES keys (PtK), PKINIT, Pass-the-Cert/Schannel, Windows integrated auth
- **Kerberos-first authentication** with automatic fallback to NTLM Impersonation and SimpleBind
- **UnPAC-the-Hash** — automatic NT-Hash recovery after PKINIT authentication
- **41+ security checks** across 9 categories (Domain, Creds, Rights, Delegation, ADCS, Accounts, GPO, Computer, Application)
- **ADCS vulnerability detection** — ESC1 through ESC15
- **Severity scoring system** with Critical/High/Medium/Low/Info levels and risk scores
- **Interactive HTML reports** with search, filtering, sorting, dark/light theme, and tooltips
- **JSON export** for machine-readable output, offline report conversion, and scan comparison
- **Report comparison** (`Compare-adPEASReport`) — diff two scans to track remediation progress
- **Offline report conversion** (`Convert-adPEASReport`) — regenerate reports from JSON without LDAP connection
- **Incremental scanning** with `-OutputAppend` to merge findings across multiple runs
- **BloodHound CE collector** — built-in data collection for attack path analysis
- **Offensive operations** — Kerberoasting, AS-REP Roasting, Golden/Silver/Diamond Tickets, RBCD abuse, Shadow Credentials, GPO abuse
- **Session-based workflow** — connect once, run multiple checks interactively
- **Tab-completion** for AD object names (`-BuildCompletionCache`)
- **OPSEC mode** — skip active testing (Kerberoast, ASREPRoast, BloodHound)
- **Verbose logging** to file for troubleshooting (`-VerboseLogging`)
- **LDAP timeout configuration** (`-TimeoutSeconds`) for slow connections (SOCKS, VPN)
- **RSA-SHA256 license system** with build-time embedding and runtime override
- **Four release variants** — readable, minimized, ultra-compressed, and obfuscated

### Changed

- Zero external dependencies — no RSAT, no ActiveDirectory module, no PowerView
- All LDAP operations use `System.DirectoryServices.Protocols.LdapConnection`
- Modular source structure (`src/modules/`) compiled into single standalone `.ps1` file
- SID-based identity checks for language-independent operation

### Removed

- PowerView dependency
- DirectoryEntry/DirectorySearcher usage
