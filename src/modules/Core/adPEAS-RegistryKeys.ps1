<#
.SYNOPSIS
    Central definition of security-relevant registry values deployed via Group Policy.

.DESCRIPTION
    Single source of truth for the Get-GPORegistrySettings check. Each entry describes
    a registry value that, WHEN ACTIVELY SET to a specific value, enables or facilitates
    an attack (credential theft, lateral movement, privilege escalation, defense evasion).

    Design principle: only POSITIVELY SET values are flagged.
    Absence of a hardening value is NOT a finding here, because GPO/SYSVOL parsing cannot
    reliably distinguish "not configured in this GPO" from "secure" - flagging absence
    would produce false negatives presented as secure.

    Both GPO registry delivery mechanisms are matched against this table:
      - Administrative Templates  -> Registry.pol  (PReg binary format)
      - Group Policy Preferences  -> Registry.xml  (XML format)

    Match types:
      Equals        - DWORD value equals MatchValue
      LessOrEqual   - DWORD value <= MatchValue
      GreaterThan   - DWORD value > MatchValue
      SddlAllows    - REG_SZ security descriptor in SDDL that lets at least one account in:
                      an allow entry, or no DACL at all. An empty string, an empty DACL and
                      a DACL of deny entries only let nobody in. A value that is no string or
                      no readable SDDL is matched, because it cannot be judged.
      UrlNotHttps   - REG_SZ value starts with http:// (cleartext, not https)
      BitSet        - every bit of MatchValue is set
      AnyBitSet     - at least one bit of MatchValue is set
      Pattern       - the string value matches the regular expression MatchValue

    StoredAsString = $true marks a setting that Windows keeps as a REG_SZ holding a number
    (AutoAdminLogon "1", CachedLogonsCount "10"). The numeric matches then also read the
    number out of the string. Every other entry is a DWORD setting, and there a string is
    not the setting: a REG_SZ "0" written to NoLmHash is not the dangerous DWORD 0, so the
    flag stays off for them.

    Hive/Key matching: the Key field holds the path WITHOUT the hive prefix. The hive is
    derived from the source (Machine\Registry.pol -> HKLM, User\Registry.pol -> HKCU) or
    read explicitly from Registry.xml. Key comparison is case-insensitive with leading
    backslashes stripped. KeyPattern takes the place of Key where one rule covers a family
    of keys - the Office versions and applications - as a case-insensitive regular
    expression. ValueName '*' matches every value of the key: the server lists of the
    credential delegation policies name their entries 1, 2, 3. ValueNamePattern takes the
    place of ValueName where the value name is itself data - the UNC path of a hardened
    path - as a case-insensitive regular expression.

.NOTES
    Author: Alexander Sturz (@_61106960_)
    Part of adPEAS v2 - Active Directory Privilege Escalation Awesome Scripts

    References:
      - Netlogon allow-list:              https://github.com/rub-softsec/onelogon
      - AlwaysInstallElevated:            https://docs.specterops.io/ghostpack-docs/SharpUp-mdx/checks/alwaysinstallelevated
      - LocalAccountTokenFilterPolicy:    https://blog.harmj0y.net/redteaming/pass-the-hash-is-dead-long-live-localaccounttokenfilterpolicy/
      - RDP Restricted Admin (PtH):       https://www.levelblue.com/blogs/spiderlabs-blog/restricted-admin-mode-circumventing-mfa-on-rdp-logons/
      - Point and Print:                  see Get-GPOPointAndPrint (dedicated check)
      - WSUS over HTTP (MITM -> SYSTEM):  https://trustedsec.com/blog/wsus-is-sus-ntlm-relay-attacks-in-plain-sight
      - RDP SecurityLayer / UserAuthentication / MinEncryptionLevel policy keys:
                                           https://admx.newyard.nl/gpo/require-use-of-specific-security-layer-for-remote-rdp-connections/
      - Windows Firewall EnableFirewall policy keys per profile:
                                           https://learn.microsoft.com/en-us/previous-versions/windows/embedded/jj963363(v=winembedded.81)
      - AllowInsecureGuestAuth policy key: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-lanmanworkstation
      - SMB server/client signing:         see Get-SMBSigningStatus (dedicated check, not duplicated here)
      - SMBv1 / SMBv2 server and client:   https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3
      - RejectUnencryptedAccess:           https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security
      - DsrmAdminLogonBehavior:            https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc732714(v=ws.10)
      - RpcAuthnLevelPrivacyEnabled:       https://support.microsoft.com/help/4599464 (KB4599464)
      - SetProxyBehaviorForUpdateDetection: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-update
                                           (value name and 0/1 read from WindowsUpdate.admx, policy CorpWuURL)
      - Hardened UNC Paths (value format, most specific path wins per property):
                                           https://support.microsoft.com/en-us/help/3000483
                                           (default for SYSVOL and NETLOGON since Windows 10 / Server 2016:)
                                           https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-interception-defense
      - AcceptTrustedPublisherCerts:       https://learn.microsoft.com/en-us/windows-server/administration/windows-server-update-services/deploy/4-configure-group-policy-settings-for-automatic-updates
                                           (value name and 0/1 read from WindowsUpdate.admx, policy TrustedPublisher_Title)
      - DoNotEnforceEnterpriseTLSCertPinningForUpdateDetection:
                                           https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-update#donotenforceenterprisetlscertpinningforupdatedetection
                                           https://learn.microsoft.com/en-us/intune/configmgr/sum/get-started/software-update-point-ssl
                                           (value name read from WindowsUpdate.admx, policy CorpWuURL)
      - Maximum machine account password age:
                                           https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/domain-member-maximum-machine-account-password-age
      - RestrictNullSessAccess:            https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-access-restrict-anonymous-access-to-named-pipes-and-shares
      - ConsentPromptBehaviorAdmin:        https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration
      - EnableScriptBlockLogging:          https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging?view=powershell-5.1
                                           (class Both and Disabled = 0 read from PowerShellExecutionPolicy.admx)
      - Schannel protocol Enabled values:  https://learn.microsoft.com/en-us/windows-server/security/tls/tls-registry-settings
      - WinRM AllowUnencryptedTraffic / AllowBasic (Service and Client keys):
                                           https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remotemanagement
      - CredSSP AllowDefaultCredentials / AllowDefCredentialsWhenNTLMOnly server lists:
                                           https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-credssp
      - EnableMulticast (Turn off multicast name resolution): https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-dnsclient
      - CachedLogonsCount (default 10):    https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/interactive-logon-number-of-previous-logons-to-cache-in-case-domain-controller-is-not-available
      - fAllowUnsolicited (Configure Offer Remote Assistance):
                                           https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remoteassistance
      - LDAPClientIntegrity (0 None, 1 Negotiate, 2 Require):
                                           https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-ldap-client-signing-requirements
      - Kerberos SupportedEncryptionTypes (0x1 DES-CBC-CRC, 0x2 DES-CBC-MD5, 0x4 RC4):
                                           https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-configure-encryption-types-allowed-for-kerberos
      - Office VBAWarnings (1 = enable all macros; STIG: 1 is a finding):
                                           https://stigviewer.com/stig/microsoft_excel_2016/2024-02-21/finding/V-238191
      - Credential Roaming policy values (DIMSRoaming under the AutoEnrollment policy key):
                                           https://techcommunity.microsoft.com/t5/ask-the-directory-services-team/certs-on-wheels-understanding-credential-roaming/ba-p/395897
                                           (bits 0 and 3 read from the Group Policy Management report)
                                           https://cloud.google.com/blog/topics/threat-intelligence/apt29-windows-credential-roaming
                                           (stored user names and passwords roamed by Windows Vista only)
#>

# =============================================================================
# CENTRAL DANGEROUS REGISTRY KEY TABLE
# =============================================================================
# ConsoleClass: 'Finding' (red) for Critical/High, 'Hint' (yellow) for Medium.
# FindingId links each entry to its tooltip in adPEAS-FindingDefinitions.ps1.
# VulnerabilityName is the displayed (and trigger-matched) label - keep it stable.
$Script:DangerousRegistryKeys = @(

    # =========================================================================
    # TIER 1 - directly exploitable, "set = vulnerability"
    # =========================================================================

    @{
        Id                = 'WDIGEST'
        Hive              = 'HKLM'
        Key               = 'System\CurrentControlSet\Control\SecurityProviders\WDigest'
        ValueName         = 'UseLogonCredential'
        Match             = 'Equals'
        MatchValue        = 1
        Severity          = 'High'
        ConsoleClass      = 'Finding'
        FindingId         = 'REGISTRY_WDIGEST'
        VulnerabilityName = 'WDigest cleartext credential caching enabled'
        RiskReason        = 'LSASS caches plaintext credentials, recoverable with Mimikatz sekurlsa::wdigest'
    }
    @{
        Id                = 'NETLOGON_ALLOWLIST'
        Hive              = 'HKLM'
        Key               = 'System\CurrentControlSet\Services\Netlogon\Parameters'
        ValueName         = 'VulnerableChannelAllowList'
        # The Security Option "Domain controller: Allow vulnerable Netlogon secure channel
        # connections" writes it to GptTmpl.inf as =1,"<SDDL>"; defined without an account
        # it is =1,"" (seen in a hardening policy), which lets nobody in.
        Match             = 'SddlAllows'
        MatchValue        = $null
        Severity          = 'Critical'
        ConsoleClass      = 'Finding'
        FindingId         = 'REGISTRY_NETLOGON_ALLOWLIST'
        VulnerabilityName = 'Vulnerable Netlogon secure channel allow-list'
        RiskReason        = 'Listed accounts may set up a Netlogon secure channel without secure RPC, which can be attacked'
    }
    @{
        Id                = 'AUTOLOGON'
        Hive              = 'HKLM'
        Key               = 'Software\Microsoft\Windows NT\CurrentVersion\Winlogon'
        ValueName         = 'AutoAdminLogon'
        Match             = 'Equals'
        MatchValue        = 1
        # Microsoft documents the value as a String value with the data 1, and all three
        # parsers put a REG_SZ into ValueString - so the rule compared only ValueInt and
        # never fired on the value as Windows stores it.
        StoredAsString    = $true
        Severity          = 'High'
        ConsoleClass      = 'Finding'
        FindingId         = 'REGISTRY_AUTOLOGON'
        VulnerabilityName = 'AutoAdminLogon enabled (automatic logon)'
        RiskReason        = 'Automatic logon active - credentials often stored in DefaultPassword (see Credential Exposure)'
    }
    @{
        Id                = 'LMCOMPAT'
        Hive              = 'HKLM'
        Key               = 'System\CurrentControlSet\Control\Lsa'
        ValueName         = 'LmCompatibilityLevel'
        Match             = 'LessOrEqual'
        MatchValue        = 2
        Severity          = 'High'
        ConsoleClass      = 'Finding'
        FindingId         = 'REGISTRY_LMCOMPAT'
        VulnerabilityName = 'Weak LM/NTLMv1 authentication allowed'
        RiskReason        = 'LM/NTLMv1 responses use DES - crackable and enables NTLM relay / hash capture'
    }
    @{
        Id                = 'NOLMHASH'
        Hive              = 'HKLM'
        Key               = 'System\CurrentControlSet\Control\Lsa'
        ValueName         = 'NoLmHash'
        Match             = 'Equals'
        MatchValue        = 0
        Severity          = 'High'
        ConsoleClass      = 'Finding'
        FindingId         = 'REGISTRY_NOLMHASH'
        VulnerabilityName = 'LM hash storage enabled'
        RiskReason        = 'Weak LM hashes stored in the SAM - trivially cracked offline'
    }
    @{
        Id                = 'REMOTEUAC'
        Hive              = 'HKLM'
        Key               = 'Software\Microsoft\Windows\CurrentVersion\Policies\System'
        ValueName         = 'LocalAccountTokenFilterPolicy'
        Match             = 'Equals'
        MatchValue        = 1
        Severity          = 'High'
        ConsoleClass      = 'Finding'
        FindingId         = 'REGISTRY_REMOTEUAC'
        VulnerabilityName = 'Remote UAC token filtering disabled (LocalAccountTokenFilterPolicy)'
        RiskReason        = 'Any local admin can pass-the-hash remotely to admin shares / WMI'
    }
    @{
        Id                = 'AIE_HKLM'
        Hive              = 'HKLM'
        Key               = 'Software\Policies\Microsoft\Windows\Installer'
        ValueName         = 'AlwaysInstallElevated'
        Match             = 'Equals'
        MatchValue        = 1
        Severity          = 'Critical'
        ConsoleClass      = 'Finding'
        FindingId         = 'REGISTRY_ALWAYSINSTALLELEVATED'
        VulnerabilityName = 'AlwaysInstallElevated enabled (MSI install as SYSTEM)'
        RiskReason        = 'Any user installs MSI as SYSTEM - requires both HKLM and HKCU set'
    }
    @{
        Id                = 'AIE_HKCU'
        Hive              = 'HKCU'
        Key               = 'Software\Policies\Microsoft\Windows\Installer'
        ValueName         = 'AlwaysInstallElevated'
        Match             = 'Equals'
        MatchValue        = 1
        Severity          = 'Critical'
        ConsoleClass      = 'Finding'
        FindingId         = 'REGISTRY_ALWAYSINSTALLELEVATED'
        VulnerabilityName = 'AlwaysInstallElevated enabled (MSI install as SYSTEM)'
        RiskReason        = 'Any user installs MSI as SYSTEM - requires both HKLM and HKCU set'
    }
    @{
        Id                = 'ENABLELUA'
        Hive              = 'HKLM'
        Key               = 'Software\Microsoft\Windows\CurrentVersion\Policies\System'
        ValueName         = 'EnableLUA'
        Match             = 'Equals'
        MatchValue        = 0
        Severity          = 'High'
        ConsoleClass      = 'Finding'
        FindingId         = 'REGISTRY_ENABLELUA'
        VulnerabilityName = 'User Account Control (UAC) disabled'
        RiskReason        = 'UAC off - no token filtering, all local admins usable for remote pass-the-hash'
    }
    @{
        Id                = 'RESTRICTEDADMIN'
        Hive              = 'HKLM'
        Key               = 'System\CurrentControlSet\Control\Lsa'
        ValueName         = 'DisableRestrictedAdmin'
        Match             = 'Equals'
        MatchValue        = 0
        # Medium, not High. The value is the KB2871997 retrofit switch for Windows 7 and
        # Server 2008 R2: from Windows 8.1 and Server 2012 R2 on, Restricted Admin mode is
        # there without it, so setting it to 0 establishes nothing that is not already the
        # case - while a domain without this GPO has the same path open and this check says
        # nothing at all. Administrators also set it to 0 deliberately, because Restricted
        # Admin is how they keep their credentials off the target host.
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_RESTRICTEDADMIN'
        VulnerabilityName = 'RDP Restricted Admin mode enabled (Pass-the-Hash over RDP)'
        RiskReason        = 'RDP accepts hash-based auth - enables PtH over RDP and MFA bypass'
    }
    @{
        Id                = 'WSUS_HTTP'
        Hive              = 'HKLM'
        Key               = 'Software\Policies\Microsoft\Windows\WindowsUpdate'
        ValueName         = 'WUServer'
        Match             = 'UrlNotHttps'
        MatchValue        = $null
        Severity          = 'High'
        ConsoleClass      = 'Finding'
        FindingId         = 'REGISTRY_WSUS_HTTP'
        VulnerabilityName = 'WSUS update server configured over cleartext HTTP'
        RiskReason        = 'Update traffic over HTTP - MITM injects updates for SYSTEM-level RCE'
    }

    # ESC10, both halves. The SID extension a CA writes into a certificate is what binds it
    # to one account; these two values decide whether a domain controller still honours that
    # binding. They live on the DC rather than on a template or a CA, which is why they turn
    # up here and not in the AD CS checks - and why this check only sees them when they are
    # deployed by Group Policy. A value set locally on a domain controller is invisible from
    # the directory, and the finding text says so.
    # Domain controllers with the Windows updates since September 2025 no longer read
    # StrongCertificateBindingEnforcement and always enforce the SID mapping (KB5014754), so
    # a policy setting it takes effect only on a domain controller without those updates.
    # Both KDC entries are hints for that reason (user decision); the Schannel value is
    # unaffected and stays a finding.
    @{
        Id                = 'ESC10_KDC_BINDING'
        Hive              = 'HKLM'
        Key               = 'System\CurrentControlSet\Services\Kdc'
        ValueName         = 'StrongCertificateBindingEnforcement'
        Match             = 'Equals'
        MatchValue        = 0
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_ESC10_KDC_BINDING'
        VulnerabilityName = 'Kerberos ignores the certificate SID extension (ESC10)'
        RiskReason        = 'Value 0 makes the KDC skip the SID extension even when it is present, so every certificate maps by UPN alone - a UPN an attacker who can write that attribute chooses. Domain controllers with the updates since September 2025 ignore the value and always enforce; it takes effect only on one without them'
    }
    # Value 1 is the other half of the same setting, and it has to come after the entry
    # above: the matcher takes the first entry whose condition holds, and 0 is the worse
    # case. Compatibility mode validates the SID extension only when the certificate
    # carries one - and a certificate without that extension is precisely what a template
    # with CT_FLAG_NO_SECURITY_EXTENSION issues. So on a domain controller without the
    # updates since September 2025 this value is the second precondition for ESC9, which
    # adPEAS reports on the template side.
    @{
        Id                = 'ESC10_KDC_BINDING_COMPAT'
        Hive              = 'HKLM'
        Key               = 'System\CurrentControlSet\Services\Kdc'
        ValueName         = 'StrongCertificateBindingEnforcement'
        Match             = 'Equals'
        MatchValue        = 1
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_ESC10_KDC_BINDING_COMPAT'
        VulnerabilityName = 'Kerberos accepts a certificate without a SID extension (ESC10 / ESC9 precondition)'
        RiskReason        = 'Compatibility mode validates the SID extension only when the certificate has one. A template carrying CT_FLAG_NO_SECURITY_EXTENSION issues certificates without it, and those map by UPN alone - which is the ESC9 attack and needs this value to be 1 or 0. Domain controllers with the updates since September 2025 ignore the value and always enforce; it takes effect only on one without them'
    }

    @{
        Id                = 'ESC10_SCHANNEL_UPN'
        Hive              = 'HKLM'
        Key               = 'System\CurrentControlSet\Control\SecurityProviders\Schannel'
        ValueName         = 'CertificateMappingMethods'
        Match             = 'BitSet'
        MatchValue        = 0x4
        Severity          = 'High'
        ConsoleClass      = 'Finding'
        FindingId         = 'REGISTRY_ESC10_SCHANNEL_UPN'
        VulnerabilityName = 'Schannel maps certificates by UPN (ESC10)'
        RiskReason        = 'Bit 0x4 re-enables UPN-based mapping for Schannel, so a certificate authenticates over LDAPS or any TLS client-auth endpoint as whichever account carries the UPN in its SAN'
    }

    # =========================================================================
    # TIER 2 - defenses explicitly disabled / weakened (only flagged when set)
    # =========================================================================

    @{
        Id                = 'DEFENDER_OFF'
        Hive              = 'HKLM'
        Key               = 'Software\Policies\Microsoft\Windows Defender'
        ValueName         = 'DisableAntiSpyware'
        Match             = 'Equals'
        MatchValue        = 1
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_DEFENDER_DISABLED'
        VulnerabilityName = 'Microsoft Defender Antivirus disabled via GPO'
        RiskReason        = 'Endpoint AV disabled centrally - removes a key detection layer'
    }
    @{
        Id                = 'DEFENDER_RTP'
        Hive              = 'HKLM'
        Key               = 'Software\Policies\Microsoft\Windows Defender\Real-Time Protection'
        ValueName         = 'DisableRealtimeMonitoring'
        Match             = 'Equals'
        MatchValue        = 1
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_DEFENDER_DISABLED'
        VulnerabilityName = 'Microsoft Defender Antivirus disabled via GPO'
        RiskReason        = 'Real-time protection disabled centrally - removes a key detection layer'
    }
    @{
        Id                = 'RUNASPPL_OFF'
        Hive              = 'HKLM'
        Key               = 'System\CurrentControlSet\Control\Lsa'
        ValueName         = 'RunAsPPL'
        Match             = 'Equals'
        MatchValue        = 0
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_RUNASPPL'
        VulnerabilityName = 'LSA Protection (RunAsPPL) explicitly disabled'
        RiskReason        = 'LSASS not protected - eases credential dumping from memory'
    }
    # Credential Guard is configured through Device Guard policy, and that is the path a
    # GPO writes: "Turn On Virtualization Based Security" sets LsaCfgFlags under
    # Software\Policies\Microsoft\Windows\DeviceGuard. The entry below looked for the value
    # under System\CurrentControlSet\Control\Lsa, which is where Windows keeps the state at
    # runtime - a location no Group Policy template writes, so this check could not match
    # it and said nothing about a domain that turns Credential Guard off everywhere.
    @{
        Id                = 'CREDGUARD_OFF'
        Hive              = 'HKLM'
        Key               = 'Software\Policies\Microsoft\Windows\DeviceGuard'
        ValueName         = 'LsaCfgFlags'
        Match             = 'Equals'
        MatchValue        = 0
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_CREDGUARD'
        VulnerabilityName = 'Credential Guard explicitly disabled'
        RiskReason        = 'Credential Guard off - derived credentials exposed in LSASS'
    }
    # The runtime path as well, because a Group Policy Preference item can write any key it
    # likes and setting the runtime value directly is a known way to turn the feature off
    # without touching the policy.
    @{
        Id                = 'CREDGUARD_OFF_RUNTIME'
        Hive              = 'HKLM'
        Key               = 'System\CurrentControlSet\Control\Lsa'
        ValueName         = 'LsaCfgFlags'
        Match             = 'Equals'
        MatchValue        = 0
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_CREDGUARD'
        VulnerabilityName = 'Credential Guard disabled on the runtime key'
        RiskReason        = 'Credential Guard off - derived credentials exposed in LSASS'
    }
    @{
        Id                = 'FILTERADMINTOKEN'
        Hive              = 'HKLM'
        Key               = 'Software\Microsoft\Windows\CurrentVersion\Policies\System'
        ValueName         = 'FilterAdministratorToken'
        Match             = 'Equals'
        MatchValue        = 0
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_FILTERADMINTOKEN'
        VulnerabilityName = 'Built-in Administrator (RID-500) UAC token filtering disabled'
        RiskReason        = 'RID-500 admin usable for remote pass-the-hash'
    }
    @{
        Id                = 'CREDSSP_ORACLE'
        Hive              = 'HKLM'
        Key               = 'Software\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters'
        ValueName         = 'AllowEncryptionOracle'
        Match             = 'Equals'
        MatchValue        = 2
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_CREDSSP_ORACLE'
        VulnerabilityName = 'CredSSP encryption oracle set to Vulnerable'
        RiskReason        = 'CredSSP accepts unpatched clients - MITM remote code execution'
    }
    @{
        Id                = 'MACHINE_PW_NOCHANGE'
        Hive              = 'HKLM'
        Key               = 'System\CurrentControlSet\Services\Netlogon\Parameters'
        ValueName         = 'DisablePasswordChange'
        Match             = 'Equals'
        MatchValue        = 1
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_MACHINE_PASSWORD_STATIC'
        VulnerabilityName = 'Machine account password rotation disabled'
        RiskReason        = 'Static machine password - enables long-lived silver ticket persistence'
    }
    @{
        Id                = 'MACHINE_PW_REFUSE'
        Hive              = 'HKLM'
        Key               = 'System\CurrentControlSet\Services\Netlogon\Parameters'
        ValueName         = 'RefusePasswordChange'
        Match             = 'Equals'
        MatchValue        = 1
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_MACHINE_PASSWORD_STATIC'
        VulnerabilityName = 'Machine account password rotation disabled'
        RiskReason        = 'Static machine password - enables long-lived silver ticket persistence'
    }
    @{
        Id                = 'NULL_RESTRICTANON'
        Hive              = 'HKLM'
        Key               = 'System\CurrentControlSet\Control\Lsa'
        ValueName         = 'RestrictAnonymous'
        Match             = 'Equals'
        MatchValue        = 0
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_NULL_SESSION'
        VulnerabilityName = 'Anonymous (null session) enumeration enabled'
        RiskReason        = 'Null sessions can enumerate shares/accounts - reconnaissance aid'
    }
    @{
        Id                = 'NULL_RESTRICTANONSAM'
        Hive              = 'HKLM'
        Key               = 'System\CurrentControlSet\Control\Lsa'
        ValueName         = 'RestrictAnonymousSAM'
        Match             = 'Equals'
        MatchValue        = 0
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_NULL_SESSION'
        VulnerabilityName = 'Anonymous (null session) enumeration enabled'
        RiskReason        = 'Null sessions can enumerate SAM accounts - reconnaissance aid'
    }
    @{
        Id                = 'NULL_EVERYONE_ANON'
        Hive              = 'HKLM'
        Key               = 'System\CurrentControlSet\Control\Lsa'
        ValueName         = 'EveryoneIncludesAnonymous'
        Match             = 'Equals'
        MatchValue        = 1
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_NULL_SESSION'
        VulnerabilityName = 'Anonymous (null session) enumeration enabled'
        RiskReason        = 'Anonymous users gain Everyone rights - broadens null session access'
    }
    # SMB server signing is deliberately not in this table: Get-SMBSigningStatus covers it
    # already, in more detail - server AND client, with the full Required/Optional/Disabled/
    # Not configured matrix rather than one Equals-0 rule. A second, coarser entry here would
    # have reported the same GPO twice under two different checks.

    # =========================================================================
    # TIER 1/2 - RDP hardening, Windows Firewall, SMB client guest auth
    # =========================================================================
    # RDP Restricted Admin above answers "can a hash authenticate this session"; these three
    # answer the question in front of it: is the session negotiated safely at all. Values
    # live under the Terminal Services *policy* key, not the live
    # \CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp\ path a logged-on session
    # reads at connect time - GPO Administrative Templates for RDS write to the Policies
    # branch, same as every other entry in this table.

    @{
        Id                = 'RDP_NLA_OFF'
        Hive              = 'HKLM'
        Key               = 'Software\Policies\Microsoft\Windows NT\Terminal Services'
        ValueName         = 'UserAuthentication'
        Match             = 'Equals'
        MatchValue        = 0
        Severity          = 'High'
        ConsoleClass      = 'Finding'
        FindingId         = 'REGISTRY_RDP_NLA'
        VulnerabilityName = 'RDP Network Level Authentication disabled'
        RiskReason        = 'A session reaches the logon screen before any credential is checked - unauthenticated exposure to RDP protocol vulnerabilities and to unthrottled credential guessing'
    }
    @{
        Id                = 'RDP_SECLAYER_LOW'
        Hive              = 'HKLM'
        Key               = 'Software\Policies\Microsoft\Windows NT\Terminal Services'
        ValueName         = 'SecurityLayer'
        Match             = 'Equals'
        MatchValue        = 0
        Severity          = 'High'
        ConsoleClass      = 'Finding'
        FindingId         = 'REGISTRY_RDP_SECURITYLAYER'
        VulnerabilityName = 'RDP Security Layer downgraded (no TLS enforcement)'
        RiskReason        = 'Value 0 forces the original RDP Security Layer instead of TLS - a self-signed, unverifiable server certificate and weak native encryption, both open to MITM credential capture. 1 (Negotiate) and 2 (TLS) are not flagged'
    }
    @{
        Id                = 'RDP_MINENCRYPTION_LOW'
        Hive              = 'HKLM'
        Key               = 'Software\Policies\Microsoft\Windows NT\Terminal Services'
        ValueName         = 'MinEncryptionLevel'
        Match             = 'LessOrEqual'
        MatchValue        = 1
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_RDP_ENCRYPTION'
        VulnerabilityName = 'RDP encryption level set to Low'
        RiskReason        = 'Level 1 encrypts client-to-server traffic only, with weak 40/56-bit RC4 - server-to-client stays in the clear. Only the native RDP encryption path is affected; TLS (SecurityLayer 2) supersedes it'
    }

    # Windows Firewall, one profile per link scope. Three entries, one VulnerabilityName -
    # the same convention the two Defender entries above use, because it is the same finding
    # regardless of which profile the GPO turned off, and RiskReason says which one.
    @{
        Id                = 'FIREWALL_DOMAIN_OFF'
        Hive              = 'HKLM'
        Key               = 'Software\Policies\Microsoft\WindowsFirewall\DomainProfile'
        ValueName         = 'EnableFirewall'
        Match             = 'Equals'
        MatchValue        = 0
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_FIREWALL_DISABLED'
        VulnerabilityName = 'Windows Firewall disabled via GPO'
        RiskReason        = 'Domain profile firewall disabled centrally - every host lateral-movement-reachable while on the domain network'
    }
    @{
        Id                = 'FIREWALL_STANDARD_OFF'
        Hive              = 'HKLM'
        Key               = 'Software\Policies\Microsoft\WindowsFirewall\StandardProfile'
        ValueName         = 'EnableFirewall'
        Match             = 'Equals'
        MatchValue        = 0
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_FIREWALL_DISABLED'
        VulnerabilityName = 'Windows Firewall disabled via GPO'
        RiskReason        = 'Private profile firewall disabled centrally - every host lateral-movement-reachable while on a private network'
    }
    @{
        Id                = 'FIREWALL_PUBLIC_OFF'
        Hive              = 'HKLM'
        Key               = 'Software\Policies\Microsoft\WindowsFirewall\PublicProfile'
        ValueName         = 'EnableFirewall'
        Match             = 'Equals'
        MatchValue        = 0
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_FIREWALL_DISABLED'
        VulnerabilityName = 'Windows Firewall disabled via GPO'
        RiskReason        = 'Public profile firewall disabled centrally - every host directly reachable on an untrusted network (VPN split-tunnel, hotel/coffee-shop Wi-Fi)'
    }

    @{
        Id                = 'GUEST_AUTH_INSECURE'
        Hive              = 'HKLM'
        Key               = 'Software\Policies\Microsoft\Windows\LanmanWorkstation'
        ValueName         = 'AllowInsecureGuestAuth'
        Match             = 'Equals'
        MatchValue        = 1
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_INSECURE_GUEST_AUTH'
        VulnerabilityName = 'Insecure guest logon (SMB) allowed via GPO'
        RiskReason        = 'The SMB client accepts an unauthenticated guest session when the server refuses its credentials - a rogue or coerced server captures whatever the client sends, with no signing and no encryption enforced'
    }

    # SMB protocol versions and encryption, as Microsoft documents the values for Group
    # Policy ("Detect, enable, and disable SMBv1, SMBv2, and SMBv3 in Windows"; "SMB
    # Security Enhancements"). Signing has its own check, Get-SMBSigningStatus. Only a GPO
    # that turns a protection off is reported - one that turns SMBv1 off is the
    # recommendation, and the absence of either says nothing.
    @{
        Id                = 'SMB1_SERVER'
        Hive              = 'HKLM'
        Key               = 'System\CurrentControlSet\Services\LanmanServer\Parameters'
        ValueName         = 'SMB1'
        Match             = 'Equals'
        MatchValue        = 1
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_SMB1_SERVER'
        VulnerabilityName = 'SMBv1 server enabled via GPO'
        RiskReason        = 'The machines accept SMBv1, which has no pre-authentication integrity - an attacker in the path can downgrade a connection to it - and which Microsoft asks not to use at all'
    }
    @{
        Id                = 'SMB1_CLIENT'
        Hive              = 'HKLM'
        Key               = 'System\CurrentControlSet\Services\mrxsmb10'
        ValueName         = 'Start'
        # 4 disables the SMBv1 client driver; 2 (automatic) and 3 (manual) leave it loadable.
        Match             = 'LessOrEqual'
        MatchValue        = 3
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_SMB1_CLIENT'
        VulnerabilityName = 'SMBv1 client enabled via GPO'
        RiskReason        = 'The machines can still speak SMBv1 to a server, so an attacker in the path can offer them the protocol without pre-authentication integrity, signing improvements or encryption'
    }
    @{
        Id                = 'SMB2_SERVER_DISABLED'
        Hive              = 'HKLM'
        Key               = 'System\CurrentControlSet\Services\LanmanServer\Parameters'
        ValueName         = 'SMB2'
        Match             = 'Equals'
        MatchValue        = 0
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_SMB2_SERVER_DISABLED'
        VulnerabilityName = 'SMBv2/v3 server disabled via GPO'
        RiskReason        = 'Disabling SMBv2 disables SMBv3 with it: the server loses encryption, pre-authentication integrity and the stronger signing, and is left with SMBv1 or no file sharing at all'
    }
    @{
        Id                = 'SMB_UNENCRYPTED_ACCESS'
        Hive              = 'HKLM'
        Key               = 'System\CurrentControlSet\Services\LanmanServer\Parameters'
        ValueName         = 'RejectUnencryptedAccess'
        Match             = 'Equals'
        MatchValue        = 0
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_SMB_UNENCRYPTED_ACCESS'
        VulnerabilityName = 'Unencrypted access to encrypted SMB shares allowed via GPO'
        RiskReason        = 'A share or server that requires encryption also serves clients that cannot encrypt - an attacker in the path claims to be such a client, or downgrades one, and reads the data the encryption was set up to protect'
    }
    # Only 2 is flagged. 0 (the default) admits the DSRM account only to a domain
    # controller started in restore mode, and 1 also while AD DS is stopped - Microsoft's
    # own suggestion for a single domain controller or an isolated one.
    @{
        Id                = 'DSRM_ADMIN_LOGON'
        Hive              = 'HKLM'
        Key               = 'System\CurrentControlSet\Control\Lsa'
        ValueName         = 'DsrmAdminLogonBehavior'
        Match             = 'Equals'
        MatchValue        = 2
        Severity          = 'High'
        ConsoleClass      = 'Finding'
        FindingId         = 'REGISTRY_DSRM_ADMIN_LOGON'
        VulnerabilityName = 'DSRM Administrator logon allowed at any time'
        RiskReason        = 'On a domain controller the DSRM account - its local administrator, whose password no password policy checks - logs on while the directory runs, over the network with its hash alone'
    }

    # =========================================================================
    # Settings that take back a hardening Windows ships with
    # =========================================================================

    # Hardened UNC Paths: one value per path, named \\<server>\<share>, data such as
    # "RequireMutualAuthentication=1, RequireIntegrity=1". Since Windows 10 / Server 2016 both
    # are required for SYSVOL and NETLOGON without a policy, and an explicit entry overrides
    # that per property, so only a 0 for these shares takes something back. RequirePrivacy=1
    # signs as well, which keeps integrity. An entry for a whole server (\\contoso.com\*) also
    # reaches SYSVOL, but how it ranks against the built-in default is not documented.
    # Both off comes first: the matcher takes the first entry whose condition holds.
    @{
        Id                = 'UNC_HARDENING_OFF'
        Hive              = 'HKLM'
        Key               = 'Software\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths'
        ValueNamePattern  = '^\\\\[^\\]+\\(SYSVOL|NETLOGON)\\?$'
        Match             = 'Pattern'
        MatchValue        = '^(?!.*\bRequirePrivacy\s*=\s*1\b)(?=.*\bRequireMutualAuthentication\s*=\s*0\b)(?=.*\bRequireIntegrity\s*=\s*0\b)'
        Severity          = 'High'
        ConsoleClass      = 'Finding'
        FindingId         = 'REGISTRY_UNC_HARDENING_OFF'
        VulnerabilityName = 'UNC hardening for SYSVOL/NETLOGON switched off'
        RiskReason        = 'Computers no longer require a domain controller that proves itself, nor signed traffic, for the shares their policy files and startup scripts come from'
    }
    @{
        Id                = 'UNC_HARDENING_WEAKENED'
        Hive              = 'HKLM'
        Key               = 'Software\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths'
        ValueNamePattern  = '^\\\\[^\\]+\\(SYSVOL|NETLOGON)\\?$'
        Match             = 'Pattern'
        MatchValue        = '^(?:(?=.*\bRequireMutualAuthentication\s*=\s*0\b)|(?!.*\bRequirePrivacy\s*=\s*1\b)(?=.*\bRequireIntegrity\s*=\s*0\b))'
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_UNC_HARDENING_WEAKENED'
        VulnerabilityName = 'UNC hardening for SYSVOL/NETLOGON weakened'
        RiskReason        = 'Computers drop one of the two protections - mutual authentication or signing - for the shares their policy files and startup scripts come from'
    }

    # KB4599464: a missing value means 1, so only an explicit 0 turns the hardening off -
    # "Not recommended", "not protected".
    @{
        Id                = 'PRINT_RPC_PRIVACY_OFF'
        Hive              = 'HKLM'
        Key               = 'System\CurrentControlSet\Control\Print'
        ValueName         = 'RpcAuthnLevelPrivacyEnabled'
        Match             = 'Equals'
        MatchValue        = 0
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_PRINT_RPC_PRIVACY'
        VulnerabilityName = 'Print spooler RPC privacy hardening switched off'
        RiskReason        = 'The spooler accepts IRemoteWinspool calls without packet privacy again - the hardening against relaying them is undone'
    }
    # "Specify intranet Microsoft update service location", the proxy element. 0 (default):
    # system proxy only; 1: the user proxy as a fallback. It matters for an http:// update
    # server only - which WSUS_HTTP reports - and Microsoft says 1 "makes scans unsecure".
    @{
        Id                = 'WSUS_USER_PROXY'
        Hive              = 'HKLM'
        Key               = 'Software\Policies\Microsoft\Windows\WindowsUpdate'
        ValueName         = 'SetProxyBehaviorForUpdateDetection'
        Match             = 'Equals'
        MatchValue        = 1
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_WSUS_USER_PROXY'
        VulnerabilityName = 'Update scan may fall back to the user proxy'
        RiskReason        = 'With an http:// update server, the scan of the update service, which runs as SYSTEM, can go through a proxy the logged-on user chooses'
    }
    # "Allow signed updates from an intranet Microsoft update service location". 1: an update
    # from the intranet server also passes with a certificate from the computer's Trusted
    # Publishers store; 0 or unset: Microsoft's signature only. Third-party patching needs it,
    # so a hint: it opens no path, it widens what an open one (WSUS_HTTP) can deliver.
    @{
        Id                = 'WSUS_TRUSTED_PUBLISHERS'
        Hive              = 'HKLM'
        Key               = 'Software\Policies\Microsoft\Windows\WindowsUpdate'
        ValueName         = 'AcceptTrustedPublisherCerts'
        Match             = 'Equals'
        MatchValue        = 1
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_WSUS_TRUSTED_PUBLISHERS'
        VulnerabilityName = 'Intranet updates also accepted with a non-Microsoft signature'
        RiskReason        = 'An update from the intranet update server passes with any certificate in the Trusted Publishers store, not only with Microsoft''s signature'
    }
    # "Do not enforce TLS certificate pinning for Windows Update client for detecting updates",
    # a checkbox of the CorpWuURL policy. Pinning applies only to an https:// update server and
    # only once the computer's WindowsServerUpdateServices store holds a certificate, which
    # SYSVOL does not show - so a hint: 1 takes back a protection that may not be set up.
    @{
        Id                = 'WSUS_NO_CERT_PINNING'
        Hive              = 'HKLM'
        Key               = 'Software\Policies\Microsoft\Windows\WindowsUpdate'
        ValueName         = 'DoNotEnforceEnterpriseTLSCertPinningForUpdateDetection'
        Match             = 'Equals'
        MatchValue        = 1
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_WSUS_NO_CERT_PINNING'
        VulnerabilityName = 'Update server TLS certificate pinning not enforced'
        RiskReason        = 'The update scan accepts any certificate the computer trusts for the update server''s name, not only the ones pinned in its WindowsServerUpdateServices store'
    }
    # Domain member: Maximum machine account password age - 1 to 999 days, 30 by default and
    # by Microsoft's recommendation. MACHINE_PW_NOCHANGE above is the extreme of it.
    @{
        Id                = 'MACHINE_PW_AGE'
        Hive              = 'HKLM'
        Key               = 'System\CurrentControlSet\Services\Netlogon\Parameters'
        ValueName         = 'MaximumPasswordAge'
        Match             = 'GreaterThan'
        MatchValue        = 30
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_MACHINE_PASSWORD_AGE'
        VulnerabilityName = 'Machine account password changed less often than every 30 days'
        RiskReason        = 'A captured machine account password or hash stays valid for longer - for silver tickets, and as the computer account itself'
    }
    # Network access: Restrict anonymous access to Named Pipes and Shares - 1 (Enabled) is
    # the default. 0 lets null sessions reach every pipe and share whose permissions admit
    # them, not only those named in NullSessionPipes and NullSessionShares.
    @{
        Id                = 'NULL_SHARES_PIPES'
        Hive              = 'HKLM'
        Key               = 'System\CurrentControlSet\Services\LanManServer\Parameters'
        ValueName         = 'RestrictNullSessAccess'
        Match             = 'Equals'
        MatchValue        = 0
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_NULL_SESSION'
        VulnerabilityName = 'Anonymous (null session) access to shares and named pipes unrestricted'
        RiskReason        = 'Null sessions reach every share and named pipe whose permissions admit anonymous users, not only the ones listed in NullSessionShares and NullSessionPipes'
    }
    # "Turn on PowerShell Script Block Logging" set to Disabled writes 0. The policy exists in
    # both halves (ADMX class Both), the engine reads the machine value and then the user's,
    # and PowerShell 7 has a key of its own. An explicit 0 also suppresses the script blocks
    # PowerShell logs by itself as suspicious - CompiledScriptBlock.LogScriptBlockCreation
    # skips even a forced entry when the setting is false.
    @{
        Id                = 'SCRIPTBLOCK_OFF_HKLM'
        Hive              = 'HKLM'
        Key               = 'Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
        ValueName         = 'EnableScriptBlockLogging'
        Match             = 'Equals'
        MatchValue        = 0
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_SCRIPTBLOCK_LOGGING_OFF'
        VulnerabilityName = 'PowerShell script block logging switched off'
        RiskReason        = 'No event 4104 for the script blocks PowerShell runs - not even for the ones it would log by itself as suspicious'
    }
    @{
        Id                = 'SCRIPTBLOCK_OFF_HKCU'
        Hive              = 'HKCU'
        Key               = 'Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
        ValueName         = 'EnableScriptBlockLogging'
        Match             = 'Equals'
        MatchValue        = 0
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_SCRIPTBLOCK_LOGGING_OFF'
        VulnerabilityName = 'PowerShell script block logging switched off'
        RiskReason        = 'No event 4104 for the script blocks PowerShell runs - not even for the ones it would log by itself as suspicious'
    }
    @{
        Id                = 'SCRIPTBLOCK_OFF_CORE_HKLM'
        Hive              = 'HKLM'
        Key               = 'Software\Policies\Microsoft\PowerShellCore\ScriptBlockLogging'
        ValueName         = 'EnableScriptBlockLogging'
        Match             = 'Equals'
        MatchValue        = 0
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_SCRIPTBLOCK_LOGGING_OFF'
        VulnerabilityName = 'PowerShell script block logging switched off'
        RiskReason        = 'No event 4104 for the script blocks PowerShell 7 runs - not even for the ones it would log by itself as suspicious'
    }
    @{
        Id                = 'SCRIPTBLOCK_OFF_CORE_HKCU'
        Hive              = 'HKCU'
        Key               = 'Software\Policies\Microsoft\PowerShellCore\ScriptBlockLogging'
        ValueName         = 'EnableScriptBlockLogging'
        Match             = 'Equals'
        MatchValue        = 0
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_SCRIPTBLOCK_LOGGING_OFF'
        VulnerabilityName = 'PowerShell script block logging switched off'
        RiskReason        = 'No event 4104 for the script blocks PowerShell 7 runs - not even for the ones it would log by itself as suspicious'
    }
    # User Account Control: Behavior of the elevation prompt for administrators in Admin
    # Approval Mode - 5 is the default, 0 is "Elevate without prompting", which Microsoft
    # reserves for "the most constrained environments". ENABLELUA above switches UAC off.
    @{
        Id                = 'UAC_ADMIN_NO_PROMPT'
        Hive              = 'HKLM'
        Key               = 'Software\Microsoft\Windows\CurrentVersion\Policies\System'
        ValueName         = 'ConsentPromptBehaviorAdmin'
        Match             = 'Equals'
        MatchValue        = 0
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_UAC_NO_PROMPT'
        VulnerabilityName = 'Administrators elevate without a UAC prompt'
        RiskReason        = 'Any program an administrator runs can take the full administrative token without a prompt'
    }
    # Schannel: an Enabled value under Protocols\<version>\Server or \Client overrides the
    # system default - 1 switches the version on, 0 off (TLS registry settings). Read as
    # anything but 0, because the value is a BOOL and 0xffffffff is written as well.
    @{
        Id                = 'SSL30_SERVER'
        Hive              = 'HKLM'
        Key               = 'System\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 3.0\Server'
        ValueName         = 'Enabled'
        Match             = 'GreaterThan'
        MatchValue        = 0
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_LEGACY_TLS'
        VulnerabilityName = 'SSL 3.0 switched on for the server role'
        RiskReason        = 'Clients can negotiate SSL 3.0 with these servers, which a padding oracle in its CBC mode breaks'
    }
    @{
        Id                = 'SSL30_CLIENT'
        Hive              = 'HKLM'
        Key               = 'System\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 3.0\Client'
        ValueName         = 'Enabled'
        Match             = 'GreaterThan'
        MatchValue        = 0
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_LEGACY_TLS'
        VulnerabilityName = 'SSL 3.0 switched on for the client role'
        RiskReason        = 'These computers offer SSL 3.0 to the servers they connect to, which a padding oracle in its CBC mode breaks'
    }
    @{
        Id                = 'TLS10_SERVER'
        Hive              = 'HKLM'
        Key               = 'System\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server'
        ValueName         = 'Enabled'
        Match             = 'GreaterThan'
        MatchValue        = 0
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_LEGACY_TLS'
        VulnerabilityName = 'TLS 1.0 switched on for the server role'
        RiskReason        = 'Clients can negotiate TLS 1.0 with these servers, which RFC 8996 deprecates'
    }
    @{
        Id                = 'TLS10_CLIENT'
        Hive              = 'HKLM'
        Key               = 'System\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Client'
        ValueName         = 'Enabled'
        Match             = 'GreaterThan'
        MatchValue        = 0
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_LEGACY_TLS'
        VulnerabilityName = 'TLS 1.0 switched on for the client role'
        RiskReason        = 'These computers offer TLS 1.0 to the servers they connect to, which RFC 8996 deprecates'
    }

    # =========================================================================
    # Remote management, credential delegation, name resolution, cached logons,
    # LDAP client signing, Kerberos encryption types, Office macros
    # =========================================================================
    @{
        Id                = 'WINRM_SERVICE_UNENCRYPTED'
        Hive              = 'HKLM'
        Key               = 'Software\Policies\Microsoft\Windows\WinRM\Service'
        ValueName         = 'AllowUnencryptedTraffic'
        Match             = 'Equals'
        MatchValue        = 1
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_WINRM_UNENCRYPTED'
        VulnerabilityName = 'WinRM service accepts unencrypted traffic'
        RiskReason        = 'Remote management sessions to these computers may run unencrypted over HTTP'
    }
    @{
        Id                = 'WINRM_CLIENT_UNENCRYPTED'
        Hive              = 'HKLM'
        Key               = 'Software\Policies\Microsoft\Windows\WinRM\Client'
        ValueName         = 'AllowUnencryptedTraffic'
        Match             = 'Equals'
        MatchValue        = 1
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_WINRM_UNENCRYPTED'
        VulnerabilityName = 'WinRM client sends unencrypted traffic'
        RiskReason        = 'Remote management sessions from these computers may run unencrypted over HTTP'
    }
    @{
        Id                = 'WINRM_SERVICE_BASIC'
        Hive              = 'HKLM'
        Key               = 'Software\Policies\Microsoft\Windows\WinRM\Service'
        ValueName         = 'AllowBasic'
        Match             = 'Equals'
        MatchValue        = 1
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_WINRM_BASIC'
        VulnerabilityName = 'WinRM service accepts Basic authentication'
        RiskReason        = 'These computers take a user name and password in Base64 - in clear text over HTTP'
    }
    @{
        Id                = 'WINRM_CLIENT_BASIC'
        Hive              = 'HKLM'
        Key               = 'Software\Policies\Microsoft\Windows\WinRM\Client'
        ValueName         = 'AllowBasic'
        Match             = 'Equals'
        MatchValue        = 1
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_WINRM_BASIC'
        VulnerabilityName = 'WinRM client uses Basic authentication'
        RiskReason        = 'These computers may send a user name and password in Base64 - in clear text over HTTP'
    }
    @{
        # One value per server entry, named 1, 2, 3. "*" or "TERMSRV/*" - any host, or any
        # host for that service - is the entry that reaches a host an attacker controls.
        Id                = 'CREDSSP_DEFAULT_ANY'
        Hive              = 'HKLM'
        Key               = 'Software\Policies\Microsoft\Windows\CredentialsDelegation\AllowDefaultCredentials'
        ValueName         = '*'
        Match             = 'Pattern'
        MatchValue        = '^\s*([^/\s]+/)?\*\s*$'
        Severity          = 'High'
        ConsoleClass      = 'Finding'
        FindingId         = 'REGISTRY_CREDSSP_DELEGATE_ANY'
        VulnerabilityName = 'Logon credentials delegated to any server (CredSSP)'
        RiskReason        = 'Every user signed in to these computers hands their logon credentials to any host the entry names, an attacker host among them'
    }
    @{
        Id                = 'CREDSSP_DEFAULT_NTLM_ANY'
        Hive              = 'HKLM'
        Key               = 'Software\Policies\Microsoft\Windows\CredentialsDelegation\AllowDefCredentialsWhenNTLMOnly'
        ValueName         = '*'
        Match             = 'Pattern'
        MatchValue        = '^\s*([^/\s]+/)?\*\s*$'
        Severity          = 'High'
        ConsoleClass      = 'Finding'
        FindingId         = 'REGISTRY_CREDSSP_DELEGATE_ANY'
        VulnerabilityName = 'Logon credentials delegated to any server (CredSSP, NTLM-only servers)'
        RiskReason        = 'Every user signed in to these computers hands their logon credentials to any host the entry names, even one that proved its identity by NTLM only'
    }
    @{
        Id                = 'LLMNR_ON'
        Hive              = 'HKLM'
        Key               = 'Software\Policies\Microsoft\Windows NT\DNSClient'
        ValueName         = 'EnableMulticast'
        Match             = 'Equals'
        MatchValue        = 1
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_LLMNR_ON'
        VulnerabilityName = 'Multicast name resolution (LLMNR) switched on'
        RiskReason        = 'Names DNS cannot resolve are asked for on the local network, and whoever answers receives the authentication that follows'
    }
    @{
        Id                = 'CACHED_LOGONS'
        Hive              = 'HKLM'
        Key               = 'Software\Microsoft\Windows NT\CurrentVersion\Winlogon'
        ValueName         = 'CachedLogonsCount'
        Match             = 'GreaterThan'
        MatchValue        = 10
        # A REG_SZ holding the number, as the Security Option writes it.
        StoredAsString    = $true
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_CACHED_LOGONS'
        VulnerabilityName = 'More cached domain logons than the Windows default'
        RiskReason        = 'Each cached logon leaves a hash on the computer that can be cracked offline; the default keeps 10'
    }
    @{
        Id                = 'REMOTE_ASSISTANCE_OFFER'
        Hive              = 'HKLM'
        Key               = 'Software\Policies\Microsoft\Windows NT\Terminal Services'
        ValueName         = 'fAllowUnsolicited'
        Match             = 'Equals'
        MatchValue        = 1
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_REMOTE_ASSISTANCE_OFFER'
        VulnerabilityName = 'Unsolicited Remote Assistance offers allowed'
        RiskReason        = 'The helpers the policy names can offer Remote Assistance to these computers without a request from the user'
    }
    @{
        Id                = 'LDAP_CLIENT_SIGNING_OFF'
        Hive              = 'HKLM'
        Key               = 'System\CurrentControlSet\Services\LDAP'
        ValueName         = 'LDAPClientIntegrity'
        Match             = 'Equals'
        MatchValue        = 0
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_LDAP_CLIENT_SIGNING_OFF'
        VulnerabilityName = 'LDAP client signing switched off'
        RiskReason        = 'These computers do not ask for signing on their LDAP connections, which a man in the middle can then read and alter'
    }
    @{
        Id                = 'KERBEROS_WEAK_ETYPES'
        Hive              = 'HKLM'
        Key               = 'Software\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters'
        ValueName         = 'SupportedEncryptionTypes'
        Match             = 'AnyBitSet'
        MatchValue        = 0x7
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_KERBEROS_WEAK_ETYPES'
        VulnerabilityName = 'Kerberos encryption types include DES or RC4'
        RiskReason        = 'Tickets may be issued with DES or RC4, whose keys are weak or the NT hash itself - cracking and overpass-the-hash get easier'
    }
    @{
        # Every Office version and application, one rule: HKCU\Software\Policies\Microsoft\
        # Office\<version>\<application>\Security.
        Id                = 'OFFICE_MACROS_ON'
        Hive              = 'HKCU'
        KeyPattern        = '^Software\\Policies\\Microsoft\\Office\\\d+\.\d+\\[^\\]+\\Security$'
        ValueName         = 'VBAWarnings'
        Match             = 'Equals'
        MatchValue        = 1
        Severity          = 'High'
        ConsoleClass      = 'Finding'
        FindingId         = 'REGISTRY_OFFICE_MACROS_ON'
        VulnerabilityName = 'Office macros run without a prompt'
        RiskReason        = 'Every macro in a document runs as soon as it is opened - signed or not, from the internet or not'
    }
    @{
        # Public Key Policies/Certificate Services Client - Credential Roaming, "Roam the user's
        # Certificates and Keys". Bit 0 is that switch: the Group Policy Management report
        # reads 1, 3, 5 and 7 as Enabled and 0, 2, 4 and 6 as not (measured). Bit 3 is "Roam
        # stored user names and passwords", a Windows Vista option later versions dropped.
        # Get-CredentialRoaming reports what has synchronised and who can read it.
        Id                = 'CREDENTIAL_ROAMING'
        Hive              = 'HKCU'
        Key               = 'Software\Policies\Microsoft\Cryptography\AutoEnrollment'
        ValueName         = 'DIMSRoaming'
        Match             = 'BitSet'
        MatchValue        = 1
        Severity          = 'Medium'
        ConsoleClass      = 'Hint'
        FindingId         = 'REGISTRY_CREDENTIAL_ROAMING'
        VulnerabilityName = 'Credential Roaming switched on'
        RiskReason        = 'Private keys and DPAPI master keys of the users in scope are copied into their user objects in AD'
    }
)

# =============================================================================
# REGISTRY VALUES OTHER CHECKS JUDGE
# =============================================================================
# Get-GPORegistrySettings judges the values in $Script:DangerousRegistryKeys and counts
# every other value a policy deploys as not judged. These are judged, by the check named:
# counting them would claim a gap that is not there. Key without hive, compared without
# regard to case. The value names mirror what each check reads - see the suite that holds
# the lists against those checks. Values whose name says they hold a password are read by
# Get-CredentialExposure; Test-RegistryRecordUnjudged decides those by name.
$Script:RegistryValuesReadElsewhere = @(
    @{ Check = 'Get-GPOPointAndPrint'; Key = 'Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint'
       ValueNames = @('Restricted', 'TrustedServers', 'ServerList', 'InForest', 'NoWarningNoElevationOnInstall', 'UpdatePromptSettings', 'RestrictDriverInstallationToAdministrators') }
    @{ Check = 'Get-GPOPointAndPrint'; Key = 'Software\Policies\Microsoft\Windows NT\Printers\PackagePointAndPrint'
       ValueNames = @('PackagePointAndPrintOnly', 'PackagePointAndPrintServerList') }
    # Every value of this key is a server name.
    @{ Check = 'Get-GPOPointAndPrint'; Key = 'Software\Policies\Microsoft\Windows NT\Printers\PackagePointAndPrint\ListofServers'
       ValueNames = @('*') }
    @{ Check = 'Get-GPOPointAndPrint'; Key = 'Software\Policies\Microsoft\Windows NT\Printers'
       ValueNames = @('RegisterSpoolerRemoteRpcEndPoint', 'CopyFilesPolicy', 'DisableWebPnPDownload', 'DisableHTTPPrinting') }
    @{ Check = 'Get-GPOPointAndPrint'; Key = 'System\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers'
       ValueNames = @('AddPrinterDrivers') }
    @{ Check = 'Get-SMBSigningStatus'; Key = 'System\CurrentControlSet\Services\LanmanServer\Parameters'
       ValueNames = @('RequireSecuritySignature', 'EnableSecuritySignature') }
    @{ Check = 'Get-SMBSigningStatus'; Key = 'System\CurrentControlSet\Services\LanmanWorkstation\Parameters'
       ValueNames = @('RequireSecuritySignature', 'EnableSecuritySignature') }
    @{ Check = 'Get-LDAPConfiguration'; Key = 'System\CurrentControlSet\Services\NTDS\Parameters'
       ValueNames = @('LDAPServerIntegrity', 'LdapEnforceChannelBinding') }
    @{ Check = 'Get-LAPSConfiguration'; Key = 'Software\Policies\Microsoft Services\AdmPwd'
       ValueNames = @('AdminAccountName', 'PasswordComplexity', 'PasswordLength', 'PasswordAgeDays', 'AdmPwdEnabled', 'PwdExpirationProtectionEnabled') }
    @{ Check = 'Get-LAPSConfiguration'; Key = 'Software\Microsoft\Windows\CurrentVersion\Policies\LAPS'
       ValueNames = @('AdministratorAccountName', 'PasswordComplexity', 'PasswordLength', 'PassphraseLength', 'PasswordAgeDays',
                      'BackupDirectory', 'ADPasswordEncryptionEnabled', 'ADPasswordEncryptionPrincipal',
                      'PasswordExpirationProtectionEnabled', 'PostAuthenticationActions', 'BackupDsrmPassword') }
)

# =============================================================================
# CERTIFICATE STORES OF THE PUBLIC KEY POLICIES
# =============================================================================
# Public Key Policies write each certificate to
# Software\Policies\Microsoft\SystemCertificates\<store>\Certificates\<thumbprint>, value
# Blob - the Group Policy store CryptoAPI reads beside the computer's and the user's own.
# Get-GPORegistrySettings lists them on a card of their own. Label is the name the Group
# Policy Management Editor or the Certificates console gives the store; a store not listed
# is shown under its registry name alone. Grants names what a certificate in the store is
# trusted as, for the stores whose certificates the check rates (user decision): a trust
# anchor, an intermediate certification authority, a publisher of signed code.
$Script:PolicyCertificateStores = @{
    'Root'             = @{ Label = 'Trusted Root Certification Authorities';     Grants = 'Root' }
    'AuthRoot'         = @{ Label = 'Third-Party Root Certification Authorities'; Grants = 'Root' }
    'CA'               = @{ Label = 'Intermediate Certification Authorities';     Grants = 'CA' }
    'TrustedPublisher' = @{ Label = 'Trusted Publishers';                         Grants = 'Publisher' }
    'TrustedPeople'    = @{ Label = 'Trusted People' }
    'Disallowed'       = @{ Label = 'Untrusted Certificates' }
    'trust'            = @{ Label = 'Enterprise Trust' }
    'EFS'              = @{ Label = 'Encrypting File System' }
    'FVE'              = @{ Label = 'BitLocker Drive Encryption' }
    'FVE_NKP'          = @{ Label = 'BitLocker Network Unlock' }
    'ClientAuthIssuer' = @{ Label = 'Client Authentication Issuers' }
    'ADDRESSBOOK'      = @{ Label = 'Other People' }
}
