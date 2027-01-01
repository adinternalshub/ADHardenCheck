// ADInternals HardenCheck - knowledge base: what each category and check does, the hardened target,
// the impact of enabling it, how to test it and how to take it back.
// The evaluation prints current values only. Targets below come from Microsoft's Windows Server
// security baseline and the article on adinternalshub.com; Microsoft has not published the 2028 table.
// (c) 2026 Jinish Kunjilikkattil - ADInternals Hub - https://adinternalshub.com/
using System;
using System.Collections.Generic;

namespace ADHardenCheck
{
    public enum CheckKind { Registry, Audit, UserRight, Sam, Unknown }

    public sealed class CheckInfo
    {
        public string Match;       // matched against the end of the check name, case-insensitive
        public CheckKind Kind;
        public string Title;
        public string Target;      // hardened value as text ("1", "0", "Block", "Success and Failure", "Administrators")
        public string ValueType;   // DWORD, SZ, MULTI for registry values
        public string Impact;      // what changes for users, services or administrators
        public string Benefit;
        public string Risk;        // known side effects
        public string Test;        // how to prove the behaviour; a PowerShell command where one exists
        public string DcNote;
        public string Source;
        public bool Documented { get { return Target.Length > 0; } }
    }

    public sealed class CategoryInfo
    {
        public string Name, Selector, Covers, Impact, Benefit, Test, DcNote;
    }

    public static class Catalog
    {
        const string SB = "Windows Server security baseline";
        const string ART = "adinternalshub.com lab test";
        static readonly List<CheckInfo> checks = new List<CheckInfo>();
        static readonly Dictionary<string, CategoryInfo> cats = new Dictionary<string, CategoryInfo>(StringComparer.OrdinalIgnoreCase);

        static void R(string match, string title, string target, string type, string impact, string benefit, string risk, string test, string dc)
        {
            CheckInfo c = new CheckInfo(); c.Match = match; c.Kind = CheckKind.Registry; c.Title = title; c.Target = target; c.ValueType = type;
            c.Impact = impact; c.Benefit = benefit; c.Risk = risk; c.Test = test; c.DcNote = dc ?? ""; c.Source = SB; checks.Add(c);
        }
        static void A(string sub, string target, string impact, string benefit, string dc)
        {
            CheckInfo c = new CheckInfo(); c.Match = sub; c.Kind = CheckKind.Audit; c.Title = "Audit: " + sub; c.Target = target; c.ValueType = "";
            c.Impact = impact; c.Benefit = benefit; c.Risk = "More events in the Security log; size the log for it."; c.Test = "auditpol /get /subcategory:\"" + sub + "\""; c.DcNote = dc ?? ""; c.Source = SB; checks.Add(c);
        }
        static void U(string right, string title, string target, string impact, string benefit, string dc)
        {
            CheckInfo c = new CheckInfo(); c.Match = right; c.Kind = CheckKind.UserRight; c.Title = title; c.Target = target; c.ValueType = "";
            c.Impact = impact; c.Benefit = benefit; c.Risk = "A user right is a whole list: applying replaces every member, so service and backup accounts that need it must be in the target list.";
            c.Test = "secedit /export /areas USER_RIGHTS /cfg $env:TEMP\\ur.inf; Select-String " + right + " $env:TEMP\\ur.inf"; c.DcNote = dc ?? "On a DC this right comes from the Default Domain Controllers Policy; set it there."; c.Source = SB; checks.Add(c);
        }
        static void S(string match, string title, string target, string impact, string benefit)
        {
            CheckInfo c = new CheckInfo(); c.Match = match; c.Kind = CheckKind.Sam; c.Title = title; c.Target = target; c.ValueType = "";
            c.Impact = impact; c.Benefit = benefit; c.Risk = "Account policy affects every account of the domain at once.";
            c.Test = "net accounts"; c.DcNote = "On a DC this is the domain account policy from the Default Domain Policy (or a PSO). Change it there, not on the server."; c.Source = SB; checks.Add(c);
        }
        static void C(string name, string selector, string covers, string impact, string benefit, string test, string dc)
        {
            CategoryInfo c = new CategoryInfo(); c.Name = name; c.Selector = selector; c.Covers = covers; c.Impact = impact; c.Benefit = benefit; c.Test = test; c.DcNote = dc ?? ""; cats[name] = c;
        }

        static Catalog()
        {
            // ---- categories (the 25 of build 29706, as described in the article) ----
            C("AuditPolicy", "Audit", "Advanced audit subcategories", "More Security log events; no functional change.", "Logon, account and policy changes become traceable.", "auditpol /get /category:*", "DC audit policy is usually set in the Default Domain Controllers Policy.");
            C("LSAPolicy", "LSA", "User rights such as backup, restore, shutdown, system time and the deny-logon rights", "Shorter member lists for privileged rights; deny rights for Guests.", "Fewer accounts can read any file, restore objects or stop the server.", "secedit /export /areas USER_RIGHTS", "User rights on a DC come from the Default Domain Controllers Policy.");
            C("AppCompat", "AppCompat", "Application compatibility telemetry, inventory and Steps Recorder", "Background inventory and telemetry collectors stop.", "Less data leaves the server; fewer running components.", "Check the registry values under Policies\\Microsoft\\Windows\\AppCompat", "");
            C("AuthenticationAndCredentials", "AuthenticationAndCredentials", "PKINIT hashes, Kerberos encryption types, CredSSP, NTLM minimum security, anonymous access, Netlogon secure channel", "Old clients that need LM/NTLMv1, RC4-only Kerberos or anonymous enumeration fail.", "Stops credential downgrade and anonymous reconnaissance.", "Watch events 4624/4776 for NTLMv1 and 4768/4769 for RC4 tickets before enabling.", "Test with the oldest clients of the domain first.");
            C("AutoPlayAutoRunMotW", "AutoPlayAutoRunMotW", "AutoRun, AutoPlay and Mark of the Web", "Removable media never starts anything; downloaded files keep their zone mark.", "Blocks a classic malware entry point.", "Insert media: nothing should start. Get-Content -Stream Zone.Identifier on a download.", "");
            C("CredentialAndLSAProtection", "CredentialAndLSAProtection", "LSA protection (RunAsPPL), protected credential delegation, custom SSPs", "LSASS runs protected; unsigned plug-ins cannot load into it.", "Credentials in LSASS become much harder to read.", "Get-WinEvent -LogName System -FilterXPath \"*[System[Provider[@Name='Microsoft-Windows-Wininit'] and EventID=12]]\"", "Needs a restart. Check third-party authentication packages first.");
            C("CryptographyAndTLS", "CryptographyAndTLS", "Certificate padding check, CNG key protection", "Malformed signatures are rejected; private keys need user consent to use.", "Closes signature-padding tricks.", "Check the registry values; TLS cipher suites are not measured in this preview.", "");
            C("EventLoggingAndAudit", "EventLoggingAndAudit", "Log sizes, retention, command line in event 4688, remote log access", "Larger logs on disk; process command lines recorded.", "Investigations have the data they need.", "Get-WinEvent -ListLog Security | Select MaximumSizeInBytes", "");
            C("ExploitAndKernelMitigations", "ExploitAndKernelMitigations", "Kernel shadow stacks, DMA protection, DEP, SEHOP, safe DLL search", "Hardware and kernel mitigations on; some old drivers or devices may not work.", "Exploits that need ROP, DMA or DLL planting fail.", "Get-ComputerInfo | Select *DeviceGuard*; msinfo32 for Kernel DMA Protection", "Kernel shadow stacks need a CPU with CET and Hyper-V/VBS.");
            C("GroupPolicy", "GroupPolicy", "Background refresh and reprocessing of security policy", "Security policy is reapplied at every refresh even if unchanged.", "Local tampering with policy-set values is reverted automatically.", "gpresult /h and the Group Policy Operational log", "");
            C("InteractiveLogonAndLockScreen", "InteractiveLogonAndLockScreen", "Ctrl+Alt+Del, logon banner, lock screen, idle timeout, last user name", "Logon shows a banner, hides the last user and locks after idle time.", "Fewer credentials left on screen or in memory at an unattended console.", "Log on at the console and observe.", "");
            C("MiscHardening", "MiscHardening", "RPC client restrictions, paging file encryption, Windows Search, Recovery Console, MPR notifications", "Windows Search stops; RPC to unauthenticated endpoints blocked.", "Smaller attack surface.", "Get-Service WSearch", "");
            C("Networking", "Networking", "LLMNR, NetBIOS, WPAD, ICMP redirects, IP source routing", "Name resolution relies on DNS only; proxy auto-detection off.", "Stops LLMNR/NBT-NS poisoning and WPAD spoofing.", "Resolve-DnsName of an unknown name must fail fast; nbtstat -n", "DCs rarely need NetBIOS name resolution; check legacy applications.");
            C("NTLMLess", "NTLMLess", "NTLM block and audit switches, IAKerb, local KDC", "Microsoft says NTLM blocking is not hardened yet in this preview.", "Future: NTLM removed from the path.", "Audit NTLM first (events 8001-8004 in the NTLM operational logs).", "Expected at 0 of 7 until Microsoft hardens it.");
            C("Powershell", "Powershell", "Script block logging", "Every script block is written to the PowerShell operational log.", "Scripts that ran on the server can be reconstructed.", "Get-WinEvent Microsoft-Windows-PowerShell/Operational -MaxEvents 5 (event 4104)", "");
            C("Printing", "Printing", "Point and Print, HTTP printing, Windows Protected Print", "Users cannot install printer drivers; HTTP printing off.", "Closes the PrintNightmare class of attacks.", "Try to add a network printer as a non-admin.", "Print Spooler should be disabled on DCs anyway.");
            C("PrivacyAndTelemetry", "PrivacyAndTelemetry", "Input personalization", "Typing and inking data is not collected.", "Less data leaves the server.", "Registry value check", "");
            C("RemoteDesktop", "RemoteDesktop", "RDP encryption, NLA, drive redirection, password saving, Remote Assistance", "RDP needs NLA and TLS; drives are not redirected; no Remote Assistance.", "RDP cannot be used to move files or without pre-authentication.", "Connect with mstsc: drive redirection must be refused; qwinsta", "Jump hosts and admin tools that copy files over RDP stop working.");
            C("RemoteManagement", "RemoteManagement", "WinRM: no Basic, no Digest, no unencrypted traffic", "WinRM requires Kerberos or HTTPS.", "Credentials cannot cross the wire in clear text.", "winrm get winrm/config", "");
            C("SmartScreen", "SmartScreen", "SmartScreen for Explorer", "Unknown downloaded programs are blocked or warned.", "Fewer unknown binaries run.", "Run a downloaded unsigned program.", "Servers without Internet access gain little.");
            C("SMBAndFileSharing", "SMBAndFileSharing", "Signing, encryption, guest logons, mailslots, minimum dialect", "SMB 1 and guest access are gone; signing required both ways.", "Relay and tampering of SMB traffic stop.", "Get-SmbServerConfiguration; Get-SmbClientConfiguration", "Old NAS devices and scanners may need SMB signing support.");
            C("UserAccountControl", "UserAccountControl", "UAC prompts and the secure desktop", "Administrators are prompted on the secure desktop; standard users cannot elevate.", "Silent elevation is blocked.", "Start an elevated tool and observe the prompt.", "");
            C("WindowsFirewall", "WindowsFirewall", "Default actions, local rule merge and logging for all three profiles", "Inbound blocked by default; firewall logging on for each profile.", "Only allowed services are reachable; connections are logged.", "Get-NetFirewallProfile | Format-Table Name, Enabled, DefaultInboundAction, LogAllowed", "Allow the AD ports (LDAP, Kerberos, SMB, RPC) before enabling on a DC.");
            C("WindowsInstaller", "WindowsInstaller", "AlwaysInstallElevated, user control over installs", "Installers do not run with SYSTEM rights for standard users.", "Stops a well-known local privilege escalation.", "Registry value check", "");
            C("SAMPolicy", "SAM", "Lockout and password rules", "Longer passwords, lockout after repeated failures.", "Brute force and password spraying are slowed and visible.", "net accounts", "On a DC this is the domain policy from the Default Domain Policy.");

            // ---- audit subcategories ----
            A("Credential Validation", "Success and Failure", "Events 4774-4776 for every NTLM validation.", "Shows password attacks and which DC validated them.", "High volume on DCs; size the Security log.");
            A("Kerberos Authentication Service", "Success and Failure", "Events 4768/4771 for every TGT request.", "Shows pre-authentication failures and RC4 use.", "DC only.");
            A("Kerberos Service Ticket Operations", "Success and Failure", "Events 4769 for every service ticket.", "Shows Kerberoast-style ticket requests.", "DC only; very high volume.");
            A("Security Group Management", "Success", "Events 4728-4737 for group changes.", "Membership changes of privileged groups are recorded.", "");
            A("User Account Management", "Success and Failure", "Events 4720-4738 for account changes.", "Created, enabled and reset accounts are recorded.", "");
            A("Computer Account Management", "Success", "Events 4741-4743.", "New and changed computer accounts are recorded.", "DC only.");
            A("Other Account Management Events", "Success", "Events 4782/4793.", "Password hash access is recorded.", "");
            A("Directory Service Access", "Failure", "Event 4662 for denied directory access.", "Shows reconnaissance against the directory.", "DC only.");
            A("Directory Service Changes", "Success", "Events 5136-5141.", "Attribute changes in the directory are recorded with old and new value.", "DC only; needs a SACL on the objects.");
            A("Account Lockout", "Failure", "Event 4625 with lockout reason.", "Lockouts are recorded where they happen.", "");
            A("Group Membership", "Success", "Event 4627 at logon.", "Shows the groups a session had.", "");
            A("Logon", "Success and Failure", "Events 4624/4625.", "Every logon and failed logon is recorded.", "");
            A("Logoff", "Success", "Event 4634/4647.", "Session ends are recorded.", "");
            A("Other Logon/Logoff Events", "Success and Failure", "Events 4649, 4778-4780, 4800-4803.", "RDP session connects and screen locks are recorded.", "");
            A("Special Logon", "Success", "Event 4672.", "Logons with administrative privileges are recorded.", "");
            A("PNP Activity", "Success", "Event 6416.", "Plugged-in devices are recorded.", "");
            A("Process Creation", "Success", "Event 4688 for every new process.", "With command-line logging, the full process history is available.", "");
            A("Audit Policy Change", "Success", "Events 4719, 4907.", "Changes to auditing itself are recorded.", "");
            A("Authentication Policy Change", "Success", "Events 4706, 4713-4717.", "Trust and Kerberos policy changes are recorded.", "");
            A("Authorization Policy Change", "Success", "Events 4703, 4704.", "User right changes are recorded.", "");
            A("MPSSVC Rule-Level Policy Change", "Success and Failure", "Events 4944-4957.", "Firewall rule changes are recorded.", "");
            A("Other Policy Change Events", "Failure", "Events 5827/5828 and others.", "Netlogon secure channel denials are recorded.", "");
            A("Sensitive Privilege Use", "Success and Failure", "Events 4673/4674.", "Use of debug, backup and similar privileges is recorded.", "High volume.");
            A("Other System Events", "Success and Failure", "Events 5024-5035.", "Firewall service start and stop are recorded.", "");
            A("Security State Change", "Success", "Events 4608, 4616.", "Startup and time changes are recorded.", "");
            A("Security System Extension", "Success", "Events 4610, 4697.", "New authentication packages and services are recorded.", "");
            A("System Integrity", "Success and Failure", "Events 4612, 4615, 5038.", "Code integrity violations are recorded.", "");
            A("File Share", "Success and Failure", "Event 5140.", "Share access is recorded.", "");
            A("Detailed File Share", "Failure", "Event 5145.", "Denied access to files on shares is recorded.", "High volume when enabled for success.");
            A("Removable Storage", "Success and Failure", "Event 4663 for removable media.", "File access on removable media is recorded.", "");

            // ---- user rights ----
            U("SeBackupPrivilege", "Back up files and directories", "Administrators", "Only Administrators can read every file regardless of ACL.", "Backup operators cannot be used to read sensitive data.", "Backup software service accounts need this right: add them to the target list.");
            U("SeRestorePrivilege", "Restore files and directories", "Administrators", "Only Administrators can write every file regardless of ACL.", "Restores cannot be used to plant files.", "");
            U("SeShutdownPrivilege", "Shut down the system", "Administrators", "Only Administrators can shut the server down.", "Fewer accounts can take the server offline.", "");
            U("SeRemoteShutdownPrivilege", "Force shutdown from a remote system", "Administrators", "Remote shutdown only for Administrators.", "Fewer accounts can take the server offline.", "");
            U("SeSystemtimePrivilege", "Change the system time", "Administrators, LOCAL SERVICE", "Only Administrators and LOCAL SERVICE can set the clock.", "Kerberos and log time cannot be shifted by other accounts.", "On a DC the time service runs as LOCAL SERVICE and keeps the right.");
            U("SeTimeZonePrivilege", "Change the time zone", "Administrators, LOCAL SERVICE", "Time zone changes need administrator rights.", "", "");
            U("SeAuditPrivilege", "Generate security audits", "LOCAL SERVICE, NETWORK SERVICE", "Only the two service identities can write audit events.", "Fake audit events cannot be written by applications.", "IIS application pools and the print spooler add their own SIDs here; remove IIS from a DC rather than keep them.");
            U("SeDebugPrivilege", "Debug programs", "Administrators", "Only Administrators can debug other processes.", "Reading LSASS memory needs administrator rights.", "");
            U("SeLoadDriverPrivilege", "Load and unload device drivers", "Administrators", "Only Administrators can load drivers.", "Kernel code cannot be loaded by other accounts.", "");
            U("SeTakeOwnershipPrivilege", "Take ownership of files or other objects", "Administrators", "Only Administrators can take ownership.", "", "");
            U("SeProfileSingleProcessPrivilege", "Profile single process", "Administrators", "", "", "");
            U("SeManageVolumePrivilege", "Perform volume maintenance tasks", "Administrators", "Only Administrators can open volumes directly.", "Raw disk access is limited.", "SQL Server service accounts often hold this right.");
            U("SeCreatePagefilePrivilege", "Create a pagefile", "Administrators", "", "", "");
            U("SeSystemEnvironmentPrivilege", "Modify firmware environment values", "Administrators", "", "", "");
            U("SeImpersonatePrivilege", "Impersonate a client after authentication", "Administrators, LOCAL SERVICE, NETWORK SERVICE, SERVICE", "Standard default list.", "Potato-style escalations need this right.", "IIS and SQL service accounts usually hold it through SERVICE.");
            U("SeTcbPrivilege", "Act as part of the operating system", "(no one)", "No account can act as part of the OS.", "", "");
            U("SeCreateTokenPrivilege", "Create a token object", "(no one)", "", "", "");
            U("SeCreatePermanentPrivilege", "Create permanent shared objects", "(no one)", "", "", "");
            U("SeLockMemoryPrivilege", "Lock pages in memory", "(no one)", "", "", "SQL Server may need this right on member servers.");
            U("SeEnableDelegationPrivilege", "Enable computer and user accounts to be trusted for delegation", "Administrators", "Only Administrators can set delegation.", "Delegation cannot be granted by other accounts.", "DC only.");
            U("SeMachineAccountPrivilege", "Add workstations to domain", "Administrators", "Only Administrators can join computers.", "Users cannot create computer accounts.", "DC only; ms-DS-MachineAccountQuota should be 0 as well.");
            U("SeDenyNetworkLogonRight", "Deny access to this computer from the network", "Guests", "Guests cannot connect over the network.", "", "Baselines add Local account and member of Administrators group on member servers; not on DCs.");
            U("SeDenyBatchLogonRight", "Deny log on as a batch job", "Guests", "", "", "");
            U("SeDenyServiceLogonRight", "Deny log on as a service", "Guests", "", "", "");
            U("SeDenyInteractiveLogonRight", "Deny log on locally", "Guests", "", "", "");
            U("SeDenyRemoteInteractiveLogonRight", "Deny log on through Remote Desktop Services", "Guests", "", "", "");

            // ---- account policy ----
            S("MinimumPasswordLength", "Minimum password length", "14", "New passwords need 14 characters.", "Short passwords disappear over time.");
            S("PasswordHistorySize", "Enforce password history", "24", "The last 24 passwords cannot be reused.", "");
            S("MaximumPasswordAge", "Maximum password age", "365 or less, not 0", "Passwords expire.", "");
            S("MinimumPasswordAge", "Minimum password age", "1", "A password cannot be changed twice on one day.", "Stops cycling through the history in minutes.");
            S("PasswordComplexity", "Password must meet complexity requirements", "Enabled", "Three of four character classes required.", "");
            S("ClearTextPassword", "Store passwords using reversible encryption", "Disabled", "", "Passwords are never stored recoverable.");
            S("LockoutBadCount", "Account lockout threshold", "10", "Ten failed attempts lock the account.", "Password spraying is slowed and visible.");
            S("LockoutDuration", "Account lockout duration", "15", "Locked accounts unlock after 15 minutes.", "");
            S("ResetLockoutCount", "Reset account lockout counter after", "15", "", "");
            S("AllowAdministratorLockout", "Allow Administrator account lockout", "Enabled", "The built-in Administrator can be locked out at the console too.", "");

            // ---- registry values: credentials, LSA, Kerberos ----
            R(@"Policies\Microsoft\Windows\System\RunAsPPL", "LSA protection (policy), without UEFI lock", "2", "DWORD", "LSASS starts as a protected process after a restart.", "Credentials in LSASS memory cannot be read by tools, even as administrator.", "Unsigned LSA plug-ins, authentication packages and some smart-card middleware fail to load.", "Get-WinEvent -LogName System -FilterXPath \"*[System[Provider[@Name='Microsoft-Windows-Wininit'] and EventID=12]]\" -MaxEvents 1", "Restart needed; audit mode first via Lsa\\RunAsPPL audit.");
            R(@"Control\Lsa\RunAsPPL", "LSA protection (live value)", "1", "DWORD", "LSASS runs protected.", "Credentials in LSASS memory cannot be read.", "As above.", "Get-WinEvent -LogName System -FilterXPath \"*[System[Provider[@Name='Microsoft-Windows-Wininit'] and EventID=12]]\" -MaxEvents 1", "Restart needed.");
            R(@"CredentialsDelegation\AllowProtectedCreds", "Protected credential delegation (Remote Credential Guard)", "1", "DWORD", "RDP clients can use Remote Credential Guard to this host.", "Credentials do not land on the remote host.", "None for normal RDP.", "Connect with mstsc /remoteGuard", "");
            R(@"Policies\Microsoft\Windows\System\AllowCustomSSPsAPs", "Block custom SSPs and APs in LSASS", "0", "DWORD", "Third-party security packages cannot register in LSASS.", "Stops credential-stealing SSP injection.", "Third-party SSO or smart-card packages break.", "Get-ItemProperty HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa -Name 'Security Packages'", "");
            R(@"Control\Lsa\LmCompatibilityLevel", "LAN Manager authentication level", "5", "DWORD", "Only NTLMv2; LM and NTLMv1 are refused.", "Stops the weakest authentication protocols.", "Very old devices that only speak NTLMv1 fail.", "Get-WinEvent Security | event 4624 with LmPackageName = NTLM V1 before enabling", "");
            R(@"Control\Lsa\MSV1_0\NTLMMinClientSec", "Minimum session security for NTLM SSP clients", "537395200", "DWORD", "Requires NTLMv2 session security and 128-bit encryption.", "", "Clients that cannot do 128-bit fail.", "Registry value check", "");
            R(@"Control\Lsa\MSV1_0\NTLMMinServerSec", "Minimum session security for NTLM SSP servers", "537395200", "DWORD", "Requires NTLMv2 session security and 128-bit encryption.", "", "", "Registry value check", "");
            R(@"Control\Lsa\RestrictAnonymous", "No anonymous enumeration of shares", "1", "DWORD", "Anonymous sessions cannot list shares.", "Reconnaissance is harder.", "", "net view \\\\server from an anonymous session must fail", "");
            R(@"Control\Lsa\RestrictAnonymousSAM", "No anonymous enumeration of SAM accounts", "1", "DWORD", "Anonymous sessions cannot list accounts.", "", "", "Registry value check", "");
            R(@"Control\Lsa\EveryoneIncludesAnonymous", "Everyone permissions do not apply to anonymous", "0", "DWORD", "Anonymous users are not part of Everyone.", "", "", "Registry value check", "");
            R(@"Control\Lsa\NoLMHash", "Do not store LAN Manager hash", "1", "DWORD", "LM hashes are no longer stored at the next password change.", "The weakest hash disappears.", "", "Registry value check", "");
            R(@"Control\Lsa\LimitBlankPasswordUse", "Limit blank passwords to console logon", "1", "DWORD", "Accounts with an empty password cannot log on over the network.", "", "", "Registry value check", "");
            R(@"Control\Lsa\RestrictRemoteSAM", "Restrict remote SAM calls to Administrators", "O:BAG:BAD:(A;;RC;;;BA)", "SZ", "Only Administrators can enumerate local accounts remotely.", "Blocks SAM-based reconnaissance (SAMR).", "", "Registry value check", "");
            R(@"Control\Lsa\DisableDomainCreds", "Do not allow storage of network credentials", "1", "DWORD", "Credential Manager cannot store domain credentials.", "", "Scheduled tasks or mapped drives that rely on saved credentials fail.", "cmdkey /list", "");
            R(@"Control\Lsa\UseMachineId", "Allow Local System to use computer identity for NTLM", "1", "DWORD", "Services as SYSTEM authenticate with the computer account instead of anonymously.", "", "", "Registry value check", "");
            R(@"MSV1_0\AllowNullSessionFallback", "No NULL session fallback for Local System", "0", "DWORD", "", "", "", "Registry value check", "");
            R(@"Control\Lsa\SCENoApplyLegacyAuditPolicy", "Force advanced audit policy over legacy settings", "1", "DWORD", "Advanced audit subcategories win over the nine legacy categories.", "The audit configuration you set is the one that applies.", "", "auditpol /get /category:*", "");
            R(@"Policies\System\Kerberos\Parameters\SupportedEncryptionTypes", "Kerberos encryption types", "2147483640", "DWORD", "AES128, AES256 and future types; RC4 and DES refused.", "RC4 tickets, the basis of Kerberoast cracking, disappear.", "Accounts and trusts still on RC4 fail; check msDS-SupportedEncryptionTypes first.", "Get-WinEvent Security event 4769 TicketEncryptionType 0x17 before enabling", "Check every trust and service account.");
            R(@"Kerberos\Parameters\PKInitHashAlgorithmConfiguration", "PKINIT hash algorithm configuration", "1", "DWORD", "SHA-1 is no longer accepted for PKINIT.", "Certificate logon uses SHA-256 or better.", "Smart-card logon with SHA-1 certificates fails.", "Registry value check", "");
            R(@"CredSSP\Parameters\AllowEncryptionOracle", "CredSSP encryption oracle remediation", "0", "DWORD", "Unpatched CredSSP peers are refused.", "Closes CVE-2018-0886 downgrade.", "Old unpatched clients cannot RDP in.", "Registry value check", "");
            R(@"Netlogon\Parameters\RequireSignOrSeal", "Netlogon: digitally encrypt or sign secure channel data (always)", "1", "DWORD", "The secure channel must be signed or sealed.", "Netlogon spoofing is blocked.", "", "nltest /sc_verify:domain", "");
            R(@"Netlogon\Parameters\SealSecureChannel", "Netlogon: encrypt secure channel data (when possible)", "1", "DWORD", "", "", "", "nltest /sc_query:domain", "");
            R(@"Netlogon\Parameters\SignSecureChannel", "Netlogon: sign secure channel data (when possible)", "1", "DWORD", "", "", "", "nltest /sc_query:domain", "");
            R(@"Netlogon\Parameters\RequireStrongKey", "Netlogon: require strong session key", "1", "DWORD", "128-bit session keys required.", "", "NT 4 style trusts fail.", "Registry value check", "");
            R(@"Netlogon\Parameters\DisablePasswordChange", "Netlogon: machine password changes allowed", "0", "DWORD", "The machine password rotates.", "", "", "nltest /sc_change_pwd:domain", "");
            R(@"Netlogon\Parameters\MaximumPasswordAge", "Netlogon: maximum machine account password age", "30", "DWORD", "Machine passwords rotate every 30 days.", "", "", "Registry value check", "");

            // ---- registry values: SMB ----
            R(@"LanmanWorkstation\Parameters\RequireSecuritySignature", "SMB client: require signing", "1", "DWORD", "Outbound SMB connections need a signing server.", "Relay of this server's SMB traffic is blocked.", "Shares on devices without signing support become unreachable.", "Get-SmbClientConfiguration | Select RequireSecuritySignature", "Server 2025+ already requires outbound signing by default.");
            R(@"LanmanWorkstation\Parameters\EnableSecuritySignature", "SMB client: enable signing", "1", "DWORD", "Signing offered to servers.", "", "Ignored for SMB 2 and later.", "Get-SmbClientConfiguration | Select EnableSecuritySignature", "");
            R(@"LanmanServer\Parameters\RequireSecuritySignature", "SMB server: require signing", "1", "DWORD", "Clients must sign.", "Relay to this server is blocked.", "Old clients and scanners without signing fail.", "Get-SmbServerConfiguration | Select RequireSecuritySignature", "Default on DCs since the beginning.");
            R(@"LanmanServer\Parameters\EnableSecuritySignature", "SMB server: enable signing", "1", "DWORD", "", "", "Ignored for SMB 2 and later.", "Get-SmbServerConfiguration | Select EnableSecuritySignature", "");
            R(@"LanmanServer\Parameters\SMB1", "SMB 1 server disabled", "0", "DWORD", "SMB 1 is not served.", "Removes the protocol of WannaCry-era attacks.", "SMB 1-only clients fail.", "Get-SmbServerConfiguration | Select EnableSMB1Protocol", "");
            R(@"LanmanWorkstation\AllowInsecureGuestAuth", "No insecure guest logons", "0", "DWORD", "The client refuses unauthenticated guest access to shares.", "Stops silent fallback to guest on rogue servers.", "Consumer NAS devices with guest shares become unreachable.", "Get-SmbClientConfiguration | Select EnableInsecureGuestLogons", "");
            R(@"LanmanServer\Parameters\RestrictNullSessAccess", "Restrict anonymous access to named pipes and shares", "1", "DWORD", "", "", "", "Registry value check", "");
            R(@"LanmanServer\Parameters\NullSessionPipes", "Named pipes accessible anonymously", "(empty)", "MULTI", "No pipe is open to anonymous callers.", "", "", "Registry value check", "");
            R(@"LanmanServer\Parameters\NullSessionShares", "Shares accessible anonymously", "(empty)", "MULTI", "", "", "", "Registry value check", "");
            R(@"LanmanServer\Parameters\EnableMailslots", "Mailslots disabled", "0", "DWORD", "The legacy mailslot transport is off.", "", "NetBIOS browser and very old logon scripts fail.", "Get-SmbServerConfiguration | Select EnableMailslots", "");
            R(@"LanmanServer\Parameters\AutoDisconnect", "Idle session disconnect", "15", "DWORD", "Idle SMB sessions are dropped after 15 minutes.", "", "", "Get-SmbServerConfiguration | Select AutoDisconnectTimeout", "");
            R(@"LanmanServer\Parameters\EnableForcedLogOff", "Disconnect clients when logon hours expire", "1", "DWORD", "", "", "", "Registry value check", "");
            R(@"LanmanServer\Parameters\EncryptData", "SMB server: encrypt data", "1", "DWORD", "All shares are encrypted in transit.", "SMB contents cannot be read on the wire.", "SMB 2 clients cannot connect unless RejectUnencryptedAccess is 0.", "Get-SmbServerConfiguration | Select EncryptData", "");
            R(@"LanmanWorkstation\Parameters\RequireEncryption", "SMB client: require encryption", "1", "DWORD", "The client only connects to encrypting servers.", "", "Most servers cannot be reached.", "Get-SmbClientConfiguration | Select RequireEncryption", "Too strict for a DC in a mixed estate.");

            // ---- registry values: networking ----
            R(@"DNSClient\EnableMulticast", "LLMNR disabled", "0", "DWORD", "Names are resolved by DNS only.", "LLMNR poisoning (Responder) no longer works.", "Hosts that exist only via LLMNR are not found.", "Resolve-DnsName -Name nosuchhost -LlmnrOnly must fail", "");
            R(@"NetBT\Parameters\NodeType", "NetBIOS node type: P-node", "2", "DWORD", "NetBIOS names are resolved via WINS only, never broadcast.", "NBT-NS poisoning no longer works.", "Legacy applications that browse by broadcast fail.", "ipconfig /all | Select-String 'Node Type'", "");
            R(@"NetBT\Parameters\NoNameReleaseOnDemand", "NetBIOS: ignore name release requests", "1", "DWORD", "", "Name release attacks fail.", "", "Registry value check", "");
            R(@"WinHttpAutoProxySvc\Start", "WinHTTP Web Proxy Auto-Discovery service disabled", "4", "DWORD", "WPAD is not used.", "WPAD spoofing fails.", "Applications that need proxy auto-detection fail.", "Get-Service WinHttpAutoProxySvc", "");
            R(@"Tcpip\Parameters\EnableICMPRedirect", "ICMP redirects ignored", "0", "DWORD", "Routing table is not changed by ICMP redirects.", "Route injection fails.", "", "Registry value check", "");
            R(@"Tcpip\Parameters\DisableIPSourceRouting", "IPv4 source routing disabled", "2", "DWORD", "Source-routed packets are dropped.", "", "", "Registry value check", "");
            R(@"Tcpip6\Parameters\DisableIPSourceRouting", "IPv6 source routing disabled", "2", "DWORD", "", "", "", "Registry value check", "");
            R(@"Tcpip\Parameters\PerformRouterDiscovery", "Router discovery disabled", "0", "DWORD", "", "Rogue router advertisements are ignored.", "", "Registry value check", "");
            R(@"Tcpip\Parameters\KeepAliveTime", "TCP keep-alive time", "300000", "DWORD", "Dead connections are detected after 5 minutes.", "", "", "Registry value check", "");
            R(@"Network Connections\NC_AllowNetBridge_NLA", "No network bridge", "0", "DWORD", "", "", "", "Registry value check", "");
            R(@"Network Connections\NC_ShowSharedAccessUI", "No Internet Connection Sharing", "0", "DWORD", "", "", "", "Registry value check", "");
            R(@"Network Connections\NC_StdDomainUserSetLocation", "Users cannot change network location", "1", "DWORD", "", "", "", "Registry value check", "");
            R(@"WcmSvc\GroupPolicy\fMinimizeConnections", "Minimize simultaneous connections", "3", "DWORD", "", "", "", "Registry value check", "");

            // ---- registry values: misc hardening ----
            R(@"Setup\RecoveryConsole\SetCommand", "Recovery console: allow floppy copy and access to all drives", "0", "DWORD", "Recovery console (legacy) cannot copy files to removable media. The value also lets MSHardenedPolicyEval finish: when it is missing, the evaluation stops with status 0x1F.", "Evaluation completes; one more hardened value is in place.", "None on a modern server; the Recovery Console no longer exists.", "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Setup\\RecoveryConsole' -Name SetCommand", ""); checks[checks.Count - 1].Source = ART;
            R(@"Setup\RecoveryConsole\SecurityLevel", "Recovery console: automatic administrative logon", "0", "DWORD", "", "", "", "Registry value check", "");
            R(@"Policies\System\EnableMPR", "MPR notifications disabled", "0", "DWORD", "Network providers no longer receive logon credentials through MPR.", "Stops credential capture by a malicious network provider DLL.", "Third-party network providers that need logon notification break.", "Registry value check", "");
            R(@"Winlogon\AllocateDASD", "Allowed to format and eject removable media", "0", "SZ", "Only Administrators can format or eject removable media.", "", "", "Registry value check", "");
            R(@"Wsearch\Start", "Windows Search service disabled", "4", "DWORD", "Windows Search does not run.", "One less service and indexer on a server.", "Searching Start menu or file contents becomes slow.", "Get-Service WSearch", "");
            R(@"Rpc\RestrictRemoteClients", "RPC: restrict unauthenticated clients", "1", "DWORD", "Anonymous RPC calls are refused by the endpoint mapper.", "", "Applications using anonymous RPC fail.", "Registry value check", "");
            R(@"Rpc\EnableAuthEpResolution", "RPC: authenticated endpoint mapper", "1", "DWORD", "", "", "", "Registry value check", "");
            R(@"Memory Management\ClearPageFileAtShutdown", "Clear page file at shutdown", "1", "DWORD", "Shutdown takes longer.", "Secrets swapped to disk are wiped.", "Slow shutdown with large page files.", "Registry value check", "");
            R(@"Session Manager\ProtectionMode", "Strengthen default permissions of internal system objects", "1", "DWORD", "", "", "", "Registry value check", "");
            R(@"Session Manager\SafeDllSearchMode", "Safe DLL search mode", "1", "DWORD", "System folders are searched before the current folder.", "DLL planting in working folders fails.", "", "Registry value check", "");
            R(@"Winlogon\ScRemoveOption", "Smart card removal behaviour", "1", "SZ", "The session locks when the card is removed.", "", "", "Registry value check", "");
            R(@"Policies\System\EnableCdp", "Connected Devices Platform disabled", "0", "DWORD", "", "", "", "Registry value check", "");

            // ---- registry values: AutoPlay / MotW ----
            R(@"Policies\Explorer\NoDriveTypeAutoRun", "AutoPlay off for all drives", "255", "DWORD", "No drive type triggers AutoPlay.", "Media cannot start code.", "", "Registry value check", "");
            R(@"Policies\Explorer\NoAutorun", "Default AutoRun behaviour: do not execute", "1", "DWORD", "autorun.inf is never executed.", "", "", "Registry value check", "");
            R(@"Explorer\NoAutoplayfornonVolume", "No AutoPlay for non-volume devices", "1", "DWORD", "Cameras and MTP devices do not trigger AutoPlay.", "", "", "Registry value check", "");
            R(@"Attachments\SaveZoneInformation", "Keep zone information (Mark of the Web)", "2", "DWORD", "Downloaded files keep their zone mark.", "SmartScreen and Office protected view keep working on them.", "", "Get-Item file -Stream Zone.Identifier", "");
            R(@"Attachments\ScanWithAntiVirus", "Notify antivirus about attachments", "3", "DWORD", "", "", "", "Registry value check", "");
            R(@"Attachments\HideZoneInfoOnProperties", "Users cannot remove the zone mark", "1", "DWORD", "The Unblock button is hidden.", "", "", "Registry value check", "");

            // ---- registry values: event log ----
            R(@"EventLog\Application\MaxSize", "Application log size", "32768", "DWORD", "Log grows to 32 MB.", "More history kept.", "Disk space.", "Get-WinEvent -ListLog Application | Select MaximumSizeInBytes", "");
            R(@"EventLog\Security\MaxSize", "Security log size", "196608", "DWORD", "Log grows to 192 MB.", "Audit history survives longer.", "Disk space.", "Get-WinEvent -ListLog Security | Select MaximumSizeInBytes", "DCs should forward the Security log; size it larger.");
            R(@"EventLog\System\MaxSize", "System log size", "32768", "DWORD", "Log grows to 32 MB.", "", "", "Get-WinEvent -ListLog System | Select MaximumSizeInBytes", "");
            R(@"EventLog\Setup\MaxSize", "Setup log size", "32768", "DWORD", "", "", "", "Get-WinEvent -ListLog Setup | Select MaximumSizeInBytes", "");
            R(@"\Retention", "Log retention: overwrite as needed", "0", "SZ", "Old events are overwritten when the log is full.", "The log never stops recording.", "", "Get-WinEvent -ListLog Security | Select LogMode", "Passes while not set, as the article shows.");
            R(@"Audit\ProcessCreationIncludeCmdLine_Enabled", "Command line in process creation events", "1", "DWORD", "Event 4688 carries the full command line.", "Scripts and tools can be reconstructed.", "Passwords passed on command lines land in the log.", "Get-WinEvent Security event 4688 and look for 'Process Command Line'", "");
            R(@"EventLog\Security\RestrictGuestAccess", "Security log: no guest access", "1", "DWORD", "", "", "", "Registry value check", "");

            // ---- registry values: exploit mitigations ----
            R(@"KernelShadowStacks\Enabled", "Kernel-mode hardware-enforced stack protection", "1", "DWORD", "Kernel shadow stacks on (needs CET CPU and VBS).", "Kernel ROP exploits fail.", "Incompatible drivers stop loading.", "Get-ComputerInfo | Select DeviceGuardSecurityServicesRunning", "");
            R(@"Kernel DMA Protection\DeviceEnumerationPolicy", "Kernel DMA protection: block incompatible devices", "0", "DWORD", "DMA-capable devices without driver support are blocked until logon.", "DMA attacks over Thunderbolt/PCIe fail.", "Some docking stations need a logged-on user first.", "msinfo32: Kernel DMA Protection", "");
            R(@"Explorer\NoDataExecutionPrevention", "DEP for Explorer", "0", "DWORD", "", "", "", "Registry value check", "");
            R(@"Explorer\NoHeapTerminationOnCorruption", "Heap termination on corruption", "0", "DWORD", "", "", "", "Registry value check", "");
            R(@"Image File Execution Options\DisableExceptionChainValidation", "SEHOP enabled", "0", "DWORD", "Structured exception handler overwrite protection is on.", "", "", "Registry value check", "");
            R(@"DeviceGuard\EnableVirtualizationBasedSecurity", "Virtualization-based security", "1", "DWORD", "VBS on (Hyper-V hypervisor).", "Credential Guard and HVCI become possible.", "Nested virtualization and some drivers conflict.", "Get-ComputerInfo | Select DeviceGuardSecurityServicesRunning", "Credential Guard is not supported on DCs.");
            R(@"DeviceGuard\HypervisorEnforcedCodeIntegrity", "Memory integrity (HVCI)", "1", "DWORD", "Kernel code must be signed and compatible.", "Unsigned kernel code cannot run.", "Old drivers fail.", "Get-ComputerInfo | Select DeviceGuardCodeIntegrityPolicyEnforcementStatus", "");
            R(@"Winlogon\EnableSecureBoot", "Winlogon: signed code only", "1", "DWORD", "", "", "", "Registry value check", "");

            // ---- registry values: group policy ----
            R(@"{827D319E-6EAC-11D2-A4EA-00C04F79F83A}\NoBackgroundPolicy", "Security policy: background processing", "0", "DWORD", "Security settings are refreshed in the background.", "", "", "gpupdate /force; Group Policy Operational log", "");
            R(@"{827D319E-6EAC-11D2-A4EA-00C04F79F83A}\NoGPOListChanges", "Security policy: process even if unchanged", "0", "DWORD", "Security settings are reapplied every refresh.", "Local tampering is reverted within 90 minutes.", "", "Registry value check", "");
            R(@"Policies\Microsoft\Windows\System\DisableBkGndGroupPolicy", "Background Group Policy refresh on", "0", "DWORD", "", "", "", "Registry value check", "");

            // ---- registry values: interactive logon ----
            R(@"Policies\System\DisableCAD", "Require Ctrl+Alt+Del", "0", "DWORD", "The secure attention sequence is required before logon.", "Fake logon screens cannot capture the password.", "", "Observe the logon screen", "");
            R(@"Policies\System\DontDisplayLastUserName", "Do not display last signed-in user", "1", "DWORD", "The user name field is empty at logon.", "Account names are not leaked at the console.", "", "Observe the logon screen", "");
            R(@"Policies\System\DontDisplayLockedUserId", "Locked session shows no user details", "3", "DWORD", "", "", "", "Observe a locked session", "");
            R(@"Policies\System\InactivityTimeoutSecs", "Machine inactivity limit", "900", "DWORD", "The console locks after 15 minutes idle.", "Unattended sessions close.", "", "Wait 15 minutes", "");
            R(@"Policies\System\LegalNoticeCaption", "Logon banner title", "(any non-empty text)", "SZ", "A notice is shown before logon.", "Legal basis for monitoring.", "", "Observe the logon screen", "");
            R(@"Policies\System\LegalNoticeText", "Logon banner text", "(any non-empty text)", "SZ", "", "", "", "Observe the logon screen", "");
            R(@"Winlogon\CachedLogonsCount", "Cached domain logons", "4", "SZ", "At most 4 domain logons are cached.", "Fewer cached verifiers to crack offline.", "", "Registry value check", "DCs do not cache logons.");
            R(@"Winlogon\PasswordExpiryWarning", "Password expiry warning", "14", "DWORD", "", "", "", "Registry value check", "");
            R(@"Personalization\NoLockScreenCamera", "No camera on the lock screen", "1", "DWORD", "", "", "", "Registry value check", "");
            R(@"Personalization\NoLockScreenSlideshow", "No slideshow on the lock screen", "1", "DWORD", "", "", "", "Registry value check", "");
            R(@"Policies\System\BlockUserFromShowingAccountDetailsOnSignin", "No account details at sign-in", "1", "DWORD", "", "", "", "Registry value check", "");
            R(@"Policies\System\EnumerateLocalUsers", "Do not enumerate local users at logon", "0", "DWORD", "", "", "", "Registry value check", "");
            R(@"Policies\System\DisableLockScreenAppNotifications", "No app notifications on the lock screen", "1", "DWORD", "", "", "", "Registry value check", "");
            R(@"Policies\System\ScForceOption", "Smart card required for interactive logon", "1", "DWORD", "Console and RDP logon need a smart card.", "Passwords cannot be used interactively.", "Break-glass accounts without cards are locked out of the console.", "Observe the logon screen", "Only where every administrator has a card.");

            // ---- registry values: remote desktop ----
            R(@"Terminal Services\UserAuthentication", "RDP: Network Level Authentication required", "1", "DWORD", "Clients authenticate before a session starts.", "Pre-authentication attacks on RDP fail.", "Very old RDP clients fail.", "Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name UserAuthentication", "");
            R(@"Terminal Services\SecurityLayer", "RDP: TLS security layer", "2", "DWORD", "RDP uses TLS.", "", "", "Registry value check", "");
            R(@"Terminal Services\MinEncryptionLevel", "RDP: high encryption", "3", "DWORD", "128-bit encryption required.", "", "", "Registry value check", "");
            R(@"Terminal Services\fEncryptRPCTraffic", "RDP: encrypt RPC traffic", "1", "DWORD", "", "", "", "Registry value check", "");
            R(@"Terminal Services\fPromptForPassword", "RDP: always prompt for password", "1", "DWORD", "Saved passwords in RDP files are ignored.", "", "", "Connect with a saved password", "");
            R(@"Terminal Services\fDisableCdm", "RDP: no drive redirection", "1", "DWORD", "Client drives are not mapped into the session.", "Files cannot be moved in or out over RDP.", "Administrators who copy tools over RDP need another path.", "Connect with mstsc and check This PC", "");
            R(@"Terminal Services\fDisableClip", "RDP: no clipboard redirection", "1", "DWORD", "No clipboard between client and session.", "", "Copy and paste of commands over RDP stops.", "Connect and paste", "");
            R(@"Terminal Services\fDisableLPT", "RDP: no LPT redirection", "1", "DWORD", "", "", "", "Registry value check", "");
            R(@"Terminal Services\fDisablePNPRedir", "RDP: no Plug and Play redirection", "1", "DWORD", "", "", "", "Registry value check", "");
            R(@"Terminal Services\DisablePasswordSaving", "RDP: no password saving", "1", "DWORD", "", "", "", "Registry value check", "");
            R(@"Terminal Services\fAllowToGetHelp", "Remote Assistance off", "0", "DWORD", "Nobody can be invited to the session.", "", "", "Registry value check", "");
            R(@"Terminal Services\fAllowUnsolicited", "Unsolicited Remote Assistance off", "0", "DWORD", "", "", "", "Registry value check", "");
            R(@"Terminal Services\MaxIdleTime", "RDP: idle session limit", "900000", "DWORD", "Idle sessions disconnect after 15 minutes.", "", "", "qwinsta", "");
            R(@"Terminal Services\MaxDisconnectionTime", "RDP: disconnected session limit", "60000", "DWORD", "Disconnected sessions end after 1 minute.", "", "Long-running console jobs in disconnected sessions end.", "qwinsta", "");

            // ---- registry values: WinRM ----
            R(@"WinRM\Client\AllowBasic", "WinRM client: no Basic authentication", "0", "DWORD", "", "Credentials cannot be sent Base64-encoded.", "", "winrm get winrm/config/client/auth", "");
            R(@"WinRM\Client\AllowDigest", "WinRM client: no Digest authentication", "0", "DWORD", "", "", "", "winrm get winrm/config/client/auth", "");
            R(@"WinRM\Client\AllowUnencryptedTraffic", "WinRM client: no unencrypted traffic", "0", "DWORD", "", "", "", "winrm get winrm/config/client", "");
            R(@"WinRM\Service\AllowBasic", "WinRM service: no Basic authentication", "0", "DWORD", "", "", "Some non-Windows management tools use Basic over HTTPS.", "winrm get winrm/config/service/auth", "");
            R(@"WinRM\Service\AllowUnencryptedTraffic", "WinRM service: no unencrypted traffic", "0", "DWORD", "", "", "", "winrm get winrm/config/service", "");
            R(@"WinRM\Service\DisableRunAs", "WinRM service: no RunAs credentials", "1", "DWORD", "Stored RunAs credentials for plug-ins are refused.", "", "", "winrm get winrm/config/service", "");

            // ---- registry values: UAC ----
            R(@"Policies\System\EnableLUA", "UAC: Admin Approval Mode on", "1", "DWORD", "Administrators run with a filtered token until they elevate.", "Silent use of administrator rights is blocked.", "", "Start an elevated tool", "");
            R(@"Policies\System\ConsentPromptBehaviorAdmin", "UAC: prompt administrators for consent on the secure desktop", "2", "DWORD", "Every elevation asks.", "", "", "Start an elevated tool", "");
            R(@"Policies\System\ConsentPromptBehaviorUser", "UAC: standard users cannot elevate", "0", "DWORD", "Elevation requests by standard users are denied.", "", "A standard user can no longer type an administrator's name and password to elevate.", "Start an elevated tool as a standard user", "");
            R(@"Policies\System\PromptOnSecureDesktop", "UAC: prompt on the secure desktop", "1", "DWORD", "The prompt cannot be spoofed by other windows.", "", "", "Observe the prompt", "");
            R(@"Policies\System\EnableInstallerDetection", "UAC: detect installers", "1", "DWORD", "", "", "", "Registry value check", "");
            R(@"Policies\System\EnableSecureUIAPaths", "UAC: UIAccess only from secure locations", "1", "DWORD", "", "", "", "Registry value check", "");
            R(@"Policies\System\EnableVirtualization", "UAC: virtualize file and registry writes", "1", "DWORD", "", "", "", "Registry value check", "");
            R(@"Policies\System\FilterAdministratorToken", "UAC: Admin Approval Mode for the built-in Administrator", "1", "DWORD", "The built-in Administrator is prompted too.", "", "After a restart, programs of the built-in Administrator run without administrator rights on this server until they are elevated, this app too. Where Run as administrator is blocked, manage the server from another one.", "Registry value check", "");
            R(@"Policies\System\EnableUIADesktopToggle", "UAC: no UIAccess without secure desktop", "0", "DWORD", "", "", "", "Registry value check", "");

            // ---- registry values: firewall (three profiles) ----
            foreach (string prof in new string[] { "DomainProfile", "PrivateProfile", "PublicProfile" })
            {
                string p = prof.Replace("Profile", "");
                R(@"WindowsFirewall\" + prof + @"\EnableFirewall", "Firewall on (" + p + ")", "1", "DWORD", "The profile filters traffic.", "", "", "Get-NetFirewallProfile -Name " + p, "");
                R(@"WindowsFirewall\" + prof + @"\DefaultInboundAction", "Inbound blocked by default (" + p + ")", "1", "DWORD", "Unlisted inbound connections are dropped.", "Only allowed services are reachable.", "Missing rules cut services off.", "Get-NetFirewallProfile -Name " + p + " | Select DefaultInboundAction", "Allow AD ports first.");
                R(@"WindowsFirewall\" + prof + @"\DefaultOutboundAction", "Outbound allowed by default (" + p + ")", "0", "DWORD", "", "", "", "Get-NetFirewallProfile -Name " + p, "");
                R(@"WindowsFirewall\" + prof + @"\DisableNotifications", "No firewall notifications (" + p + ")", "1", "DWORD", "", "", "", "Registry value check", "");
                R(@"WindowsFirewall\" + prof + @"\AllowLocalPolicyMerge", "Local rules merged (" + p + ")", p == "Public" ? "0" : "1", "DWORD", p == "Public" ? "Local rules are ignored; only policy rules apply." : "Local rules still apply.", "", "", "Get-NetFirewallProfile -Name " + p + " | Select AllowLocalFirewallRules", "");
                R(@"WindowsFirewall\" + prof + @"\AllowLocalIPsecPolicyMerge", "Local IPsec rules merged (" + p + ")", p == "Public" ? "0" : "1", "DWORD", "", "", "", "Registry value check", "");
                R(@"WindowsFirewall\" + prof + @"\Logging\LogFilePath", "Firewall log path (" + p + ")", @"%SystemRoot%\System32\logfiles\firewall\" + p.ToLowerInvariant() + "fw.log", "SZ", "", "", "", "Get-NetFirewallProfile -Name " + p + " | Select LogFileName", "");
                R(@"WindowsFirewall\" + prof + @"\Logging\LogFileSize", "Firewall log size (" + p + ")", "16384", "DWORD", "", "", "", "Registry value check", "");
                R(@"WindowsFirewall\" + prof + @"\Logging\LogDroppedPackets", "Log dropped packets (" + p + ")", "1", "DWORD", "Blocked connections are written to the firewall log.", "Evidence of scans and misconfigured rules.", "", "Get-Content $env:SystemRoot\\System32\\logfiles\\firewall\\" + p.ToLowerInvariant() + "fw.log -Tail 5", "");
                R(@"WindowsFirewall\" + prof + @"\Logging\LogSuccessfulConnections", "Log allowed connections (" + p + ")", "1", "DWORD", "Allowed connections are logged too.", "", "Large log on busy servers.", "Registry value check", "");
            }

            // ---- registry values: printing, SmartScreen, installer, PowerShell, telemetry, AppCompat, crypto ----
            R(@"PointAndPrint\RestrictDriverInstallationToAdministrators", "Point and Print: only administrators install drivers", "1", "DWORD", "Users cannot install printer drivers.", "PrintNightmare class blocked.", "Users need an administrator to add printers.", "Add a printer as a standard user", "");
            R(@"PointAndPrint\NoWarningNoElevationOnInstall", "Point and Print: warn and elevate on install", "0", "DWORD", "", "", "", "Registry value check", "");
            R(@"PointAndPrint\UpdatePromptSettings", "Point and Print: warn and elevate on update", "0", "DWORD", "", "", "", "Registry value check", "");
            R(@"Printers\DisableHTTPPrinting", "No printing over HTTP", "1", "DWORD", "", "", "", "Registry value check", "");
            R(@"Printers\DisableWebPnPDownload", "No driver download over HTTP", "1", "DWORD", "", "", "", "Registry value check", "");
            R(@"Printers\WPP\WindowsProtectedPrintGroupPolicyState", "Windows Protected Print mode", "1", "DWORD", "Only Mopria-certified printers with inbox drivers work.", "Third-party print drivers disappear.", "Printers without Mopria support stop working.", "Registry value check", "Disable the Print Spooler on DCs instead.");
            R(@"Printers\RegisterSpoolerRemoteRpcEndPoint", "Spooler: no remote RPC endpoint", "2", "DWORD", "Remote clients cannot reach the spooler.", "", "Print server role breaks.", "Registry value check", "Right for a DC.");
            R(@"Policies\Microsoft\Windows\System\EnableSmartScreen", "SmartScreen for Explorer", "1", "DWORD", "Downloaded apps are checked before they run.", "", "", "Run a downloaded unsigned program", "");
            R(@"Policies\Microsoft\Windows\System\ShellSmartScreenLevel", "SmartScreen: block", "Block", "SZ", "Unknown apps are blocked, not just warned.", "", "", "Run a downloaded unsigned program", "");
            R(@"Installer\AlwaysInstallElevated", "Windows Installer: never install elevated", "0", "DWORD", "MSI packages run with the user's rights.", "A classic privilege escalation is closed.", "", "Registry value check", "");
            R(@"Installer\EnableUserControl", "Windows Installer: no user control over installs", "0", "DWORD", "", "", "", "Registry value check", "");
            R(@"Installer\SafeForScripting", "Windows Installer: not safe for scripting", "0", "DWORD", "", "", "", "Registry value check", "");
            R(@"ScriptBlockLogging\EnableScriptBlockLogging", "PowerShell script block logging", "1", "DWORD", "Event 4104 for every script block.", "Scripts that ran on the server can be reconstructed.", "Large operational log; secrets in scripts land in it.", "Get-WinEvent -LogName Microsoft-Windows-PowerShell/Operational -MaxEvents 3", "");
            R(@"InputPersonalization\AllowInputPersonalization", "No input personalization", "0", "DWORD", "", "", "", "Registry value check", "");
            R(@"AppCompat\DisableInventory", "No application inventory collector", "1", "DWORD", "", "", "", "Registry value check", "");
            R(@"AppCompat\AITEnable", "No Application Impact Telemetry", "0", "DWORD", "", "", "", "Registry value check", "");
            R(@"AppCompat\DisableUAR", "No Steps Recorder", "1", "DWORD", "", "", "", "Registry value check", "");
            R(@"AppCompat\DisablePCA", "No Program Compatibility Assistant", "1", "DWORD", "", "", "", "Registry value check", "");
            R(@"AppCompat\DisableEngine", "Application compatibility engine off", "1", "DWORD", "", "", "Compatibility shims for old applications stop.", "Registry value check", "");
            R(@"AppCompat\DisablePropPage", "No compatibility property page", "1", "DWORD", "", "", "", "Registry value check", "");
            R(@"AppCompat\SbEnable", "No SwitchBack compatibility", "0", "DWORD", "", "", "", "Registry value check", "");
            R(@"AppCompat\VDMDisallowed", "16-bit applications disallowed", "1", "DWORD", "", "", "", "Registry value check", "");
            R(@"Wintrust\Config\EnableCertPaddingCheck", "Certificate padding check", "1", "DWORD", "Authenticode signatures with extra data are rejected.", "Closes the MS13-098 class.", "Some installers with appended data fail signature checks.", "Registry value check", "");
            R(@"Cryptography\ForceKeyProtection", "CNG key protection: user consent", "2", "DWORD", "Using a user key asks for a password each time.", "", "Service accounts cannot use protected keys.", "Registry value check", "");

            // ---- NTLMLess: names from the article; Microsoft has not published the hardened values ----
            foreach (string n in new string[] { "BlockAll", "BlockDomainAccountSSO", "BlockDomainControllerAuth", "LogEnhancedAuditEvents", "DisableIAKerb", "DisableLocalKDC", "NoGPOListChanges" })
            {
                CheckInfo c = new CheckInfo(); c.Match = "NTLMLess:" + n; c.Kind = CheckKind.Registry; c.Title = "NTLM-less: " + n; c.Target = ""; c.ValueType = "DWORD";
                c.Impact = "Part of Microsoft's future NTLM removal. Microsoft says NTLM blocking is not hardened in this preview.";
                c.Benefit = "NTLM disappears from the authentication path."; c.Risk = "Everything that still authenticates with NTLM fails.";
                c.Test = "Enable NTLM auditing first: events 8001-8004 in Microsoft-Windows-NTLM/Operational."; c.DcNote = "Expected to fail until Microsoft hardens it."; c.Source = "Not documented by Microsoft"; checks.Add(c);
            }
        }

        public static CategoryInfo Category(string name) { CategoryInfo c; return cats.TryGetValue(name ?? "", out c) ? c : null; }

        // The longest matching suffix wins, so "LanmanServer\Parameters\RequireSecuritySignature" beats "RequireSecuritySignature".
        public static CheckInfo Find(string category, string checkName)
        {
            string n = (checkName ?? "").Trim(); CheckInfo best = null;
            foreach (CheckInfo c in checks)
            {
                if (c.Match.StartsWith("NTLMLess:", StringComparison.Ordinal))
                {
                    if (category == "NTLMLess" && n.EndsWith(c.Match.Substring(9), StringComparison.OrdinalIgnoreCase) && (best == null || c.Match.Length > best.Match.Length)) best = c;
                    continue;
                }
                // A registry path must end with whole names, and never matches an audit setting: "ShutdownWithoutLogon" is not "Logon".
                if (n.IndexOf('\\') > 0 && (c.Kind != CheckKind.Registry || (n.Length > c.Match.Length && c.Match[0] != '\\' && n[n.Length - c.Match.Length - 1] != '\\'))) continue;
                if (n.EndsWith(c.Match, StringComparison.OrdinalIgnoreCase) || string.Equals(n, c.Match, StringComparison.OrdinalIgnoreCase))
                    if (best == null || c.Match.Length > best.Match.Length) best = c;
            }
            if (best != null) return best;
            // Unknown check: classify by shape so the explorer can still say what it is.
            CheckInfo u = new CheckInfo(); u.Match = n; u.Title = n; u.Target = ""; u.ValueType = "";
            u.Kind = category == "AuditPolicy" ? CheckKind.Audit : (category == "LSAPolicy" && n.StartsWith("Se", StringComparison.Ordinal) ? CheckKind.UserRight : (category == "SAMPolicy" ? CheckKind.Sam : (n.IndexOf('\\') > 0 ? CheckKind.Registry : CheckKind.Unknown)));
            u.Impact = "This check is not in the knowledge base yet."; u.Benefit = ""; u.Risk = "The hardened value is not known here; enable it through the category (-ap), or type the value yourself after checking Microsoft's baseline.";
            u.Test = "Registry value check"; u.DcNote = ""; u.Source = "Not in the knowledge base";
            return u;
        }

        public static int Count { get { return checks.Count; } }
    }
}
