// ADInternals HardenCheck - the values the app expects on Windows Server 2025
// (c) 2026 Jinish Kunjilikkattil - ADInternals Hub - https://adinternalshub.com/
// Checked against a real run of Microsoft's 2028 tool on Windows Server 2025: see tests\Tests.Rules.cs and README.
using System;
using System.Collections.Generic;
using System.Globalization;

namespace ADHardenCheck
{
    public sealed class Rule
    {
        public string Category = "", Name = "", Type = "", Op = "", Guid = "";
        public string[] Values = new string[0];
        public bool Unconfirmed;    // no proof found that Windows Server 2025 uses this setting
        // Why the app does not write the value by itself. Empty = it does.
        public string Reason
        {
            get
            {
                if (Category == "SAMPolicy") return "Password and lockout values of a domain are set in the Default Domain Policy, not on one DC.";
                if (Category == "WindowsFirewall") return "Not applied by the app: set firewall values with a firewall GPO, and test it first.";
                if (Op == "text") return "Type your own text first.";
                if (Op == "=" && Values[0] == Rules2025.None) return "Passes only while the value is missing. Delete it by hand.";
                return "";
            }
        }
        public bool Locked { get { return Category == "SAMPolicy" || Category == "WindowsFirewall"; } }   // not even with a value typed by the user
        // The value to write so that the check passes. Empty = none. An audit setting never loses what is audited now.
        public string Target(string current)
        {
            if (Reason.Length > 0) return ""; if (Category == "LSAPolicy") return Values.Length == 0 ? "(no one)" : string.Join(", ", Values);
            if (Category != "AuditPolicy") return Values[0];
            string now = Baseline.Plain(CheckKind.Audit, current ?? ""); int have = (now.Contains("Success") ? 1 : 0) | (now.Contains("Failure") ? 2 : 0);
            foreach (string v in Values) { int n = int.Parse(v, CultureInfo.InvariantCulture); if ((n & have) == have) return n == 3 ? "Success and Failure" : n == 1 ? "Success" : n == 2 ? "Failure" : "No Auditing"; }
            return "";
        }
        public string Expected
        {
            get
            {
                string v = string.Join(", ", Values).Replace(Rules2025.None, "not set");
                switch (Op)
                {
                    case "in": return "one of: " + v;
                    case "min": return Values[0] + " or more";
                    case "range": return Values[0] + " to " + Values[1];
                    case "text": return "any text";
                    case "logfile": return "the path of a log file that exists, a different one per profile";
                    case "accounts": return Values.Length == 0 ? "no account" : "exactly " + v;
                    default: return v;
                }
            }
        }
    }

    public static class Rules2025
    {
        public const int Version = 1, Build = 26100;
        public const string None = "<none>";    // the value may be missing
        public static string Title { get { return "HardenCheck rules " + Version + " for Windows Server 2025"; } }

        // Windows Server 2025 does not read these: their names are only in the system files of the 2028 preview.
        public static readonly string[] LeftOut = {
            @"SYSTEM\CurrentControlSet\Services\HTTP\Parameters\DisableUnprivilegedLoopback",
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\NTLM\Parameters\BlockAll",
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\NTLM\Parameters\BlockDomainAccountSSO",
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\NTLM\Parameters\BlockDomainControllerAuth",
            @"SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Parameters\DisableIAKerb",
            @"SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Parameters\DisableLocalKDC"
        };

        static List<Rule> all;
        public static List<Rule> All { get { if (all == null) all = Load(); return all; } }
        public static Rule Find(string category, string name) { return All.Find(delegate(Rule r) { return r.Category == category && string.Equals(r.Name, name, StringComparison.OrdinalIgnoreCase); }); }
        // What the app knows about a check. On Windows Server 2025 the value, type and kind come from the rule, the notes from the knowledge base.
        public static CheckInfo Info(EvalRun run, CheckResult k)
        {
            CheckInfo c = Catalog.Find(k.Category, k.Name); Rule r = run != null && run.Rules.Length > 0 ? Find(k.Category, k.Name) : null; if (r == null) return c;
            CheckInfo i = new CheckInfo(); bool known = c.Documented; i.Match = c.Match; i.Title = known ? c.Title : k.Name; i.Test = c.Test; i.DcNote = c.DcNote; i.Benefit = c.Benefit; i.Source = Title;
            i.Impact = known ? c.Impact : "The app has no notes on this check. Read Microsoft's description before you enable it."; i.Risk = known ? c.Risk : "Not known to the app. Test it on one DC first.";
            i.Kind = r.Category == "AuditPolicy" ? CheckKind.Audit : r.Category == "LSAPolicy" ? CheckKind.UserRight : r.Category == "SAMPolicy" ? CheckKind.Sam : CheckKind.Registry;
            i.ValueType = r.Type == "DWORD" ? "DWORD" : r.Type.Length > 0 ? "SZ" : ""; i.Target = r.Target(k.Current); return i;
        }
        public static int UnconfirmedCount { get { return All.FindAll(delegate(Rule r) { return r.Unconfirmed; }).Count; } }

        static List<Rule> Load()
        {
            List<Rule> l = new List<Rule>();
            foreach (string line in Data.Replace("\r", "").Split('\n'))
            {
                if (line.Trim().Length == 0) continue; string[] f = line.Trim().Split('|'); if (f.Length != 6) throw new FormatException("Rule: " + line);
                Rule r = new Rule(); r.Category = f[0]; r.Name = f[1]; r.Type = f[2]; r.Op = f[3]; r.Values = f[4].Length == 0 && f[3] != "in" && f[3] != "=" ? new string[0] : f[4].Split(',');
                if (f[5] == "?") r.Unconfirmed = true; else r.Guid = f[5]; l.Add(r);
            }
            return l;
        }

        // category | name | registry type | comparison | expected values | audit subcategory, or ? = not confirmed for 2025
        const string Data = @"
AuditPolicy|Account Lockout||in|2,3|{0cce9217-69ae-11d9-bed3-505054503030}
AuditPolicy|Authorization Policy Change||in|1,3|{0cce9231-69ae-11d9-bed3-505054503030}
AuditPolicy|Credential Validation||=|3|{0cce923f-69ae-11d9-bed3-505054503030}
AuditPolicy|Detailed File Share||in|2,3|{0cce9244-69ae-11d9-bed3-505054503030}
AuditPolicy|File Share||=|3|{0cce9224-69ae-11d9-bed3-505054503030}
AuditPolicy|Group Membership||in|1,3|{0cce9249-69ae-11d9-bed3-505054503030}
AuditPolicy|IPsec Driver||=|3|{0cce9213-69ae-11d9-bed3-505054503030}
AuditPolicy|MPSSVC Rule-Level Policy Change||=|3|{0cce9232-69ae-11d9-bed3-505054503030}
AuditPolicy|Other Logon/Logoff Events||=|3|{0cce921c-69ae-11d9-bed3-505054503030}
AuditPolicy|Other Object Access Events||=|3|{0cce9227-69ae-11d9-bed3-505054503030}
AuditPolicy|Other Policy Change Events||in|2,3|{0cce9234-69ae-11d9-bed3-505054503030}
AuditPolicy|Plug and Play Events||in|1,3|{0cce9248-69ae-11d9-bed3-505054503030}
AuditPolicy|Process Creation||in|1,3|{0cce922b-69ae-11d9-bed3-505054503030}
AuditPolicy|Removable Storage||=|3|{0cce9245-69ae-11d9-bed3-505054503030}
AuditPolicy|Security System Extension||in|1,3|{0cce9211-69ae-11d9-bed3-505054503030}
AuditPolicy|Sensitive Privilege Use||=|3|{0cce9228-69ae-11d9-bed3-505054503030}
AuditPolicy|User Account Management||=|3|{0cce9235-69ae-11d9-bed3-505054503030}
LSAPolicy|SeAuditPrivilege||accounts|S-1-5-20,S-1-5-19|
LSAPolicy|SeBackupPrivilege||accounts|S-1-5-32-544|
LSAPolicy|SeChangeNotifyPrivilege||accounts|S-1-5-32-544,S-1-5-11,S-1-5-32-551,S-1-5-19,S-1-5-20|
LSAPolicy|SeCreateSymbolicLinkPrivilege||accounts|S-1-5-32-544|
LSAPolicy|SeDenyBatchLogonRight||accounts|S-1-5-32-546|
LSAPolicy|SeDenyInteractiveLogonRight||accounts|S-1-5-32-546|
LSAPolicy|SeDenyNetworkLogonRight||accounts|S-1-5-32-546|
LSAPolicy|SeDenyRemoteInteractiveLogonRight||accounts|S-1-5-32-546|
LSAPolicy|SeDenyServiceLogonRight||accounts|S-1-5-32-546|
LSAPolicy|SeIncreaseWorkingSetPrivilege||accounts|S-1-5-32-544,S-1-5-19|
LSAPolicy|SeRestorePrivilege||accounts|S-1-5-32-544|
LSAPolicy|SeShutdownPrivilege||accounts|S-1-5-32-544|
LSAPolicy|SeSystemtimePrivilege||accounts|S-1-5-32-544,S-1-5-19|
AppCompat|SOFTWARE\Policies\Microsoft\Windows\AppCompat\DisableAPISampling|DWORD|=|1|
AppCompat|SOFTWARE\Policies\Microsoft\Windows\AppCompat\DisableApplicationFootprint|DWORD|=|1|
AppCompat|SOFTWARE\Policies\Microsoft\Windows\AppCompat\DisableApplicationInboxDependencyData|DWORD|=|1|
AppCompat|SOFTWARE\Policies\Microsoft\Windows\AppCompat\DisableInstallTracing|DWORD|=|1|
AppCompat|SOFTWARE\Policies\Microsoft\Windows\AppCompat\DisableInventory|DWORD|=|1|
AppCompat|SOFTWARE\Policies\Microsoft\Windows\AppCompat\DisablePCA|DWORD|=|1|
AppCompat|SOFTWARE\Policies\Microsoft\Windows\AppCompat\DisableUAR|DWORD|=|1|
AppCompat|SOFTWARE\Policies\Microsoft\Windows\AppCompat\DisableWin32AppBackup|DWORD|=|1|
AuthenticationAndCredentials|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\MSAOptional|DWORD|=|1|
AuthenticationAndCredentials|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters\AllowEncryptionOracle|DWORD|=|0|
AuthenticationAndCredentials|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\KDC\Parameters\PKINITHashAlgorithmConfigurationEnabled|DWORD|=|1|
AuthenticationAndCredentials|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\KDC\Parameters\PKINITSHA1|DWORD|=|1|
AuthenticationAndCredentials|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\KDC\Parameters\PKINITSHA256|DWORD|=|1|
AuthenticationAndCredentials|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\KDC\Parameters\PKINITSHA384|DWORD|=|1|
AuthenticationAndCredentials|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\KDC\Parameters\PKINITSHA512|DWORD|=|1|
AuthenticationAndCredentials|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters\PKINITHashAlgorithmConfigurationEnabled|DWORD|=|1|
AuthenticationAndCredentials|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters\PKINITSHA1|DWORD|=|1|
AuthenticationAndCredentials|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters\PKINITSHA256|DWORD|=|1|
AuthenticationAndCredentials|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters\PKINITSHA384|DWORD|=|1|
AuthenticationAndCredentials|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters\PKINITSHA512|DWORD|=|1|
AuthenticationAndCredentials|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters\SupportedEncryptionTypes|DWORD|=|2147483640|
AuthenticationAndCredentials|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\SAM\SamrChangeUserPasswordApiPolicy|DWORD|=|1|
AuthenticationAndCredentials|SOFTWARE\Policies\Microsoft\MicrosoftAccount\DisableUserAuth|DWORD|=|1|
AuthenticationAndCredentials|SYSTEM\CurrentControlSet\Control\Lsa\RestrictAnonymous|DWORD|=|1|
AuthenticationAndCredentials|SYSTEM\CurrentControlSet\Control\Lsa\UseMachineId|DWORD|=|1|
AuthenticationAndCredentials|SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0\NTLMMinClientSec|DWORD|=|537395200|
AuthenticationAndCredentials|SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0\NTLMMinServerSec|DWORD|=|537395200|
AutoPlayAutoRunMotW|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments\SaveZoneInformation|DWORD|=|2|
AutoPlayAutoRunMotW|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\NoAutorun|DWORD|=|1|
AutoPlayAutoRunMotW|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\NoDriveTypeAutoRun|DWORD|=|255|
AutoPlayAutoRunMotW|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\PreXPSP2ShellProtocolBehavior|DWORD|=|0|
AutoPlayAutoRunMotW|SOFTWARE\Policies\Microsoft\Windows\Explorer\DisableMotWOnInsecurePathCopy|DWORD|=|0|
AutoPlayAutoRunMotW|SOFTWARE\Policies\Microsoft\Windows\Explorer\NoAutoplayfornonVolume|DWORD|=|1|
CredentialAndLSAProtection|SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation\AllowProtectedCreds|DWORD|=|1|
CredentialAndLSAProtection|SOFTWARE\Policies\Microsoft\Windows\System\AllowCustomSSPsAPs|DWORD|=|0|
CredentialAndLSAProtection|SOFTWARE\Policies\Microsoft\Windows\System\RunAsPPL|DWORD|=|2|
CryptographyAndTLS|SOFTWARE\Microsoft\Cryptography\Wintrust\Config\EnableCertPaddingCheck|SZ|=|1|
CryptographyAndTLS|SOFTWARE\Policies\Microsoft\Cryptography\ForceKeyProtection|DWORD|=|2|
CryptographyAndTLS|SOFTWARE\Wow6432Node\Microsoft\Cryptography\Wintrust\Config\EnableCertPaddingCheck|SZ|=|1|
EventLoggingAndAudit|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit\ProcessCreationIncludeCmdLine_Enabled|DWORD|=|1|
EventLoggingAndAudit|SOFTWARE\Policies\Microsoft\Windows\EventLog\EnableRemoteRpcAccessRestrictions|DWORD|=|1|
EventLoggingAndAudit|SOFTWARE\Policies\Microsoft\Windows\EventLog\RpcAccess_Remote_Setting|DWORD|=|2|
EventLoggingAndAudit|SOFTWARE\Policies\Microsoft\Windows\EventLog\Application\MaxSize|DWORD|=|32768|
EventLoggingAndAudit|SOFTWARE\Policies\Microsoft\Windows\EventLog\Application\Retention|SZ|=|<none>|
EventLoggingAndAudit|SOFTWARE\Policies\Microsoft\Windows\EventLog\Security\MaxSize|DWORD|=|196608|
EventLoggingAndAudit|SOFTWARE\Policies\Microsoft\Windows\EventLog\Security\Retention|SZ|=|<none>|
EventLoggingAndAudit|SOFTWARE\Policies\Microsoft\Windows\EventLog\Setup\MaxSize|DWORD|=|32768|
EventLoggingAndAudit|SOFTWARE\Policies\Microsoft\Windows\EventLog\Setup\Retention|SZ|=|<none>|
EventLoggingAndAudit|SOFTWARE\Policies\Microsoft\Windows\EventLog\System\MaxSize|DWORD|=|32768|
EventLoggingAndAudit|SOFTWARE\Policies\Microsoft\Windows\EventLog\System\Retention|SZ|=|<none>|
EventLoggingAndAudit|SYSTEM\CurrentControlSet\Services\Eventlog\Security\WarningLevel|DWORD|=|90|
ExploitAndKernelMitigations|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\ProhibitDynamicCodeInWinlogon|DWORD|=|1|?
ExploitAndKernelMitigations|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\RequireMicrosoftSignedCodeInWinlogon|DWORD|=|1|?
ExploitAndKernelMitigations|SOFTWARE\Policies\Microsoft\Windows\DeviceGuard\ConfigureKernelShadowStacksLaunchPolicy|DWORD|=|1|?
ExploitAndKernelMitigations|SOFTWARE\Policies\Microsoft\Windows\DeviceGuard\HVCIMATRequired|DWORD|=|1|
ExploitAndKernelMitigations|SOFTWARE\Policies\Microsoft\Windows\DeviceGuard\RequirePlatformSecurityFeatures|DWORD|=|1|
ExploitAndKernelMitigations|SOFTWARE\Policies\Microsoft\Windows\Explorer\NoDataExecutionPrevention|DWORD|=|0|
ExploitAndKernelMitigations|SOFTWARE\Policies\Microsoft\Windows\Explorer\NoHeapTerminationOnCorruption|DWORD|=|0|
ExploitAndKernelMitigations|SOFTWARE\Policies\Microsoft\Windows\Kernel DMA Protection\DeviceEnumerationPolicy|DWORD|=|0|
ExploitAndKernelMitigations|SOFTWARE\Policies\Microsoft\Windows NT\MitigationOptions\MitigationOptions_FontBocking|SZ|in|1000000000000,3000000000000|
GroupPolicy|SOFTWARE\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}\NoBackgroundPolicy|DWORD|=|0|
GroupPolicy|SOFTWARE\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}\NoGPOListChanges|DWORD|=|0|
GroupPolicy|SOFTWARE\Policies\Microsoft\Windows\Group Policy\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}\NoBackgroundPolicy|DWORD|=|0|
GroupPolicy|SOFTWARE\Policies\Microsoft\Windows\Group Policy\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}\NoGPOListChanges|DWORD|=|0|
InteractiveLogonAndLockScreen|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI\EnumerateAdministrators|DWORD|=|0|
InteractiveLogonAndLockScreen|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\DisableAutomaticRestartSignOn|DWORD|=|1|
InteractiveLogonAndLockScreen|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\DisableCAD|DWORD|=|0|
InteractiveLogonAndLockScreen|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\DontDisplayLastUserName|DWORD|=|1|
InteractiveLogonAndLockScreen|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\InactivityTimeoutSecs|DWORD|=|900|
InteractiveLogonAndLockScreen|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\LegalNoticeCaption|SZ|text||
InteractiveLogonAndLockScreen|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\LegalNoticeText|SZ|text||
InteractiveLogonAndLockScreen|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\ShutdownWithoutLogon|DWORD|=|0|
InteractiveLogonAndLockScreen|SOFTWARE\Microsoft\Windows NT\CurrentVersion\WinLogon\PasswordExpiryWarning|DWORD|=|14|
InteractiveLogonAndLockScreen|SOFTWARE\Microsoft\Windows NT\CurrentVersion\WinLogon\ScRemoveOption|SZ|=|1|
InteractiveLogonAndLockScreen|SOFTWARE\Policies\Microsoft\Windows\CredUI\DisablePasswordReveal|DWORD|=|1|
InteractiveLogonAndLockScreen|SOFTWARE\Policies\Microsoft\Windows\Personalization\NoLockScreenCamera|DWORD|=|1|
InteractiveLogonAndLockScreen|SOFTWARE\Policies\Microsoft\Windows\Personalization\NoLockScreenSlideshow|DWORD|=|1|
InteractiveLogonAndLockScreen|SOFTWARE\Policies\Microsoft\Windows\System\BlockUserFromShowingAccountDetailsOnSignin|DWORD|=|1|
InteractiveLogonAndLockScreen|SOFTWARE\Policies\Microsoft\Windows\System\DisableLockScreenAppNotifications|DWORD|=|1|
InteractiveLogonAndLockScreen|SOFTWARE\Policies\Microsoft\Windows\System\DontDisplayNetworkSelectionUI|DWORD|=|1|
MiscHardening|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableMPR|DWORD|=|0|
MiscHardening|SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole\SetCommand|DWORD|=|0|
MiscHardening|SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\AllocateDASD|SZ|=|0|
MiscHardening|SOFTWARE\Policies\Microsoft\Internet Explorer\Main\DisableInternetExplorerLaunchViaCOM|DWORD|=|1|
MiscHardening|SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization\DODownloadMode|DWORD|=|0|
MiscHardening|SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers\AuthenticodeEnabled|DWORD|=|1|
MiscHardening|SOFTWARE\Policies\Microsoft\Windows\System\EnableCdp|DWORD|=|0|
MiscHardening|SOFTWARE\Policies\Microsoft\Windows\Windows Search\AllowIndexingEncryptedStoresOrItems|DWORD|=|0|
MiscHardening|SOFTWARE\Policies\Microsoft\Windows NT\Rpc\EnableAuthEpResolution|DWORD|=|1|
MiscHardening|SOFTWARE\Policies\Microsoft\Windows NT\Rpc\RestrictRemoteClients|DWORD|=|1|
MiscHardening|SYSTEM\CurrentControlSet\Policies\NtfsEncryptPagingFile|DWORD|=|1|
MiscHardening|SYSTEM\CurrentControlSet\Services\Wsearch\Start|DWORD|=|4|
Networking|SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\DisableProxyAuthenticationSchemes|DWORD|=|256|?
Networking|SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp\DisableWpad|DWORD|=|1|?
Networking|SOFTWARE\Policies\Microsoft\Netlogon\Parameters\BlockNetbiosDiscovery|DWORD|=|1|
Networking|SOFTWARE\Policies\Microsoft\W32Time\TimeProviders\NtpClient\Enabled|DWORD|=|1|
Networking|SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\EnableMulticast|DWORD|=|0|
Networking|SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\EnableNetbios|DWORD|=|0|
Networking|SOFTWARE\Policies\Microsoft\Windows\Network Connections\NC_AllowNetBridge_NLA|DWORD|=|0|
Networking|SOFTWARE\Policies\Microsoft\Windows\Network Connections\NC_ShowSharedAccessUI|DWORD|=|0|
Networking|SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy\fMinimizeConnections|DWORD|=|3|
Networking|SYSTEM\CurrentControlSet\Services\NetBT\Parameters\NodeType|DWORD|=|2|
Networking|SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\DisableIPSourceRouting|DWORD|=|2|
Networking|SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\EnableICMPRedirect|DWORD|=|0|
Networking|SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\IPv6DisableIPSourceRouting|DWORD|=|2|?
Networking|SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\IPv6EnableICMPRedirect|DWORD|=|0|?
NTLMLess|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\NTLM\Parameters\LogEnhancedAuditEvents|DWORD|=|1|
NTLMLess|SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Parameters\NoGPOListChanges|DWORD|=|0|?
Powershell|SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging\EnableScriptBlockLogging|DWORD|=|1|
Printing|SOFTWARE\Policies\Microsoft\Windows\Device Metadata\PreventDeviceMetadataFromNetwork|DWORD|=|1|
Printing|SOFTWARE\Policies\Microsoft\Windows NT\Printers\DisableHTTPPrinting|DWORD|=|1|
Printing|SOFTWARE\Policies\Microsoft\Windows NT\Printers\DisableWebPnPDownload|DWORD|=|1|
Printing|SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint\RestrictDriverInstallationToAdministrators|DWORD|=|1|
Printing|SOFTWARE\Policies\Microsoft\Windows NT\Printers\WPP\WindowsProtectedPrintGroupPolicyState|DWORD|=|1|
PrivacyAndTelemetry|SOFTWARE\Policies\Microsoft\InputPersonalization\AllowInputPersonalization|DWORD|=|0|
RemoteDesktop|SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\DeleteTempDirsOnExit|DWORD|=|1|
RemoteDesktop|SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\DisablePasswordSaving|DWORD|=|1|
RemoteDesktop|SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\fAllowToGetHelp|DWORD|=|0|
RemoteDesktop|SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\fAllowUnsolicited|DWORD|=|0|
RemoteDesktop|SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\fDisableCdm|DWORD|=|1|
RemoteDesktop|SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\fEncryptRPCTraffic|DWORD|=|1|
RemoteDesktop|SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\fPromptForPassword|DWORD|=|1|
RemoteDesktop|SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\MinEncryptionLevel|DWORD|=|3|
RemoteDesktop|SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\PerSessionTempDir|DWORD|=|1|
RemoteDesktop|SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\SecurityLayer|DWORD|=|2|
RemoteDesktop|SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\UserAuthentication|DWORD|=|1|
RemoteManagement|SOFTWARE\Policies\Microsoft\Windows\WinRM\Client\AllowBasic|DWORD|=|0|
RemoteManagement|SOFTWARE\Policies\Microsoft\Windows\WinRM\Client\AllowDigest|DWORD|=|0|
RemoteManagement|SOFTWARE\Policies\Microsoft\Windows\WinRM\Client\AllowUnencryptedTraffic|DWORD|=|0|
RemoteManagement|SOFTWARE\Policies\Microsoft\Windows\WinRM\Service\AllowBasic|DWORD|=|0|
RemoteManagement|SOFTWARE\Policies\Microsoft\Windows\WinRM\Service\AllowUnencryptedTraffic|DWORD|=|0|
RemoteManagement|SOFTWARE\Policies\Microsoft\Windows\WinRM\Service\DisableRunAs|DWORD|=|1|
SmartScreen|SOFTWARE\Policies\Microsoft\Windows\System\EnableSmartScreen|DWORD|=|1|
SmartScreen|SOFTWARE\Policies\Microsoft\Windows\System\ShellSmartScreenLevel|SZ|=|Block|
SMBAndFileSharing|SOFTWARE\Policies\Microsoft\Windows\Bowser\EnableMailslots|DWORD|=|0|
SMBAndFileSharing|SOFTWARE\Policies\Microsoft\Windows\LanmanServer\AuditClientDoesNotSupportEncryption|DWORD|=|1|
SMBAndFileSharing|SOFTWARE\Policies\Microsoft\Windows\LanmanServer\AuditClientDoesNotSupportSigning|DWORD|=|1|
SMBAndFileSharing|SOFTWARE\Policies\Microsoft\Windows\LanmanServer\AuditInsecureGuestLogon|DWORD|=|1|
SMBAndFileSharing|SOFTWARE\Policies\Microsoft\Windows\LanmanServer\EnableAuthRateLimiter|DWORD|=|1|
SMBAndFileSharing|SOFTWARE\Policies\Microsoft\Windows\LanmanServer\InvalidAuthenticationDelayTimeInMs|DWORD|=|2000|
SMBAndFileSharing|SOFTWARE\Policies\Microsoft\Windows\LanmanServer\MinSmb2Dialect|DWORD|=|768|
SMBAndFileSharing|SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation\AllowInsecureGuestAuth|DWORD|=|0|
SMBAndFileSharing|SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation\AuditInsecureGuestLogon|DWORD|=|1|
SMBAndFileSharing|SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation\AuditServerDoesNotSupportEncryption|DWORD|=|1|
SMBAndFileSharing|SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation\AuditServerDoesNotSupportSigning|DWORD|=|1|
SMBAndFileSharing|SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation\MinSmb2Dialect|DWORD|=|768|
SMBAndFileSharing|SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation\RequireEncryption|DWORD|=|1|
SMBAndFileSharing|SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\EnableMailslots|DWORD|=|0|
SMBAndFileSharing|SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\EnableSecuritySignature|DWORD|=|1|
SMBAndFileSharing|SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\EncryptData|DWORD|=|1|
SMBAndFileSharing|SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\RequireSecuritySignature|DWORD|=|1|
SMBAndFileSharing|SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\SmbServerNameHardeningLevel|DWORD|=|1|
SMBAndFileSharing|SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters\RequireSecuritySignature|DWORD|=|1|
UserAccountControl|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\ConsentPromptBehaviorAdmin|DWORD|=|2|
UserAccountControl|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\ConsentPromptBehaviorUser|DWORD|=|0|
UserAccountControl|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableInstallerDetection|DWORD|=|1|
UserAccountControl|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA|DWORD|=|1|
UserAccountControl|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableSecureUIAPaths|DWORD|=|1|
UserAccountControl|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableUIADesktopToggle|DWORD|=|0|
UserAccountControl|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableVirtualization|DWORD|=|1|
UserAccountControl|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\FilterAdministratorToken|DWORD|=|1|
UserAccountControl|SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\PromptOnSecureDesktop|DWORD|=|1|
WindowsFirewall|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile\AllowLocalIPsecPolicyMerge|DWORD|=|1|
WindowsFirewall|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile\AllowLocalPolicyMerge|DWORD|=|1|
WindowsFirewall|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile\DefaultInboundAction|DWORD|=|1|
WindowsFirewall|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile\DefaultOutboundAction|DWORD|in|0,1|
WindowsFirewall|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile\DisableNotifications|DWORD|=|1|
WindowsFirewall|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile\DisableUnicastResponsesToMulticastBroadcast|DWORD|in|0,1|
WindowsFirewall|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile\Logging\LogDroppedPackets|DWORD|=|1|
WindowsFirewall|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile\Logging\LogFilePath|EXPAND_SZ|logfile||
WindowsFirewall|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile\Logging\LogFileSize|DWORD|min|16384|
WindowsFirewall|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile\Logging\LogSuccessfulConnections|DWORD|=|1|
WindowsFirewall|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile\AllowLocalIPsecPolicyMerge|DWORD|=|1|
WindowsFirewall|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile\AllowLocalPolicyMerge|DWORD|=|1|
WindowsFirewall|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile\DefaultInboundAction|DWORD|=|1|
WindowsFirewall|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile\DefaultOutboundAction|DWORD|in|0,1|
WindowsFirewall|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile\DisableNotifications|DWORD|=|1|
WindowsFirewall|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile\DisableUnicastResponsesToMulticastBroadcast|DWORD|=|1|
WindowsFirewall|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile\Logging\LogDroppedPackets|DWORD|=|1|
WindowsFirewall|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile\Logging\LogFilePath|EXPAND_SZ|logfile||
WindowsFirewall|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile\Logging\LogFileSize|DWORD|min|16384|
WindowsFirewall|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile\Logging\LogSuccessfulConnections|DWORD|=|1|
WindowsFirewall|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile\AllowLocalIPsecPolicyMerge|DWORD|=|1|
WindowsFirewall|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile\AllowLocalPolicyMerge|DWORD|=|1|
WindowsFirewall|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile\DefaultInboundAction|DWORD|=|1|
WindowsFirewall|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile\DefaultOutboundAction|DWORD|in|0,1|
WindowsFirewall|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile\DisableNotifications|DWORD|=|1|
WindowsFirewall|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile\DisableUnicastResponsesToMulticastBroadcast|DWORD|in|0,1|
WindowsFirewall|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile\Logging\LogDroppedPackets|DWORD|=|1|
WindowsFirewall|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile\Logging\LogFilePath|EXPAND_SZ|logfile||
WindowsFirewall|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile\Logging\LogFileSize|DWORD|min|16384|
WindowsFirewall|SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile\Logging\LogSuccessfulConnections|DWORD|=|1|
WindowsInstaller|SOFTWARE\Policies\Microsoft\Windows\Installer\AlwaysInstallElevated|DWORD|=|0|
WindowsInstaller|SOFTWARE\Policies\Microsoft\Windows\Installer\EnableUserControl|DWORD|=|0|
SAMPolicy|Account lockout duration||=|15|
SAMPolicy|Account lockout threshold||=|3|
SAMPolicy|Account lockout reset||=|15|
SAMPolicy|Allow Administrator lockout||=|1|
SAMPolicy|Enforce password history||=|24|
SAMPolicy|Minimum password length||=|14|
SAMPolicy|Password must meet complexity requirements||=|1|";
    }
}
