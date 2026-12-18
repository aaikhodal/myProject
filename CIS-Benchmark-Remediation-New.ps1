<#
.SYNOPSIS
    Consolidated remediation and rollback automation for CIS Benchmark Level 1 findings via Active Directory GPO.

.DESCRIPTION
    Consolidates Administrative Templates, Group Policy Preferences (GPP), Advanced Audit Policies, 
    and Security Templates into a unified Active Directory Group Policy automation solution:
    1. Manages Registry-based Administrative Templates (Registry.pol) for Computer and User configurations.
    2. Deploys GPP Registry.xml for Machine and User configurations into SYSVOL Preferences\Registry folders.
    3. Deploys Advanced Audit Policies (audit.csv) directly to the GPO SYSVOL directory.
    4. Deploys User Rights Assignments and Account Renaming (GptTmpl.inf) to the GPO SYSVOL directory.
    5. Excludes RDP connection blockers (CIS 2.2.22 & 2.2.27) and injects explicit inbound firewall rules for port 3389 (TCP/UDP).
    6. Registers AD Client-Side Extension (CSE) GUIDs (Registry, GPP, Firewall, SecEdit, Audit) on the AD GPO container.
    7. Atomically increments GPO version numbers across SYSVOL 'gpt.ini' and Active Directory 'versionNumber'.
    8. Provides full state rollback via '-Action Disable' and dry-run validation via '-WhatIf'.

.PARAMETER Action
    Specify 'Enable' to apply CIS remediations or 'Disable' to perform a complete rollback.

.PARAMETER GPOName
    The name of the target Group Policy Object. Defaults to 'CIS-Benchmark-Remediation'.

.PARAMETER TargetOU
    Optional Distinguished Name (DN) of the OU to link the GPO to (e.g., "OU=Servers,DC=stemcell,DC=com").

.PARAMETER NewAdminName
    New name for the built-in Administrator account (CIS 2.3.1.3). Defaults to 'SysAdmin_Local'.

.PARAMETER NewGuestName
    New name for the built-in Guest account (CIS 2.3.1.4). Defaults to 'Visitor_Disabled'.

.PARAMETER ExportBackupPath
    Optional local directory path to export copies of GptTmpl.inf, audit.csv, and Registry.xml templates.

.EXAMPLE
    .\Invoke-CISBenchmarkRemediation.ps1 -Action Enable -WhatIf
    Performs a dry run showing all GPO, registry, GPP, and template operations without making changes.

.EXAMPLE
    .\Invoke-CISBenchmarkRemediation.ps1 -Action Enable -GPOName "CIS-Server-Hardening" -TargetOU "OU=Production,DC=stemcell,DC=com"
    Applies all CIS settings, writes SYSVOL templates and GPP Registry.xml, registers CSEs, and links the GPO.

.EXAMPLE
    .\Invoke-CISBenchmarkRemediation.ps1 -Action Disable -GPOName "CIS-Server-Hardening" -TargetOU "OU=Production,DC=stemcell,DC=com"
    Reverts registry values, deletes GPP Registry.xml, restores default account rights, resets CSEs, and unlinks the GPO.
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param (
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet("Enable", "Disable")]
    [string]$Action,

    [Parameter(Mandatory = $false)]
    [string]$GPOName = "CIS-Benchmark-Remediation-New",

    [Parameter(Mandatory = $false)]
    [string]$TargetOU,

    [Parameter(Mandatory = $false)]
    [string]$NewAdminName = "SysAdmin_Local",

    [Parameter(Mandatory = $false)]
    [string]$NewGuestName = "Visitor_Disabled",

    [Parameter(Mandatory = $false)]
    [string]$ExportBackupPath
)

#Requires -RunAsAdministrator

# Verify and load required RSAT modules
$RequiredModules = @("GroupPolicy", "ActiveDirectory")
foreach ($Module in $RequiredModules) {
    if (-not (Get-Module -ListAvailable -Name $Module)) {
        Write-Error "Required module '$Module' was not found. Please install RSAT (Remote Server Administration Tools)."
        exit 1
    }
    Import-Module $Module -ErrorAction Stop
}

# ==============================================================================
# MASTER DEDUPLICATED CIS REGISTRY POLICIES (ADMINISTRATIVE TEMPLATES / POL)
# ==============================================================================
$CISRegistryPolicies = @(
    # --- Section 2.3.2: Legacy Audit Policy Override ---
    @{ RuleID = "2.3.2.1"; Name = "Force Advanced Audit Policy Subcategories (SCENoApplyLegacyAuditPolicy)"; Key = "HKLM\System\CurrentControlSet\Control\Lsa"; ValueName = "SCENoApplyLegacyAuditPolicy"; Type = "DWord"; EnableVal = 1 },

    # --- Section 18.1: Control Panel / Personalization & Speech ---
    @{ RuleID = "18.1.1.1"; Name = "Prevent enabling lock screen camera"; Key = "HKLM\Software\Policies\Microsoft\Windows\Personalization"; ValueName = "NoLockScreenCamera"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.1.1.2"; Name = "Prevent enabling lock screen slide show"; Key = "HKLM\Software\Policies\Microsoft\Windows\Personalization"; ValueName = "NoLockScreenSlideshow"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.1.2.2"; Name = "Disallow users to enable online speech recognition"; Key = "HKLM\Software\Policies\Microsoft\InputPersonalization"; ValueName = "AllowInputPersonalization"; Type = "DWord"; EnableVal = 0 },

    # --- Section 18.4: Legacy Protocols & Driver Hardening ---
    @{ RuleID = "18.4.2"; Name = "Configure SMB v1 client driver (Disabled = 4)"; Key = "HKLM\System\CurrentControlSet\Services\mrxsmb10"; ValueName = "Start"; Type = "DWord"; EnableVal = 4 },
    @{ RuleID = "18.4.3"; Name = "Configure SMB v1 server (Disabled)"; Key = "HKLM\System\CurrentControlSet\Services\LanmanServer\Parameters"; ValueName = "SMB1"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.4.6"; Name = "NetBT NodeType configuration (P-node = 2)"; Key = "HKLM\System\CurrentControlSet\Services\NetBT\Parameters"; ValueName = "NodeType"; Type = "DWord"; EnableVal = 2 },
    @{ RuleID = "18.4.7"; Name = "WDigest Authentication (Disabled)"; Key = "HKLM\System\CurrentControlSet\Control\SecurityProviders\WDigest"; ValueName = "UseLogonCredential"; Type = "DWord"; EnableVal = 0 },

    # --- Section 18.5: MSS (Microsoft Security Solutions) ---
    @{ RuleID = "18.5.1"; Name = "MSS: Enable Automatic Logon (Disabled)"; Key = "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon"; ValueName = "AutoAdminLogon"; Type = "String"; EnableVal = "0" },
    @{ RuleID = "18.5.2"; Name = "MSS: DisableIPSourceRouting IPv6 (Highest protection = 2)"; Key = "HKLM\System\CurrentControlSet\Services\Tcpip6\Parameters"; ValueName = "DisableIPSourceRouting"; Type = "DWord"; EnableVal = 2 },
    @{ RuleID = "18.5.3"; Name = "MSS: DisableIPSourceRouting IPv4 (Highest protection = 2)"; Key = "HKLM\System\CurrentControlSet\Services\Tcpip\Parameters"; ValueName = "DisableIPSourceRouting"; Type = "DWord"; EnableVal = 2 },
    @{ RuleID = "18.5.4"; Name = "MSS: EnableICMPRedirect (Disabled = 0)"; Key = "HKLM\System\CurrentControlSet\Services\Tcpip\Parameters"; ValueName = "EnableICMPRedirect"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.5.6"; Name = "MSS: NoNameReleaseOnDemand (Enabled = 1)"; Key = "HKLM\System\CurrentControlSet\Services\NetBT\Parameters"; ValueName = "NoNameReleaseOnDemand"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.5.8"; Name = "MSS: SafeDllSearchMode (Enabled = 1)"; Key = "HKLM\System\CurrentControlSet\Control\Session Manager"; ValueName = "SafeDllSearchMode"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.5.9"; Name = "MSS: ScreenSaverGracePeriod (5 or fewer seconds)"; Key = "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon"; ValueName = "ScreenSaverGracePeriod"; Type = "String"; EnableVal = "5" },
    @{ RuleID = "18.5.12"; Name = "MSS: Security event log WarningLevel threshold (90%)"; Key = "HKLM\System\CurrentControlSet\Services\Eventlog\Security"; ValueName = "WarningLevel"; Type = "DWord"; EnableVal = 90 },

    # --- Section 18.6: Network, DNS & SMB Server/Client ---
    @{ RuleID = "18.6.4.1"; Name = "Configure multicast DNS (mDNS) protocol (Disabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\DNSClient"; ValueName = "EnableMDNS"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.6.4.2"; Name = "Configure NetBIOS settings (Disable on public networks = 2)"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\DNSClient"; ValueName = "EnableNetbios"; Type = "DWord"; EnableVal = 2 },
    @{ RuleID = "18.6.4.4"; Name = "Turn off multicast name resolution (LLMNR) (Enabled = 0)"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\DNSClient"; ValueName = "EnableMulticast"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.6.7.3"; Name = "Lanman Server: Audit insecure guest logon"; Key = "HKLM\Software\Policies\Microsoft\Windows\LanmanServer"; ValueName = "AuditInsecureGuestLogon"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.6.7.4"; Name = "Lanman Server: Enable authentication rate limiter"; Key = "HKLM\Software\Policies\Microsoft\Windows\LanmanServer"; ValueName = "EnableAuthRateLimiter"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.6.7.5"; Name = "Lanman Server: Enable remote mailslots (Disabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows\LanmanServer"; ValueName = "EnableMailslots"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.6.7.6"; Name = "Lanman Server: Mandate minimum version of SMB (3.1.1 = 785)"; Key = "HKLM\Software\Policies\Microsoft\Windows\LanmanServer"; ValueName = "MinSmb2Dialect"; Type = "DWord"; EnableVal = 785 },
    @{ RuleID = "18.6.7.7"; Name = "Lanman Server: Auth rate limiter delay (2000 ms)"; Key = "HKLM\Software\Policies\Microsoft\Windows\LanmanServer"; ValueName = "AuthRateLimiterDelayInMs"; Type = "DWord"; EnableVal = 2000 },
    @{ RuleID = "18.6.8.1"; Name = "Lanman Workstation: Audit insecure guest logon"; Key = "HKLM\Software\Policies\Microsoft\Windows\LanmanWorkstation"; ValueName = "AuditInsecureGuestLogon"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.6.8.2"; Name = "Lanman Workstation: Audit server does not support encryption"; Key = "HKLM\Software\Policies\Microsoft\Windows\LanmanWorkstation"; ValueName = "AuditServerDoesNotSupportEncryption"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.6.8.3"; Name = "Lanman Workstation: Audit server does not support signing"; Key = "HKLM\Software\Policies\Microsoft\Windows\LanmanWorkstation"; ValueName = "AuditServerDoesNotSupportSigning"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.6.8.4"; Name = "Lanman Workstation: Enable insecure guest logons (Disabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows\LanmanWorkstation"; ValueName = "AllowInsecureGuestAuth"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.6.8.5"; Name = "Lanman Workstation: Enable remote mailslots (Disabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows\LanmanWorkstation"; ValueName = "EnableMailslots"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.6.8.6"; Name = "Lanman Workstation: Mandate minimum version of SMB (3.1.1 = 785)"; Key = "HKLM\Software\Policies\Microsoft\Windows\LanmanWorkstation"; ValueName = "MinSmb2Dialect"; Type = "DWord"; EnableVal = 785 },
    @{ RuleID = "18.6.8.7"; Name = "Lanman Workstation: Require Encryption"; Key = "HKLM\Software\Policies\Microsoft\Windows\LanmanWorkstation"; ValueName = "RequireEncryption"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.6.11.2"; Name = "Prohibit installation and configuration of Network Bridge"; Key = "HKLM\Software\Policies\Microsoft\Windows\Network Connections"; ValueName = "NC_AllowNetBridge_NLA"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.6.11.3"; Name = "Prohibit use of Internet Connection Sharing"; Key = "HKLM\Software\Policies\Microsoft\Windows\Network Connections"; ValueName = "NC_ShowSharedAccessUI"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.6.11.4"; Name = "Require domain users to elevate when setting network location"; Key = "HKLM\Software\Policies\Microsoft\Windows\Network Connections"; ValueName = "NC_StdDomainUserSetLocation"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.6.14.1"; Name = "Hardened UNC Paths (NETLOGON)"; Key = "HKLM\Software\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths"; ValueName = "\\*\NETLOGON"; Type = "String"; EnableVal = "RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1" },
    @{ RuleID = "18.6.14.1"; Name = "Hardened UNC Paths (SYSVOL)"; Key = "HKLM\Software\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths"; ValueName = "\\*\SYSVOL"; Type = "String"; EnableVal = "RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1" },
    @{ RuleID = "18.6.21.1"; Name = "Minimize simultaneous connections (Prevent Wi-Fi on Ethernet = 3)"; Key = "HKLM\Software\Policies\Microsoft\Windows\WcmSvc\GroupPolicy"; ValueName = "fMinimizeConnections"; Type = "DWord"; EnableVal = 3 },

    # --- Section 18.7: Printers & RPC Hardening ---
    @{ RuleID = "18.7.2"; Name = "Configure Redirection Guard (Print Spooler)"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers"; ValueName = "RedirectionguardPolicy"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.7.3"; Name = "Configure RPC connection: Outgoing RPC over TCP"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers\RPC"; ValueName = "RpcUseNamedPipeProtocol"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.7.4"; Name = "Configure RPC connection: Outgoing RPC authentication"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers\RPC"; ValueName = "RpcAuthentication"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.7.5"; Name = "Configure RPC listener: Incoming RPC over TCP"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers\RPC"; ValueName = "RpcProtocols"; Type = "DWord"; EnableVal = 5 },
    @{ RuleID = "18.7.6"; Name = "Configure RPC listener: Incoming RPC Negotiate auth"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers\RPC"; ValueName = "ForceKerberosForRpc"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.7.7"; Name = "Configure RPC over TCP port (Dynamic = 0)"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers\RPC"; ValueName = "RpcTcpPort"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.7.8"; Name = "Print Spooler RPC packet-level privacy enabled"; Key = "HKLM\System\CurrentControlSet\Control\Print"; ValueName = "RpcAuthnLevelPrivacyEnabled"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.7.10"; Name = "Limits print driver installation to Administrators"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint"; ValueName = "RestrictDriverInstallationToAdministrators"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.7.11"; Name = "Point and Print: Prompt for warning and elevation on install"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint"; ValueName = "NoWarningNoElevationOnInstall"; Type = "DWord"; EnableVal = 0 },

    # --- Section 18.9: System - Credentials, GPO Processing, LAPS, LSASS, SAM ---
    @{ RuleID = "18.9.4.1"; Name = "Encryption Oracle Remediation (Force Updated Clients = 0)"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters"; ValueName = "AllowEncryptionOracle"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.9.4.2"; Name = "Remote host allows delegation of non-exportable credentials"; Key = "HKLM\Software\Policies\Microsoft\Windows\CredentialsDelegation"; ValueName = "AllowProtectedCreds"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.9.19.2"; Name = "Configure registry policy processing: Background processing"; Key = "HKLM\Software\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}"; ValueName = "NoBackgroundPolicy"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.9.19.3"; Name = "Configure registry policy processing: Process unchanged GPOs"; Key = "HKLM\Software\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}"; ValueName = "NoGPOListChanges"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.9.19.4"; Name = "Configure security policy processing: Background processing"; Key = "HKLM\Software\Policies\Microsoft\Windows\Group Policy\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}"; ValueName = "NoBackgroundPolicy"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.9.19.5"; Name = "Configure security policy processing: Process unchanged GPOs"; Key = "HKLM\Software\Policies\Microsoft\Windows\Group Policy\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}"; ValueName = "NoGPOListChanges"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.9.25.2"; Name = "LAPS: Do not allow password expiration longer than required"; Key = "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS"; ValueName = "ADPasswordExpirationProtectionEnabled"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.9.26.1"; Name = "Allow Custom SSPs and APs to be loaded into LSASS (Disabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows\System"; ValueName = "AllowCustomSSPsAPs"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.9.39.3"; Name = "Configure SAM change password RPC methods policy (Block = 0)"; Key = "HKLM\Software\Policies\Microsoft\Windows\System"; ValueName = "SamChangePasswordRpcMethods"; Type = "DWord"; EnableVal = 0 },

    # --- Section 18.10: Windows Components (Appx, Telemetry, MOTW, Defender, RDS, Updates) ---
    @{ RuleID = "18.10.4.2"; Name = "Prevent non-admin users from installing packaged apps"; Key = "HKLM\Software\Policies\Microsoft\Windows\Appx"; ValueName = "BlockNonAdminUserInstall"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.16.1"; Name = "Allow Diagnostic Data (Required = 1)"; Key = "HKLM\Software\Policies\Microsoft\Windows\DataCollection"; ValueName = "AllowTelemetry"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.18.6"; Name = "App Installer Microsoft Store cert validation bypass (Disabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows\AppInstaller"; ValueName = "EnableBypassCertificatePinningForMicrosoftStore"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.29.2"; Name = "Do not apply MOTW tag from insecure sources (Disabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows\Explorer"; ValueName = "DisableMotwOnInsecurePathCopy"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.43.4.1"; Name = "Defender: Enable EDR in block mode"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Features"; ValueName = "PassiveRemediation"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.43.6.1.1"; Name = "Defender: Configure Attack Surface Reduction rules"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR"; ValueName = "ExploitGuard_ASR_Rules"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.43.7.1"; Name = "Defender: Enable file hash computation"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\MpEngine"; ValueName = "EnableFileHashComputation"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.43.10.1"; Name = "Defender: Real-time protection & intelligence updates during OOBE"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Real-Time Protection"; ValueName = "OOBEEnableRtpAndSigUpdate"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.43.11.1.1.2"; Name = "Defender: Remote Encryption / Brute-Force Protection (Audit = 2)"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Remediation\Behavioral Network Blocks\Brute-Force Protection"; ValueName = "BruteForceProtectionAggressiveness"; Type = "DWord"; EnableVal = 2 },
    @{ RuleID = "18.10.43.13.1"; Name = "Defender: Scan excluded files and directories in quick scan"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Scan"; ValueName = "ScanExcludedDirectoriesDuringQuickScan"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.43.13.4"; Name = "Defender: Trigger quick scan after 7 days without scan"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender\Scan"; ValueName = "DaysUntilAggressiveCatchupQuickScan"; Type = "DWord"; EnableVal = 7 },
    @{ RuleID = "18.10.43.17"; Name = "Defender: Hide exclusions from local users"; Key = "HKLM\Software\Policies\Microsoft\Windows Defender"; ValueName = "HideExclusionsFromLocalUsers"; Type = "DWord"; EnableVal = 1 },

    # --- Section 18.10.57: Remote Desktop Services (Security Hardening - Non-blocking) ---
    @{ RuleID = "18.10.57.2.2"; Name = "RDS: Do not allow passwords to be saved"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services"; ValueName = "DisablePasswordSaving"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.57.3.3.3"; Name = "RDS: Do not allow drive redirection"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services"; ValueName = "fDisableCdm"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.57.3.9.1"; Name = "RDS: Always prompt for password upon connection"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services"; ValueName = "fPromptForPassword"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.57.3.9.2"; Name = "RDS: Require secure RPC communication"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services"; ValueName = "fEncryptRPCTraffic"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.57.3.9.3"; Name = "RDS: Require SSL/TLS security layer (2 = TLS)"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services"; ValueName = "SecurityLayer"; Type = "DWord"; EnableVal = 2 },
    @{ RuleID = "18.10.57.3.9.4"; Name = "RDS: Require Network Level Authentication (NLA)"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services"; ValueName = "UserAuthentication"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.57.3.9.5"; Name = "RDS: Set client connection encryption level (High = 3)"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services"; ValueName = "MinEncryptionLevel"; Type = "DWord"; EnableVal = 3 },
    @{ RuleID = "18.10.57.3.11.1"; Name = "RDS: Delete temporary folders upon exit"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services"; ValueName = "DeleteTempDirsOnExit"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "18.10.57.3.11.2"; Name = "RDS: Do not use temporary folders per session (Disabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services"; ValueName = "PerSessionTempDir"; Type = "DWord"; EnableVal = 1 },

    # --- Section 18.10.93: Windows Update ---
    @{ RuleID = "18.10.93.2.1"; Name = "Configure Automatic Updates (Enabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU"; ValueName = "NoAutoUpdate"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.93.4.1"; Name = "Windows Update: Manage preview builds (Disabled)"; Key = "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate"; ValueName = "ManagePreviewBuildsPolicyValue"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "18.10.93.4.2"; Name = "Windows Update: Defer Preview & Feature Updates (180 days)"; Key = "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate"; ValueName = "DeferFeatureUpdatesPeriodInDays"; Type = "DWord"; EnableVal = 180 },
    @{ RuleID = "18.10.93.4.3"; Name = "Windows Update: Defer Quality Updates (0 days)"; Key = "HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate"; ValueName = "DeferQualityUpdatesPeriodInDays"; Type = "DWord"; EnableVal = 0 },

    # --- Section 19: User Configuration ---
    @{ RuleID = "19.5.1.1"; Name = "User: Turn off toast notifications on lock screen"; Key = "HKCU\Software\Policies\Microsoft\Windows\CurrentVersion\PushNotifications"; ValueName = "NoToastApplicationNotificationOnLockScreen"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "19.7.5.1"; Name = "User: Do not preserve zone information in file attachments (Disabled = 2)"; Key = "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments"; ValueName = "SaveZoneInformation"; Type = "DWord"; EnableVal = 2 },
    @{ RuleID = "19.7.5.2"; Name = "User: Notify antivirus programs when opening attachments"; Key = "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments"; ValueName = "ScanWithAntiVirus"; Type = "DWord"; EnableVal = 3 },
    @{ RuleID = "19.7.8.1"; Name = "User: Disable Windows Spotlight on lock screen"; Key = "HKCU\Software\Policies\Microsoft\Windows\CloudContent"; ValueName = "ConfigureWindowsSpotlight"; Type = "DWord"; EnableVal = 2 },
    @{ RuleID = "19.7.8.2"; Name = "User: Do not suggest third-party content in Windows spotlight"; Key = "HKCU\Software\Policies\Microsoft\Windows\CloudContent"; ValueName = "DisableThirdPartySuggestions"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "19.7.8.5"; Name = "User: Turn off Spotlight collection on Desktop"; Key = "HKCU\Software\Policies\Microsoft\Windows\CloudContent"; ValueName = "DisableSpotlightCollectionOnDesktop"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "19.7.26.1"; Name = "User: Prevent users from sharing files within their profile"; Key = "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"; ValueName = "NoInplaceSharing"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "19.7.44.1"; Name = "User: Always install with elevated privileges (Disabled)"; Key = "HKCU\Software\Policies\Microsoft\Windows\Installer"; ValueName = "AlwaysInstallElevated"; Type = "DWord"; EnableVal = 0 },

    # --- Section 9: Windows Defender Firewall Profiles & Logging ---
    @{ RuleID = "9.1.1"; Name = "Domain Firewall: State (On)"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile"; ValueName = "EnableFirewall"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "9.1.2"; Name = "Domain Firewall: Inbound Connections (Block)"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile"; ValueName = "DefaultInboundAction"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "9.1.3"; Name = "Domain Firewall: Disable Notifications"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile"; ValueName = "DisableNotifications"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "9.1.4"; Name = "Domain Firewall: Log File Path"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging"; ValueName = "LogFilePath"; Type = "String"; EnableVal = "%SystemRoot%\System32\logfiles\firewall\domainfw.log" },
    @{ RuleID = "9.1.5"; Name = "Domain Firewall: Log File Size (16 MB)"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging"; ValueName = "LogFileSize"; Type = "DWord"; EnableVal = 16384 },
    @{ RuleID = "9.1.6"; Name = "Domain Firewall: Log Dropped Packets"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging"; ValueName = "LogDroppedPackets"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "9.1.7"; Name = "Domain Firewall: Log Successful Connections"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging"; ValueName = "LogSuccessfulConnections"; Type = "DWord"; EnableVal = 1 },

    @{ RuleID = "9.2.1"; Name = "Private Firewall: State (On)"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile"; ValueName = "EnableFirewall"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "9.2.2"; Name = "Private Firewall: Inbound Connections (Block)"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile"; ValueName = "DefaultInboundAction"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "9.2.3"; Name = "Private Firewall: Disable Notifications"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile"; ValueName = "DisableNotifications"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "9.2.4"; Name = "Private Firewall: Log File Path"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging"; ValueName = "LogFilePath"; Type = "String"; EnableVal = "%SystemRoot%\System32\logfiles\firewall\privatefw.log" },
    @{ RuleID = "9.2.5"; Name = "Private Firewall: Log File Size (16 MB)"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging"; ValueName = "LogFileSize"; Type = "DWord"; EnableVal = 16384 },
    @{ RuleID = "9.2.6"; Name = "Private Firewall: Log Dropped Packets"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging"; ValueName = "LogDroppedPackets"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "9.2.7"; Name = "Private Firewall: Log Successful Connections"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging"; ValueName = "LogSuccessfulConnections"; Type = "DWord"; EnableVal = 1 },

    @{ RuleID = "9.3.1"; Name = "Public Firewall: State (On)"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile"; ValueName = "EnableFirewall"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "9.3.2"; Name = "Public Firewall: Inbound Connections (Block)"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile"; ValueName = "DefaultInboundAction"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "9.3.3"; Name = "Public Firewall: Disable Notifications"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile"; ValueName = "DisableNotifications"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "9.3.4"; Name = "Public Firewall: Disallow Local Firewall Rules"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile"; ValueName = "AllowLocalPolicyMerge"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "9.3.5"; Name = "Public Firewall: Disallow Local IPsec Rules"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile"; ValueName = "AllowLocalIPsecPolicyMerge"; Type = "DWord"; EnableVal = 0 },
    @{ RuleID = "9.3.6"; Name = "Public Firewall: Log File Path"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging"; ValueName = "LogFilePath"; Type = "String"; EnableVal = "%SystemRoot%\System32\logfiles\firewall\publicfw.log" },
    @{ RuleID = "9.3.7"; Name = "Public Firewall: Log File Size (16 MB)"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging"; ValueName = "LogFileSize"; Type = "DWord"; EnableVal = 16384 },
    @{ RuleID = "9.3.8"; Name = "Public Firewall: Log Dropped Packets"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging"; ValueName = "LogDroppedPackets"; Type = "DWord"; EnableVal = 1 },
    @{ RuleID = "9.3.9"; Name = "Public Firewall: Log Successful Connections"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging"; ValueName = "LogSuccessfulConnections"; Type = "DWord"; EnableVal = 1 },

    # --- Explicit Inbound RDP Safeguards (Allows port 3389 across all profiles to prevent lockout) ---
    @{ RuleID = "RDP-SAFEGUARD"; Name = "RDP Safeguard: Allow Inbound TCP 3389"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\FirewallRules"; ValueName = "CIS-Safeguard-RDP-TCP"; Type = "String"; EnableVal = "v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=3389|Name=CIS Safeguard Allow RDP TCP|" },
    @{ RuleID = "RDP-SAFEGUARD"; Name = "RDP Safeguard: Allow Inbound UDP 3389"; Key = "HKLM\Software\Policies\Microsoft\WindowsFirewall\FirewallRules"; ValueName = "CIS-Safeguard-RDP-UDP"; Type = "String"; EnableVal = "v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=17|LPort=3389|Name=CIS Safeguard Allow RDP UDP|" }
)

# ==============================================================================
# HELPER FUNCTIONS (CSE REGISTRATION & GPO VERSIONING)
# ==============================================================================
function Set-GpoClientSideExtensions {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param (
        [Parameter(Mandatory = $true)]
        [string]$GPOGuid,

        [Parameter(Mandatory = $true)]
        [bool]$FullExtensions
    )

    $Domain = Get-ADDomain
    $GPODN = "CN={$GPOGuid},CN=Policies,CN=System,$($Domain.DistinguishedName)"

    # Defined CSEs: Registry (POL), SecEdit, Firewall, Advanced Audit, and GPP Registry Preferences
    $RegPolCSE = "[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]"
    $SecEditCSE = "[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]"
    $FirewallCSE = "[{B087BE9D-ED37-454F-AF9C-04291E351182}{BEE07A6A-EC9F-4659-B8C9-0B1937907C83}]"
    $AuditCSE = "[{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}]"
    $GppRegCSE = "[{CAB54552-DEEA-4691-817E-ED4A4D3FED80}{A3CCFC41-20E2-46EC-B0F6-76963EC47D12}]"

    if ($FullExtensions) {
        $MachineCSE = "$RegPolCSE$SecEditCSE$FirewallCSE$AuditCSE$GppRegCSE"
        $UserCSE    = "$RegPolCSE$GppRegCSE"
    } else {
        $MachineCSE = "$RegPolCSE"
        $UserCSE    = "$RegPolCSE"
    }

    if ($PSCmdlet.ShouldProcess($GPODN, "Update AD gPCMachineExtensionNames and gPCUserExtensionNames")) {
        Set-ADObject -Identity $GPODN -Replace @{
            gPCMachineExtensionNames = $MachineCSE
            gPCUserExtensionNames    = $UserCSE
        }
        Write-Verbose "Registered Client-Side Extension attributes on AD GPO: $GPODN"
    }
}

function Update-GpoVersionNumber {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param (
        [Parameter(Mandatory = $true)]
        [string]$GptIniPath,

        [Parameter(Mandatory = $true)]
        [string]$GPODN,

        [Parameter(Mandatory = $true)]
        [string]$DisplayName
    )

    [int]$CurrentVersion = 0
    if (Test-Path $GptIniPath) {
        foreach ($Line in (Get-Content -Path $GptIniPath -ErrorAction SilentlyContinue)) {
            if ($Line -match "^\s*Version\s*=\s*(\d+)") {
                $CurrentVersion = [int]$Matches[1]
                break
            }
        }
    }

    # Increment high 16 bits (Machine) and low 16 bits (User): 65537 = 0x00010001
    $NewVersion = $CurrentVersion + 65537
    $GptIniContent = @"
[General]
Version=$NewVersion
displayName=$DisplayName
"@

    if ($PSCmdlet.ShouldProcess($GptIniPath, "Increment GPO version to $NewVersion")) {
        [System.IO.File]::WriteAllText($GptIniPath, $GptIniContent, [System.Text.Encoding]::ASCII)
        Set-ADObject -Identity $GPODN -Replace @{ versionNumber = $NewVersion }
        Write-Host "  [+] Atomically updated GPO version from $CurrentVersion to $NewVersion (SYSVOL & AD)." -ForegroundColor Green
    }
}

# ==============================================================================
# REMEDIATION (ENABLE) WORKFLOW
# ==============================================================================
function Invoke-EnableRemediation {
    Write-Host "`n========================================================" -ForegroundColor Cyan
    Write-Host " Starting Consolidated CIS Benchmark Remediation (Enable)" -ForegroundColor Cyan
    Write-Host " Target GPO: $GPOName" -ForegroundColor Cyan
    Write-Host "========================================================`n" -ForegroundColor Cyan

    # 1. Retrieve or Create GPO
    $GPO = Get-GPO -Name $GPOName -ErrorAction SilentlyContinue
    if (-not $GPO) {
        if ($PSCmdlet.ShouldProcess($GPOName, "Create New GPO in Active Directory")) {
            $GPO = New-GPO -Name $GPOName -Comment "Automated CIS Level 1 Hardening with GPP Registry"
            Write-Host "[+] Created GPO: '$GPOName'" -ForegroundColor Green
        } else {
            return
        }
    } else {
        Write-Host "[*] Found existing GPO: '$GPOName'" -ForegroundColor Yellow
    }

    # 2. Apply Registry-based Administrative Templates (Registry.pol)
    Write-Host "`n--- Applying Administrative Template Registry Policies ---" -ForegroundColor Cyan
    foreach ($Policy in $CISRegistryPolicies) {
        $Description = "$($Policy.RuleID) - $($Policy.Name)"
        if ($PSCmdlet.ShouldProcess($Description, "Set-GPRegistryValue ($($Policy.Key)\$($Policy.ValueName))")) {
            try {
                Set-GPRegistryValue -Name $GPOName -Key $Policy.Key -ValueName $Policy.ValueName -Type $Policy.Type -Value $Policy.EnableVal -ErrorAction Stop | Out-Null
                Write-Host "  [OK] $($Policy.RuleID): $($Policy.Name)" -ForegroundColor Green
            } catch {
                Write-Warning "  [FAIL] Could not set $($Policy.RuleID) ($($Policy.ValueName)): $_"
            }
        }
    }

    # Resolve SYSVOL folder paths
    $Domain = Get-ADDomain
    $SysvolBasePath = "\\$($Domain.DNSRoot)\SYSVOL\$($Domain.DNSRoot)\Policies\{$($GPO.Id)}"
    $SysvolAuditDir = "$SysvolBasePath\Machine\Microsoft\Windows NT\Audit"
    $SysvolSecDir   = "$SysvolBasePath\Machine\Microsoft\Windows NT\SecEdit"
    $MachGppRegDir  = "$SysvolBasePath\Machine\Preferences\Registry"
    $UserGppRegDir  = "$SysvolBasePath\User\Preferences\Registry"
    $GptIniPath     = "$SysvolBasePath\gpt.ini"
    $GPODN          = "CN={$($GPO.Id)},CN=Policies,CN=System,$($Domain.DistinguishedName)"

    # 3. Deploy Group Policy Preferences (GPP) Registry.xml
    Write-Host "`n--- Deploying GPP Preferences\Registry Folders and XML ---" -ForegroundColor Cyan
    $MachGppXmlContent = @'
<?xml version="1.0" encoding="utf-8"?>
<RegistrySettings clsid="{A3CCFC41-20E2-46ec-B0F6-76963EC47D12}">
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 9.1.4 - Domain Profile LogFilePath" status="CIS 9.1.4 - Domain Profile LogFilePath" image="11" changed="2026-12-17 10:00:00" uid="{D1B00001-0001-0000-0000-000000000001}">
    <Properties action="U" displayDecimal="0" default="0" hive="HKEY_LOCAL_MACHINE" key="Software\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging" name="LogFilePath" type="REG_EXPAND_SZ" value="%SystemRoot%\System32\logfiles\firewall\domainfw.log"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 9.1.5 - Domain Profile LogFileSize" status="CIS 9.1.5 - Domain Profile LogFileSize" image="12" changed="2026-12-17 10:00:00" uid="{D1B00001-0001-0000-0000-000000000002}">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_LOCAL_MACHINE" key="Software\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging" name="LogFileSize" type="REG_DWORD" value="16384"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 9.1.6 - Domain Profile LogDroppedPackets" status="CIS 9.1.6 - Domain Profile LogDroppedPackets" image="12" changed="2026-12-17 10:00:00" uid="{D1B00001-0001-0000-0000-000000000003}">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_LOCAL_MACHINE" key="Software\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging" name="LogDroppedPackets" type="REG_DWORD" value="1"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 9.1.7 - Domain Profile LogSuccessfulConnections" status="CIS 9.1.7 - Domain Profile LogSuccessfulConnections" image="12" changed="2026-12-17 10:00:00" uid="{D1B00001-0001-0000-0000-000000000004}">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_LOCAL_MACHINE" key="Software\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging" name="LogSuccessfulConnections" type="REG_DWORD" value="1"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 9.2.4 - Private Profile LogFilePath" status="CIS 9.2.4 - Private Profile LogFilePath" image="11" changed="2026-12-17 10:00:00" uid="{D1B00001-0002-0000-0000-000000000001}">
    <Properties action="U" displayDecimal="0" default="0" hive="HKEY_LOCAL_MACHINE" key="Software\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging" name="LogFilePath" type="REG_EXPAND_SZ" value="%SystemRoot%\System32\logfiles\firewall\privatefw.log"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 9.2.5 - Private Profile LogFileSize" status="CIS 9.2.5 - Private Profile LogFileSize" image="12" changed="2026-12-17 10:00:00" uid="{D1B00001-0002-0000-0000-000000000002}">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_LOCAL_MACHINE" key="Software\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging" name="LogFileSize" type="REG_DWORD" value="16384"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 9.2.6 - Private Profile LogDroppedPackets" status="CIS 9.2.6 - Private Profile LogDroppedPackets" image="12" changed="2026-12-17 10:00:00" uid="{D1B00001-0002-0000-0000-000000000003}">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_LOCAL_MACHINE" key="Software\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging" name="LogDroppedPackets" type="REG_DWORD" value="1"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 9.2.7 - Private Profile LogSuccessfulConnections" status="CIS 9.2.7 - Private Profile LogSuccessfulConnections" image="12" changed="2026-12-17 10:00:00" uid="{D1B00001-0002-0000-0000-000000000004}">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_LOCAL_MACHINE" key="Software\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging" name="LogSuccessfulConnections" type="REG_DWORD" value="1"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 9.3.6 - Public Profile LogFilePath" status="CIS 9.3.6 - Public Profile LogFilePath" image="11" changed="2026-12-17 10:00:00" uid="{D1B00001-0003-0000-0000-000000000001}">
    <Properties action="U" displayDecimal="0" default="0" hive="HKEY_LOCAL_MACHINE" key="Software\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging" name="LogFilePath" type="REG_EXPAND_SZ" value="%SystemRoot%\System32\logfiles\firewall\publicfw.log"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 9.3.7 - Public Profile LogFileSize" status="CIS 9.3.7 - Public Profile LogFileSize" image="12" changed="2026-12-17 10:00:00" uid="{D1B00001-0003-0000-0000-000000000002}">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_LOCAL_MACHINE" key="Software\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging" name="LogFileSize" type="REG_DWORD" value="16384"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 9.3.8 - Public Profile LogDroppedPackets" status="CIS 9.3.8 - Public Profile LogDroppedPackets" image="12" changed="2026-12-17 10:00:00" uid="{D1B00001-0003-0000-0000-000000000003}">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_LOCAL_MACHINE" key="Software\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging" name="LogDroppedPackets" type="REG_DWORD" value="1"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 9.3.9 - Public Profile LogSuccessfulConnections" status="CIS 9.3.9 - Public Profile LogSuccessfulConnections" image="12" changed="2026-12-17 10:00:00" uid="{D1B00001-0003-0000-0000-000000000004}">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_LOCAL_MACHINE" key="Software\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging" name="LogSuccessfulConnections" type="REG_DWORD" value="1"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 18.10.4.2 - BlockNonAdminUserInstall" status="CIS 18.10.4.2 - BlockNonAdminUserInstall" image="12" changed="2026-12-17 10:00:00" uid="{D1B00001-0004-0000-0000-000000000001}">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_LOCAL_MACHINE" key="Software\Policies\Microsoft\Windows\Appx" name="BlockNonAdminUserInstall" type="REG_DWORD" value="1"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 18.10.43.11 - RemoteEncryptionProtection" status="CIS 18.10.43.11 - RemoteEncryptionProtection" image="12" changed="2026-12-17 10:00:00" uid="{D1B00001-0004-0000-0000-000000000002}">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_LOCAL_MACHINE" key="Software\Policies\Microsoft\Windows Defender\Remediation\Behavioral Network Blocks\Brute-Force Protection" name="RemoteEncryptionProtection" type="REG_DWORD" value="1"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 18.10.93.4.1 - ManagePreviewBuilds" status="CIS 18.10.93.4.1 - ManagePreviewBuilds" image="12" changed="2026-12-17 10:00:00" uid="{D1B00001-0004-0000-0000-000000000003}">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_LOCAL_MACHINE" key="Software\Policies\Microsoft\Windows\WindowsUpdate" name="ManagePreviewBuilds" type="REG_DWORD" value="1"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 18.10.93.4.1 - ManagePreviewBuildsPolicyValue" status="CIS 18.10.93.4.1 - ManagePreviewBuildsPolicyValue" image="12" changed="2026-12-17 10:00:00" uid="{D1B00001-0004-0000-0000-000000000004}">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_LOCAL_MACHINE" key="Software\Policies\Microsoft\Windows\WindowsUpdate" name="ManagePreviewBuildsPolicyValue" type="REG_DWORD" value="0"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 18.6.7.6 - MinSmb2Dialect (3.1.1)" status="CIS 18.6.7.6 - MinSmb2Dialect (3.1.1)" image="12" changed="2026-12-17 10:00:00" uid="{D1B00001-0004-0000-0000-000000000005}">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_LOCAL_MACHINE" key="Software\Policies\Microsoft\Windows\LanmanServer" name="MinSmb2Dialect" type="REG_DWORD" value="785"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 18.6.7.5 - Disable LanmanServer Mailslots" status="CIS 18.6.7.5 - Disable LanmanServer Mailslots" image="12" changed="2026-12-17 10:00:00" uid="{D1B00001-0004-0000-0000-000000000006}">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_LOCAL_MACHINE" key="Software\Policies\Microsoft\Windows\LanmanServer" name="EnableMailslots" type="REG_DWORD" value="0"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 18.6.8.5 - Disable LanmanWorkstation Mailslots" status="CIS 18.6.8.5 - Disable LanmanWorkstation Mailslots" image="12" changed="2026-12-17 10:00:00" uid="{D1B00001-0004-0000-0000-000000000007}">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_LOCAL_MACHINE" key="Software\Policies\Microsoft\Windows\LanmanWorkstation" name="EnableMailslots" type="REG_DWORD" value="0"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 18.9.25.2 - LAPS PasswordExpirationProtection" status="CIS 18.9.25.2 - LAPS PasswordExpirationProtection" image="12" changed="2026-12-17 10:00:00" uid="{D1B00001-0004-0000-0000-000000000008}">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_LOCAL_MACHINE" key="Software\Policies\Microsoft\Windows\LAPS" name="ADPasswordExpirationProtectionEnabled" type="REG_DWORD" value="1"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 18.9.39.3 - SamChangePasswordRpcMethods" status="CIS 18.9.39.3 - SamChangePasswordRpcMethods" image="12" changed="2026-12-17 10:00:00" uid="{D1B00001-0004-0000-0000-000000000009}">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_LOCAL_MACHINE" key="Software\Policies\Microsoft\Windows\System" name="SamChangePasswordRpcMethods" type="REG_DWORD" value="0"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 2.3.2.1 - SCENoApplyLegacyAuditPolicy" status="CIS 2.3.2.1 - SCENoApplyLegacyAuditPolicy" image="12" changed="2026-12-17 10:00:00" uid="{D1B00001-0004-0000-0000-000000000010}">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_LOCAL_MACHINE" key="System\CurrentControlSet\Control\Lsa" name="SCENoApplyLegacyAuditPolicy" type="REG_DWORD" value="1"/>
  </Registry>
</RegistrySettings>
'@

    $UserGppXmlContent = @'
<?xml version="1.0" encoding="utf-8"?>
<RegistrySettings clsid="{A3CCFC41-20E2-46ec-B0F6-76963EC47D12}">
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 19.5.1.1 - NoToastApplicationNotificationOnLockScreen" status="CIS 19.5.1.1 - NoToastApplicationNotificationOnLockScreen" image="12" changed="2026-12-17 10:00:00" uid="{D1B00002-0001-0000-0000-000000000001}">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_CURRENT_USER" key="Software\Policies\Microsoft\Windows\CurrentVersion\PushNotifications" name="NoToastApplicationNotificationOnLockScreen" type="REG_DWORD" value="1"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 19.7.26.1 - NoInplaceSharing" status="CIS 19.7.26.1 - NoInplaceSharing" image="12" changed="2026-12-17 10:00:00" uid="{D1B00002-0001-0000-0000-000000000002}">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_CURRENT_USER" key="Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" name="NoInplaceSharing" type="REG_DWORD" value="1"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 19.7.44.1 - AlwaysInstallElevated (Disabled)" status="CIS 19.7.44.1 - AlwaysInstallElevated (Disabled)" image="12" changed="2026-12-17 10:00:00" uid="{D1B00002-0001-0000-0000-000000000003}">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_CURRENT_USER" key="Software\Policies\Microsoft\Windows\Installer" name="AlwaysInstallElevated" type="REG_DWORD" value="0"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 19.7.5.1 - SaveZoneInformation" status="CIS 19.7.5.1 - SaveZoneInformation" image="12" changed="2026-12-17 10:00:00" uid="{D1B00002-0001-0000-0000-000000000004}">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_CURRENT_USER" key="Software\Microsoft\Windows\CurrentVersion\Policies\Attachments" name="SaveZoneInformation" type="REG_DWORD" value="2"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 19.7.5.2 - ScanWithAntiVirus" status="CIS 19.7.5.2 - ScanWithAntiVirus" image="12" changed="2026-12-17 10:00:00" uid="{D1B00002-0001-0000-0000-000000000005}">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_CURRENT_USER" key="Software\Microsoft\Windows\CurrentVersion\Policies\Attachments" name="ScanWithAntiVirus" type="REG_DWORD" value="3"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 19.7.8.1 - ConfigureWindowsSpotlight (Disabled)" status="CIS 19.7.8.1 - ConfigureWindowsSpotlight (Disabled)" image="12" changed="2026-12-17 10:00:00" uid="{D1B00002-0001-0000-0000-000000000006}">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_CURRENT_USER" key="Software\Policies\Microsoft\Windows\CloudContent" name="ConfigureWindowsSpotlight" type="REG_DWORD" value="2"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 19.7.8.2 - DisableThirdPartySuggestions" status="CIS 19.7.8.2 - DisableThirdPartySuggestions" image="12" changed="2026-12-17 10:00:00" uid="{D1B00002-0001-0000-0000-000000000007}">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_CURRENT_USER" key="Software\Policies\Microsoft\Windows\CloudContent" name="DisableThirdPartySuggestions" type="REG_DWORD" value="1"/>
  </Registry>
  <Registry clsid="{B25DCC84-D292-4D34-B1D4-F10035F0F3C1}" name="CIS 19.7.8.5 - DisableSpotlightCollectionOnDesktop" status="CIS 19.7.8.5 - DisableSpotlightCollectionOnDesktop" image="12" changed="2026-12-17 10:00:00" uid="{D1B00002-0001-0000-0000-000000000008}">
    <Properties action="U" displayDecimal="1" default="0" hive="HKEY_CURRENT_USER" key="Software\Policies\Microsoft\Windows\CloudContent" name="DisableSpotlightCollectionOnDesktop" type="REG_DWORD" value="1"/>
  </Registry>
</RegistrySettings>
'@

    # Write Machine Preferences Registry.xml
    if ($PSCmdlet.ShouldProcess("$MachGppRegDir\Registry.xml", "Write Machine GPP Registry.xml")) {
        if (-not (Test-Path $MachGppRegDir)) { New-Item -Path $MachGppRegDir -ItemType Directory -Force | Out-Null }
        [System.IO.File]::WriteAllText("$MachGppRegDir\Registry.xml", $MachGppXmlContent, [System.Text.Encoding]::UTF8)
        Write-Host "  [OK] Successfully created Machine\Preferences\Registry\Registry.xml" -ForegroundColor Green
    }

    # Write User Preferences Registry.xml
    if ($PSCmdlet.ShouldProcess("$UserGppRegDir\Registry.xml", "Write User GPP Registry.xml")) {
        if (-not (Test-Path $UserGppRegDir)) { New-Item -Path $UserGppRegDir -ItemType Directory -Force | Out-Null }
        [System.IO.File]::WriteAllText("$UserGppRegDir\Registry.xml", $UserGppXmlContent, [System.Text.Encoding]::UTF8)
        Write-Host "  [OK] Successfully created User\Preferences\Registry\Registry.xml" -ForegroundColor Green
    }

    # 4. Deploy Section 17 Advanced Audit Policies (audit.csv)
    Write-Host "`n--- Deploying Section 17 Advanced Audit Policy (audit.csv) ---" -ForegroundColor Cyan
    $AuditCsvContent = @"
Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value
,System,Audit Credential Validation,{0CCE923F-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit Application Group Management,{0CCE9239-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit Security Group Management,{0CCE9237-69AE-11D9-BED3-505054503030},Success,,1
,System,Audit User Account Management,{0CCE9235-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit PNP Activity,{0CCE9248-69AE-11D9-BED3-505054503030},Success,,1
,System,Audit Process Creation,{0CCE922B-69AE-11D9-BED3-505054503030},Success,,1
,System,Audit Account Lockout,{0CCE9217-69AE-11D9-BED3-505054503030},Failure,,2
,System,Audit Group Membership,{0CCE9249-69AE-11D9-BED3-505054503030},Success,,1
,System,Audit Logoff,{0CCE9216-69AE-11D9-BED3-505054503030},Success,,1
,System,Audit Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit Other Logon/Logoff Events,{0CCE921C-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit Special Logon,{0CCE921B-69AE-11D9-BED3-505054503030},Success,,1
,System,Audit Detailed File Share,{0CCE9244-69AE-11D9-BED3-505054503030},Failure,,2
,System,Audit File Share,{0CCE9224-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit Other Object Access Events,{0CCE9227-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit Removable Storage,{0CCE9245-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit Audit Policy Change,{0CCE922F-69AE-11D9-BED3-505054503030},Success,,1
,System,Audit Authentication Policy Change,{0CCE9230-69AE-11D9-BED3-505054503030},Success,,1
,System,Audit Authorization Policy Change,{0CCE9231-69AE-11D9-BED3-505054503030},Success,,1
,System,Audit MPSSVC Rule-Level Policy Change,{0CCE9232-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit Other Policy Change Events,{0CCE9234-69AE-11D9-BED3-505054503030},Failure,,2
,System,Audit Sensitive Privilege Use,{0CCE9228-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit IPsec Driver,{0CCE9213-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit Other System Events,{0CCE9214-69AE-11D9-BED3-505054503030},Success and Failure,,3
,System,Audit Security State Change,{0CCE9210-69AE-11D9-BED3-505054503030},Success,,1
,System,Audit Security System Extension,{0CCE9211-69AE-11D9-BED3-505054503030},Success,,1
,System,Audit System Integrity,{0CCE9212-69AE-11D9-BED3-505054503030},Success and Failure,,3
"@
    if ($PSCmdlet.ShouldProcess("$SysvolAuditDir\audit.csv", "Write Section 17 Advanced Audit Policy to SYSVOL")) {
        if (-not (Test-Path $SysvolAuditDir)) { New-Item -Path $SysvolAuditDir -ItemType Directory -Force | Out-Null }
        [System.IO.File]::WriteAllText("$SysvolAuditDir\audit.csv", $AuditCsvContent, [System.Text.Encoding]::UTF8)
        Write-Host "  [OK] Deployed audit.csv to GPO SYSVOL directory" -ForegroundColor Green
    }

    # 5. Deploy Section 2.2 User Rights & 2.3 Account Renames (GptTmpl.inf)
    # Excludes 2.2.22 (Deny Network) & 2.2.27 (Deny RDP) to prevent lockout
    Write-Host "`n--- Deploying Section 2.2 & 2.3 Security Template (GptTmpl.inf) ---" -ForegroundColor Cyan
    $GptTmplContent = @"
[Unicode]
Unicode=yes
[Version]
signature="`$CHICAGO`$"
Revision=1
[System Access]
NewAdministratorName = "$NewAdminName"
NewGuestName = "$NewGuestName"
[Privilege Rights]
SeNetworkLogonRight = *S-1-5-32-544,*S-1-5-11
SeInteractiveLogonRight = *S-1-5-32-544
SeBackupPrivilege = *S-1-5-32-544
SeDenyBatchLogonRight = *S-1-5-32-546
SeDenyServiceLogonRight = *S-1-5-32-546
SeDenyInteractiveLogonRight = *S-1-5-32-546
SeAuditPrivilege = *S-1-5-19,*S-1-5-20
SeImpersonatePrivilege = *S-1-5-32-544,*S-1-5-19,*S-1-5-20,*S-1-5-6
SeRestorePrivilege = *S-1-5-32-544
SeShutdownPrivilege = *S-1-5-32-544
"@
    if ($PSCmdlet.ShouldProcess("$SysvolSecDir\GptTmpl.inf", "Write GptTmpl.inf to SYSVOL")) {
        if (-not (Test-Path $SysvolSecDir)) { New-Item -Path $SysvolSecDir -ItemType Directory -Force | Out-Null }
        [System.IO.File]::WriteAllText("$SysvolSecDir\GptTmpl.inf", $GptTmplContent, [System.Text.Encoding]::Unicode)
        Write-Host "  [OK] Deployed GptTmpl.inf to GPO SYSVOL directory" -ForegroundColor Green
    }

    # Optional local backup copy
    if ($ExportBackupPath) {
        if ($PSCmdlet.ShouldProcess($ExportBackupPath, "Export template backup files")) {
            if (-not (Test-Path $ExportBackupPath)) { New-Item -Path $ExportBackupPath -ItemType Directory -Force | Out-Null }
            [System.IO.File]::WriteAllText((Join-Path $ExportBackupPath "audit.csv"), $AuditCsvContent, [System.Text.Encoding]::UTF8)
            [System.IO.File]::WriteAllText((Join-Path $ExportBackupPath "GptTmpl.inf"), $GptTmplContent, [System.Text.Encoding]::Unicode)
            [System.IO.File]::WriteAllText((Join-Path $ExportBackupPath "Machine_Registry.xml"), $MachGppXmlContent, [System.Text.Encoding]::UTF8)
            [System.IO.File]::WriteAllText((Join-Path $ExportBackupPath "User_Registry.xml"), $UserGppXmlContent, [System.Text.Encoding]::UTF8)
            Write-Host "  [+] Backup copies saved to: $ExportBackupPath" -ForegroundColor Cyan
        }
    }

    # 6. Register Client-Side Extensions (CSEs) and increment version
    Set-GpoClientSideExtensions -GPOGuid $GPO.Id.ToString() -FullExtensions $true
    Update-GpoVersionNumber -GptIniPath $GptIniPath -GPODN $GPODN -DisplayName $GPOName

    # 7. Link to Target OU if provided
    if ($TargetOU) {
        $ExistingLink = (Get-GPInheritance -Target $TargetOU -ErrorAction SilentlyContinue).GpoLinks | Where-Object { $_.DisplayName -eq $GPOName }
        if (-not $ExistingLink) {
            if ($PSCmdlet.ShouldProcess($TargetOU, "Link GPO '$GPOName'")) {
                New-GPLink -Name $GPOName -Target $TargetOU -LinkEnabled Yes | Out-Null
                Write-Host "  [+] Linked GPO '$GPOName' to '$TargetOU'" -ForegroundColor Cyan
            }
        } else {
            Write-Host "  [*] GPO is already linked to '$TargetOU'" -ForegroundColor Yellow
        }
    }

    Write-Host "`n========================================================" -ForegroundColor Green
    Write-Host " Remediation completed successfully!" -ForegroundColor Green
    Write-Host " Run 'gpupdate /force' on target servers to apply." -ForegroundColor Green
    Write-Host "========================================================`n" -ForegroundColor Green
}

# ==============================================================================
# ROLLBACK (DISABLE) WORKFLOW
# ==============================================================================
function Invoke-DisableRollback {
    Write-Host "`n========================================================" -ForegroundColor Yellow
    Write-Host " Starting Consolidated CIS Benchmark Rollback (Disable)" -ForegroundColor Yellow
    Write-Host " Target GPO: $GPOName" -ForegroundColor Yellow
    Write-Host "========================================================`n" -ForegroundColor Yellow

    $GPO = Get-GPO -Name $GPOName -ErrorAction SilentlyContinue
    if (-not $GPO) {
        Write-Warning "GPO '$GPOName' was not found in Active Directory. Nothing to roll back."
        return
    }

    # 1. Revert Administrative Template Registry Values
    Write-Host "--- Reverting Administrative Template Registry Policies ---" -ForegroundColor Yellow
    foreach ($Policy in $CISRegistryPolicies) {
        if ($PSCmdlet.ShouldProcess("$($Policy.RuleID) - $($Policy.Name)", "Remove-GPRegistryValue")) {
            try {
                Remove-GPRegistryValue -Name $GPOName -Key $Policy.Key -ValueName $Policy.ValueName -ErrorAction SilentlyContinue | Out-Null
                Write-Host "  [REVERTED] $($Policy.RuleID): $($Policy.Name)" -ForegroundColor Yellow
            } catch {
                Write-Warning "  [SKIP] $($Policy.RuleID): $_"
            }
        }
    }

    $Domain = Get-ADDomain
    $SysvolBasePath  = "\\$($Domain.DNSRoot)\SYSVOL\$($Domain.DNSRoot)\Policies\{$($GPO.Id)}"
    $SysvolAuditFile = "$SysvolBasePath\Machine\Microsoft\Windows NT\Audit\audit.csv"
    $SysvolSecFile   = "$SysvolBasePath\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
    $MachGppRegDir   = "$SysvolBasePath\Machine\Preferences\Registry"
    $UserGppRegDir   = "$SysvolBasePath\User\Preferences\Registry"
    $MachGppXmlFile  = "$MachGppRegDir\Registry.xml"
    $UserGppXmlFile  = "$UserGppRegDir\Registry.xml"
    $GptIniPath      = "$SysvolBasePath\gpt.ini"
    $GPODN           = "CN={$($GPO.Id)},CN=Policies,CN=System,$($Domain.DistinguishedName)"

    # 2. Delete GPP Registry.xml files and empty directories
    Write-Host "`n--- Cleaning Up GPP Preferences\Registry ---" -ForegroundColor Yellow
    if (Test-Path $MachGppXmlFile) {
        if ($PSCmdlet.ShouldProcess($MachGppXmlFile, "Delete Machine GPP Registry.xml")) {
            Remove-Item -Path $MachGppXmlFile -Force
            Write-Host "  [REVERTED] Deleted Machine GPP Registry.xml" -ForegroundColor Yellow
        }
    }
    if (Test-Path $UserGppXmlFile) {
        if ($PSCmdlet.ShouldProcess($UserGppXmlFile, "Delete User GPP Registry.xml")) {
            Remove-Item -Path $UserGppXmlFile -Force
            Write-Host "  [REVERTED] Deleted User GPP Registry.xml" -ForegroundColor Yellow
        }
    }

    if ((Test-Path $MachGppRegDir) -and (Get-ChildItem -Path $MachGppRegDir -ErrorAction SilentlyContinue).Count -eq 0) {
        Remove-Item -Path $MachGppRegDir -Force -Recurse -ErrorAction SilentlyContinue
    }
    if ((Test-Path $UserGppRegDir) -and (Get-ChildItem -Path $UserGppRegDir -ErrorAction SilentlyContinue).Count -eq 0) {
        Remove-Item -Path $UserGppRegDir -Force -Recurse -ErrorAction SilentlyContinue
    }

    # 3. Remove audit.csv from SYSVOL
    if (Test-Path $SysvolAuditFile) {
        if ($PSCmdlet.ShouldProcess($SysvolAuditFile, "Delete Advanced Audit Policy file")) {
            Remove-Item -Path $SysvolAuditFile -Force
            Write-Host "  [REVERTED] Removed audit.csv from SYSVOL" -ForegroundColor Yellow
        }
    }

    # 4. Reset GptTmpl.inf to OS defaults
    if (Test-Path $SysvolSecFile) {
        $RollbackInf = @"
[Unicode]
Unicode=yes
[Version]
signature="`$CHICAGO`$"
Revision=1
[System Access]
NewAdministratorName = "Administrator"
NewGuestName = "Guest"
[Privilege Rights]
SeNetworkLogonRight = *S-1-5-32-544,*S-1-5-11,*S-1-5-32-545,*S-1-5-32-551
SeInteractiveLogonRight = *S-1-5-32-544,*S-1-5-32-545,*S-1-5-32-551
SeBackupPrivilege = *S-1-5-32-544,*S-1-5-32-551
SeDenyBatchLogonRight =
SeDenyServiceLogonRight =
SeDenyInteractiveLogonRight =
SeAuditPrivilege = *S-1-5-19,*S-1-5-20
SeImpersonatePrivilege = *S-1-5-32-544,*S-1-5-19,*S-1-5-20,*S-1-5-6
SeRestorePrivilege = *S-1-5-32-544,*S-1-5-32-551
SeShutdownPrivilege = *S-1-5-32-544,*S-1-5-32-551
"@
        if ($PSCmdlet.ShouldProcess($SysvolSecFile, "Reset GptTmpl.inf to default account names and user rights")) {
            [System.IO.File]::WriteAllText($SysvolSecFile, $RollbackInf, [System.Text.Encoding]::Unicode)
            Write-Host "  [REVERTED] Reset GptTmpl.inf to OS default account names and user rights" -ForegroundColor Yellow
        }
    }

    # 5. Reset CSEs and update GPO version numbers
    Set-GpoClientSideExtensions -GPOGuid $GPO.Id.ToString() -FullExtensions $false
    Update-GpoVersionNumber -GptIniPath $GptIniPath -GPODN $GPODN -DisplayName $GPOName

    # 6. Unlink from Target OU if specified
    if ($TargetOU) {
        if ($PSCmdlet.ShouldProcess($TargetOU, "Unlink GPO '$GPOName'")) {
            Remove-GPLink -Name $GPOName -Target $TargetOU -ErrorAction SilentlyContinue | Out-Null
            Write-Host "  [REVERTED] Unlinked GPO from '$TargetOU'" -ForegroundColor Yellow
        }
    }

    Write-Host "`n========================================================" -ForegroundColor Yellow
    Write-Host " Rollback completed! Run 'gpupdate /force' on target servers." -ForegroundColor Yellow
    Write-Host "========================================================`n" -ForegroundColor Yellow
}

# ==============================================================================
# ENTRY POINT DISPATCHER
# ==============================================================================
switch ($Action) {
    "Enable"  { Invoke-EnableRemediation }
    "Disable" { Invoke-DisableRollback }
}