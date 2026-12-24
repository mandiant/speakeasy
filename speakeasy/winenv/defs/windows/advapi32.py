# Copyright (C) 2020 FireEye, Inc. All Rights Reserved.

from typing import Annotated

from speakeasy.struct import EmuStruct, Ptr
from speakeasy.winenv.defs.enums import ENUM_SERVICE_TYPE, SERVICE_STATUS_CURRENT_STATE

NTE_BAD_KEY = 0x80090003
NTE_BAD_LEN = 0x80090004
NTE_BAD_DATA = 0x80090005
NTE_BAD_ALGID = 0x80090008
NTE_BAD_FLAGS = 0x80090009
NTE_BAD_TYPE = 0x8009000A
NTE_BAD_KEY_STATE = 0x8009000B
NTE_BAD_PUBLIC_KEY = 0x80090015
NTE_INVALID_HANDLE = 0x80090026

PROV_RSA_FULL = 1
PROV_RSA_AES = 24

CALG_RSA_SIGN = 0x2400
CALG_AES_128 = 0x660E
CALG_AES_192 = 0x660F
CALG_AES_256 = 0x6610
CALG_RC4 = 0x6801
CALG_RSA_KEYX = 0xA400

CRYPT_EXPORTABLE = 0x1
CRYPT_NO_SALT = 0x10

SIMPLEBLOB = 0x1
PUBLICKEYBLOB = 0x6
PLAINTEXTKEYBLOB = 0x8
CUR_BLOB_VERSION = 2
RSA1 = 0x31415352

KP_IV = 1
KP_PADDING = 3
KP_MODE = 4

CRYPT_MODE_CBC = 1
CRYPT_MODE_ECB = 2
CRYPT_MODE_CFB = 4

PKCS5_PADDING = 1

HP_HASHVAL = 2
HP_HASHSIZE = 4


SERVICE_ACCEPT_STOP = 0x1

SID_TYPE_USER = 1
SID_TYPE_ALIAS = 4
SID_TYPE_WELL_KNOWN_GROUP = 5
SID_TYPE_LABEL = 10

# The name, the domain and the SID_NAME_USE of the accounts that each Windows system has, by SID.
WELL_KNOWN_ACCOUNTS = {
    "S-1-1-0": ("Everyone", "", SID_TYPE_WELL_KNOWN_GROUP),
    "S-1-3-0": ("CREATOR OWNER", "", SID_TYPE_WELL_KNOWN_GROUP),
    "S-1-5-2": ("NETWORK", "NT AUTHORITY", SID_TYPE_WELL_KNOWN_GROUP),
    "S-1-5-4": ("INTERACTIVE", "NT AUTHORITY", SID_TYPE_WELL_KNOWN_GROUP),
    "S-1-5-6": ("SERVICE", "NT AUTHORITY", SID_TYPE_WELL_KNOWN_GROUP),
    "S-1-5-7": ("ANONYMOUS LOGON", "NT AUTHORITY", SID_TYPE_WELL_KNOWN_GROUP),
    "S-1-5-11": ("Authenticated Users", "NT AUTHORITY", SID_TYPE_WELL_KNOWN_GROUP),
    "S-1-5-18": ("SYSTEM", "NT AUTHORITY", SID_TYPE_WELL_KNOWN_GROUP),
    "S-1-5-19": ("LOCAL SERVICE", "NT AUTHORITY", SID_TYPE_WELL_KNOWN_GROUP),
    "S-1-5-20": ("NETWORK SERVICE", "NT AUTHORITY", SID_TYPE_WELL_KNOWN_GROUP),
    "S-1-5-32-544": ("Administrators", "BUILTIN", SID_TYPE_ALIAS),
    "S-1-5-32-545": ("Users", "BUILTIN", SID_TYPE_ALIAS),
    "S-1-5-32-546": ("Guests", "BUILTIN", SID_TYPE_ALIAS),
    "S-1-5-32-555": ("Remote Desktop Users", "BUILTIN", SID_TYPE_ALIAS),
    "S-1-16-4096": ("Low Mandatory Level", "Mandatory Label", SID_TYPE_LABEL),
    "S-1-16-8192": ("Medium Mandatory Level", "Mandatory Label", SID_TYPE_LABEL),
    "S-1-16-12288": ("High Mandatory Level", "Mandatory Label", SID_TYPE_LABEL),
    "S-1-16-16384": ("System Mandatory Level", "Mandatory Label", SID_TYPE_LABEL),
}

FIRST_PRIVILEGE_LUID = 2
# The names of the privileges, in the order of their LUID.
PRIVILEGE_NAMES = (
    "SeCreateTokenPrivilege",
    "SeAssignPrimaryTokenPrivilege",
    "SeLockMemoryPrivilege",
    "SeIncreaseQuotaPrivilege",
    "SeMachineAccountPrivilege",
    "SeTcbPrivilege",
    "SeSecurityPrivilege",
    "SeTakeOwnershipPrivilege",
    "SeLoadDriverPrivilege",
    "SeSystemProfilePrivilege",
    "SeSystemtimePrivilege",
    "SeProfileSingleProcessPrivilege",
    "SeIncreaseBasePriorityPrivilege",
    "SeCreatePagefilePrivilege",
    "SeCreatePermanentPrivilege",
    "SeBackupPrivilege",
    "SeRestorePrivilege",
    "SeShutdownPrivilege",
    "SeDebugPrivilege",
    "SeAuditPrivilege",
    "SeSystemEnvironmentPrivilege",
    "SeChangeNotifyPrivilege",
    "SeRemoteShutdownPrivilege",
    "SeUndockPrivilege",
    "SeSyncAgentPrivilege",
    "SeEnableDelegationPrivilege",
    "SeManageVolumePrivilege",
    "SeImpersonatePrivilege",
    "SeCreateGlobalPrivilege",
    "SeTrustedCredManAccessPrivilege",
    "SeRelabelPrivilege",
    "SeIncreaseWorkingSetPrivilege",
    "SeTimeZonePrivilege",
    "SeCreateSymbolicLinkPrivilege",
    "SeDelegateSessionUserImpersonatePrivilege",
)

_SHARE_PROCESS = ENUM_SERVICE_TYPE.SERVICE_WIN32_SHARE_PROCESS
_OWN_PROCESS = ENUM_SERVICE_TYPE.SERVICE_WIN32_OWN_PROCESS
_RUNNING = SERVICE_STATUS_CURRENT_STATE.SERVICE_RUNNING
_STOPPED = SERVICE_STATUS_CURRENT_STATE.SERVICE_STOPPED

# Win32 services that EnumServicesStatus reports: (name, display name, type, state)
EMULATED_SERVICES = (
    ("Dhcp", "DHCP Client", _SHARE_PROCESS, _RUNNING),
    ("Dnscache", "DNS Client", _SHARE_PROCESS, _RUNNING),
    ("EventLog", "Windows Event Log", _SHARE_PROCESS, _RUNNING),
    ("LanmanServer", "Server", _SHARE_PROCESS, _RUNNING),
    ("LanmanWorkstation", "Workstation", _SHARE_PROCESS, _RUNNING),
    ("Schedule", "Task Scheduler", _SHARE_PROCESS, _RUNNING),
    ("Winmgmt", "Windows Management Instrumentation", _SHARE_PROCESS, _RUNNING),
    ("Fax", "Fax", _OWN_PROCESS, _STOPPED),
    ("RemoteRegistry", "Remote Registry", _SHARE_PROCESS, _STOPPED),
    ("SNMPTRAP", "SNMP Trap", _OWN_PROCESS, _STOPPED),
    ("TapiSrv", "Telephony", _SHARE_PROCESS, _STOPPED),
    ("WebClient", "WebClient", _SHARE_PROCESS, _STOPPED),
    ("seclogon", "Secondary Logon", _SHARE_PROCESS, _STOPPED),
)

# Other services that Windows installs, in lower case. EnumServicesStatus does not report them.
OTHER_WINDOWS_SERVICES = frozenset(
    (
        "appidsvc",
        "appinfo",
        "audiosrv",
        "bfe",
        "bits",
        "browser",
        "cryptsvc",
        "dcomlaunch",
        "diagtrack",
        "dps",
        "gpsvc",
        "ikeext",
        "iphlpsvc",
        "lmhosts",
        "mpssvc",
        "msiserver",
        "netlogon",
        "netman",
        "netprofm",
        "nlasvc",
        "nsi",
        "plugplay",
        "policyagent",
        "power",
        "profsvc",
        "rasman",
        "rpceptmapper",
        "rpcss",
        "samss",
        "sdrsvc",
        "sens",
        "sharedaccess",
        "shellhwdetection",
        "spooler",
        "ssdpsrv",
        "swprv",
        "sysmain",
        "termservice",
        "themes",
        "trustedinstaller",
        "upnphost",
        "vss",
        "w32time",
        "wbengine",
        "wersvc",
        "windefend",
        "winhttpautoproxysvc",
        "wscsvc",
        "wsearch",
        "wuauserv",
    )
)


class SERVICE_TABLE_ENTRY(EmuStruct):
    lpServiceName: Annotated[int, Ptr]
    lpServiceProc: Annotated[int, Ptr]
