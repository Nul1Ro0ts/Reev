"""Behavior inference from imports, strings, decoded layers and binary constants.

Everything here is static inference. Every finding carries concrete evidence and
a confidence label; nothing claims dynamic verification.
"""
from __future__ import annotations

import re
from collections import OrderedDict


def _rx(patterns):
    return [re.compile(p, re.I) for p in patterns]


CAPABILITIES = [
    {
        "id": "execution", "name": "Process Execution", "weight": 5,
        "api": _rx([
            r"^CreateProcess[AW]?$", r"^ShellExecute(?:Ex)?[AW]?$", r"^WinExec$", r"^system$",
            r"^popen$", r"^exec(?:ve|vp|vpe|v|l|le|lp)?$", r"^posix_spawn", r"^_?spawn",
            r"^fork$", r"^vfork$", r"^CreateProcessAsUser[AW]?$",
        ]),
        "strings": _rx([
            r"cmd(?:\.exe)?\s*/c\b", r"powershell(?:\.exe)?\s+-(?:enc|w|nop|e\b|executionpolicy)",
            r"(?:/bin/)?(?:ba)?sh\s+-[ci]\b", r"/bin/sh\b", r"/bin/bash\b",
            r"\bos\.system\b", r"\bsubprocess\.(?:run|Popen|call|check_output)",
            r"\bchild_process\.(?:exec|spawn)", r"\bCreateProcess\b", r"\bShellExecute\b",
            r"\bexecve\b", r"\bposix_spawn\b",
        ]),
    },
    {
        "id": "persistence", "name": "Persistence", "weight": 10,
        "api": _rx([
            r"^Reg(?:Set|Create|Open)Key", r"^RegSetValue", r"^CreateService[AW]?$",
            r"^ChangeServiceConfig", r"^RegisterServiceCtrlHandler", r"^RegCreateKeyEx",
            r"^(?:schtasks|crontab|systemctl|launchctl)$",
        ]),
        "strings": _rx([
            r"CurrentVersion\\+Run\b", r"CurrentVersion/Run\b", r"schtasks(?:\.exe)?\s+/create",
            r"crontab\s+-", r"systemctl\s+enable", r"LaunchAgents", r"LaunchDaemons",
            r"/etc/rc\.local", r"/etc/cron", r"/etc/init\.d", r"\.bashrc\b", r"\.profile\b",
            r"Start Menu.{0,20}Startup", r"Startup\\", r"reg(?:\.exe)?\s+add\b",
            r"HKLM.{0,30}\\Run\b", r"HKCU.{0,30}\\Run\b", r"Register-ScheduledTask",
            r"New-Service\b", r"__EventFilter", r"Winlogon.{0,30}Shell", r"Image File Execution Options",
        ]),
    },
    {
        "id": "priv_esc", "name": "Privilege Escalation", "weight": 6,
        "api": _rx([
            r"^AdjustTokenPrivileges$", r"^LookupPrivilegeValue", r"^ImpersonateLoggedOnUser$",
            r"^setuid$", r"^setgid$", r"^seteuid$", r"^OpenProcessToken$", r"^RtlAdjustPrivilege$",
            r"^CreateProcessWithToken", r"^DuplicateTokenEx$", r"^NtSetInformationToken",
        ]),
        "strings": _rx([
            r"\brunas\b", r"SeDebugPrivilege", r"SeImpersonatePrivilege", r"\bsudo\s+",
            r"/etc/sudoers", r"\bfodhelper\b", r"\bcomputerdefaults\b", r"\bsdclt\b",
            r"UAC\s+bypass", r"GetSystem\b",
        ]),
    },
    {
        "id": "defense_evasion", "name": "Defense Evasion / Anti-Forensics", "weight": 10,
        "api": _rx([
            r"^VirtualProtect$", r"^VirtualAlloc$", r"^NtUnmapViewOfSection$", r"^RtlMoveMemory$",
            r"^FlushInstructionCache$", r"^SetThreadContext$", r"^NtSetInformationThread$",
            r"^NtQueryInformationProcess$", r"^EtwEventWrite$", r"^AmsiScanBuffer$",
        ]),
        "strings": _rx([
            r"vssadmin(?:\.exe)?\s+delete\s+shadows", r"bcdedit(?:\.exe)?\s+/set\s+\{?default}?.{0,40}recoveryenabled\s+no",
            r"wevtutil(?:\.exe)?\s+cl\b", r"cipher(?:\.exe)?\s+/w\b", r"wbadmin(?:\.exe)?\s+delete",
            r"Clear-EventLog", r"Remove-EventLog", r"netsh\s+advfirewall\s+set.{0,30}state\s+off",
            r"Add-MpPreference.{0,40}Exclusion", r"Set-MpPreference.{0,40}Disable",
            r"sc(?:\.exe)?\s+stop\s+(?:windefend|WinDefend|Sense|MsMpEng)",
            r"taskkill.{0,40}(?:MsMpEng|avast|avg|kaspersky|bitdefender|McAfee|Sophos)",
            r"\bamsi\.dll\b", r"\bAMSI\b", r"EtwEventWrite", r"\bunhook(?:ing)?\b", r"\bsyscall\b",
            r"DisableRealtimeMonitoring", r"windows defender.{0,20}(?:disable|exclusion)",
        ]),
    },
    {
        "id": "anti_analysis", "name": "Anti-Debug / Anti-VM / Anti-Sandbox", "weight": 8,
        "api": _rx([
            r"^IsDebuggerPresent$", r"^CheckRemoteDebuggerPresent$", r"^NtQueryInformationProcess$",
            r"^NtSetInformationThread$", r"^OutputDebugString", r"^ptrace$",
            r"^GetTickCount(?:64)?$", r"^QueryPerformanceCounter$", r"^rdtsc$",
            r"^Sleep$", r"^usleep$", r"^nanosleep$", r"^IsProcessorFeaturePresent$",
        ]),
        "strings": _rx([
            r"VMware", r"VirtualBox", r"\bVBOX\b", r"\bQEMU\b", r"\bKVM\b", r"Sandboxie",
            r"SbieDll", r"wine_get_version", r"WineHQ", r"TracerPid", r"/proc/self/status",
            r"LD_PRELOAD", r"IsDebuggerPresent", r"ptrace", r"\bdebugger\b", r"\bsandbox\b",
            r"\bcuckoo\b", r"any\.run", r"\brdtsc\b", r"hypervisor", r"VBOX_E_",
            r"the logger is watching", r"honeypot",
        ]),
    },
    {
        "id": "credential", "name": "Credential / Input Capture", "weight": 14,
        "api": _rx([
            r"^GetAsyncKeyState$", r"^GetKeyState$", r"^SetWindowsHookEx[AW]?$", r"^ToUnicode(?:Ex[AW]?)?$",
            r"^GetKeyboardState$", r"^MapVirtualKey", r"^CryptUnprotectData$", r"^LsaOpenPolicy$",
            r"^LsaRetrievePrivateData", r"^CredEnumerate[AW]?$", r"^MiniDumpWriteDump$",
            r"^GetForegroundWindow$", r"^GetWindowText[AW]?$", r"^SetWindowsHookExW$",
        ]),
        "strings": _rx([
            r"Login Data", r"key4\.db", r"logins\.json", r"cookies\.sqlite", r"Web Data",
            r"Local State", r"wallet\.dat", r"MetaMask", r"Exodus", r"Electrum", r"Keystore",
            r"leveldb", r"\blsass\b", r"SAM\\+SAM", r"mimikatz", r"sekurlsa", r"vault\.vc",
            r"\\Google\\Chrome\\User Data", r"\\Microsoft\\Edge\\User Data",
            r"\\Mozilla\\Firefox\\Profiles", r"keylog", r"keystroke", r"passwords?\.txt",
            r"Discord.{0,20}tokens?", r"Telegram Desktop\\+tdata",
        ]),
    },
    {
        "id": "discovery", "name": "Discovery / Reconnaissance", "weight": 3,
        "api": _rx([
            r"^GetSystemInfo$", r"^GetComputerName", r"^GetUserName", r"^GetVolumeInformation",
            r"^gethostname$", r"^uname$", r"^getifaddrs$", r"^GetAdaptersInfo",
            r"^GlobalMemoryStatusEx$", r"^GetDiskFreeSpace", r"^NetShareEnum", r"^RegEnumKey",
        ]),
        "strings": _rx([
            r"\bwhoami\b", r"\bipconfig\b", r"\bsysteminfo\b", r"\bhostname\b",
            r"uname\s+-a", r"net\s+view\b", r"\bnltest\b", r"Get-AdComputer", r"\btasklist\b",
            r"\bps\s+aux\b", r"\bifconfig\b", r"\blsblk\b", r"\blscpu\b",
        ]),
    },
    {
        "id": "c2", "name": "Command & Control / Network", "weight": 12,
        "api": _rx([
            r"^WSAStartup$", r"^socket$", r"^connect$", r"^send(?:to)?$", r"^recv(?:from)?$",
            r"^bind$", r"^listen$", r"^WinHttp", r"^Internet(?:Open|Connect|ReadFile|OpenUrl)",
            r"^HttpSendRequest", r"^URLDownloadTo", r"^curl_easy", r"^SSL_connect$",
            r"^getaddrinfo$", r"^inet_addr$", r"^gethostbyname", r"^DnsQuery", r"^WSASocket",
        ]),
        "strings": _rx([
            r"\bhttps?://", r"\bwss?://", r"\btcp://", r"\.onion\b",
            r"\bUser-Agent\s*:", r"\bPOST\s+/", r"\bGET\s+/", r"WebSocket",
            r"\bbeacon\b", r"\bgate\.php\b", r"\brequests\.(?:get|post)\b",
            r"\burllib\.request\b", r"\bhttp\.client\b", r"\bsocket\.socket\b",
        ]),
    },
    {
        "id": "downloader", "name": "Dropper / Downloader", "weight": 8,
        "api": _rx([
            r"^URLDownloadToFile", r"^URLDownloadToCacheFile", r"^InternetReadFile$",
            r"^WinHttpReadData$", r"^FtpGetFile", r"^curl_easy_perform$",
        ]),
        "strings": _rx([
            r"DownloadString", r"DownloadFile", r"WebClient", r"Invoke-WebRequest",
            r"certutil(?:\.exe)?\s+-urlcache", r"bitsadmin(?:\.exe)?\s+/transfer",
            r"wget\s+https?://", r"curl\s+[^\n]{0,60}https?://", r"\bIWR\s+",
            r"Start-BitsTransfer", r"mshta\s+https?://", r"rundll32\s+javascript",
            r"\.download\s*\(",
        ]),
    },
    {
        "id": "injection", "name": "Process Injection / In-Memory Loading", "weight": 12,
        "api": _rx([
            r"^VirtualAllocEx$", r"^WriteProcessMemory$", r"^CreateRemoteThread",
            r"^NtCreateThreadEx$", r"^QueueUserAPC$", r"^NtWriteVirtualMemory$",
            r"^RtlCreateUserThread$", r"^VirtualProtectEx$", r"^ReadProcessMemory$",
            r"^OpenProcess$", r"^LoadLibrary[AW]?$", r"^GetProcAddress$",
            r"^NtMapViewOfSection$", r"^mprotect$", r"^mmap$",
        ]),
        "strings": _rx([
            r"LoadLibrary", r"GetProcAddress", r"VirtualAlloc", r"WriteProcessMemory",
            r"CreateRemoteThread", r"\breflective\b", r"\bshellcode\b",
            r"NtUnmapViewOfSection", r"process hollow", r"dll injection", r"\bmanual map\b",
        ]),
    },
    {
        "id": "crypto", "name": "Cryptographic Operations", "weight": 5,
        "api": _rx([
            r"^Crypt(?:AcquireContext|GenKey|Encrypt|Decrypt|HashData|DeriveKey|ReleaseContext)",
            r"^BCrypt(?:Encrypt|Decrypt|GenKey|Generate|OpenAlgorithm)",
            r"^EVP_(?:EncryptInit|DecryptInit|CipherInit|aes_|sha|md5|DigestInit)",
            r"^AES_", r"^RC4", r"^ChaCha", r"^sodium_", r"^Cryptography", r"^mbedtls_",
            r"^gcry_", r"^CryptoJS",
        ]),
        "strings": _rx([
            r"AES-256", r"AES-128", r"aes-256-cbc", r"ChaCha20", r"Salsa20",
            r"RSA-2048", r"RSA-4096", r"BEGIN (?:RSA )?(?:PUBLIC|PRIVATE) KEY",
            r"expand 32-byte k", r"expand 16-byte k", r"CryptEncrypt", r"EVP_aes_",
            r"CryptoJS", r"\bFernet\b", r"nacl\.secretbox", r"x25519", r"curve25519",
            r"PBKDF2", r"HKDF", r"\.locked\b", r"\.encrypted\b", r"\.crypt\b",
        ]),
    },
    {
        "id": "impact", "name": "Destructive / Ransomware Impact", "weight": 22,
        "api": _rx([
            r"^CryptEncrypt$", r"^BCryptEncrypt$", r"^DeleteFile[AW]?$", r"^MoveFile(?:Ex)?[AW]?$",
            r"^RegDelete", r"^SHFileOperation[AW]?$", r"^NtShutdownSystem$", r"^ExitWindowsEx$",
            r"^unlink$", r"^remove$", r"^rename$", r"^chmod$", r"^syscall$",
        ]),
        "strings": _rx([
            r"vssadmin.{0,20}delete.{0,20}shadows", r"bcdedit.{0,30}recoveryenabled\s+no",
            r"wbadmin.{0,20}delete", r"cipher(?:\.exe)?\s+/w", r"wevtutil(?:\.exe)?\s+cl",
            r"Your files (?:have been|are) encrypted", r"all your (?:files|documents)",
            r"\bbitcoin\b", r"\bransom\b", r"README.{0,20}(?:DECRYPT|RECOVER|RANSOM)",
            r"HOW_TO_RECOVER", r"DECRYPT_INSTRUCTIONS", r"!README!", r"shadow cop",
            r"\bTor Browser\b", r"payment.{0,30}(?:decrypt|key|bitcoin)", r"\.onion\b",
            r"\bkeys?\.txt\b", r"format\s+[a-z]:", r"del\s+/f\s+/s", r"rm\s+-rf\s+/",
            r"\bshred\b", r"dd\s+if=/dev/(?:zero|urandom)",
        ]),
    },
    {
        "id": "kill_switch", "name": "Kill Switch / Self-Termination", "weight": 6,
        "api": _rx([
            r"^TerminateProcess$", r"^ExitProcess$", r"^RtlExitUserProcess$", r"^exit$",
            r"^_exit$", r"^abort$", r"^kill$", r"^raise$", r"^pthread_kill$",
            r"^ExitThread$", r"^NtTerminateProcess$", r"^GetSystemTime", r"^GetLocalTime",
            r"^SystemTimeToFileTime$", r"^time$", r"^localtime", r"^gmtime", r"^mktime$",
            r"^GetTickCount(?:64)?$", r"^NtQuerySystemTime$", r"^CreateMutex", r"^OpenMutex",
        ]),
        "strings": _rx([
            r"\bkill[ _-]?switch\b", r"\bself[- ]?destruct\b", r"\bterminate\b", r"\bexpire[sd]?\b",
            r"\bexpiry\b", r"\bexpiration\b", r"\bdeadline\b", r"\btrial\b", r"\bdeadman\b",
            r"shutdown\s+[/-]", r"taskkill(?:\.exe)?\s+/f\s+/im", r"\bpkill\s", r"\bkillall\s",
            r"Stop-Computer", r"Restart-Computer", r"\bpoweroff\b", r"\breboot\b",
            r"\bmutex\b", r"Global\\+", r"\banti[- ]?virus\b", r"\bwindefend\b", r"\bMsMpEng\b",
            r"\b(?:avast|avg|kaspersky|bitdefender|malwarebytes|sophos|eset|mcafee|symantec|crowdstrike)\b",
        ]),
    },
    {
        "id": "lateral", "name": "Lateral Movement", "weight": 8,
        "api": _rx([
            r"^WNetAddConnection", r"^NetUseAdd$", r"^NetShareEnum$", r"^DceRpc", r"^PsExec",
        ]),
        "strings": _rx([
            r"admin\$", r"\\\\[^\s\\]{1,40}\\(?:c|ipc)\$", r"\bpsexec\b",
            r"wmic\s+/node:", r"\bwinrs\b", r"Enter-PSSession", r"New-PSSession",
            r"net\s+use\s+\\\\", r"net\s+view\s+\\\\", r"psexesvc", r"smbexec", r"wmiexec",
        ]),
    },
]

CONF_MULT = {"high": 1.0, "medium": 0.7, "low": 0.35}

DATE_RE = re.compile(
    r"\b(?:20\d{2}[-/.]\d{1,2}[-/.]\d{1,2}|"
    r"(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])|"
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.?\s+\d{1,2},?\s+(?:19|20)\d{2}|"
    r"\d{1,2}/\d{1,2}/(?:19|20)\d{2})\b")
KILL_WORD_RE = re.compile(
    r"\b(kill[ _-]?switch|self[- ]?destruct|terminate|termination|expire[sd]?|expiry|expiration|"
    r"deadline|trial|deactivate|revoke|suicide|deadman|time ?bomb|deletion date)\b", re.I)
MUTEX_RE = re.compile(r"(Global\\+[A-Za-z0-9_.{}-]{3,80}|CreateMutex|OpenMutex|\bmutex\b)", re.I)
DESTRUCTIVE_CMD_RE = re.compile(
    r"(vssadmin.{0,30}delete.{0,20}shadows|bcdedit.{0,40}recoveryenabled\s+no|wevtutil.{0,10}cl\b|"
    r"cipher(?:\.exe)?\s+/w\b|wbadmin.{0,20}delete|taskkill.{0,40}/f|pkill\s|killall\s|"
    r"shutdown\s+[/-]|Stop-Computer|Restart-Computer|rm\s+-rf|mkfs\.|dd\s+if=/dev/)", re.I)
TIME_API_RE = re.compile(
    r"^(?:time|GetSystemTime|GetLocalTime|GetSystemTimeAsFileTime|SystemTimeToFileTime|"
    r"localtime|localtime_r|gmtime|gmtime_r|mktime|strftime|NtQuerySystemTime|"
    r"GetTickCount|GetTickCount64|QueryPerformanceCounter|clock_gettime|timeGetTime)$")
EXIT_API_RE = re.compile(
    r"^(?:TerminateProcess|ExitProcess|RtlExitUserProcess|exit|_exit|_Exit|abort|kill|"
    r"raise|pthread_kill|ExitThread|NtTerminateProcess|quick_exit|std::terminate)$")
ANTI_API_RE = re.compile(
    r"^(?:IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess|ptrace|"
    r"NtSetInformationThread|OutputDebugString[AW]?|GetTickCount|GetTickCount64)$")
ANTI_STR_RE = re.compile(r"VMware|VirtualBox|VBOX|QEMU|Sandboxie|SbieDll|TracerPid|wine_get_version|IsDebuggerPresent|ptrace", re.I)

CRYPTO_CONSTANTS = [
    (bytes.fromhex("637c777bf26b6fc53001672bfed7ab76"), "AES S-box (first 16 bytes)", 20),
    (b"expand 32-byte k", "ChaCha/Salsa20 sigma constant", 15),
    (bytes.fromhex("6a09e667bb67ae853c6ef372a54ff53a"), "SHA-256 initial hash values", 12),
    (bytes.fromhex("0123456789abcdeffedcba9876543210"), "MD5 initial state", 10),
    (bytes.fromhex("428a2f98d728ae227132449023f8e5c6"), "SHA-512 round constants", 12),
    (b"-----BEGIN RSA PRIVATE KEY-----", "embedded RSA private key", 20),
    (b"-----BEGIN PRIVATE KEY-----", "embedded private key", 18),
    (b"-----BEGIN OPENSSH PRIVATE KEY-----", "embedded OpenSSH private key", 18),
]


def _import_name(item) -> tuple[str, str]:
    if isinstance(item, dict):
        return str(item.get("name", "")), str(item.get("library", ""))
    return str(item), ""


def scan_crypto_constants(data: bytes) -> list[dict]:
    hits = []
    for needle, name, weight in CRYPTO_CONSTANTS:
        idx = data.find(needle)
        if idx >= 0:
            hits.append({"name": name, "offset": idx, "weight": weight})
    return hits


def _snippet(text: str, match_start: int, match_end: int, radius: int = 60) -> str:
    s = max(0, match_start - radius)
    e = min(len(text), match_end + radius)
    return text[s:e].replace("\n", " ").strip()


def analyze_capabilities(imports, strings, decoded) -> list[dict]:
    """Compute capability verdicts with evidence (no score yet)."""
    imp = [_import_name(i) for i in imports or []]
    corpus: list[tuple[str, int | None]] = [(s["text"], s.get("offset")) for s in strings or []]
    for d in decoded or []:
        corpus.append((d.get("text", ""), None))

    results = []
    for cap in CAPABILITIES:
        api_hits = []
        for name, lib in imp:
            for rx in cap["api"]:
                if rx.search(name):
                    api_hits.append({"symbol": name, "library": lib or None})
                    break
            if len(api_hits) >= 20:
                break
        str_hits = []
        seen_snippets = set()
        rx_list = cap["strings"]
        for text, off in corpus:
            t = text[:2000]
            for rx in rx_list:
                m = rx.search(t)
                if m:
                    val = m.group(0)[:100]
                    key = val.lower()
                    if key in seen_snippets:
                        continue
                    seen_snippets.add(key)
                    str_hits.append({"value": val, "context": _snippet(t, m.start(), m.end()),
                                     "offset": off})
                    break
            if len(str_hits) >= 14:
                break

        present = bool(api_hits or str_hits)
        if (len(api_hits) >= 2) or (api_hits and len(str_hits) >= 2):
            confidence = "high"
        elif api_hits or len(str_hits) >= 2:
            confidence = "medium"
        else:
            confidence = "low"
        evidence = ([{"kind": "import", "value": h["symbol"], "library": h["library"]} for h in api_hits[:8]] +
                    [{"kind": "string", "value": h["value"], "context": h["context"],
                      "offset": h["offset"]} for h in str_hits[:8]])
        results.append({
            "id": cap["id"], "name": cap["name"], "weight": cap["weight"],
            "present": present, "confidence": confidence if present else "none",
            "api_hits": api_hits[:20], "string_hits": str_hits[:14], "evidence": evidence[:14],
        })
    return results


def analyze_kill_switch(imports, strings, decoded, indicators, caps) -> dict:
    imp = [(_import_name(i)[0]) for i in imports or []]
    corpus = [(s["text"], s.get("offset")) for s in strings or []] + \
             [(d.get("text", ""), None) for d in decoded or []]

    dates, kill_words, mutexes, destructive = [], [], [], []
    for text, off in corpus:
        t = text[:2000]
        for rx, bucket, limit in ((DATE_RE, dates, 12), (KILL_WORD_RE, kill_words, 12),
                                  (MUTEX_RE, mutexes, 10), (DESTRUCTIVE_CMD_RE, destructive, 10)):
            if len(bucket) >= limit:
                continue
            m = rx.search(t)
            if m:
                bucket.append({"value": m.group(0)[:120], "context": _snippet(t, m.start(), m.end()),
                               "offset": off})
    time_apis = sorted({n for n in imp if TIME_API_RE.match(n)})
    exit_apis = sorted({n for n in imp if EXIT_API_RE.match(n)})
    anti_apis = sorted({n for n in imp if ANTI_API_RE.match(n)})
    anti_strings = [h for h in next((c["string_hits"] for c in caps if c["id"] == "anti_analysis"), [])]
    wallets = indicators.get("wallets", [])

    findings = []

    def add(title, detail, confidence, evidence, verify_hint):
        findings.append({"title": title, "detail": detail, "confidence": confidence,
                         "evidence": evidence[:12], "verify_hint": verify_hint})

    if dates:
        if time_apis and exit_apis:
            conf = "high"
        elif time_apis or exit_apis:
            conf = "medium"
        else:
            conf = "low"
        add("Time/date-gated logic candidate",
            "The sample embeds date-like literals (%d found) alongside %s. This is the classic shape of "
            "a time-bomb or kill switch where a date comparison gates termination or destructive behaviour." %
            (len(dates), "time APIs and exit/terminate APIs" if (time_apis and exit_apis) else
             ("time APIs" if time_apis else ("exit APIs" if exit_apis else "no time/exit imports — literal only"))),
            conf,
            [{"kind": "string", "value": d["value"], "context": d["context"]} for d in dates[:6]] +
            [{"kind": "import", "value": a} for a in (time_apis + exit_apis)[:8]],
            "Locate the literal in decompiled code (or disassembly), follow its cross-references to the "
            "comparison branch, and flip the conditional jump / patch the comparison to neutralise the gate; "
            "or set the system clock relative to the literal and observe in an isolated dynamic sandbox.")

    if (anti_apis or anti_strings) and exit_apis:
        conf = "high" if (len(anti_apis) >= 1 and len(anti_strings) >= 1 and exit_apis) else "medium"
        ev = [{"kind": "import", "value": a} for a in anti_apis[:5]] + \
             [{"kind": "string", "value": s["value"], "context": s["context"]} for s in anti_strings[:4]] + \
             [{"kind": "import", "value": a} for a in exit_apis[:4]]
        add("Environment check gated termination candidate",
            "Anti-analysis indicators (debugger/VM/sandbox checks) co-occur with exit/terminate imports. "
            "Likely branch: if debugger/VM detected -> terminate quietly.",
            conf, ev,
            "In decompiled code, find references to the anti-analysis imports/strings and inspect the "
            "conditional block that reaches the exit call; patch it or hide the artefact (rename VM strings / "
            "use a clean VM) to take the non-terminating path.")

    if destructive:
        conf = "high" if len(destructive) >= 3 else "medium"
        add("Destructive or termination commands embedded",
            "The sample contains command strings associated with process termination, log wiping, "
            "shadow-copy deletion or disk destruction.",
            conf,
            [{"kind": "string", "value": d["value"], "context": d["context"]} for d in destructive[:8]],
            "Search decompiled code for these command literals and inspect the call site (system/exec/"
            "CreateProcess). Their presence alone does not prove execution; confirm the caller branch.")

    if mutexes:
        conf = "medium" if any("Global" in m["value"] or "mutex" in m["value"].lower() for m in mutexes) else "low"
        add("Mutex / marker string candidate",
            "Mutex-like strings are present. Mutexes often serve as single-instance guards or as "
            "infection markers that gate an exit path.",
            conf,
            [{"kind": "string", "value": m["value"], "context": m["context"]} for m in mutexes[:6]],
            "Find CreateMutex/OpenMutex or equivalent calls in decompiled code and check the branch taken "
            "when the mutex already exists (exit is a common outcome).")

    if kill_words and not any(f["title"].startswith("Time/date") for f in findings):
        add("Explicit termination/expiry terminology",
            "Strings mentioning kill switch / terminate / expiry / trial were found without corroborating "
            "time or exit APIs. Could be UI text or dead code; lower confidence.",
            "low",
            [{"kind": "string", "value": k["value"], "context": k["context"]} for k in kill_words[:6]],
            "Check cross-references from these literals in the decompiled output before treating them as a switch.")

    if wallets:
        add("Cryptocurrency wallet address embedded",
            "A hard-coded wallet address is present; this often accompanies ransom or payment logic.",
            "medium",
            [{"kind": "string", "value": w["value"], "context": "category=%s" % (w.get("chain") or "?")}
             for w in wallets[:5]],
            "Locate the string xref in decompiled code; trace where the address is sent or displayed.")

    if findings:
        verdict = "strong" if any(f["confidence"] == "high" for f in findings) else "weak"
    else:
        verdict = "none"
    return {
        "verdict": verdict,
        "findings": findings,
        "raw_signals": {
            "date_literals": [d["value"] for d in dates],
            "kill_words": [k["value"] for k in kill_words],
            "mutex_strings": [m["value"] for m in mutexes],
            "destructive_commands": [d["value"] for d in destructive],
            "time_apis": time_apis, "exit_apis": exit_apis, "anti_analysis_apis": anti_apis,
        },
        "caveat": "Static heuristic only. Absence of evidence is not proof that no kill switch exists; "
                  "indirect/obfuscated gates require manual decompiled-code review.",
    }


def analyze_ransomware(strings, decoded, imports, indicators, caps, crypto_constants) -> dict:
    corpus = [(s["text"], s.get("offset")) for s in strings or []] + \
             [(d.get("text", ""), None) for d in decoded or []]
    text_all = "\n".join(t[:2000] for t, _ in corpus)
    signals = []
    score = 0

    def add(name, weight, evidence):
        nonlocal score
        score += weight
        signals.append({"signal": name, "weight": weight, "evidence": evidence})

    wallets = indicators.get("wallets", [])
    if wallets:
        add("wallet addresses embedded", 14,
            [{"kind": "string", "value": w["value"]} for w in wallets[:4]])

    note_patterns = [
        ("ransom note language", 12, re.compile(
            r"your files (?:have been|are) encrypted|all your (?:files|documents)|"
            r"to decrypt|decrypt your|recover your files|send.{0,30}bitcoin|"
            r"do not (?:rename|modify|delete)|HOW_TO_RECOVER|README.{0,20}DECRYPT|DECRYPT_INSTRUCTIONS", re.I)),
    ]
    for name, w, rx in note_patterns:
        m = rx.search(text_all)
        if m:
            ctx = text_all[max(0, m.start() - 60):m.end() + 80].replace("\n", " ")
            add(name, w, [{"kind": "string", "context": ctx}])

    shadow = re.search(r"vssadmin.{0,30}delete.{0,20}shadows|wbadmin.{0,20}delete|"
                       r"bcdedit.{0,40}recoveryenabled\s+no", text_all, re.I)
    if shadow:
        add("recovery/shadow-copy destruction command", 18,
            [{"kind": "string", "context": text_all[max(0, shadow.start() - 40):shadow.end() + 40].replace("\n", " ")}])

    ext_re = re.compile(r"\.(locked|encrypted|crypt|ryk|wncry|zepto|locky|cerber|conti|lockbit|babuk|djvu|"
                        r"phobos|blackcat|hive|royal|akira|clop|maze|revil|sodinokibi|sage|stop|djvu|krab|"
                        r"arrow|evilext|enc|abcdef|wallet)\b", re.I)
    exts = []
    for t, _off in corpus:
        for m in ext_re.finditer(t):
            v = m.group(0).lower()
            if v not in exts:
                exts.append(v)
            if len(exts) >= 8:
                break
        if len(exts) >= 8:
            break
    if exts:
        add("ransomware-style file extensions referenced", 12,
            [{"kind": "string", "value": e} for e in exts[:6]])

    note_names = re.findall(r"(?:README|HOW_TO|DECRYPT|RECOVER|RESTORE|HELP)[A-Z0-9_.-]{0,40}\.(?:txt|html?|hta|rtf)", text_all, re.I)
    if note_names:
        seen = []
        for n in note_names:
            if n.lower() not in seen:
                seen.append(n.lower())
        add("ransom note file names referenced", 10, [{"kind": "string", "value": n} for n in seen[:5]])

    cap_by_id = {c["id"]: c for c in caps}
    crypto = cap_by_id.get("crypto", {})
    impact = cap_by_id.get("impact", {})
    if crypto.get("api_hits"):
        add("cryptographic API imported", 10,
            [{"kind": "import", "value": h["symbol"]} for h in crypto["api_hits"][:5]])
    if crypto_constants:
        add("cryptographic algorithm constants in file", 8,
            [{"kind": "constant", "value": c["name"]} for c in crypto_constants[:4]])
    if impact.get("api_hits"):
        add("file destruction/rename APIs imported", 8,
            [{"kind": "import", "value": h["symbol"]} for h in impact["api_hits"][:5]])

    if indicators.get("onion"):
        add("onion service referenced", 6, [{"kind": "string", "value": o["value"]} for o in indicators["onion"][:3]])

    if score >= 55:
        verdict = "likely ransomware"
    elif score >= 25:
        verdict = "ransomware indicators"
    elif signals:
        verdict = "weak indicators"
    else:
        verdict = "none"
    return {
        "verdict": verdict, "score": min(score, 100), "signals": signals,
        "note": "Static heuristic score, not a dynamic confirmation. Absence of signals does not clear a sample.",
    }


SEVERITY_BY_CAP = {
    "impact": "high", "credential": "high", "c2": "high", "persistence": "high",
    "injection": "high", "anti_analysis": "medium", "defense_evasion": "medium",
    "downloader": "medium", "kill_switch": "medium", "lateral": "medium",
    "priv_esc": "medium", "crypto": "low", "execution": "low", "discovery": "low",
}


def score_and_findings(caps, kill_switch, ransomware, packing, yara_matches,
                       crypto_constants) -> tuple[dict, list[dict]]:
    score = 0.0
    reasons = []
    findings = []
    fid = 0

    def new_finding(sev, title, summary, confidence, evidence):
        nonlocal fid
        fid += 1
        f = {"id": "F-%03d" % fid, "severity": sev, "title": title, "summary": summary,
             "confidence": confidence, "evidence": evidence[:10]}
        findings.append(f)
        return f

    for c in caps:
        if not c["present"]:
            continue
        w = c["weight"] * CONF_MULT.get(c["confidence"], 0.35)
        score += w
        reasons.append({"reason": "%s (%s confidence)" % (c["name"], c["confidence"]),
                        "weight": round(w, 1)})
        new_finding(SEVERITY_BY_CAP.get(c["id"], "low"), c["name"],
                    "%d API import hit(s), %d string hit(s); confidence %s." %
                    (len(c["api_hits"]), len(c["string_hits"]), c["confidence"]),
                    c["confidence"], c["evidence"])

    if packing.get("packed"):
        score += 6
        reasons.append({"reason": "Packed/obfuscated: %s" % (packing.get("packer") or "high entropy"),
                        "weight": 6.0})
        new_finding("medium", "Packed or obfuscated container",
                    "Packer/obfuscation heuristics fired: " + "; ".join(packing.get("reasons", [])[:4]),
                    packing.get("confidence", "medium"),
                    [{"kind": "packer", "value": r} for r in packing.get("reasons", [])[:5]])

    for kf in kill_switch.get("findings", []):
        sev = "high" if kf["confidence"] == "high" else ("medium" if kf["confidence"] == "medium" else "low")
        w = {"high": 10, "medium": 5, "low": 2}[kf["confidence"]]
        score += w
        reasons.append({"reason": "Kill switch candidate: %s (%s)" % (kf["title"], kf["confidence"]),
                        "weight": float(w)})
        new_finding(sev, "Kill switch: " + kf["title"], kf["detail"], kf["confidence"], kf["evidence"])

    if ransomware.get("verdict") in ("likely ransomware", "ransomware indicators"):
        w = min(20, max(6, ransomware.get("score", 0) * 0.25))
        score += w
        reasons.append({"reason": "Ransomware indicators: %s (heuristic score %d)" %
                        (ransomware["verdict"], ransomware.get("score", 0)), "weight": round(w, 1)})
        new_finding("high", "Ransomware behaviour indicators",
                    "Static ransomware heuristic: %s (score %d). Signals: %s" %
                    (ransomware["verdict"], ransomware.get("score", 0),
                     ", ".join(s["signal"] for s in ransomware.get("signals", [])[:6])),
                    "high" if ransomware["verdict"] == "likely ransomware" else "medium",
                    [{"kind": "heuristic", "value": s["signal"]} for s in ransomware.get("signals", [])[:6]])

    for cc in crypto_constants or []:
        score += min(4.0, cc["weight"] * 0.25)
    if crypto_constants:
        reasons.append({"reason": "Cryptographic constants embedded (%d)" % len(crypto_constants),
                        "weight": round(sum(min(4.0, c["weight"] * 0.25) for c in crypto_constants), 1)})
        new_finding("low", "Cryptographic algorithm constants present",
                    "Recognised constant tables: " + ", ".join(c["name"] for c in crypto_constants[:5]),
                    "medium", [{"kind": "constant", "value": c["name"], "offset": c["offset"]}
                               for c in crypto_constants[:6]])

    for ym in yara_matches or []:
        sev = ym.get("severity", "medium")
        w = {"high": 14, "medium": 8, "low": 3}.get(sev, 5)
        score += w
        reasons.append({"reason": "YARA rule %s (%s)" % (ym.get("rule"), sev), "weight": float(w)})
        new_finding(sev, "YARA match: " + str(ym.get("rule")), ym.get("description") or "YARA rule matched.",
                    "high" if sev == "high" else ("medium" if sev == "medium" else "low"),
                    [{"kind": "yara", "value": s} for s in (ym.get("strings_matched") or [])[:6]])

    score = int(round(min(100.0, score)))
    if score >= 80:
        verdict, label = "high_confidence_malicious", "High-confidence malicious"
    elif score >= 60:
        verdict, label = "likely_malicious", "Likely malicious"
    elif score >= 35:
        verdict, label = "suspicious", "Suspicious"
    elif score >= 15:
        verdict, label = "low_suspicion", "Low suspicion"
    else:
        verdict, label = "benign", "No significant indicators"
    return {"value": score, "verdict": verdict, "label": label,
            "reasons": sorted(reasons, key=lambda r: -r["weight"])[:20],
            "caveat": "Heuristic static risk score. Not a dynamic verdict."}, findings
