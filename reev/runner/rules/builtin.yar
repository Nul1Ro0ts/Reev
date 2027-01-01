import "math"

rule Reev_UPX_Packer : packer
{
    meta:
        description = "UPX packer signature"
        severity = "medium"
        author = "Reev"
    strings:
        $upx1 = "UPX!" ascii
        $upx2 = "This file is packed with the UPX" ascii
        $sec0 = "UPX0" ascii
        $sec1 = "UPX1" ascii
    condition:
        $upx1 or $upx2 or ($sec0 and $sec1)
}

rule Reev_Ransomware_Note : ransom
{
    meta:
        description = "Ransom-note language found in strings"
        severity = "high"
        author = "Reev"
    strings:
        $a1 = "your files have been encrypted" nocase ascii wide
        $a2 = "all your files" nocase ascii wide
        $a3 = "to decrypt" nocase ascii wide
        $a4 = "send bitcoin" nocase ascii wide
        $a5 = "DECRYPT_INSTRUCTIONS" ascii wide
        $a6 = "HOW_TO_RECOVER" ascii wide
        $a7 = "README_DECRYPT" ascii wide
        $a8 = "your documents are encrypted" nocase ascii wide
    condition:
        2 of them
}

rule Reev_Ransomware_AntiRecovery : ransom
{
    meta:
        description = "Shadow-copy / backup / recovery destruction commands"
        severity = "high"
        author = "Reev"
    strings:
        $a = "vssadmin delete shadows" nocase ascii wide
        $b = "delete shadows /all" nocase ascii wide
        $c = "wbadmin delete catalog" nocase ascii wide
        $d = "recoveryenabled no" nocase ascii wide
        $e = "cipher /w:" nocase ascii wide
        $f = "bcdedit /set" nocase ascii wide
    condition:
        any of them
}

rule Reev_Telegram_BotToken : exfil
{
    meta:
        description = "Telegram bot token pattern"
        severity = "high"
        author = "Reev"
    strings:
        $tok = /bot[0-9]{8,12}:[A-Za-z0-9_-]{30,50}/ ascii
    condition:
        $tok
}

rule Reev_Discord_Webhook : exfil
{
    meta:
        description = "Discord webhook URL (common exfiltration channel)"
        severity = "medium"
        author = "Reev"
    strings:
        $a = "discord.com/api/webhooks/" nocase ascii wide
        $b = "discordapp.com/api/webhooks/" nocase ascii wide
    condition:
        any of them
}

rule Reev_Bitcoin_Wallet : ransom
{
    meta:
        description = "Bitcoin wallet address pattern"
        severity = "medium"
        author = "Reev"
    strings:
        $w = /(bc1[a-zA-HJ-NP-Z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})/ ascii
    condition:
        $w
}

rule Reev_Ethereum_Wallet : ransom
{
    meta:
        description = "Ethereum wallet address pattern"
        severity = "medium"
        author = "Reev"
    strings:
        $w = /0x[a-fA-F0-9]{40}/ ascii
    condition:
        $w
}

rule Reev_PowerShell_Encoded : launcher
{
    meta:
        description = "PowerShell encoded command usage"
        severity = "medium"
        author = "Reev"
    strings:
        $a = "-EncodedCommand" nocase ascii wide
        $b = "FromBase64String" nocase ascii wide
        $c = "powershell -enc" nocase ascii wide
        $d = "powershell.exe -enc" nocase ascii wide
    condition:
        any of them
}

rule Reev_Reverse_Shell : backdoor
{
    meta:
        description = "Reverse shell primitives"
        severity = "high"
        author = "Reev"
    strings:
        $a = "/dev/tcp/" ascii wide
        $b = "nc -e " ascii
        $c = "bash -i >&" ascii
        $d = "socket.socket(" ascii
        $e = "dup2(s" ascii
    condition:
        $a or $b or $c or ($d and $e)
}

rule Reev_VM_Detection : evasion
{
    meta:
        description = "VM / sandbox detection strings"
        severity = "medium"
        author = "Reev"
    strings:
        $a = "VMware" ascii wide
        $b = "VirtualBox" ascii wide
        $c = "VBOX" ascii wide
        $d = "QEMU" ascii wide
        $e = "SbieDll" ascii wide
        $f = "wine_get_version" ascii
        $g = "TracerPid" ascii
    condition:
        2 of them
}

rule Reev_Browser_Credential_Access : stealer
{
    meta:
        description = "Browser credential store artifacts"
        severity = "high"
        author = "Reev"
    strings:
        $a = "Login Data" ascii wide
        $b = "key4.db" ascii wide
        $c = "logins.json" ascii wide
        $d = "Local State" ascii wide
        $e = "wallet.dat" ascii wide
        $f = "cookies.sqlite" ascii wide
    condition:
        2 of them
}

rule Reev_Keylogger_Hooks : stealer
{
    meta:
        description = "Keyboard hook / key-state APIs"
        severity = "medium"
        author = "Reev"
    strings:
        $a = "SetWindowsHookEx" ascii wide
        $b = "GetAsyncKeyState" ascii wide
        $c = "GetKeyboardState" ascii wide
        $d = "ToUnicode" ascii wide
        $e = "WH_KEYBOARD_LL" ascii wide
    condition:
        2 of them
}

rule Reev_AntiDebug : evasion
{
    meta:
        description = "Anti-debugging primitives"
        severity = "low"
        author = "Reev"
    strings:
        $a = "IsDebuggerPresent" ascii wide
        $b = "CheckRemoteDebuggerPresent" ascii wide
        $c = "NtQueryInformationProcess" ascii wide
        $d = "ptrace" ascii wide
        $e = "TracerPid" ascii
    condition:
        any of them
}

rule Reev_Webshell : webshell
{
    meta:
        description = "PHP/JSP webshell primitives"
        severity = "medium"
        author = "Reev"
    strings:
        $a = "$_POST[" ascii
        $b = "$_GET[" ascii
        $c = "eval(" ascii
        $d = "base64_decode(" ascii
        $e = "shell_exec(" ascii
        $f = "passthru(" ascii
        $g = "system(" ascii
    condition:
        3 of them
}

rule Reev_Encrypted_HighEntropy
{
    meta:
        description = "High-entropy container (encrypted/packed/compressed) — informational"
        severity = "low"
        author = "Reev"
    strings:
        $mz = { 4D 5A }
        $elf = { 7F 45 4C 46 }
    condition:
        filesize > 4096 and math.entropy(0, filesize) > 7.25 and not ($mz at 0 or $elf at 0)
}
