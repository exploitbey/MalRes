/*
    MalRes YARA Rules - Suspicious Patterns
    Category: Generic suspicious behavior indicators
*/

rule Suspicious_Base64_PowerShell
{
    meta:
        author = "MalRes"
        description = "Base64 encoded PowerShell commands"
        severity = "high"

    strings:
        $ps1 = "powershell" ascii nocase
        $ps2 = "pwsh" ascii nocase
        $enc1 = "-EncodedCommand" ascii nocase
        $enc2 = "-enc " ascii nocase
        $enc3 = "FromBase64String" ascii nocase
        $enc4 = "[Convert]::FromBase64" ascii nocase

    condition:
        (1 of ($ps*)) and (1 of ($enc*))
}

rule Suspicious_Shellcode_Patterns
{
    meta:
        author = "MalRes"
        description = "Common shellcode patterns"
        severity = "high"
        tags = "shellcode"

    strings:
        // Common x86 shellcode prologue
        $sc1 = { FC E8 ?? ?? ?? ?? }
        // GetPC via call
        $sc2 = { E8 00 00 00 00 5? }
        // Common NOP sled
        $sc3 = { 90 90 90 90 90 90 90 90 }

    condition:
        2 of ($sc*)
}

rule Suspicious_CMD_Execution
{
    meta:
        author = "MalRes"
        description = "Command line execution patterns"
        severity = "medium"

    strings:
        $cmd1 = "cmd.exe /c" ascii nocase
        $cmd2 = "cmd /c" ascii nocase
        $cmd3 = "command.com" ascii nocase
        $cmd4 = "wscript.exe" ascii nocase
        $cmd5 = "cscript.exe" ascii nocase
        $cmd6 = "mshta.exe" ascii nocase
        $cmd7 = "regsvr32" ascii nocase
        $cmd8 = "rundll32" ascii nocase

    condition:
        2 of ($cmd*)
}

rule Suspicious_Credential_Access
{
    meta:
        author = "MalRes"
        description = "Credential theft indicators"
        severity = "critical"
        tags = "credential_theft"

    strings:
        $cred1 = "mimikatz" ascii nocase
        $cred2 = "sekurlsa" ascii nocase
        $cred3 = "lsass.exe" ascii nocase
        $cred4 = "SAM" ascii
        $cred5 = "NTDS.dit" ascii nocase
        $cred6 = "credman" ascii nocase
        $cred7 = "wdigest" ascii nocase

        $api1 = "CredEnumerate" ascii
        $api2 = "LsaRetrievePrivateData" ascii

    condition:
        2 of ($cred*) or 1 of ($api*)
}

rule Suspicious_Anti_VM
{
    meta:
        author = "MalRes"
        description = "Virtual machine / sandbox detection"
        severity = "medium"
        tags = "evasion"

    strings:
        $vm1 = "VMware" ascii nocase
        $vm2 = "VirtualBox" ascii nocase
        $vm3 = "VBOX" ascii
        $vm4 = "QEMU" ascii
        $vm5 = "Hyper-V" ascii nocase
        $vm6 = "Xen" ascii
        $vm7 = "vmtoolsd" ascii nocase
        $vm8 = "vboxservice" ascii nocase
        $vm9 = "SbieDll" ascii  // Sandboxie

        $hw1 = "\\\\?\\" ascii
        $hw2 = "HARDWARE\\ACPI\\DSDT" ascii nocase

    condition:
        3 of ($vm*) or (1 of ($vm*) and 1 of ($hw*))
}

rule Suspicious_Data_Exfiltration
{
    meta:
        author = "MalRes"
        description = "Potential data exfiltration capabilities"
        severity = "high"

    strings:
        $ex1 = "upload" ascii nocase
        $ex2 = "exfil" ascii nocase
        $ex3 = "POST" ascii
        $ex4 = "multipart/form-data" ascii nocase
        $ex5 = "Content-Disposition" ascii

        $data1 = ".doc" ascii nocase
        $data2 = ".pdf" ascii nocase
        $data3 = ".xlsx" ascii nocase
        $data4 = "password" ascii nocase
        $data5 = "wallet.dat" ascii nocase

    condition:
        (2 of ($ex*)) and (1 of ($data*))
}
