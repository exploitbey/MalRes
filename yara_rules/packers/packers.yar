/*
    MalRes YARA Rules - Packer/Protector Detection
    Category: Packing and protection detection
*/

import "math"

rule UPX_Packed
{
    meta:
        author = "MalRes"
        description = "UPX packed executable"
        packer = "UPX"
        tags = "packer"

    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx2 = "UPX!" ascii
        $upx3 = "UPX2" ascii

    condition:
        uint16(0) == 0x5A4D and (2 of ($upx*))
}

rule ASPack_Packed
{
    meta:
        author = "MalRes"
        description = "ASPack packed executable"
        packer = "ASPack"
        tags = "packer"

    strings:
        $s1 = ".aspack" ascii
        $s2 = ".adata" ascii
        $s3 = "ASPack" ascii

    condition:
        uint16(0) == 0x5A4D and (1 of ($s*))
}

rule VMProtect_Protected
{
    meta:
        author = "MalRes"
        description = "VMProtect protected executable"
        packer = "VMProtect"
        tags = "packer,protector"

    strings:
        $vmp0 = ".vmp0" ascii
        $vmp1 = ".vmp1" ascii
        $vmp2 = "VMProtect" ascii wide

    condition:
        uint16(0) == 0x5A4D and (1 of ($vmp*))
}

rule Themida_Protected
{
    meta:
        author = "MalRes"
        description = "Themida/WinLicense protected executable"
        packer = "Themida"
        tags = "packer,protector"

    strings:
        $s1 = ".themida" ascii
        $s2 = "Themida" ascii wide
        $s3 = "WinLicense" ascii wide

    condition:
        uint16(0) == 0x5A4D and (1 of ($s*))
}

rule MPRESS_Packed
{
    meta:
        author = "MalRes"
        description = "MPRESS packed executable"
        packer = "MPRESS"
        tags = "packer"

    strings:
        $s1 = ".MPRESS1" ascii
        $s2 = ".MPRESS2" ascii

    condition:
        uint16(0) == 0x5A4D and (1 of ($s*))
}

rule PECompact_Packed
{
    meta:
        author = "MalRes"
        description = "PECompact packed executable"
        packer = "PECompact"
        tags = "packer"

    strings:
        $s1 = "PEC2" ascii
        $s2 = "PECompact2" ascii wide

    condition:
        uint16(0) == 0x5A4D and (1 of ($s*))
}

rule Generic_Packed_High_Entropy
{
    meta:
        author = "MalRes"
        description = "Potentially packed - high entropy in code section"
        severity = "low"
        tags = "packer"

    condition:
        uint16(0) == 0x5A4D and
        math.entropy(0, filesize) > 7.0
}
