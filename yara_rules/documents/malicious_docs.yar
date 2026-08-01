/*
    MalRes YARA Rules - Malicious Documents
    Category: Office macro and document exploit detection
*/

rule Malicious_OLE_Macro
{
    meta:
        author = "MalRes"
        description = "Office document with suspicious VBA macros"
        severity = "high"
        tags = "macro,office"

    strings:
        $ole = { D0 CF 11 E0 A1 B1 1A E1 }

        $vba1 = "AutoOpen" ascii nocase
        $vba2 = "Auto_Open" ascii nocase
        $vba3 = "Document_Open" ascii nocase
        $vba4 = "Workbook_Open" ascii nocase
        $vba5 = "AutoExec" ascii nocase

        $sus1 = "Shell" ascii
        $sus2 = "WScript.Shell" ascii nocase
        $sus3 = "Powershell" ascii nocase
        $sus4 = "cmd.exe" ascii nocase
        $sus5 = "CreateObject" ascii
        $sus6 = "URLDownloadToFile" ascii

    condition:
        $ole at 0 and (1 of ($vba*)) and (1 of ($sus*))
}

rule Embedded_PE_In_Document
{
    meta:
        author = "MalRes"
        description = "Document containing an embedded PE executable"
        severity = "critical"
        tags = "dropper"

    strings:
        $ole = { D0 CF 11 E0 A1 B1 1A E1 }
        $pk = "PK"
        $mz = "MZ"
        $pe = "PE\x00\x00"

    condition:
        ($ole at 0 or $pk at 0) and $mz and $pe
}

rule Suspicious_PDF_JavaScript
{
    meta:
        author = "MalRes"
        description = "PDF with embedded JavaScript"
        severity = "medium"
        tags = "pdf"

    strings:
        $pdf = "%PDF" ascii
        $js1 = "/JavaScript" ascii
        $js2 = "/JS " ascii
        $js3 = "/OpenAction" ascii
        $js4 = "/AA " ascii
        $js5 = "/Launch" ascii

    condition:
        $pdf at 0 and (2 of ($js*))
}

rule Suspicious_PDF_Embedded_File
{
    meta:
        author = "MalRes"
        description = "PDF with embedded files or streams"
        severity = "medium"
        tags = "pdf"

    strings:
        $pdf = "%PDF" ascii
        $ef1 = "/EmbeddedFile" ascii
        $ef2 = "/Type /Filespec" ascii
        $ef3 = "/F (" ascii

        $enc1 = "/FlateDecode" ascii
        $enc2 = "/ASCIIHexDecode" ascii
        $enc3 = "/ASCII85Decode" ascii

    condition:
        $pdf at 0 and (1 of ($ef*)) and (1 of ($enc*))
}
