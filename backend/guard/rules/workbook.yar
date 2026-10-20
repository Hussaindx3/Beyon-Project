/*
    RAN Guard content rules (YARA), written for this project: risky parts inside Office files.

    An Office file (.xlsx, .docx, .pptx and their macro versions) is a ZIP package of parts. RAN Guard
    runs these rules twice (guard/content.py):
      * on the file itself: the part NAMES are stored in plain text in a ZIP, so "xl/macrosheets/"
        can be found without unpacking anything;
      * on every part, unpacked (with a size limit): the CONTENT of a part, such as a DDE link or the
        target of a link, is compressed in the file and only readable once unpacked.

    Every rule says in its meta what RAN Guard does with a match:
      severity     "block" (the file is not opened) or "warn" (the user decides)
      code         the reason code sent to the framework (app/guard_reports.py accepts each one)
      description  the sentence shown in the RAN Guard window
      threat       the threat it answers in docs/threat_model.md

    Macros (VBA) are found by oletools (guard/macros.py), known malware by Windows Defender
    (guard/antivirus.py): these rules cover what both of them leave out.
*/

rule RAN_Excel4_Macro_Sheet
{
    meta:
        severity = "block"
        code = "excel4_macros"
        description = "An Excel 4.0 macro sheet: old-style macros that run without VBA, not allowed"
        threat = "T-44"
    strings:
        $part = "xl/macrosheets/" ascii
    condition:
        uint32(0) == 0x04034B50 and $part          // a ZIP package (starts with PK\3\4) with that part
}

rule RAN_DDE_Link
{
    meta:
        severity = "block"
        code = "dde_link"
        description = "A DDE link: Excel would ask another program for data, and can be made to start it"
        threat = "T-44"
    strings:
        $dde = "<ddeLink" ascii
    condition:
        $dde
}

rule RAN_Network_Share_Link
{
    meta:
        severity = "block"
        code = "unc_link"
        description = "A link to a network share (\\\\server\\share): opening it can send your Windows sign-in to that server"
        threat = "T-45"
    strings:
        $unc = /Target="(file:\/\/\/?)?\\\\/ ascii        // Target="\\server\..." or Target="file:///\\server\..."
        $file_host = /Target="file:\/\/[^\/"]/ ascii      // Target="file://server/share/..."
    condition:
        any of them
}

rule RAN_External_Workbook_Link
{
    meta:
        severity = "warn"
        code = "external_link"
        description = "Takes values from another workbook: check where that workbook is before trusting the numbers"
        threat = "T-44"
    strings:
        $part = "xl/externalLinks/" ascii
    condition:
        uint32(0) == 0x04034B50 and $part
}

rule RAN_Embedded_Object
{
    meta:
        severity = "warn"
        code = "embedded_object"
        description = "Another file is embedded inside (an object): do not open it unless you expected it"
        threat = "T-44"
    strings:
        $excel = "xl/embeddings/" ascii
        $word = "word/embeddings/" ascii
        $powerpoint = "ppt/embeddings/" ascii
    condition:
        uint32(0) == 0x04034B50 and any of them
}

rule RAN_ActiveX_Control
{
    meta:
        severity = "warn"
        code = "activex"
        description = "Contains an ActiveX control: a small program inside the document"
        threat = "T-44"
    strings:
        $excel = "xl/activeX/" ascii
        $word = "word/activeX/" ascii
        $powerpoint = "ppt/activeX/" ascii
    condition:
        uint32(0) == 0x04034B50 and any of them
}
