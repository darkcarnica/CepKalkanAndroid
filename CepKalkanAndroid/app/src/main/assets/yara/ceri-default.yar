rule Ceri_EICAR_Test_Signature
{
    meta:
        description = "Harmless EICAR test string used only to validate the local YARA-X pipeline"
        ceri_severity = "test"
        ceri_category = "scanner-validation"
    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" ascii
    condition:
        $eicar
}
