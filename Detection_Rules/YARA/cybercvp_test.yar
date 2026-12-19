rule CyberCVP_Synthetic_Test
{
    meta:
        author = "CyberCVP"
        description = "Synthetic detection validation"
        version = "1.0"
        severity = "informational"

    strings:
        $marker = "CYBERCVP_SYNTHETIC_TEST_001" ascii

    condition:
        $marker
}
