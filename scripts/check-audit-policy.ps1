# Quick check that the audit subcategories used in this project are enabled.
# Run as Administrator.

$subcats = @(
    "Logon",
    "Credential Validation",
    "File Share",
    "Security Group Management",
    "Sensitive Privilege Use",
    "Special Logon"
)

foreach ($s in $subcats) {
    auditpol /get /subcategory:"$s"
}
