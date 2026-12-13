# argus/polyglot/powershell/ad_enum.ps1
# ------------------------------------------------------------
# PowerShell role in cybersecurity:
#   - Windows environments, Active Directory,
#     enterprise incident response
#
# Educational Active Directory enumeration commands for
# authorized labs.  Run from a domain-joined host with
# appropriate credentials.  Many of these require RSAT or
// the ActiveDirectory module.
//
// Authorized labs only.
// ------------------------------------------------------------

# 1. Current domain context
Get-ADDomain
Get-ADForest

# 2. Domain users (all properties of interest)
Get-ADUser -Filter * -Properties PasswordLastSet, LastLogonDate, Enabled, Description, MemberOf |
  Select-Object Name, SamAccountName, Enabled, PasswordLastSet, LastLogonDate, Description |
  Format-Table -AutoSize

# 3. Users with passwords that never expire (high-value targets)
Get-ADUser -Filter * -Properties PasswordNeverExpires |
  Where-Object { $_.PasswordNeverExpires -eq $true } |
  Select-Object Name, SamAccountName

# 4. Domain groups and membership
Get-ADGroup -Filter * | Select-Object Name, GroupScope, GroupCategory | Format-Table -AutoSize
Get-ADGroupMember -Identity "Domain Admins" -Recursive | Select-Object Name, SamAccountName, ObjectClass

# 5. Computers / servers in the domain
Get-ADComputer -Filter * -Properties OperatingSystem, LastLogonDate, DNSHostName |
  Select-Object Name, DNSHostName, OperatingSystem, LastLogonDate | Format-Table -AutoSize

# 6. Domain controllers
Get-ADDomainController -Filter * | Select-Object Name, IPv4Address, Site | Format-Table -AutoSize

# 7. GPOs linked to the domain
Get-ADDomain -Properties GPOLink | Select-Object -ExpandProperty GPOLink

# 8. Kerberoasting candidates (SPN accounts)
Get-ADUser -Filter { ServicePrincipalName -ne '$null' } -Properties ServicePrincipalName |
  Select-Object Name, SamAccountName, ServicePrincipalName

# 9. Local admin group members (on a host)
# net localgroup "Administrators"
# Get-LocalGroupMember -Name "Administrators"

# 10. Logged-on users (query user / quser)
# quser

# 11. Incident-response: recent process creation (if Sysmon/event logs available)
# Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; ID=1} -MaxEvents 50
