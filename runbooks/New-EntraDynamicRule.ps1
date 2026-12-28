<#
.SYNOPSIS
    Compiles Entra ID Dynamic Security Group membership rules from a declarative policy manifest
    and validates each rule against Microsoft Entra ID's 3,072-character expression limit.

.PARAMETER PolicyPath
    Path to the JSON policy manifest.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$PolicyPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$maxRuleLength = 3072

function Format-EntraClause {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Attribute,

        [Parameter(Mandatory = $true)]
        [string[]]$Values
    )

    if ($Values.Count -eq 1) {
        $escaped = $Values[0].Replace('\', '\\').Replace('"', '\"')
        return "(user.$Attribute -eq `"$escaped`")"
    }

    $quoted = foreach ($v in $Values) {
        $escaped = $v.Replace('\', '\\').Replace('"', '\"')
        "`"$escaped`""
    }
    return "(user.$Attribute -in [$($quoted -join ', ')])"
}

function Get-OptionalProperty {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$Object,

        [Parameter(Mandatory = $true)]
        [string]$Name
    )

    $prop = $Object.PSObject.Properties[$Name]
    if ($null -eq $prop) {
        return $null
    }
    return $prop.Value
}

if (-not (Test-Path -LiteralPath $PolicyPath)) {
    throw "Policy manifest not found: $PolicyPath"
}

$manifest = Get-Content -LiteralPath $PolicyPath -Raw | ConvertFrom-Json

foreach ($role in $manifest.roles) {
    $rule = $role.abacRule
    $clauses = [System.Collections.Generic.List[string]]::new()

    if (Get-OptionalProperty -Object $rule -Name 'requireEnabled') {
        $clauses.Add('(user.accountEnabled -eq true)')
    }
    if (Get-OptionalProperty -Object $rule -Name 'requireEmployeeId') {
        $clauses.Add('(user.employeeId -ne null)')
    }

    $departments = @(Get-OptionalProperty -Object $rule -Name 'departments' | Where-Object { $_ })
    if ($departments.Count -gt 0) {
        $clauses.Add((Format-EntraClause -Attribute 'department' -Values $departments))
    }

    $countries = @(Get-OptionalProperty -Object $rule -Name 'countries' | Where-Object { $_ })
    if ($countries.Count -gt 0) {
        $clauses.Add((Format-EntraClause -Attribute 'country' -Values $countries))
    }

    $jobTitles = @(Get-OptionalProperty -Object $rule -Name 'jobTitles' | Where-Object { $_ })
    if ($jobTitles.Count -gt 0) {
        $clauses.Add((Format-EntraClause -Attribute 'jobTitle' -Values $jobTitles))
    }

    $expression = $clauses -join ' and '
    if ($expression.Length -gt $maxRuleLength) {
        throw "Role '$($role.name)' rule length ($($expression.Length)) exceeds Entra ID's $maxRuleLength-character limit."
    }

    [PSCustomObject]@{
        RoleName       = $role.name
        Length         = $expression.Length
        RemainingChars = $maxRuleLength - $expression.Length
        MembershipRule = $expression
    }
}
