<#
.SYNOPSIS
    Synchronizes downstream Entra ID Security Groups and Exchange Online Distribution Lists
    from Entra ID Dynamic Security Groups (ABAC roles) using a declarative JSON policy manifest.

.DESCRIPTION
    Implements an RBAC-on-ABAC reconciliation loop designed for Azure Automation with Managed
    Identity authentication (`Connect-MgGraph -Identity`, `Connect-ExchangeOnline -ManagedIdentity`):
      - Reads membership of each governing Dynamic Security Group (role).
      - Computes the multi-role union of expected members for every downstream target so shared
        entitlements never generate false unmanaged-assignment drift.
      - Uses .NET HashSet[string] set differences for O(1) membership lookups.
      - Defaults to dry-run mode unless `-ApplyChanges` is specified.
      - Only revokes unmanaged members on targets explicitly marked `syncMode = "strict"`.

.PARAMETER PolicyPath
    Path to the declarative JSON policy manifest (e.g. `policies/roles.example.json`).

.PARAMETER ExchangeOrganization
    Primary Exchange Online `.onmicrosoft.com` domain for Managed Identity auth.

.PARAMETER ApplyChanges
    When set, applies grants (and revocations for `strict` targets). Defaults to dry-run.

.PARAMETER ReportUnmanagedAssignments
    When set (default: $true), outputs a structured drift audit of unmanaged target members.
#>
using namespace System.Collections.Generic

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$PolicyPath,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$ExchangeOrganization,

    [Parameter(Mandatory = $false)]
    [switch]$ApplyChanges,

    [Parameter(Mandatory = $false)]
    [bool]$ReportUnmanagedAssignments = $true
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Connect-DirectoryServices {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Organization
    )

    Write-Verbose 'Authenticating to Microsoft Graph via Managed Identity...'
    Connect-MgGraph -Identity -NoWelcome | Out-Null

    Write-Verbose "Authenticating to Exchange Online ($Organization) via Managed Identity..."
    Connect-ExchangeOnline -ManagedIdentity -Organization $Organization -ShowBanner:$false | Out-Null
}

function Get-DirectoryUserIndex {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()

    $properties = @('id', 'employeeId', 'userPrincipalName', 'displayName')
    $index = @{}
    $users = Get-MgUser -Filter 'not(employeeId eq null)' -All -Property $properties -ConsistencyLevel Eventual -CountVariable userCount
    Write-Verbose "Indexed $userCount directory users with EmployeeId."

    foreach ($u in $users) {
        $index[$u.Id] = [PSCustomObject]@{
            UserPrincipalName = $u.UserPrincipalName
            EmployeeId        = $u.EmployeeId
            DisplayName       = $u.DisplayName
        }
    }
    return $index
}

function Get-GroupMemberIdSet {
    [CmdletBinding()]
    [OutputType([HashSet[string]])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$GroupObjectId
    )

    $set = [HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $members = Get-MgGroupMember -GroupId $GroupObjectId -All
    foreach ($member in $members) {
        if ($null -ne $member.Id) {
            [void]$set.Add($member.Id)
        }
    }
    return $set
}

function Invoke-RbacReconciliation {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$Manifest,

        [Parameter(Mandatory = $true)]
        [hashtable]$UserIndex,

        [Parameter(Mandatory = $false)]
        [switch]$Apply,

        [Parameter(Mandatory = $false)]
        [bool]$IncludeUnmanagedReport = $true
    )

    # 1. Resolve membership for each ABAC Dynamic Security Group (role).
    $roleMemberSets = @{}
    foreach ($role in $Manifest.roles) {
        Write-Verbose "Fetching members for ABAC role '$($role.name)' ($($role.roleObjectId))..."
        $roleMemberSets[$role.name] = Get-GroupMemberIdSet -GroupObjectId $role.roleObjectId
    }

    # 2. Compute multi-role union of expected members per unique downstream target.
    $targetRegistry = @{}
    $expectedByTarget = @{}
    $rolesByTarget = @{}

    foreach ($role in $Manifest.roles) {
        foreach ($target in $role.targets) {
            $tid = [string]$target.objectId
            $targetRegistry[$tid] = $target
            if (-not $expectedByTarget.ContainsKey($tid)) {
                $expectedByTarget[$tid] = [HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                $rolesByTarget[$tid] = [List[string]]::new()
            }
            $expectedByTarget[$tid].UnionWith($roleMemberSets[$role.name])
            $rolesByTarget[$tid].Add($role.name)
        }
    }

    # 3. Reconcile each downstream target using O(1) HashSet differences.
    $unmanagedLog = [List[PSCustomObject]]::new()

    foreach ($tid in ($targetRegistry.Keys | Sort-Object { $targetRegistry[$_].name })) {
        $target = $targetRegistry[$tid]
        $expected = $expectedByTarget[$tid]
        $current = Get-GroupMemberIdSet -GroupObjectId $tid

        $toGrant = [HashSet[string]]::new($expected, [System.StringComparer]::OrdinalIgnoreCase)
        $toGrant.ExceptWith($current)

        $unmanaged = [HashSet[string]]::new($current, [System.StringComparer]::OrdinalIgnoreCase)
        $unmanaged.ExceptWith($expected)

        Write-Output "Target: $($target.name) [$($target.kind) | $($target.syncMode)] (Roles: $($rolesByTarget[$tid] -join ', '))"

        foreach ($memberId in $toGrant) {
            $meta = $UserIndex[$memberId]
            $label = if ($null -ne $meta) { "$($meta.DisplayName) <$($meta.UserPrincipalName)> ($($meta.EmployeeId))" } else { $memberId }

            if ($Apply -and $PSCmdlet.ShouldProcess($target.name, "Grant membership to $label")) {
                try {
                    if ($target.kind -eq 'distribution_list') {
                        if ($null -eq $meta -or [string]::IsNullOrWhiteSpace($meta.UserPrincipalName)) {
                            Write-Warning "Skipping DL grant for $memberId: missing UPN."
                            continue
                        }
                        Add-DistributionGroupMember -Identity $target.name -Member $meta.UserPrincipalName -ErrorAction Stop
                    }
                    else {
                        New-MgGroupMember -GroupId $tid -DirectoryObjectId $memberId -ErrorAction Stop
                    }
                    Write-Output "  ++ GRANTED  $label"
                }
                catch {
                    Write-Error "Failed to grant $label to $($target.name): $_"
                }
            }
            else {
                Write-Output "  ++ [DRY-RUN] GRANT  $label"
            }
        }

        foreach ($memberId in $unmanaged) {
            $meta = $UserIndex[$memberId]
            $label = if ($null -ne $meta) { "$($meta.DisplayName) <$($meta.UserPrincipalName)> ($($meta.EmployeeId))" } else { $memberId }

            if ($target.syncMode -eq 'strict') {
                if ($Apply -and $PSCmdlet.ShouldProcess($target.name, "Revoke unmanaged membership for $label")) {
                    try {
                        if ($target.kind -eq 'distribution_list') {
                            if ($null -ne $meta -and -not [string]::IsNullOrWhiteSpace($meta.UserPrincipalName)) {
                                Remove-DistributionGroupMember -Identity $target.name -Member $meta.UserPrincipalName -Confirm:$false -ErrorAction Stop
                            }
                        }
                        else {
                            Remove-MgGroupMemberByRef -GroupId $tid -DirectoryObjectId $memberId -ErrorAction Stop
                        }
                        Write-Output "  -- REVOKED  $label"
                    }
                    catch {
                        Write-Error "Failed to revoke $label from $($target.name): $_"
                    }
                }
                else {
                    Write-Output "  -- [DRY-RUN] REVOKE  $label"
                }
            }

            if ($IncludeUnmanagedReport) {
                $unmanagedLog.Add([PSCustomObject]@{
                    Target            = $target.name
                    SyncMode          = $target.syncMode
                    UserObjectId      = $memberId
                    UserPrincipalName = if ($null -ne $meta) { $meta.UserPrincipalName } else { 'Unknown' }
                    EmployeeId        = if ($null -ne $meta) { $meta.EmployeeId } else { 'None' }
                })
            }
        }
    }

    if ($IncludeUnmanagedReport -and $unmanagedLog.Count -gt 0) {
        Write-Output "`nUnmanaged Assignment Drift Summary ($($unmanagedLog.Count) entries):"
        $unmanagedLog | Format-Table -AutoSize
    }
}

# --- Main Execution ---
if (-not (Test-Path -LiteralPath $PolicyPath)) {
    throw "Policy manifest not found at path: $PolicyPath"
}

if (-not $ApplyChanges) {
    Write-Output 'Running in DRY-RUN mode (no directory mutations will be applied).'
}

$manifest = Get-Content -LiteralPath $PolicyPath -Raw | ConvertFrom-Json
Connect-DirectoryServices -Organization $ExchangeOrganization
$userIndex = Get-DirectoryUserIndex
Invoke-RbacReconciliation -Manifest $manifest -UserIndex $userIndex -Apply:$ApplyChanges -IncludeUnmanagedReport:$ReportUnmanagedAssignments
