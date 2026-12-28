targetScope = 'resourceGroup'

@description('Deployment environment name.')
@allowed(['dev', 'staging', 'prod'])
param environment string = 'dev'

@description('Azure region for Automation resources.')
param location string = resourceGroup().location

@description('Workload prefix for resource naming.')
param workloadName string = 'rbac-on-abac'

@description('Exchange Online organization domain (e.g. contoso.onmicrosoft.com).')
param exchangeOrganization string = 'contoso.onmicrosoft.com'

@description('Hourly interval for scheduled RBAC-on-ABAC reconciliation.')
@minValue(1)
@maxValue(24)
param syncIntervalHours int = 4

@description('UTC base timestamp used to compute initial schedule start time.')
param baseTime string = utcNow('u')

var suffix = '${workloadName}-${environment}-${location}'

resource logAnalytics 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: 'law-${suffix}'
  location: location
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: 30
  }
}

resource automationAccount 'Microsoft.Automation/automationAccounts@2023-11-01' = {
  name: 'aa-${suffix}'
  location: location
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    sku: {
      name: 'Basic'
    }
    disableLocalAuth: true
    publicNetworkAccess: true
  }
}

resource diagnosticSettings 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'send-job-logs-to-law'
  scope: automationAccount
  properties: {
    workspaceId: logAnalytics.id
    logs: [
      {
        category: 'JobLogs'
        enabled: true
      }
      {
        category: 'JobStreams'
        enabled: true
      }
    ]
  }
}

resource exoOrgVariable 'Microsoft.Automation/automationAccounts/variables@2023-11-01' = {
  parent: automationAccount
  name: 'ExchangeOrganization'
  properties: {
    description: 'Target Exchange Online .onmicrosoft.com domain.'
    isEncrypted: false
    value: '"${exchangeOrganization}"'
  }
}

resource runbook 'Microsoft.Automation/automationAccounts/runbooks@2023-11-01' = {
  parent: automationAccount
  name: 'Invoke-RbacOnAbacSync'
  location: location
  properties: {
    runbookType: 'PowerShell72'
    logProgress: true
    logVerbose: false
    description: 'Declarative RBAC-on-ABAC entitlement sync and unmanaged drift auditor.'
  }
}

resource syncSchedule 'Microsoft.Automation/automationAccounts/schedules@2023-11-01' = {
  parent: automationAccount
  name: 'sch-rbac-on-abac-sync'
  properties: {
    description: 'Recurring RBAC-on-ABAC entitlement synchronization schedule.'
    frequency: 'Hour'
    interval: syncIntervalHours
    startTime: dateTimeAdd(baseTime, 'PT1H')
    timeZone: 'UTC'
  }
}

output automationAccountName string = automationAccount.name
output managedIdentityPrincipalId string = automationAccount.identity.principalId
output logAnalyticsWorkspaceId string = logAnalytics.id
