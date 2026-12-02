@description('Existing storage account with independently locked container-level retention and blob versioning disabled.')
param accountName string
param containerName string
@description('Object ID of the managed identity assigned only to the Authority host.')
param authorityPrincipalId string

resource account 'Microsoft.Storage/storageAccounts@2024-01-01' existing = {
  name: accountName
}
resource service 'Microsoft.Storage/storageAccounts/blobServices@2024-01-01' existing = {
  parent: account
  name: 'default'
}
resource container 'Microsoft.Storage/storageAccounts/blobServices/containers@2024-01-01' existing = {
  parent: service
  name: containerName
}
resource writer 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, 'azure-snp-authority-journal-writer')
  properties: {
    roleName: 'SNP Authority journal writer (${resourceGroup().name})'
    type: 'CustomRole'
    assignableScopes: [resourceGroup().id]
    permissions: [{
      actions: ['Microsoft.Storage/storageAccounts/blobServices/containers/immutabilityPolicies/read']
      dataActions: [
        'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read'
        'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write'
      ]
    }]
  }
}
resource inspection 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, 'azure-snp-journal-inspection')
  properties: {
    roleName: 'SNP Authority blob service read (${resourceGroup().name})'
    type: 'CustomRole'
    assignableScopes: [resourceGroup().id]
    permissions: [{
      actions: ['Microsoft.Storage/storageAccounts/blobServices/read']
    }]
  }
}
resource writeAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: container
  name: guid(container.id, authorityPrincipalId, writer.id)
  properties: {
    principalType: 'ServicePrincipal'
    principalId: authorityPrincipalId
    roleDefinitionId: writer.id
  }
}
resource inspectionAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: service
  name: guid(service.id, authorityPrincipalId, inspection.id)
  properties: {
    principalType: 'ServicePrincipal'
    principalId: authorityPrincipalId
    roleDefinitionId: inspection.id
  }
}
