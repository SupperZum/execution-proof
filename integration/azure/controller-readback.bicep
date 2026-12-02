@description('Principal ID of the controller system-assigned managed identity.')
param principalId string

@description('Names of the confidential VMs already provisioned in this resource group.')
@minLength(1)
@maxLength(2)
param vmNames array

@description('Allow the controller to start the assigned VMs for a queued Compute attempt.')
param allowGuestStart bool = false

resource guests 'Microsoft.Compute/virtualMachines@2024-11-01' existing = [for name in vmNames: {
  name: name
}]

resource readbackRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, 'onb17-azure-arm-readback')
  properties: {
    roleName: 'Azure SNP VM readback (${resourceGroup().name})'
    description: 'Read the assigned VM model for independent SNP appraisal.'
    type: 'CustomRole'
    assignableScopes: [resourceGroup().id]
    permissions: [
      {
        actions: concat(['Microsoft.Compute/virtualMachines/read'], allowGuestStart ? [
          'Microsoft.Compute/virtualMachines/instanceView/read'
          'Microsoft.Compute/virtualMachines/start/action'
        ] : [])
        notActions: []
        dataActions: []
        notDataActions: []
      }
    ]
  }
}

resource assignments 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for (name, index) in vmNames: {
  name: guid(guests[index].id, principalId, readbackRole.id)
  scope: guests[index]
  properties: {
    principalType: 'ServicePrincipal'
    principalId: principalId
    roleDefinitionId: readbackRole.id
  }
}]

output readbackRoleId string = readbackRole.id
output readbackAssignmentIds array = [for index in range(0, length(vmNames)): assignments[index].id]
