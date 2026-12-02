@description('Place Authority, verifier, collector, and controller on separate private hosts. Each image version is a bootable, specialized service image.')
type hostSpec = {
  imageVersionId: string
  subnetId: string
  ip: string
  identityId: string
  size: string
}
type serviceSet = {
  controller: hostSpec
  authority: hostSpec
  verifier: hostSpec
  collector: hostSpec
}
param services serviceSet
@description('Optional independent tenant issuer host for late AKS container enrollment.')
param tenantIssuer hostSpec?
param prefix string
param location string = resourceGroup().location

var members = items(union(services, tenantIssuer == null ? {} : { issuer: tenantIssuer! }))
resource nics 'Microsoft.Network/networkInterfaces@2024-07-01' = [for svc in members: {
  name: '${prefix}-${svc.key}-nic'
  location: location
  properties: {
    ipConfigurations: [{
      name: 'primary'
      properties: {
        primary: true
        privateIPAllocationMethod: 'Static'
        privateIPAddress: svc.value.ip
        subnet: { id: svc.value.subnetId }
      }
    }]
  }
}]
resource hosts 'Microsoft.Compute/virtualMachines@2024-11-01' = [for (svc, index) in members: {
  name: '${prefix}-${svc.key}'
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${svc.value.identityId}': {} }
  }
  properties: {
    hardwareProfile: { vmSize: svc.value.size }
    storageProfile: {
      imageReference: { id: svc.value.imageVersionId }
      osDisk: {
        createOption: 'FromImage'
        deleteOption: 'Delete'
        managedDisk: { storageAccountType: 'StandardSSD_LRS' }
      }
    }
    networkProfile: { networkInterfaces: [{ id: nics[index].id }] }
  }
}]
output hostIds array = [for (svc, index) in members: hosts[index].id]
output nicIds array = [for (svc, index) in members: nics[index].id]
