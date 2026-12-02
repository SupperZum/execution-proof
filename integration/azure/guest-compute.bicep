@minLength(3)
@maxLength(20)
param prefix string
param location string = 'eastus'
param guestSubnetId string
@description('The exact Gallery version after independent Secure Boot/source readback.')
param imageVersionId string
@allowed(['a', 'b'])
param guest string
@description('Managed boot diagnostics for the public qualification only.')
param publicBootDiagnostics bool = false

var guestName = '${prefix}-snp-${guest}'
var guestAddress = guest == 'a' ? '10.67.17.68' : '10.67.17.69'

resource nic 'Microsoft.Network/networkInterfaces@2024-07-01' = {
  name: guestName
  location: location
  properties: {
    ipConfigurations: [
      {
        name: 'primary'
        properties: {
          subnet: { id: guestSubnetId }
          privateIPAllocationMethod: 'Static'
          privateIPAddress: guestAddress
        }
      }
    ]
  }
}

resource vm 'Microsoft.Compute/virtualMachines@2024-11-01' = {
  name: guestName
  location: location
  zones: ['2']
  properties: {
    hardwareProfile: { vmSize: 'Standard_DC2as_v5' }
    securityProfile: {
      securityType: 'ConfidentialVM'
      uefiSettings: { secureBootEnabled: true, vTpmEnabled: true }
    }
    storageProfile: {
      imageReference: { id: imageVersionId }
      osDisk: {
        createOption: 'FromImage'
        deleteOption: 'Delete'
        managedDisk: {
          storageAccountType: 'StandardSSD_LRS'
          securityProfile: { securityEncryptionType: 'VMGuestStateOnly' }
        }
      }
    }
    networkProfile: {
      networkInterfaces: [{ id: nic.id, properties: { deleteOption: 'Delete' } }]
    }
    diagnosticsProfile: { bootDiagnostics: { enabled: publicBootDiagnostics } }
  }
}

output vmId string = vm.id
output vmName string = vm.name
