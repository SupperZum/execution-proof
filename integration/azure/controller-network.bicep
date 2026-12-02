@description('Dedicated resource prefix for this deployment.')
@minLength(3)
@maxLength(20)
param prefix string

param location string = 'eastus'

@description('Exact Canonical Ubuntu Server image version for the controller.')
param controllerImageVersion string
param controllerVmSize string = 'Standard_D2as_v5'
param controllerAdminUser string = 'onbadmin'

@description('Allow private guests to reach the controller MAA CONNECT proxy.')
param maaPrivateProxyEnabled bool = false

@secure()
param controllerAdminPublicKey string

var controllerAddress = '10.67.17.4'
var guestPrefix = '10.67.17.64/26'
var controllerPrefix = '10.67.17.0/27'
var managementPort = '15150'

resource egressIp 'Microsoft.Network/publicIPAddresses@2024-07-01' = {
  name: '${prefix}-egress'
  location: location
  sku: { name: 'Standard' }
  properties: { publicIPAllocationMethod: 'Static' }
}

resource egress 'Microsoft.Network/natGateways@2024-07-01' = {
  name: '${prefix}-egress'
  location: location
  sku: { name: 'Standard' }
  properties: {
    publicIpAddresses: [{ id: egressIp.id }]
  }
}

resource guestNsg 'Microsoft.Network/networkSecurityGroups@2024-07-01' = {
  name: '${prefix}-guest'
  location: location
  properties: {
    securityRules: [
      {
        name: 'ControllerKata'
        properties: {
          priority: 100
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: '${controllerAddress}/32'
          sourcePortRange: '*'
          destinationAddressPrefix: guestPrefix
          destinationPortRange: managementPort
        }
      }
      {
        name: 'DenyOtherInbound'
        properties: {
          priority: 110
          direction: 'Inbound'
          access: 'Deny'
          protocol: '*'
          sourceAddressPrefix: '*'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '*'
        }
      }
    ]
  }
}

resource controllerNsg 'Microsoft.Network/networkSecurityGroups@2024-07-01' = {
  name: '${prefix}-controller'
  location: location
  properties: {
    securityRules: concat([
      {
        name: 'GuestBootstrap'
        properties: {
          priority: 100
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: guestPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: '${controllerAddress}/32'
          destinationPortRange: '15151'
        }
      }
      {
        name: 'DenyInbound'
        properties: {
          priority: 110
          direction: 'Inbound'
          access: 'Deny'
          protocol: '*'
          sourceAddressPrefix: '*'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '*'
        }
      }
    ], maaPrivateProxyEnabled ? [
      {
        name: 'GuestMaaProxy'
        properties: {
          priority: 105
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: guestPrefix
          sourcePortRange: '*'
          destinationAddressPrefix: '${controllerAddress}/32'
          destinationPortRange: '15152'
        }
      }
    ] : [])
  }
}

resource network 'Microsoft.Network/virtualNetworks@2024-07-01' = {
  name: '${prefix}-vnet'
  location: location
  properties: {
    addressSpace: { addressPrefixes: ['10.67.17.0/24'] }
    subnets: [
      {
        name: 'controller'
        properties: {
          addressPrefix: controllerPrefix
          defaultOutboundAccess: false
          networkSecurityGroup: { id: controllerNsg.id }
          natGateway: { id: egress.id }
          serviceEndpoints: [{ service: 'Microsoft.Storage' }]
        }
      }
      {
        name: 'guests'
        properties: {
          addressPrefix: guestPrefix
          defaultOutboundAccess: false
          networkSecurityGroup: { id: guestNsg.id }
        }
      }
    ]
  }
}

resource controllerNic 'Microsoft.Network/networkInterfaces@2024-07-01' = {
  name: '${prefix}-controller'
  location: location
  properties: {
    ipConfigurations: [
      {
        name: 'primary'
        properties: {
          privateIPAllocationMethod: 'Static'
          privateIPAddress: controllerAddress
          subnet: { id: network.properties.subnets[0].id }
        }
      }
    ]
  }
}

resource stateDisk 'Microsoft.Compute/disks@2024-03-02' existing = {
  name: '${prefix}-controller-state'
}

resource controller 'Microsoft.Compute/virtualMachines@2024-11-01' = {
  name: '${prefix}-controller'
  location: location
  identity: { type: 'SystemAssigned' }
  properties: {
    hardwareProfile: { vmSize: controllerVmSize }
    osProfile: {
      computerName: '${prefix}-controller'
      adminUsername: controllerAdminUser
      linuxConfiguration: {
        disablePasswordAuthentication: true
        ssh: {
          publicKeys: [
            {
              path: '/home/${controllerAdminUser}/.ssh/authorized_keys'
              keyData: controllerAdminPublicKey
            }
          ]
        }
      }
    }
    storageProfile: {
      imageReference: {
        publisher: 'Canonical'
        offer: 'ubuntu-24_04-lts'
        sku: 'server'
        version: controllerImageVersion
      }
      osDisk: {
        createOption: 'FromImage'
        deleteOption: 'Delete'
        managedDisk: { storageAccountType: 'StandardSSD_LRS' }
      }
      dataDisks: [
        {
          lun: 0
          createOption: 'Attach'
          deleteOption: 'Detach'
          managedDisk: { id: stateDisk.id }
        }
      ]
    }
    securityProfile: {
      securityType: 'TrustedLaunch'
      uefiSettings: {
        secureBootEnabled: true
        vTpmEnabled: true
      }
    }
    networkProfile: {
      networkInterfaces: [{ id: controllerNic.id, properties: { deleteOption: 'Delete' } }]
    }
  }
}

output controllerId string = controller.id
output controllerPrincipalId string = controller.identity.principalId
output controllerPrivateIp string = controllerAddress
output guestSubnetId string = network.properties.subnets[1].id
output controllerSubnetId string = network.properties.subnets[0].id
output stateDiskId string = stateDisk.id
