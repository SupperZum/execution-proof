@minLength(3)
@maxLength(20)
param prefix string
param location string = 'eastus'
param sourceBlobUri string
param sourceStorageAccountId string
param secureBootDbCertificateBase64 string
param imageVersion string = '1.0.0'

resource gallery 'Microsoft.Compute/galleries@2024-03-03' = {
  name: '${replace(prefix, '-', '')}gallery'
  location: location
  properties: { description: 'Measured confidential VM images.' }
}

resource image 'Microsoft.Compute/galleries/images@2024-03-03' = {
  name: 'amd-snp'
  parent: gallery
  location: location
  properties: {
    architecture: 'x64'
    hyperVGeneration: 'V2'
    identifier: { publisher: 'onb17', offer: 'execution-proof', sku: 'amd-snp' }
    osType: 'Linux'
    osState: 'Specialized'
    features: [{ name: 'SecurityType', value: 'TrustedLaunchAndConfidentialVmSupported' }]
  }
}

resource version 'Microsoft.Compute/galleries/images/versions@2025-12-03' = {
  name: imageVersion
  parent: image
  location: location
  properties: {
    storageProfile: {
      osDiskImage: {
        source: { uri: sourceBlobUri, storageAccountId: sourceStorageAccountId }
      }
    }
    publishingProfile: {
      excludeFromLatest: true
      replicaCount: 1
      storageAccountType: 'Standard_LRS'
      targetRegions: [{ name: location, regionalReplicaCount: 1 }]
    }
    securityProfile: {
      uefiSettings: {
        signatureTemplateNames: ['MicrosoftUefiCertificateAuthorityTemplate']
        additionalSignatures: {
          db: [{ type: 'x509', value: [secureBootDbCertificateBase64] }]
        }
      }
    }
  }
}

output imageId string = image.id
output imageVersionId string = version.id
