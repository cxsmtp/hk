// Hawk AI on AKS with Azure Database for PostgreSQL (Flexible Server) and Azure Cache for Redis, for 200 people and more
// (https://docs.cyquake.com/t/install-azure). Creates, all on private addresses in one virtual network:
//   - AKS: Azure CNI Overlay with Cilium network policy, Entra ID sign-in with Azure RBAC (no local accounts), workload
//     identity, the Key Vault secrets provider, the managed NGINX ingress (application routing) and automatic upgrades;
//   - PostgreSQL 16 Flexible Server inside the virtual network (no public access, TLS required, 14 days of backups,
//     zone-redundant high availability when asked);
//   - Azure Cache for Redis on a private endpoint (TLS 1.2+ only, no plain port);
//   - a Key Vault (RBAC, purge protection) holding the connection strings, on a private endpoint; reachable from the
//     internet only from the addresses in keyVaultAllowedIpRanges (none by default);
//   - a workload identity (federated to the release's service account) that may read the Key Vault, for a
//     SecretProviderClass. The nodes' own identities get no access to it: any pod can obtain a node identity's token.
// The AKS API server answers only apiServerAuthorizedIpRanges (required).
// Then install deploy/helm/hawk-ai on it (deploy/azure/README.txt has every command).
//
//   az group create -n hawk-ai -l westeurope
//   az deployment group create -g hawk-ai -f deploy/azure/aks.bicep \
//     -p postgresAdminPassword="$(openssl rand -hex 32)" deployerObjectId="$(az ad signed-in-user show --query id -o tsv)" \
//     -p apiServerAuthorizedIpRanges='["203.0.113.10/32"]' keyVaultAllowedIpRanges='["203.0.113.10/32"]'

targetScope = 'resourceGroup'

param location string = resourceGroup().location

@description('Name prefix of the resources (letters and digits, lower case).')
@minLength(3)
@maxLength(16)
param name string = 'hawkai'

@description('Password of PostgreSQL\'s administrator "hawk". Use letters and digits only (it goes into a URL): openssl rand -hex 32. Stored only in the server and in the Key Vault.')
@secure()
@minLength(32)
param postgresAdminPassword string

@description('Entra ID object id of whoever runs the Helm install: made AKS cluster admin and Key Vault secrets reader.')
param deployerObjectId string

@description('AKS nodes: 3 × Standard_D4s_v5 serve about 500 people; 4-6 × Standard_D8s_v5 about 1000.')
param nodeVmSize string = 'Standard_D4s_v5'

@minValue(2)
param nodeCount int = 3

@description('PostgreSQL size: Standard_D2ds_v5 up to 500 people, Standard_D4ds_v5 to 1000, Standard_D8ds_v5 beyond.')
param postgresSku string = 'Standard_D2ds_v5'

@minValue(64)
param postgresStorageGB int = 128

@description('Zone-redundant high availability for PostgreSQL (a standby in another zone; doubles its cost).')
param postgresHighAvailability bool = false

@description('Redis: Standard C1 up to 500 people, Standard C2 or Premium P1 beyond.')
@allowed([
  'C1'
  'C2'
  'C3'
])
param redisCapacitySku string = 'C1'

@description('Address ranges allowed to reach the AKS API server (your office or VPN, and where you run kubectl and Helm). Required: the API server is never open to every address.')
@minLength(1)
param apiServerAuthorizedIpRanges array

@description('Address ranges that may read the Key Vault from outside the virtual network (where you run the Helm install, to copy the connection strings). Empty: private endpoint only.')
param keyVaultAllowedIpRanges array = []

@description('Namespace and service account of the Helm release (helm install hawk … -n hawk makes hawk-hawk-ai): the workload identity is federated to it.')
param kubernetesNamespace string = 'hawk'
param kubernetesServiceAccount string = 'hawk-hawk-ai'

var suffix = uniqueString(resourceGroup().id, name)
var kvName = take('${name}kv${suffix}', 24)
var pgName = '${name}-pg-${suffix}'
var redisName = '${name}-redis-${suffix}'

resource vnet 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: '${name}-vnet'
  location: location
  properties: {
    addressSpace: {
      addressPrefixes: [
        '10.70.0.0/16'
      ]
    }
    subnets: [
      {
        name: 'aks'
        properties: {
          addressPrefix: '10.70.0.0/22'
        }
      }
      {
        name: 'postgres'
        properties: {
          addressPrefix: '10.70.4.0/26'
          delegations: [
            {
              name: 'postgres'
              properties: {
                serviceName: 'Microsoft.DBforPostgreSQL/flexibleServers'
              }
            }
          ]
        }
      }
      {
        name: 'private-endpoints'
        properties: {
          addressPrefix: '10.70.5.0/26'
        }
      }
    ]
  }
}

// ---- PostgreSQL ------------------------------------------------------------------------------------------------------

resource pgDns 'Microsoft.Network/privateDnsZones@2024-06-01' = {
  name: '${pgName}.private.postgres.database.azure.com'
  location: 'global'
}

resource pgDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
  parent: pgDns
  name: 'vnet'
  location: 'global'
  properties: {
    registrationEnabled: false
    virtualNetwork: {
      id: vnet.id
    }
  }
}

resource pg 'Microsoft.DBforPostgreSQL/flexibleServers@2024-08-01' = {
  name: pgName
  location: location
  sku: {
    name: postgresSku
    tier: 'GeneralPurpose'
  }
  properties: {
    version: '16'
    administratorLogin: 'hawk'
    administratorLoginPassword: postgresAdminPassword
    authConfig: {
      passwordAuth: 'Enabled'
      activeDirectoryAuth: 'Disabled'
    }
    storage: {
      storageSizeGB: postgresStorageGB
      autoGrow: 'Enabled'
    }
    backup: {
      backupRetentionDays: 14
      geoRedundantBackup: 'Disabled'
    }
    highAvailability: {
      mode: postgresHighAvailability ? 'ZoneRedundant' : 'Disabled'
    }
    network: {
      delegatedSubnetResourceId: vnet.properties.subnets[1].id
      privateDnsZoneArmResourceId: pgDns.id
      publicNetworkAccess: 'Disabled'
    }
  }
  dependsOn: [
    pgDnsLink
  ]
}

resource pgDb 'Microsoft.DBforPostgreSQL/flexibleServers/databases@2024-08-01' = {
  parent: pg
  name: 'hawk'
  properties: {
    charset: 'UTF8'
    collation: 'en_US.utf8'
  }
}

resource pgTls 'Microsoft.DBforPostgreSQL/flexibleServers/configurations@2024-08-01' = {
  parent: pg
  name: 'ssl_min_protocol_version'
  properties: {
    value: 'TLSv1.2'
    source: 'user-override'
  }
}

// ---- Redis -----------------------------------------------------------------------------------------------------------

resource redis 'Microsoft.Cache/redis@2024-03-01' = {
  name: redisName
  location: location
  properties: {
    sku: {
      name: 'Standard'
      family: 'C'
      capacity: int(substring(redisCapacitySku, 1, 1))
    }
    enableNonSslPort: false
    minimumTlsVersion: '1.2'
    publicNetworkAccess: 'Disabled'
    redisVersion: '6'
  }
}

resource redisDns 'Microsoft.Network/privateDnsZones@2024-06-01' = {
  name: 'privatelink.redis.cache.windows.net'
  location: 'global'
}

resource redisDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
  parent: redisDns
  name: 'vnet'
  location: 'global'
  properties: {
    registrationEnabled: false
    virtualNetwork: {
      id: vnet.id
    }
  }
}

resource redisPe 'Microsoft.Network/privateEndpoints@2024-05-01' = {
  name: '${redisName}-pe'
  location: location
  properties: {
    subnet: {
      id: vnet.properties.subnets[2].id
    }
    privateLinkServiceConnections: [
      {
        name: 'redis'
        properties: {
          privateLinkServiceId: redis.id
          groupIds: [
            'redisCache'
          ]
        }
      }
    ]
  }
}

resource redisPeDns 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2024-05-01' = {
  parent: redisPe
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [
      {
        name: 'redis'
        properties: {
          privateDnsZoneId: redisDns.id
        }
      }
    ]
  }
}

// ---- Key Vault: the connection strings -------------------------------------------------------------------------------

resource kv 'Microsoft.KeyVault/vaults@2024-11-01' = {
  name: kvName
  location: location
  properties: {
    tenantId: subscription().tenantId
    sku: {
      family: 'A'
      name: 'standard'
    }
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 90
    enablePurgeProtection: true
    publicNetworkAccess: empty(keyVaultAllowedIpRanges) ? 'Disabled' : 'Enabled'
    networkAcls: {
      defaultAction: 'Deny'
      bypass: 'None'
      ipRules: [for range in keyVaultAllowedIpRanges: {
        value: range
      }]
    }
  }
}

resource kvDns 'Microsoft.Network/privateDnsZones@2024-06-01' = {
  name: 'privatelink.vaultcore.azure.net'
  location: 'global'
}

resource kvDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
  parent: kvDns
  name: 'vnet'
  location: 'global'
  properties: {
    registrationEnabled: false
    virtualNetwork: {
      id: vnet.id
    }
  }
}

resource kvPe 'Microsoft.Network/privateEndpoints@2024-05-01' = {
  name: '${kvName}-pe'
  location: location
  properties: {
    subnet: {
      id: vnet.properties.subnets[2].id
    }
    privateLinkServiceConnections: [
      {
        name: 'vault'
        properties: {
          privateLinkServiceId: kv.id
          groupIds: [
            'vault'
          ]
        }
      }
    ]
  }
}

resource kvPeDns 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2024-05-01' = {
  parent: kvPe
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [
      {
        name: 'vault'
        properties: {
          privateDnsZoneId: kvDns.id
        }
      }
    ]
  }
}

var pgUrl = 'postgresql+psycopg2://hawk:${postgresAdminPassword}@${pg.properties.fullyQualifiedDomainName}:5432/hawk?sslmode=require'
var redisBase = 'rediss://:${redis.listKeys().primaryKey}@${redis.properties.hostName}:6380'

// The administrator's connection string: used once, to create the least-privilege role hawk_app that Hawk AI connects
// as (deploy/azure/README.txt). Hawk AI itself never needs the administrator.
resource kvDatabaseUrl 'Microsoft.KeyVault/vaults/secrets@2024-11-01' = {
  parent: kv
  name: 'database-admin-url'
  properties: {
    value: pgUrl
  }
}

resource kvRedisUrl 'Microsoft.KeyVault/vaults/secrets@2024-11-01' = {
  parent: kv
  name: 'redis-url'
  properties: {
    value: '${redisBase}/0?ssl_cert_reqs=required'
  }
}

resource kvBrokerUrl 'Microsoft.KeyVault/vaults/secrets@2024-11-01' = {
  parent: kv
  name: 'celery-broker-url'
  properties: {
    value: '${redisBase}/1?ssl_cert_reqs=required'
  }
}

resource kvResultUrl 'Microsoft.KeyVault/vaults/secrets@2024-11-01' = {
  parent: kv
  name: 'celery-result-backend'
  properties: {
    value: '${redisBase}/2?ssl_cert_reqs=required'
  }
}

// ---- AKS -------------------------------------------------------------------------------------------------------------

resource aks 'Microsoft.ContainerService/managedClusters@2024-09-01' = {
  name: '${name}-aks'
  location: location
  identity: {
    type: 'SystemAssigned'
  }
  sku: {
    name: 'Base'
    tier: 'Standard'
  }
  properties: {
    dnsPrefix: '${name}-${suffix}'
    disableLocalAccounts: true
    enableRBAC: true
    aadProfile: {
      managed: true
      enableAzureRBAC: true
    }
    apiServerAccessProfile: empty(apiServerAuthorizedIpRanges) ? null : {
      authorizedIPRanges: apiServerAuthorizedIpRanges
    }
    autoUpgradeProfile: {
      upgradeChannel: 'patch'
      nodeOSUpgradeChannel: 'NodeImage'
    }
    oidcIssuerProfile: {
      enabled: true
    }
    securityProfile: {
      workloadIdentity: {
        enabled: true
      }
      imageCleaner: {
        enabled: true
        intervalHours: 168
      }
    }
    networkProfile: {
      networkPlugin: 'azure'
      networkPluginMode: 'overlay'
      networkDataplane: 'cilium'
      networkPolicy: 'cilium'
      podCidr: '192.168.0.0/16'
      serviceCidr: '10.71.0.0/16'
      dnsServiceIP: '10.71.0.10'
    }
    ingressProfile: {
      webAppRouting: {
        enabled: true
      }
    }
    addonProfiles: {
      azureKeyvaultSecretsProvider: {
        enabled: true
        config: {
          enableSecretRotation: 'true'
        }
      }
    }
    agentPoolProfiles: [
      {
        name: 'system'
        mode: 'System'
        count: nodeCount
        vmSize: nodeVmSize
        osType: 'Linux'
        osSKU: 'AzureLinux'
        vnetSubnetID: vnet.properties.subnets[0].id
        availabilityZones: [
          '1'
          '2'
          '3'
        ]
        enableEncryptionAtHost: false
        upgradeSettings: {
          maxSurge: '33%'
        }
      }
    ]
  }
}

// Whoever installs the chart: cluster admin through Entra ID, and reader of the connection strings.
resource deployerAksAdmin 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(aks.id, deployerObjectId, 'aks-rbac-cluster-admin')
  scope: aks
  properties: {
    principalId: deployerObjectId
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'b1ff04bb-8a4e-4dc4-8eb5-8693973ce19b')
  }
}

resource deployerKvReader 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(kv.id, deployerObjectId, 'kv-secrets-user')
  scope: kv
  properties: {
    principalId: deployerObjectId
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4633458b-17de-408a-b874-0445c86b69e6')
  }
}

// A SecretProviderClass reads the Key Vault as the release's own service account (workload identity), never as a node
// identity: every pod on a node can obtain the node's managed identity tokens from the instance metadata service.
resource workload 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: '${name}-workload'
  location: location
}

resource workloadFederation 'Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials@2023-01-31' = {
  parent: workload
  name: 'hawk-release'
  properties: {
    issuer: aks.properties.oidcIssuerProfile.issuerURL
    subject: 'system:serviceaccount:${kubernetesNamespace}:${kubernetesServiceAccount}'
    audiences: [
      'api://AzureADTokenExchange'
    ]
  }
}

resource workloadKvReader 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(kv.id, workload.id, 'kv-secrets-user')
  scope: kv
  properties: {
    principalId: workload.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4633458b-17de-408a-b874-0445c86b69e6')
  }
}

output aksName string = aks.name
output keyVaultName string = kv.name
output postgresHost string = pg.properties.fullyQualifiedDomainName
output redisHost string = redis.properties.hostName
output workloadIdentityClientId string = workload.properties.clientId
output ingressClassName string = 'webapprouting.kubernetes.azure.com'
output readWriteManyStorageClass string = 'azurefile-csi-premium'
