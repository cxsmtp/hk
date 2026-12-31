// Hawk AI on one Azure virtual machine (Ubuntu 24.04 LTS, Podman, the one-container image), for up to about 200 people
// (https://docs.cyquake.com/t/install-azure). Creates: a virtual network and subnet, a network security group that lets in
// only HTTPS (443) and Let's Encrypt's check (80) from the addresses you give, a static public IP (optional), the VM
// (Trusted Launch: Secure Boot and vTPM; SSH keys only, no password) and a Premium SSD data disk for everything Hawk AI
// keeps. No SSH from the internet: run commands on the VM with `az vm run-command invoke` (no port needed), or reach it
// with Azure Bastion and Entra ID sign-in (the AADSSHLoginForLinux extension below).
//
//   az group create -n hawk-ai -l westeurope
//   az deployment group create -g hawk-ai -f deploy/azure/vm.bicep -p hawkHost=hawk.example.com adminSshPublicKey="$(cat ~/.ssh/id_ed25519.pub)"
//
// Then point hawkHost's DNS at the output publicIp, and read the first administrator's sign-in (no SSH needed):
//   az vm run-command invoke -g hawk-ai -n hawk-ai --command-id RunShellScript \
//     --scripts "journalctl -u hawk-ai --no-pager | grep -B2 -A8 '======'" --query 'value[0].message' -o tsv

targetScope = 'resourceGroup'

@description('The name people use to reach Hawk AI (DNS points at the VM).')
param hawkHost string

@description('Only devices you approve reach Hawk AI at all (the private access gate, before its own sign-in).')
param privateGate bool = false

@description('Hawk AI version to run (a tag of ghcr.io/cxsmtp/hk-appliance).')
param hawkVersion string = '0.3.85'

@description('Azure region.')
param location string = resourceGroup().location

@description('Name prefix of the resources.')
@maxLength(20)
param name string = 'hawk-ai'

@description('VM size: Standard_D4s_v5 (4 vCPU, 16 GB) for up to 200 people; Standard_D2s_v5 for a 20-50 person pilot.')
param vmSize string = 'Standard_D4s_v5'

@description('Data disk size in GB (database, backups, evidence).')
@minValue(64)
param dataDiskSizeGB int = 256

@description('SSH public key of the administrator account (no password is ever set).')
param adminSshPublicKey string

param adminUsername string = 'hawkadmin'

@description('Address ranges allowed to reach HTTPS (443) and the HTTP-to-HTTPS redirect (80). Narrow this to your offices and VPN when you can; 80 is only needed for a Let\'s Encrypt certificate.')
param allowedSourceAddressPrefixes array = [
  '0.0.0.0/0'
]

@description('A public IP. Without one, Hawk AI is reached on its private address only (VPN, ExpressRoute, or a load balancer you add).')
param publicIp bool = true

@description('Encrypt the temp disk and caches at the host too (needs the EncryptionAtHost feature registered on the subscription). Managed disks are always encrypted at rest.')
param encryptionAtHost bool = false

param addressPrefix string = '10.60.0.0/24'

// hawkHost goes into the VM's start-up file: only a DNS name (letters, digits, dots and hyphens) is accepted.
var hostChars = [
  'a'
  'b'
  'c'
  'd'
  'e'
  'f'
  'g'
  'h'
  'i'
  'j'
  'k'
  'l'
  'm'
  'n'
  'o'
  'p'
  'q'
  'r'
  's'
  't'
  'u'
  'v'
  'w'
  'x'
  'y'
  'z'
  '0'
  '1'
  '2'
  '3'
  '4'
  '5'
  '6'
  '7'
  '8'
  '9'
  '.'
  '-'
]
var hostLeftover = reduce(hostChars, toLower(hawkHost), (rest, c) => replace(string(rest), string(c), ''))
var hostChecked = empty(hostLeftover) && contains(hawkHost, '.') && !startsWith(hawkHost, '.') && !startsWith(hawkHost, '-') ? toLower(hawkHost) : any(json('{"error": "hawkHost must be a DNS name such as hawk.example.com"}')).hawkHostMustBeADnsName

// The data disk at LUN 0: /dev/disk/azure/data/by-lun/0 on current images (SCSI and NVMe sizes alike), the older
// SCSI-only name as a fallback.
var cloudInit = replace(replace(replace(replace(loadTextContent('../cloud-init/hawk-appliance.yaml'), '@@HAWK_HOST@@', hostChecked), '@@PRIVATE_GATE@@', privateGate ? 'on' : 'off'), '@@HAWK_IMAGE@@', 'ghcr.io/cxsmtp/hk-appliance:${hawkVersion}'), '@@DATA_DEVICE@@', '/dev/disk/azure/data/by-lun/0 /dev/disk/azure/scsi1/lun0')

resource nsg 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: '${name}-nsg'
  location: location
  properties: {
    securityRules: [
      {
        name: 'https'
        properties: {
          priority: 100
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefixes: allowedSourceAddressPrefixes
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '443'
        }
      }
      {
        name: 'http-redirect-and-lets-encrypt'
        properties: {
          priority: 110
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefixes: allowedSourceAddressPrefixes
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '80'
        }
      }
      {
        name: 'deny-everything-else-inbound'
        properties: {
          priority: 4000
          direction: 'Inbound'
          access: 'Deny'
          protocol: '*'
          sourceAddressPrefix: 'Internet'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '*'
        }
      }
    ]
  }
}

resource vnet 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: '${name}-vnet'
  location: location
  properties: {
    addressSpace: {
      addressPrefixes: [
        addressPrefix
      ]
    }
    subnets: [
      {
        name: 'hawk'
        properties: {
          addressPrefix: addressPrefix
          networkSecurityGroup: {
            id: nsg.id
          }
        }
      }
    ]
  }
}

resource pip 'Microsoft.Network/publicIPAddresses@2024-05-01' = if (publicIp) {
  name: '${name}-ip'
  location: location
  sku: {
    name: 'Standard'
  }
  properties: {
    publicIPAllocationMethod: 'Static'
  }
}

resource nic 'Microsoft.Network/networkInterfaces@2024-05-01' = {
  name: '${name}-nic'
  location: location
  properties: {
    ipConfigurations: [
      {
        name: 'ipconfig'
        properties: {
          subnet: {
            id: vnet.properties.subnets[0].id
          }
          privateIPAllocationMethod: 'Dynamic'
          publicIPAddress: publicIp ? {
            id: pip.id
          } : null
        }
      }
    ]
  }
}

resource vm 'Microsoft.Compute/virtualMachines@2024-07-01' = {
  name: name
  location: location
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    hardwareProfile: {
      vmSize: vmSize
    }
    securityProfile: {
      securityType: 'TrustedLaunch'
      uefiSettings: {
        secureBootEnabled: true
        vTpmEnabled: true
      }
      encryptionAtHost: encryptionAtHost
    }
    osProfile: {
      computerName: name
      adminUsername: adminUsername
      customData: base64(cloudInit)
      linuxConfiguration: {
        disablePasswordAuthentication: true
        ssh: {
          publicKeys: [
            {
              path: '/home/${adminUsername}/.ssh/authorized_keys'
              keyData: adminSshPublicKey
            }
          ]
        }
        patchSettings: {
          patchMode: 'AutomaticByPlatform'
          assessmentMode: 'AutomaticByPlatform'
        }
      }
    }
    storageProfile: {
      imageReference: {
        publisher: 'Canonical'
        offer: 'ubuntu-24_04-lts'
        sku: 'server'
        version: 'latest'
      }
      osDisk: {
        createOption: 'FromImage'
        diskSizeGB: 64
        managedDisk: {
          storageAccountType: 'Premium_LRS'
        }
        deleteOption: 'Delete'
      }
      dataDisks: [
        {
          lun: 0
          name: '${name}-data'
          createOption: 'Empty'
          diskSizeGB: dataDiskSizeGB
          managedDisk: {
            storageAccountType: 'Premium_LRS'
          }
          // Kept when the VM is deleted: it holds the database and the backups.
          deleteOption: 'Detach'
        }
      ]
    }
    networkProfile: {
      networkInterfaces: [
        {
          id: nic.id
        }
      ]
    }
    diagnosticsProfile: {
      bootDiagnostics: {
        enabled: true
      }
    }
  }
}

// Sign in to the VM with Entra ID (az ssh vm through Azure Bastion, as port 22 is closed) instead of keys handed around; who may is set with the "Virtual Machine
// Administrator Login" role on the VM.
resource aadSsh 'Microsoft.Compute/virtualMachines/extensions@2024-07-01' = {
  parent: vm
  name: 'AADSSHLoginForLinux'
  location: location
  properties: {
    publisher: 'Microsoft.Azure.ActiveDirectory'
    type: 'AADSSHLoginForLinux'
    typeHandlerVersion: '1.0'
    autoUpgradeMinorVersion: true
  }
}

output publicIp string = publicIp ? pip!.properties.ipAddress : ''
output privateIp string = nic.properties.ipConfigurations[0].properties.privateIPAddress
output url string = 'https://${hawkHost}'
