import type { UDPPortRange } from '@/api/types'

export type AccessNode = {
  Mappings?: { Real: string; Access: string }[]
  MappingPort?: number
  Deleted?: boolean
  AccessMode?: 'lan' | 'tunnel'
  TunnelAddress?: string
  DeploymentID?: string
  HAGroupID?: string
  HAPriority?: number
  Protocol?: 'openvpn' | 'wireguard'
  Available?: boolean
  LastHandshake?: string
  ReceiveBytes?: number
  TransmitBytes?: number
  ID: string
  Name: string
  Prefixes: string[]
  Enabled: boolean
  TunnelIP: string
  CredentialState: string
  Online: boolean
}
export type AccessNodesStatus = {
  nodes: AccessNode[]
  Available: boolean
  MappingPorts?: UDPPortRange
}
