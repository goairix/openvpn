import type { UDPPortRange } from '../../api/types'

export type Site = {
  Mappings?: { Real: string; Access: string }[]
  MappingPort?: number
  Deleted?: boolean
  AccessMode?: 'lan' | 'tunnel'
  TunnelAddress?: string
  DeploymentID?: string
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
export type SitesStatus = { Sites: Site[]; Available: boolean; MappingPorts?: UDPPortRange }
