import type { Module } from '@/auth/access'

export type UserSummary = { ID: string; Username: string; DisplayName: string }

export type User = UserSummary & {
  Source: string
  Admin: boolean
  SuperAdmin: boolean
  Modules?: Module[] | null
  Enabled: boolean
  NeedsReview: boolean
  SourceDisabled: boolean
  MustChangePassword?: boolean
}
export type PortRule = { Protocol: 'tcp' | 'udp'; From: number; To: number }

export type Resource = {
  ID: string
  Name: string
  Addresses: string[]
  Domains?: string[]
  Ports?: PortRule[]
  RealAddresses?: string[]
  NodeName?: string
  AccessMode?: 'lan' | 'tunnel'
}

export type FQDNConfig = {
  DNSServers?: string[] | null
  RefreshIntervalSeconds: number
  GraceSeconds: number
  EnableIPv6?: boolean
}

export type FQDNResolution = {
  GatewayID?: string
  Domain: string
  IP: string
  ResolvedAt: string
  GraceUntil: string
}

export type FQDNRefreshSummary = {
  DomainsChecked: number
  ResolvedCount: number
  RejectedCount: number
  PolicyChanged: boolean
  PolicyVersion: number
  Errors?: Record<string, string>
}
export type DeviceView = {
  ID: string
  Name: string
  Protocol: 'openvpn' | 'wireguard'
  TunnelIP: string
  Status: string
  CreatedAt?: string
  CertExpiresAt?: string
  ExpiringSoon?: boolean
  RoutesNeedUpdate?: boolean
}
export type MyVPN = {
  User: User
  Resources: Resource[]
  VPNConfigured: boolean
  MaxDevicesPerProtocol?: number
  Devices?: DeviceView[]
  OpenVPN?: { CertExpiresAt?: string; ExpiringSoon?: boolean }
  WireGuard?: {
    Configured: boolean
    CredentialState: string
    RoutesNeedUpdate: boolean
    SplitDNSConfigured?: boolean
    SplitDNSDomains?: string[]
    CanIncludeDNS?: boolean
  }
}
export type TargetKind = 'resource' | 'group'

export type ResourceMeta = {
  Description?: string
  Tags?: string[]
  OwnerIDs?: string[]
  Requestable?: boolean
  MaxGrantTTLHours?: number
  RequireStepUp?: boolean
  GatewayGroupID?: string
  AllowICMP?: boolean
}

export type ResourceGroup = {
  ID: string
  Name: string
  Description?: string
  ResourceIDs?: string[]
  Tags?: string[]
  OwnerIDs?: string[]
  Requestable?: boolean
  MaxGrantTTLHours?: number
  RequireStepUp?: boolean
  GatewayGroupID?: string
  AllowICMP?: boolean
}

export type TimeWindow = {
  Timezone?: string
  Weekdays?: number[]
  StartMinute: number
  EndMinute: number
}

export type AccessCondition = {
  TimeWindows?: TimeWindow[]
  AllowedSourceCIDRs?: string[]
  DeniedSourceCIDRs?: string[]
  AllowedCountries?: string[]
  DeniedCountries?: string[]
}

export type GeoIPStatus = {
  TotalRanges: number
  Countries: number
  UpdatedAt: string
}

export type AccessRequestStatus = 'pending' | 'approved' | 'rejected' | 'cancelled' | 'expired'

export type AccessRequest = {
  ID: string
  RequesterID: string
  RequesterUsername: string
  TargetKind: TargetKind
  TargetID: string
  TargetName: string
  DurationMinutes: number
  Reason: string
  Status: AccessRequestStatus
  ReviewerID?: string
  ReviewerUsername?: string
  ReviewComment?: string
  GrantedExpiresAt?: string
  RequestExpiresAt: string
  CreatedAt: string
  UpdatedAt: string
  ReviewedAt?: string
}

export type AccessRequestPage = {
  Items: AccessRequest[]
  Total: number
  Page: number
  PageSize: number
}

export type RequestableItem = {
  TargetKind: TargetKind
  TargetID: string
  Name: string
  Description?: string
  Tags?: string[]
  MaxGrantTTLHours: number
  RequireStepUp?: boolean
  AlreadyAuthorized?: boolean
  CurrentExpiresAt?: string
}

export type StepUpStatus = {
  Required: boolean
  GlobalRequired: boolean
  ProtectedResourceCount: number
  Active: boolean
  ExpiresAt?: string
  MFAEnabled: boolean
  RequireMFA: boolean
  TTLHours: number
}

export type ReviewScopeKind = 'all_permanent' | 'all' | 'resource' | 'group' | 'department'
export type ReviewCampaignStatus = 'open' | 'completed' | 'cancelled'
export type ReviewDecision = 'pending' | 'keep' | 'revoke' | 'set_ttl'

export type ReviewCampaign = {
  ID: string
  Name: string
  ScopeKind: ReviewScopeKind
  ScopeID?: string
  Status: ReviewCampaignStatus
  DueAt: string
  AutoRevokeOnOverdue: boolean
  CreatedBy: string
  CreatedAt: string
  CompletedAt?: string
  TotalItems: number
  PendingItems: number
  KeptItems: number
  RevokedItems: number
  SetTTLItems: number
}

export type ReviewItem = {
  ID: string
  CampaignID: string
  SubjectKind: 'user' | 'department' | 'group'
  SubjectID: string
  SubjectName: string
  TargetKind: TargetKind
  TargetID: string
  TargetName: string
  OriginalExpiresAt?: string
  ReviewerID?: string
  Decision: ReviewDecision
  NewExpiresAt?: string
  Comment?: string
  DecidedBy?: string
  DecidedAt?: string
  AppliedAt?: string
}

export type ReviewCampaignDetail = {
  Campaign: ReviewCampaign
  Items: ReviewItem[]
}

export type AccessTemplate = {
  ID: string
  Name: string
  Description?: string
  ResourceIDs?: string[]
  GroupIDs?: string[]
  DefaultTTLHours?: number
  Condition?: AccessCondition
}

export type Grant = {
  Kind: 'user' | 'department' | 'group'
  SubjectID: string
  TargetKind?: TargetKind
  ResourceID: string
  ExpiresAt?: string
  TemplateID?: string
  Condition?: AccessCondition
}

export type DNSProxyConfig = {
  Enabled: boolean
  ListenPort: number
  Upstreams: string[]
  PrivateDomains: string[]
  EnforceAuthorization: boolean
  RetentionDays: number
}

export type DNSQueryLogRecord = {
  ID: number
  GatewayID: string
  BucketStart: string
  SrcTunnelIP: string
  QName: string
  QType: string
  Action: 'allow' | 'nxdomain' | 'upstream_error' | string
  Answer?: string
  DeviceID?: string
  UserID?: string
  Username?: string
  DeviceName?: string
  Hits: number
  FirstSeen: string
  LastSeen: string
}

export type DNSQueryLogPage = {
  Items: DNSQueryLogRecord[]
  Total: number
  Page: number
  PageSize: number
}

export type ExitNodeConfig = {
  Enabled: boolean
  AllowedUsers: string[]
  AllowedDepartments: string[]
  AllowedGroups: string[]
  EnableIPv6: boolean
}

export type SiteRoute = {
  ID: string
  Name: string
  SourceSiteID: string
  DestSiteID: string
  Ports?: PortRule[]
  Bidirectional: boolean
  Enabled: boolean
  Description?: string
}

export type ZTNAApp = {
  ID: string
  Name: string
  ResourceID: string
  UpstreamURL: string
  PublicHost?: string
  AllowWebSocket: boolean
  InsecureSkipVerify: boolean
  StripPrefix: boolean
  DisableSubpathRewrite?: boolean
  InjectIdentityHeaders: boolean
  Enabled: boolean
  Description?: string
}

export type PersonalZTNAApp = {
  ID: string
  Name: string
  ResourceID: string
  ResourceName?: string
  LaunchPath: string
  PublicHost?: string
  AllowWebSocket: boolean
  StepUpRequired: boolean
  StepUpActive: boolean
  Description?: string
}

export type ServiceLogMeta = {
  ID: string
  Name: string
  Unit: string
  Description: string
}

export type ServiceLogEntry = {
  Timestamp?: string
  Level: 'error' | 'warn' | 'info' | string
  Message: string
  Raw: string
}

export type ServiceLogsResponse = {
  Service: string
  Unit: string
  Source: 'journald' | 'file' | 'memory' | 'unavailable' | string
  Available: boolean
  Note?: string
  ObservedAt: string
  TotalLines: number
  Entries: ServiceLogEntry[]
  Services: ServiceLogMeta[]
}

export type IPsecConfig = {
  Enabled: boolean
  PublicHost: string
  ServerID?: string
  IKEPort: number
  NATTPort: number
  TunnelNetwork: string
  TunnelNetworkV6?: string
  InterfaceName: string
  XFRMInterfaceID: number
  MTU: number
  DNS?: string[]
  DNSDomains?: string[]
}

export type SimulationRequest = {
  UserID: string
  TargetIP: string
  Protocol?: '' | 'tcp' | 'udp' | 'icmp'
  Port?: number
  At?: string
  SourceIP?: string
}

export type SimulationUserStatus = {
  UserID: string
  Username: string
  DisplayName: string
  Enabled: boolean
  SourceDisabled: boolean
  NeedsReview: boolean
  Deleted: boolean
}

export type MatchedGrant = {
  ResourceID: string
  ResourceName: string
  GroupID?: string
  GroupName?: string
  SubjectKind: 'user' | 'department' | 'group'
  SubjectID: string
  SubjectLabel: string
  DepartmentChain?: string[]
  ExpiresAt?: string
  Ports?: PortRule[]
  AccessPrefix: string
  RealPrefix?: string
  PortMatched: boolean
  SiteID?: string
  SiteName?: string
  SiteReady: boolean
  ConditionMatched?: boolean
  ConditionReason?: string
  StepUpRequired?: boolean
  StepUpActive?: boolean
}

export type RoutePathInfo = {
  Kind: 'direct' | 'site' | 'tunnel_blocked' | 'none'
  SiteID?: string
  SiteName?: string
  Protocol?: 'openvpn' | 'wireguard'
  AccessMode?: 'lan' | 'tunnel'
  Mapped?: boolean
  SiteReady?: boolean
  MappedHint?: string
}

export type DeviceCheck = {
  DeviceID: string
  Name: string
  Protocol: 'openvpn' | 'wireguard'
  TunnelIP: string
  Enabled: boolean
  Isolated: boolean
  RoutesCovered: boolean
}

export type DeviceSummary = {
  HasOpenVPN: boolean
  HasWireGuard: boolean
  WireGuardRoutesCovered: boolean
  AnyIsolated?: boolean
}

export type SimulationResult = {
  Allowed: boolean
  PortRestricted: boolean
  Reason: string
  AccountBlocked: boolean
  GatewayStatusAvailable: boolean
  AllowedPorts?: PortRule[]
  UserStatus?: SimulationUserStatus
  MatchedGrants: MatchedGrant[]
  RoutePath: RoutePathInfo
  Devices?: DeviceCheck[]
  DeviceSummary: DeviceSummary
}
export type AdminState = {
  Data: {
    ResourceAccessAddresses?: Record<string, string[]>
    SiteOptions?: {
      ID: string
      Name: string
      AccessMode: 'lan' | 'tunnel'
      TunnelAddress: string
      Enabled: boolean
    }[]
    SiteNames?: Record<string, string>
    ResourceSites?: Record<string, string>
    Users?: (User | UserSummary)[] | null
    Resources?: Record<string, string[]> | null
    ResourceDomains?: Record<string, string[]> | null
    ResourcePorts?: Record<string, PortRule[]> | null
    ResourceNames?: Record<string, string> | null
    ResourceMetadata?: Record<string, ResourceMeta> | null
    ResourceGroups?: Record<string, ResourceGroup> | null
    AccessTemplates?: Record<string, AccessTemplate> | null
    DepartmentParents?: Record<string, string> | null
    DepartmentNames?: Record<string, string> | null
    Groups?: Record<string, string> | null
    Grants?: Grant[] | null
    Instance?: Config | null
  }
  Audit?: AuditEvent[] | null
  Policy?: { State: string; Active: { Version: number }; DesiredVersion: number; Error: string }
}
export type Session = {
  ClientID: string
  CommonName: string
  UserID: string
  Username: string
  DisplayName: string
  DeviceName?: string
  SiteID?: string
  RemoteAddress: string
  TunnelIP: string
  ConnectedAt: string
  BytesReceived: number
  BytesSent: number
}
export type Sessions = {
  Available: boolean
  ObservedAt: string
  Sessions?: Session[]
  OnlineUsers?: number
}

export type SessionHistoryRecord = {
  ID: number
  SessionKey: string
  Protocol: 'openvpn' | 'wireguard'
  DeviceID: string
  UserID: string
  Username: string
  DeviceName: string
  TunnelIP: string
  RemoteAddr: string
  ConnectedAt: string
  LastSeenAt: string
  DisconnectedAt?: string
  DurationSeconds: number
  BytesRx: number
  BytesTx: number
}

export type SessionHistoryResponse = {
  Items: SessionHistoryRecord[]
  Total: number
  Page: number
  PageSize: number
}

export type GatewayDiagnostics = {
  ObservedAt: string
  OpenVPN: {
    Configured: boolean
    Ready: boolean
    Protocol?: string
    ListenIP?: string
    Port?: number
    Forwarding?: string
    TunnelNetwork?: string
    ServerCertExpiry?: string
    ServerCertDays?: number
  }
  WireGuard: {
    InterfacePresent: boolean
    ModuleLoaded: boolean
  }
  Firewall: {
    Version: number
    Blocked: boolean
    ConfigPaused: boolean
    IsolatedCount: number
    AuthorizedDevices: number
    NAT: boolean
  }
  Kernel: {
    TUNDevice: boolean
    IPv4Forward: boolean
  }
}

export type UDPPortRange = { Start: number; End: number }

export type AuditEvent = {
  At: string
  Actor: string
  Action: string
  ActorName?: string
  Operation?: string
  Target?: string
  Detail?: string
  Result?: string
}

export type AuditPageResponse = {
  Items: AuditEvent[]
  Total: number
  Page: number
  PageSize: number
}

export type RemoteEndpoint = {
  Host: string
  Port: number
  Protocol: 'udp' | 'tcp'
}

export type BandwidthLimit = {
  DownlinkKbps?: number
  UplinkKbps?: number
}

export type QoSPolicy = {
  Enabled?: boolean
  DefaultLimit?: BandwidthLimit | null
  UserOverrides?: Record<string, BandwidthLimit> | null
}

export type FlowAuditConfig = {
  Mode: 'off' | 'deny' | 'all'
  RetentionDays: number
}

export type FlowLogRecord = {
  ID: number
  GatewayID: string
  BucketStart: string
  Action: 'allow' | 'deny'
  Protocol: string
  SrcTunnelIP: string
  DstIP: string
  DstPort: number
  DeviceID: string
  UserID: string
  Username: string
  DeviceName: string
  Hits: number
  FirstSeen: string
  LastSeen: string
}

export type FlowLogPage = {
  Items: FlowLogRecord[]
  Total: number
  Page: number
  PageSize: number
}

export type AnomalyPolicy = {
  Enabled: boolean
  ScanDenyThreshold: number
  ScanWindowMinutes: number
  TravelWindowMinutes: number
  OffHoursEnabled: boolean
  OffHoursTimezone: string
  WorkStartHour: number
  WorkEndHour: number
  OffHoursMBThreshold: number
  AutoIsolateOnScan: boolean
  AutoIsolateOnTravel: boolean
}

export type AnomalyEvent = {
  ID: string
  GatewayID: string
  RuleKind: 'internal_scan' | 'impossible_travel' | 'offhours_exfil' | string
  Severity: 'medium' | 'high' | 'critical' | string
  UserID: string
  Username: string
  DeviceID: string
  DeviceName: string
  TunnelIP: string
  Summary: string
  DetailJSON: string
  AutoIsolated: boolean
  Status: 'open' | 'acknowledged' | 'resolved' | 'false_positive' | string
  ResolvedBy?: string
  ResolvedAt?: string
  ResolveComment?: string
  DetectedAt: string
}

export type AnomalyPage = {
  Items: AnomalyEvent[]
  Total: number
  Page: number
  PageSize: number
}

export type GatewayGroup = {
  ID: string
  Name: string
  Region: string
  Mode: 'active_standby' | 'active_active'
  Description: string
  CreatedAt?: string
  UpdatedAt?: string
}

export type GatewayNode = {
  ID: string
  GroupID: string
  Name: string
  Transport: 'unix_socket' | 'mtls'
  Endpoint: string
  PublicHost: string
  Role: 'primary' | 'standby'
  Priority: number
  Enabled: boolean
  CertFingerprint?: string
  CertExpiresAt?: string
  Status: string
  LastSeenAt?: string
  LastError?: string
}

export type GatewayPublishState = {
  GatewayID: string
  DesiredVersion: number
  AppliedVersion: number
  AppliedDigest: string
  State: string
  IsolatedCount: number
  LastError?: string
  UpdatedAt: string
}

export type ClusterOverview = {
  Groups: GatewayGroup[]
  Gateways: GatewayNode[]
  PublishStates: GatewayPublishState[]
  EncryptionConfigured: boolean
  HasManagementCA: boolean
}

export type GatewayBundle = {
  GatewayID: string
  CACertPEM: string
  ServerCertPEM: string
  ServerKeyPEM: string
  CertFingerprint: string
  CertExpiresAt: string
  AllowedClientCN: string
}

export type GatewayProbeResult = {
  GatewayID: string
  Reachable: boolean
  LatencyMs: number
  Version: number
  Digest: string
  Isolated: number
  Error?: string
}

export type SiteHAConfig = {
  FailoverSeconds: number
  AutoFailback: boolean
  FailbackCooldownSeconds: number
}

export type SiteHAMemberStatus = {
  SiteID: string
  Name: string
  Priority: number
  Enabled: boolean
  Healthy: boolean
  Active: boolean
}

export type SiteHAGroupStatus = {
  GroupID: string
  ActiveSiteID: string
  ActiveName: string
  Protocol: 'openvpn' | 'wireguard'
  Prefixes: string[]
  Members: SiteHAMemberStatus[]
}

export type SiteHAOverview = {
  Config: SiteHAConfig
  Groups: SiteHAGroupStatus[]
}

export type BackupConfigView = {
  Enabled: boolean
  Schedule: 'off' | 'daily' | 'weekly'
  LocalDir: string
  RetentionCount: number
  IncludeGatewayPKI: boolean
  HasPassphrase: boolean
  S3Enabled: boolean
  S3Endpoint: string
  S3Region: string
  S3Bucket: string
  S3Prefix: string
  S3AccessKeyID: string
  HasS3Secret: boolean
  S3PathStyle: boolean
  EncryptionConfigured: boolean
}

export type BackupRecord = {
  ID: string
  Kind: 'manual' | 'scheduled'
  Target: 'local' | 's3'
  Location: string
  SizeBytes: number
  SHA256: string
  PolicyVersion: number
  Status: 'completed' | 'failed'
  Error?: string
  CreatedBy: string
  CreatedAt: string
}

export type Config = {
  ListenIP: string
  Port: number
  TunnelNetwork: string
  TunnelNetworkV6?: string
  Routes: string[] | null
  DNS: string[] | null
  Protocol: string
  PublicHost: string
  Forwarding: string
  DNSSearch: string[] | null
  TLSMinimum: string
  DataCiphers: string[] | null
  KeepaliveInterval: number
  KeepaliveTimeout: number
  SessionTimeout: number
  MaxClients: number
  MTU: number
  TLSCryptV2?: boolean
  ExtraRemotes?: RemoteEndpoint[] | null
}

export type OverviewPolicySummary = {
  State: string
  ActiveVersion: number
  DesiredVersion: number
  IsolatedCount: number
  Error?: string
}

export type HostOverview = {
  Hostname: string
  OS: string
  Kernel: string
  Arch: string
  UptimeSeconds: number
  Timezone: string
  DeployMode?: string
  DeployLabel?: string
}

export type ProcessOverview = {
  Version: string
  Commit: string
  BuildTime: string
  StartedAt: string
  UptimeSeconds: number
  PID: number
  GoVersion: string
  Platform: string
  CPUPercent: number
  RSSBytes: number
  HeapAllocBytes: number
  HeapSysBytes: number
  Goroutines: number
}

export type CPUOverview = {
  Available: boolean
  UsagePercent: number
  PeakPercent: number
  AvgPercent: number
  Cores: number
  Load1?: number
  Load5?: number
  Load15?: number
}

export type MemoryOverview = {
  Available: boolean
  UsedBytes: number
  TotalBytes: number
  AvailableBytes: number
  UsagePercent: number
  PeakPercent: number
  AvgPercent: number
  SwapEnabled: boolean
  SwapUsedBytes: number
  SwapTotalBytes: number
}

export type DiskOverview = {
  Available: boolean
  Path: string
  UsedBytes: number
  TotalBytes: number
  FreeBytes: number
  UsagePercent: number
}

export type NetworkOverview = {
  Available: boolean
  RxBytesPerSec: number
  TxBytesPerSec: number
  RxTotalBytes: number
  TxTotalBytes: number
  PeakRxBytesRate: number
  PeakTxBytesRate: number
}

export type NetworkInterfaceItem = {
  Name: string
  Kind: 'physical' | 'openvpn' | 'wireguard' | 'ipsec' | 'virtual' | string
  MAC?: string
  Up: boolean
  MTU: number
  IPv4?: string[]
  IPv6?: string[]
  RxBytes: number
  TxBytes: number
  RxBytesPerSec: number
  TxBytesPerSec: number
  HasCounters: boolean
}

export type ServiceHighlight = {
  Label?: string
  Value: string
  Tone?: 'success' | 'warning' | 'error' | 'muted' | 'default' | string
}

export type ServiceStatusItem = {
  Key: string
  Name: string
  Status: 'healthy' | 'warning' | 'error' | 'disabled' | string
  Highlights?: ServiceHighlight[]
  Route?: string
}

export type SystemOverview = {
  ObservedAt: string
  Host: HostOverview
  Process: ProcessOverview
  Resources: {
    CPU: CPUOverview
    Memory: MemoryOverview
    Disk: DiskOverview
    Network: NetworkOverview
  }
  Interfaces: {
    Source?: 'gateway' | 'local' | string
    PublicHost?: string
    Items: NetworkInterfaceItem[]
  }
  Services: ServiceStatusItem[]
  AttentionCount: number
  CanDiagnose: boolean
  CanPublish: boolean
  Policy?: OverviewPolicySummary
}

export type EdgeMuxGatewayListener = {
  GatewayID: string
  Name: string
  ListenAddr: string
}

export type SNIMuxRuntimeStatus = {
  UnifiedReady: boolean
  UnifiedListenAddr?: string
  UnifiedReason?: string
  EdgeGatewayReady: boolean
  EdgeGateways?: EdgeMuxGatewayListener[]
  EdgeGatewayReason?: string
  LockedMode?: 'unified' | 'edge_gateway' | ''
}

export type SNIMuxConfig = {
  Enabled: boolean
  DeployMode: 'unified' | 'edge_gateway'
  HandshakeTimeoutSec: number
  MaxHelloBytes: number
  LocalWSTunnelAddr?: string
  LocalOpenVPNAddr?: string
  Runtime?: SNIMuxRuntimeStatus
}

export type TLSPassthroughRoute = {
  ID: string
  Name: string
  SNIHost: string
  TargetKind: 'direct' | 'connector' | 'local_wstunnel' | 'local_openvpn'
  TargetAddr?: string
  ConnectorID?: string
  AllowedCIDRs?: string[]
  MaxConnections?: number
  Enabled: boolean
  Description?: string
}

export type SNIMuxTestResult = {
  SNIHost: string
  MuxEnabled: boolean
  Matched: boolean
  Route?: TLSPassthroughRoute
  FallbackAction: string
}

export type EdgeTunnelPolicy = {
  AllowPublicTunnels: boolean
  PortRangeStart: number
  PortRangeEnd: number
}

export type EdgeConnector = {
  ID: string
  Name: string
  GatewayID: string
  TokenPrefix: string
  Enabled: boolean
  Description?: string
  LastRemoteIP?: string
  LastVersion?: string
  LastSeenAt?: string
  CreatedAt: string
  UpdatedAt: string
  Online: boolean
  RTTMs: number
  ActiveStreams: number
}

export type IssuedEdgeConnector = {
  Connector: EdgeConnector
  Token: string
}

export type TunnelService = {
  ID: string
  Name: string
  ConnectorID: string
  Protocol: 'http' | 'https' | 'tcp' | 'udp'
  LocalTarget: string
  AccessMode: 'zero_trust' | 'public'
  ResourceID?: string
  PublicHost?: string
  ListenPort?: number
  AllowedSourceCIDRs?: string[]
  RateLimitRPS?: number
  RateLimitBurst?: number
  MaxConnections?: number
  ExpiresAt?: string
  ExitProfileID?: string
  Enabled: boolean
  Description?: string
  CreatedAt?: string
  UpdatedAt?: string
}

export type ManagedProxyConfig = {
  HTTPEnabled: boolean
  HTTPListenAddr: string
  SOCKS5Enabled: boolean
  SOCKS5ListenAddr: string
  AllowPersonalToken: boolean
  AllowServiceToken: boolean
  MaxConnsPerUser: number
  IdleTimeoutSec: number
  DefaultExitProfileID?: string
}

export type EdgeAccessLog = {
  ID: number
  GatewayID: string
  CreatedAt: string
  Kind: string
  Actor: string
  SourceIP: string
  Protocol: string
  Target: string
  Action: 'allow' | 'deny' | string
  Reason?: string
  BytesIn: number
  BytesOut: number
}

export type PersonalTunnelService = {
  ID: string
  Name: string
  Protocol: string
  ResourceID?: string
  ResourceName?: string
  PublicHost?: string
  LaunchURL?: string
  ForwardCommand?: string
  ConnectorOnline: boolean
  StepUpRequired: boolean
  StepUpActive: boolean
  Description?: string
}

export type PersonalProxyInfo = {
  HTTPEnabled: boolean
  HTTPListenAddr?: string
  SOCKS5Enabled: boolean
  SOCKS5ListenAddr?: string
  AllowPersonalToken: boolean
  MaxConnsPerUser: number
  HasExitAccess: boolean
}

export type MeshBackboneConfig = {
  Enabled: boolean
  CIDRV4: string
  CIDRV6?: string
  ListenPort: number
  MTU: number
}

export type MeshTopologyNode = {
  GatewayID: string
  Name: string
  Region?: string
  PublicHost?: string
  MeshIP: string
  Role: string
  Status: string
  Sites?: string[]
}

export type MeshTopologyLink = {
  ID: string
  FromID: string
  ToID: string
  RTTMs: number
  JitterMs: number
  LossPct: number
  Reachable: boolean
  Status: string
  SampledAt?: string
}

export type MeshTopologyView = {
  Config: MeshBackboneConfig
  Nodes: MeshTopologyNode[]
  Links: MeshTopologyLink[]
}

export type ExitProfile = {
  ID: string
  Name: string
  GatewayID: string
  TargetType: 'gateway_nat' | 'site_egress'
  SiteID?: string
  RouteTableID: number
  FWMark: number
  EnableIPv6: boolean
  Priority: number
  FallbackID?: string
  ProbeTarget?: string
  Enabled: boolean
  Description?: string
}

export type EgressRouteRule = {
  ID: string
  Priority: number
  Name: string
  MatchType: 'domain_suffix' | 'geoip_country' | 'cidr' | 'default'
  MatchValues: string[]
  Users?: string[]
  Departments?: string[]
  Groups?: string[]
  Action: 'direct' | 'exit_profile' | 'block'
  ExitProfileID?: string
  Enabled: boolean
  Description?: string
}

export type EgressSimulationResult = {
  Target: string
  UserID?: string
  PrivateBypassed: boolean
  MatchedRule?: EgressRouteRule
  Action: string
  ExitProfile?: ExitProfile
  Country?: string
  Reason: string
}

export type SLAPolicy = {
  Enabled: boolean
  ProbeIntervalSec: number
  RTTThresholdMs: number
  LossThresholdPct: number
  ConsecutiveFailures: number
  ConsecutiveHealthy: number
  CooldownSec: number
  AutoFailback: boolean
  FailbackMarginPct: number
  RetentionDays: number
}

export type LinkQualitySample = {
  ID: number
  GatewayID: string
  TargetKind: string
  TargetID: string
  TargetAddr: string
  SampledAt: string
  RTTMs: number
  JitterMs: number
  LossPct: number
  Reachable: boolean
  Status: string
}

export type LinkFailoverEvent = {
  ID: number
  CreatedAt: string
  Scope: string
  FromID: string
  ToID: string
  Kind: string
  Reason: string
  Actor: string
}
