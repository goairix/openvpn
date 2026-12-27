import {
  archControlPlaneArticle,
  dataplaneFirewallArticle,
  mappingCryptoArticle,
  protocolInternalsArticle,
} from '@/pages/docs/content/architecture'
import {
  case1VpcArticle,
  case2HybridArticle,
  case3OverlapArticle,
  case4GlobalArticle,
  case5ZeroTrustArticle,
  case6HomePveArticle,
  case7EdgeTunnelArticle,
  case8SDWANArticle,
} from '@/pages/docs/content/caseStudies'
import { deploymentArticle, overviewArticle } from '@/pages/docs/content/gettingStarted'
import { integrationsArticle } from '@/pages/docs/content/integrations'
import {
  dnsZtnaArticle,
  edgeIngressArticle,
  nodesRoutingArticle,
  protocolsArticle,
  sdwanRoutingArticle,
} from '@/pages/docs/content/networking'
import {
  clusterOpsArticle,
  identitySecurityArticle,
  troubleshootingArticle,
  zeroTrustArticle,
} from '@/pages/docs/content/securityOps'
import type { WikiArticle, WikiCategory } from '@/pages/docs/types'

export const wikiCategories: WikiCategory[] = [
  {
    id: 'getting-started',
    title: '快速开始',
    articles: [overviewArticle, deploymentArticle, integrationsArticle],
  },
  {
    id: 'principles',
    title: '技术原理',
    articles: [
      archControlPlaneArticle,
      dataplaneFirewallArticle,
      protocolInternalsArticle,
      mappingCryptoArticle,
    ],
  },
  {
    id: 'operations',
    title: '运维与操作',
    articles: [
      protocolsArticle,
      nodesRoutingArticle,
      dnsZtnaArticle,
      edgeIngressArticle,
      sdwanRoutingArticle,
      zeroTrustArticle,
      identitySecurityArticle,
      clusterOpsArticle,
      troubleshootingArticle,
    ],
  },
  {
    id: 'case-studies',
    title: '实战组网',
    articles: [
      case1VpcArticle,
      case2HybridArticle,
      case3OverlapArticle,
      case4GlobalArticle,
      case5ZeroTrustArticle,
      case6HomePveArticle,
      case7EdgeTunnelArticle,
      case8SDWANArticle,
    ],
  },
]

export const allWikiArticles: WikiArticle[] = wikiCategories.flatMap((c) => c.articles)

export function findWikiArticle(slug?: string): WikiArticle {
  if (!slug) return allWikiArticles[0]
  return allWikiArticles.find((a) => a.slug === slug) || allWikiArticles[0]
}
