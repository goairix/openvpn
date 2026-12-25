import type { ReactNode } from 'react'

export type WikiHeading = {
  id: string
  title: string
  level: 2 | 3
}

export type WikiArticle = {
  slug: string
  category: string
  /** Concise single-line label used in the left sidebar navigation. */
  navTitle: string
  /** Full page heading shown in the article header. */
  title: string
  summary: string
  audience: string
  readMinutes: number
  keywords: string[]
  headings: WikiHeading[]
  render: (onNavigate: (slug: string, hash?: string) => void) => ReactNode
}

export type WikiCategory = {
  id: string
  title: string
  articles: WikiArticle[]
}
