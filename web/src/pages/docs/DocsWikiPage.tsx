import { useEffect, useMemo, useRef, useState } from 'react'
import { Button, Drawer, Input } from 'antd'
import { useLocation, useNavigate, useParams } from 'react-router'
import { Icon } from '@/components/ui'
import { allWikiArticles, findWikiArticle, wikiCategories } from '@/pages/docs/content'
import '@/pages/docs/docs.css'

type SearchHit = {
  slug: string
  category: string
  title: string
  headingId?: string
  headingTitle?: string
  summary: string
}

export function DocsWikiPage() {
  const { slug } = useParams<{ slug?: string }>()
  const navigate = useNavigate()
  const location = useLocation()
  const article = findWikiArticle(slug)
  const [query, setQuery] = useState('')
  const [searchOpen, setSearchOpen] = useState(false)
  const [drawerOpen, setDrawerOpen] = useState(false)
  const [activeHeading, setActiveHeading] = useState<string>(article.headings[0]?.id || '')
  const searchBoxRef = useRef<HTMLDivElement>(null)

  const currentIndex = allWikiArticles.findIndex((a) => a.slug === article.slug)
  const prevArticle = currentIndex > 0 ? allWikiArticles[currentIndex - 1] : undefined
  const nextArticle =
    currentIndex >= 0 && currentIndex < allWikiArticles.length - 1
      ? allWikiArticles[currentIndex + 1]
      : undefined

  useEffect(() => {
    document.title = `${article.title} · GoAirix OpenVPN 文档中心`
  }, [article.title])

  // Scroll to hash anchor or top when article changes.
  useEffect(() => {
    const hash = location.hash.replace(/^#/, '')
    if (hash) {
      const target = document.getElementById(hash)
      if (target) {
        target.scrollIntoView({ behavior: 'smooth', block: 'start' })
        return
      }
    }
    window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior })
  }, [article.slug, location.hash])

  // Track visible heading in the right-hand TOC.
  useEffect(() => {
    const ids = article.headings.map((h) => h.id)
    if (ids.length === 0) return

    const updateActive = () => {
      let current = ids[0]
      for (const id of ids) {
        const el = document.getElementById(id)
        if (!el) continue
        if (el.getBoundingClientRect().top <= 110) {
          current = id
        }
      }
      setActiveHeading(current)
    }

    updateActive()
    window.addEventListener('scroll', updateActive, { passive: true })
    return () => window.removeEventListener('scroll', updateActive)
  }, [article])

  // Close search dropdown on outside click or Escape.
  useEffect(() => {
    const onDown = (e: MouseEvent) => {
      if (searchBoxRef.current && !searchBoxRef.current.contains(e.target as Node)) {
        setSearchOpen(false)
      }
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setSearchOpen(false)
    }
    document.addEventListener('mousedown', onDown)
    document.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('mousedown', onDown)
      document.removeEventListener('keydown', onKey)
    }
  }, [])

  const searchHits = useMemo<SearchHit[]>(() => {
    const q = query.trim().toLowerCase()
    if (!q) return []
    const hits: SearchHit[] = []
    for (const art of allWikiArticles) {
      const artMatch =
        art.navTitle.toLowerCase().includes(q) ||
        art.title.toLowerCase().includes(q) ||
        art.summary.toLowerCase().includes(q) ||
        art.category.toLowerCase().includes(q) ||
        art.keywords.some((k) => k.toLowerCase().includes(q))
      if (artMatch) {
        hits.push({
          slug: art.slug,
          category: art.category,
          title: art.title,
          summary: art.summary,
        })
      }
      for (const h of art.headings) {
        if (h.title.toLowerCase().includes(q)) {
          hits.push({
            slug: art.slug,
            category: art.category,
            title: art.title,
            headingId: h.id,
            headingTitle: h.title,
            summary: `${art.title} › ${h.title}`,
          })
        }
      }
    }
    return hits.slice(0, 12)
  }, [query])

  const openArticle = (targetSlug: string, hash?: string) => {
    setDrawerOpen(false)
    setSearchOpen(false)
    setQuery('')
    void navigate(`/docs/${targetSlug}${hash ? `#${hash}` : ''}`)
  }

  const renderSidebarNav = () => (
    <nav aria-label="文档目录">
      {wikiCategories.map((cat) => (
        <div key={cat.id} className="wiki-nav-group">
          <div className="wiki-nav-group-title">{cat.title}</div>
          <div className="wiki-nav-list">
            {cat.articles.map((item) => (
              <button
                key={item.slug}
                type="button"
                className={`wiki-nav-link${item.slug === article.slug ? ' active' : ''}`}
                title={item.title}
                onClick={() => openArticle(item.slug)}
              >
                <span>{item.navTitle}</span>
              </button>
            ))}
          </div>
        </div>
      ))}
    </nav>
  )

  return (
    <div className="wiki-shell">
      <header className="wiki-header">
        <div className="wiki-header-left">
          <button
            type="button"
            className="wiki-menu-btn"
            aria-label="打开文档目录"
            onClick={() => setDrawerOpen(true)}
          >
            <Icon name="book" />
          </button>
          <a
            href="/docs"
            className="wiki-brand"
            onClick={(e) => {
              e.preventDefault()
              openArticle(allWikiArticles[0].slug)
            }}
          >
            <span className="wiki-brand-mark">
              <Icon name="shield" />
            </span>
            <span className="wiki-brand-text">
              <strong>GoAirix OpenVPN</strong>
              <span className="wiki-brand-pill">技术与运维 Wiki · v1.2.2</span>
            </span>
          </a>
        </div>

        <div className="wiki-search-box" ref={searchBoxRef}>
          <Input
            allowClear
            placeholder="搜索文档主题、协议、参数或组网案例..."
            value={query}
            onFocus={() => setSearchOpen(true)}
            onChange={(e) => {
              setQuery(e.target.value)
              setSearchOpen(true)
            }}
          />
          {searchOpen && query.trim() && (
            <div className="wiki-search-results">
              {searchHits.length === 0 ? (
                <div className="wiki-search-empty">未找到与「{query.trim()}」匹配的文档条目</div>
              ) : (
                searchHits.map((hit, idx) => (
                  <button
                    key={`${hit.slug}-${hit.headingId || 'root'}-${idx}`}
                    type="button"
                    className="wiki-search-item"
                    onClick={() => openArticle(hit.slug, hit.headingId)}
                  >
                    <span className="wiki-search-item-head">
                      <span className="wiki-search-cat">{hit.category}</span>
                      <span>{hit.headingTitle || hit.title}</span>
                    </span>
                    <span className="wiki-search-item-desc">{hit.summary}</span>
                  </button>
                ))
              )}
            </div>
          )}
        </div>

        <div className="wiki-header-actions">
          <Button size="small" href="/">
            个人门户
          </Button>
          <Button size="small" type="primary" href="/admin">
            管理控制台
          </Button>
        </div>
      </header>

      <div className="wiki-body">
        <aside className="wiki-sidebar">{renderSidebarNav()}</aside>

        <main className="wiki-main">
          <article className="wiki-article">
            <div className="wiki-breadcrumb">
              <span>文档中心</span>
              <span>/</span>
              <span>{article.category}</span>
              <span>/</span>
              <span>{article.navTitle}</span>
            </div>

            <header className="wiki-article-header">
              <h1 className="wiki-article-title">{article.title}</h1>
              <p className="wiki-article-summary">{article.summary}</p>
              <div className="wiki-article-meta">
                <span className="wiki-meta-pill">面向对象：{article.audience}</span>
                <span className="wiki-meta-pill">预计阅读：约 {article.readMinutes} 分钟</span>
                <span className="wiki-meta-pill">适用版本：v1.2.2</span>
              </div>
            </header>

            {article.render(openArticle)}
          </article>

          <nav className="wiki-pager" aria-label="上下篇导航">
            {prevArticle ? (
              <button
                type="button"
                className="wiki-pager-card"
                onClick={() => openArticle(prevArticle.slug)}
              >
                <small>← 上一篇 · {prevArticle.category}</small>
                <strong>{prevArticle.navTitle}</strong>
              </button>
            ) : (
              <div />
            )}
            {nextArticle ? (
              <button
                type="button"
                className="wiki-pager-card next"
                onClick={() => openArticle(nextArticle.slug)}
              >
                <small>下一篇 · {nextArticle.category} →</small>
                <strong>{nextArticle.navTitle}</strong>
              </button>
            ) : (
              <div />
            )}
          </nav>
        </main>

        <aside className="wiki-toc" aria-label="本页目录">
          <div className="wiki-toc-title">本页目录</div>
          <ul className="wiki-toc-list">
            {article.headings.map((h) => (
              <li key={h.id}>
                <a
                  href={`#${h.id}`}
                  className={`wiki-toc-link level-${h.level}${activeHeading === h.id ? ' active' : ''}`}
                  onClick={(e) => {
                    e.preventDefault()
                    const el = document.getElementById(h.id)
                    if (el) {
                      el.scrollIntoView({ behavior: 'smooth', block: 'start' })
                      window.history.replaceState(null, '', `#${h.id}`)
                      setActiveHeading(h.id)
                    }
                  }}
                >
                  {h.title}
                </a>
              </li>
            ))}
          </ul>
        </aside>
      </div>

      <Drawer
        title="文档目录"
        placement="left"
        size={280}
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
      >
        {renderSidebarNav()}
      </Drawer>
    </div>
  )
}
