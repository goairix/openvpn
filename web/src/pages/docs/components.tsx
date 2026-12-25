import { useState, type ReactNode } from 'react'
import { Button, Modal, Tag, Tooltip } from 'antd'

export function WikiSection({
  id,
  title,
  level = 2,
  children,
}: {
  id: string
  title: string
  level?: 2 | 3
  children: ReactNode
}) {
  return (
    <section className="wiki-section" id={id}>
      {level === 2 ? (
        <h2 className="wiki-h2">
          <a className="wiki-anchor" href={`#${id}`} aria-label={title}>
            #
          </a>
          {title}
        </h2>
      ) : (
        <h3 className="wiki-h3">
          <a className="wiki-anchor" href={`#${id}`} aria-label={title}>
            #
          </a>
          {title}
        </h3>
      )}
      {children}
    </section>
  )
}

export function WikiCallout({
  tone = 'info',
  title,
  children,
}: {
  tone?: 'info' | 'tip' | 'warning' | 'danger'
  title: string
  children: ReactNode
}) {
  const labels: Record<string, string> = {
    info: '说明',
    tip: '最佳实践',
    warning: '注意事项',
    danger: '安全红线',
  }
  return (
    <div className={`wiki-callout wiki-callout-${tone}`}>
      <div className="wiki-callout-title">
        <span className="wiki-callout-badge">{labels[tone]}</span>
        <strong>{title}</strong>
      </div>
      <div className="wiki-callout-body">{children}</div>
    </div>
  )
}

export function WikiCodeBlock({
  code,
  lang = 'bash',
  title,
}: {
  code: string
  lang?: string
  title?: string
}) {
  const [copied, setCopied] = useState(false)
  const trimmed = code.trim()
  const copy = () => {
    void navigator.clipboard?.writeText(trimmed).then(() => {
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1600)
    })
  }
  return (
    <div className="wiki-code-wrap">
      <div className="wiki-code-head">
        <span className="wiki-code-lang">{title ? `${title} · ${lang}` : lang}</span>
        <Tooltip title={copied ? '已复制' : '复制代码'}>
          <Button size="small" type="text" className="wiki-copy-btn" onClick={copy}>
            {copied ? '已复制' : '复制'}
          </Button>
        </Tooltip>
      </div>
      <pre className="wiki-code">
        <code>{trimmed}</code>
      </pre>
    </div>
  )
}

export function WikiSvgFrame({
  title,
  caption,
  children,
}: {
  title: string
  caption?: string
  children: ReactNode
}) {
  return (
    <figure className="wiki-svg-frame">
      <div className="wiki-svg-head">{title}</div>
      <div className="wiki-svg-canvas">{children}</div>
      {caption && <figcaption className="wiki-figure-caption">{caption}</figcaption>}
    </figure>
  )
}

export function WikiFigure({ src, alt, caption }: { src: string; alt: string; caption: string }) {
  const [open, setOpen] = useState(false)
  return (
    <>
      <figure className="wiki-figure">
        <button
          type="button"
          className="wiki-figure-btn"
          onClick={() => setOpen(true)}
          title="点击放大查看高清截图"
        >
          <img src={src} alt={alt} loading="lazy" />
        </button>
        <figcaption className="wiki-figure-caption">
          <span>{caption}</span>
          <span className="wiki-figure-hint">点击放大</span>
        </figcaption>
      </figure>
      <Modal
        open={open}
        footer={null}
        width="min(1260px, 94vw)"
        title={caption}
        onCancel={() => setOpen(false)}
        centered
      >
        <img
          src={src}
          alt={alt}
          style={{ width: '100%', height: 'auto', display: 'block', borderRadius: 8 }}
        />
      </Modal>
    </>
  )
}

export function WikiTable({ columns, rows }: { columns: string[]; rows: ReactNode[][] }) {
  return (
    <div className="wiki-table-wrap">
      <table className="wiki-table">
        <thead>
          <tr>
            {columns.map((col, idx) => (
              <th key={idx}>{col}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, rIdx) => (
            <tr key={rIdx}>
              {row.map((cell, cIdx) => (
                <td key={cIdx}>{cell}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

export function WikiCode({ children }: { children: ReactNode }) {
  return <code className="wiki-inline-code">{children}</code>
}

export function WikiBadges({ items }: { items: { label: string; color?: string }[] }) {
  return (
    <div className="wiki-badges">
      {items.map((item) => (
        <Tag key={item.label} color={item.color || 'blue'}>
          {item.label}
        </Tag>
      ))}
    </div>
  )
}

export function WikiQuickCards({
  items,
  onNavigate,
}: {
  items: { slug: string; tag: string; title: string; desc: string }[]
  onNavigate: (slug: string) => void
}) {
  return (
    <div className="wiki-quick-grid">
      {items.map((item) => (
        <button
          key={item.slug}
          type="button"
          className="wiki-quick-card"
          onClick={() => onNavigate(item.slug)}
        >
          <span className="wiki-quick-tag">{item.tag}</span>
          <strong>{item.title}</strong>
          <p>{item.desc}</p>
        </button>
      ))}
    </div>
  )
}
