import { Avatar } from 'antd'

const paths = {
  overview: 'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
  server:
    'M4 5a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v4a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V5z M4 15a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v4a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-4z M8 7h.01 M8 17h.01',
  cpu: 'M9 9h6v6H9z M5 5h14v14H5z M9 2v3 M15 2v3 M9 19v3 M15 19v3 M2 9h3 M2 15h3 M19 9h3 M19 15h3',
  memory: 'M3 7h18v10H3z M7 11v2 M11 11v2 M15 11v2 M7 17v2 M12 17v2 M17 17v2',
  disk: 'M4 13h16v6a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-6z M5.5 5.5A2 2 0 0 1 7.4 4h9.2a2 2 0 0 1 1.9 1.5L20 13H4l1.5-7.5z M8 17h.01 M12 17h.01',
  network: 'M3 12h4l2.5-6 4 12 2.5-6H21',
  interfaces: 'M9 3h6v4H9z M3 17h6v4H3z M15 17h6v4h-6z M12 7v5 M6 17v-5h12v5',
  process: 'M12 3l3 5.2-3 5.2-3-5.2L12 3z M6 13l3 5.2H3L6 13z M18 13l3 5.2h-6L18 13z',
  heart: 'M19.5 12.6 12 20l-7.5-7.4a5 5 0 0 1 7.5-6.6 5 5 0 0 1 7.5 6.6z',
  check: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20 M8.5 12.5 11 15l4.5-5',
  mapPin: 'M12 21s-6-5.3-6-10a6 6 0 1 1 12 0c0 4.7-6 10-6 10z M12 11a2 2 0 1 0 0-4 2 2 0 0 0 0 4',
  key: 'M15 7a4 4 0 1 1-2.8 6.8L9 17H7v2H5v-2l4.2-4.2A4 4 0 0 1 15 7z M15.5 10.5h.01',
  send: 'M21 3 10 14 M21 3l-7 18-4-7-7-4 18-7z',
  shield: 'M12 3 4.5 6v5.5c0 4.5 3 7.5 7.5 10 4.5-2.5 7.5-5.5 7.5-10V6L12 3z M8.5 12l2.5 2.5 4.5-5',
  users:
    'M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2 M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8 M17 4a4 4 0 0 1 0 8 M22 21v-2a4 4 0 0 0-3-4',
  activity: 'M3 12h4l3-8 4 16 3-8h4',
  audit: 'M14 2H5v20h14V7z M14 2v6h5 M8 12h8 M8 16h6',
  resources: 'm12 3 9 5-9 5-9-5 9-5z M3 12l9 5 9-5 M3 16l9 5 9-5',
  settings: 'M4 4v5 M4 13v7 M12 4v9 M12 17v3 M20 4v2 M20 10v10 M1 9h6 M9 17h6 M17 6h6',
  directory:
    'm10 13 4-4 M8 16l-1 1a4 4 0 0 1-6-6l5-5a4 4 0 0 1 6 0 M16 8l1-1a4 4 0 0 1 6 6l-5 5a4 4 0 0 1-6 0',
  home: 'm3 10 9-7 9 7 M5 9v12h14V9 M9 21v-7h6v7',
  refresh: 'M20 7a9 9 0 1 0 1 9 M20 3v5h-5',
  plus: 'M12 5v14 M5 12h14',
  info: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20 M12 11v6 M12 7v.1',
  more: 'M5 12h.01 M12 12h.01 M19 12h.01',
  download: 'M12 3v12 m-4-4 4 4 4-4 M4 16v5h16v-5',
  route:
    'M5 7h10a4 4 0 0 1 0 8H9 M5 10a3 3 0 1 0 0-6 3 3 0 0 0 0 6 M6 18a3 3 0 1 0 6 0 3 3 0 0 0-6 0',
  globe:
    'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20 M2 12h20 M12 2c-6 6-6 14 0 20 M12 2c6 6 6 14 0 20',
  book: 'M4 19.5A2.5 2.5 0 0 1 6.5 17H20 M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z M8 7h8 M8 11h6',
  terminal: 'M4 17l6-6-6-6 M12 19h8',
} as const
export function Icon({ name, className = '' }: { name: keyof typeof paths; className?: string }) {
  return (
    <svg
      className={'app-icon ' + className}
      aria-hidden="true"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={name === 'more' ? 3 : 1.65}
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d={paths[name]} />
    </svg>
  )
}
export function UserIdentity({
  name,
  username,
  onClick,
}: {
  name: string
  username: string
  onClick?: () => void
}) {
  return (
    <div className="user-identity">
      <Avatar shape="square">{(name || username).slice(0, 1).toUpperCase()}</Avatar>
      <div>
        {onClick ? (
          <button className="identity-link" onClick={onClick}>
            {name || username}
          </button>
        ) : (
          <strong>{name || username}</strong>
        )}
        <small>{username}</small>
      </div>
    </div>
  )
}
export function Status({
  children,
  tone = 'neutral',
}: {
  children: React.ReactNode
  tone?: 'success' | 'warning' | 'neutral'
}) {
  return <span className={'status-dot ' + tone}>{children}</span>
}

export const bytes = (value: number) =>
  value < 1024
    ? value + ' B'
    : value < 1024 ** 2
      ? (value / 1024).toFixed(1) + ' KiB'
      : (value / 1024 ** 2).toFixed(1) + ' MiB'
