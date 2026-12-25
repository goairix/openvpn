export function RingGauge({
  percent,
  available = true,
  size = 78,
  strokeWidth = 7,
}: {
  percent: number
  available?: boolean
  size?: number
  strokeWidth?: number
}) {
  const clamped = available && Number.isFinite(percent) ? Math.min(100, Math.max(0, percent)) : 0
  const radius = (size - strokeWidth) / 2
  const circumference = 2 * Math.PI * radius
  const dashOffset = circumference * (1 - clamped / 100)

  const tone = !available
    ? '#cbd5e1'
    : clamped >= 90
      ? '#dc2626'
      : clamped >= 75
        ? '#d97706'
        : '#0f9d76'

  return (
    <div className="overview-ring" style={{ width: size, height: size }}>
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} aria-hidden="true">
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="#edf1f6"
          strokeWidth={strokeWidth}
        />
        {available && (
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke={tone}
            strokeWidth={strokeWidth}
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={dashOffset}
            transform={`rotate(-90 ${size / 2} ${size / 2})`}
            style={{ transition: 'stroke-dashoffset 0.45s ease, stroke 0.3s ease' }}
          />
        )}
      </svg>
      <span className="overview-ring-label">{available ? `${Math.round(clamped)}%` : '—'}</span>
    </div>
  )
}
