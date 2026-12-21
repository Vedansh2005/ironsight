import { EVENT_TYPES, type Rate } from './types'
import { CHART_SECONDS } from './useStream'

const W = 600
const H = 80

/** Strip chart of events per second for the last minute, one line per event type. */
export function RateChart({ rates }: { rates: Rate[] }) {
  const max = Math.max(5, ...rates.flatMap((r) => EVENT_TYPES.map((t) => r[t])))
  const x = (i: number) => ((i + CHART_SECONDS - rates.length) / (CHART_SECONDS - 1)) * W
  const y = (v: number) => H - (v / max) * (H - 4) - 2
  const last = rates.at(-1)

  return (
    <section className="chart" aria-label="Events per second">
      <div className="chart-legend">
        <h2>Events per second</h2>
        {EVENT_TYPES.map((t) => (
          <span key={t} className={`legend type-${t}`}>
            {t} <strong>{last?.[t] ?? 0}</strong>
          </span>
        ))}
        <span className="chart-scale">peak {max}/s, last {CHART_SECONDS} s</span>
      </div>
      <svg
        viewBox={`0 0 ${W} ${H}`}
        preserveAspectRatio="none"
        role="img"
        aria-label={`Events per second over the last minute; latest: ${EVENT_TYPES.map((t) => `${t} ${last?.[t] ?? 0}`).join(', ')}`}
      >
        {[0.25, 0.5, 0.75].map((f) => (
          <line key={f} className="gridline" x1={0} x2={W} y1={H * f} y2={H * f} />
        ))}
        {rates.length > 1 &&
          EVENT_TYPES.map((t) => (
            <polyline
              key={t}
              className={`series type-${t}`}
              points={rates.map((r, i) => `${x(i)},${y(r[t])}`).join(' ')}
            />
          ))}
      </svg>
    </section>
  )
}
