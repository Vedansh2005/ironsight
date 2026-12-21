import { useState } from 'react'
import { EventFeed } from './EventFeed'
import { Lineage } from './Lineage'
import { RateChart } from './RateChart'
import { alertKey, describe } from './types'
import { useStream, type Status } from './useStream'

const WS_URL = `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/ws`

const STATUS_TEXT: Record<Status, string> = {
  connecting: 'Connecting to agent',
  live: 'Live',
  offline: 'Agent unreachable, retrying',
}

export default function App() {
  const { status, events, alerts, rates } = useStream(WS_URL)
  const [selected, setSelected] = useState<string | null>(null)
  // Until the user picks one, follow the newest alert.
  const current = alerts.find((a) => alertKey(a) === selected) ?? alerts[0]

  return (
    <div className="app">
      <header className="topbar">
        <h1>ironsight</h1>
        <p className={`status status-${status}`} role="status">
          {STATUS_TEXT[status]}
        </p>
        <p className="alert-count" aria-live="polite">
          {alerts.length} {alerts.length === 1 ? 'alert' : 'alerts'}
        </p>
      </header>

      <RateChart rates={rates} />

      <div className="investigate">
        <section className="alerts" aria-label="Alerts">
          <h2>Alerts</h2>
          {alerts.length === 0 ? (
            <p className="empty">No alerts yet. They appear here as soon as a rule matches.</p>
          ) : (
            <ul>
              {alerts.map((a) => (
                <li key={alertKey(a)}>
                  <button
                    type="button"
                    className={`alert-row sev-${a.severity}`}
                    aria-current={a === current}
                    onClick={() => setSelected(alertKey(a))}
                  >
                    <span className="severity">{a.severity}</span>
                    <span className="rule">{a.rule.replaceAll('_', ' ')}</span>
                    <span className="alert-detail">
                      {a.event.process.name}: {describe(a.event)}
                    </span>
                    <time dateTime={a.event.time}>{new Date(a.event.time).toLocaleTimeString()}</time>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </section>
        <Lineage alert={current} />
      </div>

      <EventFeed events={events} live={status === 'live'} />
    </div>
  )
}
