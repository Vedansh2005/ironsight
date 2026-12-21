import type { CSSProperties } from 'react'
import { describe, type Alert } from './types'

/**
 * The selected alert's process lineage: from the oldest known ancestor down to the process
 * that triggered the rule, which is marked in the alert's severity color.
 */
export function Lineage({ alert }: { alert: Alert | undefined }) {
  if (!alert) {
    return (
      <section className="lineage empty">
        <p>Select an alert to see which processes led to it.</p>
      </section>
    )
  }
  const { event } = alert
  const chain = [...event.ancestors].reverse()

  return (
    <section className="lineage" aria-label="Process lineage">
      <header>
        <h2>{alert.rule.replaceAll('_', ' ')}</h2>
        <p>{alert.description}</p>
      </header>
      <ol className="chain">
        {chain.map((a, depth) => (
          <li key={a.pid} style={{ '--depth': depth } as CSSProperties}>
            <span className="proc-name">{a.name}</span>
            <span className="pid">pid {a.pid}</span>
            {a.exe && <code>{a.exe}</code>}
          </li>
        ))}
        <li
          className={`culprit sev-${alert.severity}`}
          style={{ '--depth': chain.length } as CSSProperties}
        >
          <span className="proc-name">{event.process.name}</span>
          <span className="pid">pid {event.process.pid}</span>
          <span className="pid">user {event.process.user ?? event.process.uid}</span>
          {event.process.container_id && (
            <span className="pid">container {event.process.container_id.slice(0, 12)}</span>
          )}
          <code>{event.process.cmdline || event.process.exe}</code>
          <p className="action">
            {event.type}: <code>{describe(event)}</code>
          </p>
        </li>
      </ol>
      <p className="when">{new Date(event.time).toLocaleString()}</p>
    </section>
  )
}
