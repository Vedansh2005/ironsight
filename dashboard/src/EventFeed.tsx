import { useMemo, useState } from 'react'
import { describe, EVENT_TYPES, type AgentEvent, type EventType } from './types'

/** Live table of events with type toggles, text search and pause. */
export function EventFeed({ events, live }: { events: AgentEvent[]; live: boolean }) {
  // Exits are as frequent as execs and rarely interesting, so they start hidden.
  const [shown, setShown] = useState<Set<EventType>>(new Set(['exec', 'open', 'connect']))
  const [query, setQuery] = useState('')
  const [frozen, setFrozen] = useState<AgentEvent[] | null>(null)

  const source = frozen ?? events
  const rows = useMemo(() => {
    const q = query.trim().toLowerCase()
    return source.filter(
      (e) =>
        shown.has(e.type) &&
        (!q || `${e.process.name} ${e.process.cmdline} ${describe(e)}`.toLowerCase().includes(q)),
    )
  }, [source, shown, query])

  const toggle = (t: EventType) =>
    setShown((s) => {
      const next = new Set(s)
      if (next.has(t)) next.delete(t)
      else next.add(t)
      return next
    })

  return (
    <section className="feed" aria-label="Event feed">
      <div className="toolbar">
        <h2>Events</h2>
        <div className="toggles" role="group" aria-label="Event types">
          {EVENT_TYPES.map((t) => (
            <button
              key={t}
              type="button"
              className={`toggle type-${t}`}
              aria-pressed={shown.has(t)}
              onClick={() => toggle(t)}
            >
              {t}
            </button>
          ))}
        </div>
        <input
          type="search"
          placeholder="Filter by process, command, path or address"
          aria-label="Filter events"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <button type="button" onClick={() => setFrozen(frozen ? null : events)}>
          {frozen ? 'Resume' : 'Pause'}
        </button>
      </div>

      {rows.length === 0 ? (
        <p className="empty">
          {!live
            ? 'Waiting for the agent. Start it with sudo ./target/release/ironsight; this page reconnects on its own.'
            : events.length
              ? 'No events match these filters.'
              : 'Connected. Events appear here as processes run, open sensitive files or connect out.'}
        </p>
      ) : (
        <table>
          <thead>
            <tr>
              <th scope="col">Time</th>
              <th scope="col">Type</th>
              <th scope="col">Process</th>
              <th scope="col">User</th>
              <th scope="col">Detail</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((e) => (
              <tr key={`${e.ts_ns}-${e.type}-${e.process.pid}`}>
                <td className="time">{new Date(e.time).toLocaleTimeString()}</td>
                <td>
                  <span className={`type-tag type-${e.type}`}>{e.type}</span>
                </td>
                <td>
                  {e.process.name} <span className="pid">{e.process.pid}</span>
                </td>
                <td>{e.process.user ?? e.process.uid}</td>
                <td>
                  <code>{describe(e)}</code>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  )
}
