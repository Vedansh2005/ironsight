import { useEffect, useState } from 'react'
import type { AgentEvent, Alert, EventType, Rate } from './types'

const MAX_EVENTS = 500
const MAX_ALERTS = 200
export const CHART_SECONDS = 60

export type Status = 'connecting' | 'live' | 'offline'

export interface Stream {
  status: Status
  /** Newest first. */
  events: AgentEvent[]
  alerts: Alert[]
  /** One entry per second, oldest first. */
  rates: Rate[]
}

const zero = (): Rate => ({ exec: 0, open: 0, connect: 0, exit: 0 })

/**
 * Connects to the agent's WebSocket and keeps the latest events, alerts and per-second
 * rates. Messages are buffered and applied every 250 ms, so a burst of thousands of events
 * costs a few renders instead of thousands. Reconnects every 2 s while the agent is down.
 */
export function useStream(url: string): Stream {
  const [stream, setStream] = useState<Stream>({
    status: 'connecting',
    events: [],
    alerts: [],
    rates: [],
  })

  useEffect(() => {
    let ws: WebSocket | undefined
    let retry: number | undefined
    let stopped = false
    let pending: { events: AgentEvent[]; alerts: Alert[] } = { events: [], alerts: [] }
    let counts = zero()

    const connect = () => {
      ws = new WebSocket(url)
      ws.onopen = () => setStream((s) => ({ ...s, status: 'live' }))
      ws.onmessage = (m) => {
        const msg = JSON.parse(m.data) as AgentEvent | Alert
        if (msg.type === 'alert') {
          pending.alerts.push(msg)
        } else {
          pending.events.push(msg)
          counts[msg.type as EventType]++
        }
      }
      ws.onclose = () => {
        setStream((s) => ({ ...s, status: 'offline' }))
        if (!stopped) retry = window.setTimeout(connect, 2000)
      }
    }
    connect()

    const flush = window.setInterval(() => {
      if (!pending.events.length && !pending.alerts.length) return
      const { events, alerts } = pending
      pending = { events: [], alerts: [] }
      setStream((s) => ({
        ...s,
        events: [...events.reverse(), ...s.events].slice(0, MAX_EVENTS),
        alerts: [...alerts.reverse(), ...s.alerts].slice(0, MAX_ALERTS),
      }))
    }, 250)

    const tick = window.setInterval(() => {
      const rate = counts
      counts = zero()
      setStream((s) => ({ ...s, rates: [...s.rates, rate].slice(-CHART_SECONDS) }))
    }, 1000)

    return () => {
      stopped = true
      window.clearTimeout(retry)
      window.clearInterval(flush)
      window.clearInterval(tick)
      ws?.close()
    }
  }, [url])

  return stream
}
