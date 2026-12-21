// Mirrors the JSON lines the agent streams on /ws (see agent/src/event.rs and rules.rs).

export type Severity = 'low' | 'medium' | 'high' | 'critical'

export interface ProcInfo {
  pid: number
  ppid: number
  uid: number
  user: string | null
  name: string
  exe: string
  cmdline: string
  container_id: string | null
}

export interface Ancestor {
  pid: number
  name: string
  exe: string
}

interface Base {
  time: string
  ts_ns: number
  process: ProcInfo
  ancestors: Ancestor[]
}

export type AgentEvent =
  | (Base & { type: 'exec' })
  | (Base & { type: 'exit' })
  | (Base & { type: 'open'; file: { path: string; flags: number; write: boolean } })
  | (Base & {
      type: 'connect'
      net: { saddr: string; sport: number; daddr: string; dport: number; established: boolean }
    })

export type EventType = AgentEvent['type']
export const EVENT_TYPES: EventType[] = ['exec', 'open', 'connect', 'exit']

export interface Alert {
  type: 'alert'
  rule: string
  severity: Severity
  description: string
  event: AgentEvent
}

/** Events received per type during one second. */
export type Rate = Record<EventType, number>

/** One line of detail for an event, as shown in the feed and the lineage view. */
export function describe(e: AgentEvent): string {
  switch (e.type) {
    case 'exec':
      return e.process.cmdline || e.process.exe
    case 'exit':
      return e.process.exe || e.process.name
    case 'open':
      return `${e.file.write ? 'write ' : ''}${e.file.path}`
    case 'connect':
      return `${e.net.daddr}:${e.net.dport}${e.net.established ? '' : ' (failed)'}`
  }
}

export const alertKey = (a: Alert) => `${a.event.ts_ns}-${a.rule}`
