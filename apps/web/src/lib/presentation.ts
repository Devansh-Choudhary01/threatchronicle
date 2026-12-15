import type {Source} from '../services/api'

export type SeverityTone='critical'|'high'|'medium'|'low'|'unknown'

const severityTones:readonly SeverityTone[]=['critical','high','medium','low']

/** Map a provider-supplied severity string to a presentational tone. */
export function severityTone(value:string|null|undefined):SeverityTone{
  const key=(value||'').trim().toLowerCase()
  return (severityTones as readonly string[]).includes(key)?key as SeverityTone:'unknown'
}

/** Preserve the provider label; never invent a severity the source omitted. */
export function severityLabel(value:string|null|undefined){
  const label=(value||'').trim().toLowerCase()
  return label||'unknown'
}

export type SourceTone='current'|'stale'|'failed'|'pending'
export type SourceState={tone:SourceTone,label:string,age:number|null}

const DAY=86_400_000

/**
 * Derive a source freshness label from recorded status and last success time.
 * Invalid or absent timestamps are reported as pending, not as fresh.
 */
export function sourceStatus(source:Pick<Source,'status'|'last_success'>,now=Date.now()):SourceState{
  if((source.status||'').toLowerCase()==='error')return {tone:'failed',label:'Update failed',age:null}
  const success=source.last_success?Date.parse(source.last_success):NaN
  if(!Number.isFinite(success))return {tone:'pending',label:'Pending',age:null}
  const age=Math.max(0,now-success)
  if(age>DAY)return {tone:'stale',label:'Over 24h old',age}
  return {tone:'current',label:'Within 24h',age}
}
