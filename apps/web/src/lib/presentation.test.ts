import {describe,expect,it} from 'vitest'
import {severityLabel,severityTone,sourceStatus} from './presentation'

describe('severityTone',()=>{
  it('maps known severities case-insensitively',()=>{
    expect(severityTone('CRITICAL')).toBe('critical')
    expect(severityTone('High')).toBe('high')
    expect(severityTone(' medium ')).toBe('medium')
    expect(severityTone('low')).toBe('low')
  })
  it('treats unscored or missing values as unknown instead of inventing a level',()=>{
    expect(severityTone('UNSCORED')).toBe('unknown')
    expect(severityTone('')).toBe('unknown')
    expect(severityTone(null)).toBe('unknown')
    expect(severityTone(undefined)).toBe('unknown')
  })
})

describe('severityLabel',()=>{
  it('preserves the source label and reports missing values as unknown',()=>{
    expect(severityLabel('UNSCORED')).toBe('unscored')
    expect(severityLabel(' Critical ')).toBe('critical')
    expect(severityLabel(null)).toBe('unknown')
  })
})

describe('sourceStatus',()=>{
  const now=Date.parse('2026-12-14T12:00:00Z')
  it('reports a failed update before considering timestamps',()=>{
    expect(sourceStatus({status:'error',last_success:'2026-12-14T11:00:00Z'},now)).toEqual({tone:'failed',label:'Update failed',age:null})
  })
  it('reports pending when no successful fetch is recorded',()=>{
    expect(sourceStatus({status:'ok',last_success:null},now)).toEqual({tone:'pending',label:'Pending',age:null})
    expect(sourceStatus({status:'ok',last_success:'not-a-date'},now)).toEqual({tone:'pending',label:'Pending',age:null})
  })
  it('distinguishes current and stale sources without guessing',()=>{
    expect(sourceStatus({status:'ok',last_success:'2026-12-14T10:00:00Z'},now)).toEqual({tone:'current',label:'Within 24h',age:2*3_600_000})
    expect(sourceStatus({status:'ok',last_success:'2026-12-13T00:00:00Z'},now)).toEqual({tone:'stale',label:'Over 24h old',age:36*3_600_000})
  })
})
