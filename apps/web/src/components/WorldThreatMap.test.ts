import {describe,expect,it} from 'vitest'
import {hoverScale} from './WorldThreatMap'
import {intensity,shareOf,threatMapOverview} from '../services/threatMap'

describe('threat map helpers',()=>{
  it('leaves countries with no documented record unshaded and caps the scale',()=>{
    expect(intensity(0,74)).toBe(0)
    expect(intensity(1,74)).toBe(1)
    expect(intensity(74,74)).toBe(5)
    expect(intensity(5,0)).toBe(0)
  })
  it('grows small countries more than large ones, within bounds',()=>{
    expect(hoverScale(5,4)).toBe(3)
    expect(hoverScale(300,120)).toBe(1.5)
    expect(hoverScale(55,20)).toBeCloseTo(2)
  })
  it('keeps a visible bar for small non-zero values',()=>{
    expect(shareOf(1,1000)).toBe(2)
    expect(shareOf(0,0)).toBe(0)
  })
  it('rejects an overview with an invalid country code',()=>{
    const base={generated:'2026-12-18T00:00:00+00:00',sources:[],archive_sources:{kev_last_success:null,epss_last_success:null},
      vulnerabilities:{window_days:90,since:'2026-09-19',added:0,ransomware_known:0,items:[]},
      malware:{source:'attack',basis:'x',items:[]},labels:{source:'kev',basis:'x',items:[]}}
    const row={name:'X',groups:0,campaigns:0,incidents:0,documented:0,teams:0,national_team:false}
    expect(threatMapOverview.safeParse({...base,countries:[{...row,iso:'US'}]}).success).toBe(true)
    expect(threatMapOverview.safeParse({...base,countries:[{...row,iso:'usa'}]}).success).toBe(false)
  })
})
