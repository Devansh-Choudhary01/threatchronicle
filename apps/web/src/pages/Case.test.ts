import {describe,expect,it} from 'vitest'
import {buildEvents,span} from './Case'
import type {CaseFile} from '../services/api'

const base:CaseFile={id:'CVE-2021-44228',published:'2021-12-10T10:15:09',modified:'2026-08-11T00:00:00',status:'Analyzed',
  description:'x',score:10,severity:'CRITICAL',source_url:'https://nvd.nist.gov/vuln/detail/CVE-2021-44228',metrics:[],weaknesses:[],
  references:[],affected_cpes:[],epss:{score:.9,percentile:1,date:'2026-12-15'},
  kev:{vulnerabilityName:'Log4j',dateAdded:'2021-12-10',dueDate:'2021-12-24',requiredAction:'Apply updates',vendorProject:'Apache',product:'Log4j2',knownRansomwareCampaignUse:'Known'}}

describe('case timeline',()=>{
  it('uses only recorded dates, in order',()=>{
    const events=buildEvents(base,[])
    expect(events.map(e=>e.key)).toEqual(['kev-added','published','kev-due','modified','epss'])
  })
  it('skips missing or invalid dates',()=>{
    const events=buildEvents({...base,kev:null,epss:null,modified:'not a date'},[])
    expect(events.map(e=>e.key)).toEqual(['published'])
  })
  it('formats gaps in whole units',()=>{
    expect(span(0)).toBe('same day')
    expect(span(14*86_400_000)).toBe('14 days')
    expect(span(5*365.25*86_400_000)).toBe('5 years')
  })
})
