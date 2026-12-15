import {describe,it,expect} from 'vitest'
import {dateLabel,linksFor,probability,safeUrl} from './evidence'
import {caseFile} from '../services/api'
import {researchOutput,sourceExcerpt} from '../services/ai'

const record=caseFile.parse({id:'CVE-2099-1234',description:'Isolated test excerpt',published:null,modified:null,score:null,severity:'UNSCORED',metrics:[],weaknesses:[],references:[{url:'javascript:alert(1)'},{url:'https://example.invalid/advisory',tags:['Vendor Advisory']}],affected_cpes:[],source_url:'https://nvd.nist.gov/vuln/detail/CVE-2099-1234',epss:null,kev:null})
describe('source evidence',()=>{
  it('preserves high and low probability estimates',()=>{
    expect(probability(.99999)).toBe('99.999%')
    expect(probability(.999999)).toBe('>99.999%')
    expect(probability(.0000001)).toBe('<0.001%')
    expect(probability(0)).toBe('0%')
    expect(probability(undefined)).toBe('Unavailable')
  })
  it('validates links before browser and PDF use',()=>{
    for(const u of ['javascript:void(0)','file:///a','data:text/html,abc','//example.invalid','https://user:pass@example.invalid'])expect(safeUrl(u)).toBeNull()
    expect(linksFor(record).some(r=>r.url.startsWith('javascript'))).toBe(false)
  })
  it('keeps absent assessments unknown',()=>{expect(record.epss).toBeNull();expect(record.score).toBeNull();expect(dateLabel(null)).toBe('Unavailable')})
  it('uses UTC for NVD timestamps',()=>expect(dateLabel('2021-12-10T00:00:00')).toBe('10 Dec 2021'))
  it('returns attributed non-AI excerpts',async()=>{
    const result=await sourceExcerpt.summarize(record,new AbortController().signal)
    expect(result).toEqual({kind:'source-excerpt',statements:[{text:record.description,evidenceUrls:[record.source_url]}]})
    expect(researchOutput.safeParse({...result,kind:'ai-generated'}).success).toBe(false)
  })
})
