import type {CaseFile} from '../services/api'

export function safeUrl(input:string){
  try{
    const u=new URL(input)
    if((u.protocol==='https:'||u.protocol==='http:')&&!u.username&&!u.password) return u.href
  }catch{ /* Untrusted source URL */ }
  return null
}
export function probability(n:number|undefined){
  if(n===undefined)return 'Unavailable'
  if(n>0 && n<0.00001)return '<0.001%'
  if(n<1 && n>0.99999)return '>99.999%'
  return (n*100).toLocaleString('en-US',{maximumFractionDigits:3})+'%'
}
export function dateLabel(input?:string|null,withTime=false){
  if(!input)return 'Unavailable'
  const value=new Date(input.includes('T')&&!/(Z|[+-]\d\d:\d\d)$/i.test(input)?input+'Z':input)
  if(Number.isNaN(value.getTime()))return 'Unavailable'
  return new Intl.DateTimeFormat('en-GB',{day:'2-digit',month:'short',year:'numeric',timeZone:'UTC',...(withTime?{hour:'2-digit',minute:'2-digit',timeZoneName:'short'}:{})}).format(value)
}
export const nfmt=(n:number)=>n.toLocaleString('en-US')
export function excerpt(value:string,limit:number){
  const plain=value.replace(/\s+/g,' ').trim()
  return plain.length>limit?plain.slice(0,limit-1).trimEnd()+'…':plain
}
export function titleFor(r:CaseFile){
  return r.kev?.vulnerabilityName || excerpt(r.description,105) || 'Vulnerability case file'
}
export function linksFor(r:CaseFile){
  const sources=[{url:r.source_url,tags:['NVD record']},{url:'https://www.cve.org/CVERecord?id='+r.id,tags:['CVE Program']},...(r.kev?[{url:'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',tags:['CISA KEV']}]:[]),...r.references]
  const seen=new Set<string>()
  return sources.flatMap(ref=>{
    const url=safeUrl(ref.url)
    if(!url||seen.has(url))return []
    seen.add(url)
    return [{url,tags:ref.tags,host:new URL(url).hostname}]
  }).sort((a,b)=>Number(b.tags.some(t=>['NVD record','CVE Program','CISA KEV','Vendor Advisory','Patch'].includes(t)))-Number(a.tags.some(t=>['NVD record','CVE Program','CISA KEV','Vendor Advisory','Patch'].includes(t))))
}
export function productsFor(r:CaseFile){
  if(!r.affected_versions?.length)return r.affected_cpes
  return r.affected_versions.map(p=>[p.criteria,p.versionStartIncluding&&'from '+p.versionStartIncluding+' inclusive',p.versionStartExcluding&&'after '+p.versionStartExcluding,p.versionEndIncluding&&'through '+p.versionEndIncluding,p.versionEndExcluding&&'before '+p.versionEndExcluding].filter(Boolean).join(' · '))
}
