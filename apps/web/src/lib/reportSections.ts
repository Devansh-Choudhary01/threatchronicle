import type {CaseFile,Incident} from '../services/api'
import {dateLabel,linksFor,probability,productsFor,titleFor,safeUrl} from './evidence'
import {incidentDateRange} from './incident'

export type ReportSection={id:string;title:string;lines:string[];links?:{label:string;url:string}[];metrics?:{label:string;value:number;max:number}[]}
export type ReportRecord={label:string;title:string;sections:ReportSection[]}

export function vulnerabilityReport(record:CaseFile):ReportRecord{
  return {label:record.id,title:titleFor(record),sections:[
    {id:'summary',title:'Executive summary',lines:[record.description||'Source description unavailable.',
      'Published '+dateLabel(record.published)+' · Modified '+dateLabel(record.modified)]},
    {id:'risk',title:'Risk and scoring evidence',lines:[
      'CVSS '+(record.score??'unavailable')+' · '+record.severity,
      'EPSS '+probability(record.epss?.score)+' · Percentile '+probability(record.epss?.percentile)+' · '+dateLabel(record.epss?.date),
      record.kev?'Listed in CISA KEV since '+dateLabel(record.kev.dateAdded):'No match in the local CISA KEV catalog.'],
      metrics:[
        ...(record.score===null?[]:[{label:'CVSS',value:record.score,max:10}]),
        ...(record.epss?[{label:'EPSS',value:record.epss.score,max:1}]:[]),
      ]},
    {id:'technical',title:'Technical findings',lines:[
      ...record.metrics.map(metric=>[metric.version,metric.source,metric.vector].filter(Boolean).join(' · ')).filter(Boolean),
      ...productsFor(record)]},
    {id:'defense',title:'Defensive guidance',lines:[record.kev?.requiredAction||'Consult the cited vendor guidance for applicable remediation.']},
    {id:'references',title:'Source references',lines:[],links:linksFor(record).map(item=>({label:item.tags.join(', ')||item.host,url:item.url}))},
  ]}
}

export function investigationReport(record:Incident):ReportRecord{
  return {label:incidentDateRange(record.occurrence_start,record.occurrence_end,record.date_precision),title:record.title,sections:[
    {id:'summary',title:'Executive summary',lines:[record.editorial_summary]},
    {id:'chronology',title:'Documented chronology',lines:record.timeline.map(event=>
      incidentDateRange(event.occurred_on,event.ended_on,event.date_precision)+' · '+event.title+' · '+event.verification_status)},
    {id:'impact',title:'Documented impact and findings',lines:record.claims.filter(claim=>['organization','operational_impact','financial_impact','response'].includes(claim.kind))
      .map(claim=>claim.claim_text+' ('+claim.verification_status+')')},
    {id:'defense',title:'Defensive lessons',lines:record.claims.filter(claim=>claim.kind==='lesson').map(claim=>claim.claim_text+' ('+claim.verification_status+')')},
    {id:'references',title:'Source references',lines:[],links:record.evidence.flatMap(item=>{
      const url=safeUrl(item.canonical_url)
      return url?[{label:item.source_organization+' · '+item.source_title,url}]:[]
    })},
  ]}
}
