import {z} from 'zod'
import {useMutation,useQuery} from '@tanstack/react-query'

const text = z.string().nullish()
const count = z.number().int().nonnegative()
export const cveId = /^CVE-[0-9]{4}-[0-9]{4,24}$/
const identifier = z.string().regex(cveId)
const fields = {
  id: identifier, published: text, modified: text, score:z.number().min(0).max(10).nullable(),
  severity:z.string(), description:z.string()
}
export const summary = z.object({...fields, known:z.union([z.literal(1),z.literal(0),z.boolean()]).transform(Boolean),
  epss:z.object({score:z.number().min(0).max(1),percentile:z.number().min(0).max(1),date:text}).nullable()})
export const reference = z.object({url:z.string(),tags:z.array(z.string()).default([]),source:text})
export const caseFile = z.object({...fields, status:text, source_url:z.string(),
  metrics:z.array(z.object({version:text, score:z.number(), severity:text, vector:text, source:text, type:text})),
  weaknesses:z.array(z.string()), references:z.array(reference), affected_cpes:z.array(z.string()),
  affected_versions:z.array(z.object({criteria:z.string(),versionStartIncluding:text,versionStartExcluding:text,versionEndIncluding:text,versionEndExcluding:text})).optional(),
  epss:z.object({score:z.number().min(0).max(1),percentile:z.number().min(0).max(1),date:text}).nullable(),
  kev:z.object({vulnerabilityName:text,dateAdded:text,requiredAction:text,vendorProject:text,product:text,
    dueDate:text,knownRansomwareCampaignUse:text,shortDescription:text,notes:text,cwes:z.array(z.string()).nullish()}).nullable()
})
const source = z.object({name:z.string(),last_attempt:text,last_success:text,status:z.string(),detail:text,processed:count.nullish()})
const historicalImport = z.object({
  start:z.string(),end:z.string(),window:z.string(),offset:count,processed:count,completed:count,updated:z.string(),
  status:z.string(),attempts:count,last_error:text,last_attempt:text,last_success:text
})
const importRun = z.object({
  id:count,start:z.string(),end:z.string(),started:z.string(),finished:text,status:z.string(),records:count,error:text
})
const overview = z.object({
  stats:z.object({indexed:count,critical:count,known_indexed:count,kev_catalog:count,cvss_scored:count,epss_scored:count}),sources:z.array(source),syncing:z.boolean(),
  severity:z.record(z.string(),count),trend:z.array(z.object({date:z.string(),count})),scope:z.string(),
  coverage:z.object({
    earliest:text,latest:text,imports:z.array(historicalImport),
    by_year:z.array(z.object({year:z.string(),indexed:count,scored:count,epss:count,kev:count})),
    runs:z.array(importRun),
    failed_attempts:z.array(z.object({id:count,name:z.string(),attempted:z.string(),status:z.string(),detail:text,processed:count.nullish()})),
    storage:z.object({database_bytes:count,wal_bytes:count,shm_bytes:count,total_bytes:count})
  })
})
const results = z.object({items:z.array(summary),total:count,page:count,limit:count})
export type CaseFile=z.infer<typeof caseFile>
export type Summary=z.infer<typeof summary>
export type Overview=z.infer<typeof overview>
export type Source=z.infer<typeof source>
export const vulnerabilityCategories=z.object({category:z.string(),count})
export const incidentCategories=z.object({category:z.string(),count})
export const archiveCategories=z.object({
  vulnerabilities:z.array(vulnerabilityCategories),incidents:z.array(incidentCategories)
})
export type ArchiveCategories=z.infer<typeof archiveCategories>

export const newsItem=z.object({
  id:z.string().regex(/^[a-f0-9]{64}$/),source_id:z.string(),publisher:z.string(),
  canonical_url:z.string().url(),title:z.string().min(1).max(500),
  published_at:text.nullable(),source_updated_at:text.nullable(),retrieved_at:z.string(),revision:count,
  categories:z.array(z.string()),
  image_url:z.string().url().nullable().optional()
})
export const newsResults=z.object({items:z.array(newsItem),total:count,page:count,limit:count})
const newsSource=z.object({
  id:z.string(),name:z.string(),endpoint:z.string().url(),feed_format:z.enum(['rss','atom','html']),
  attribution:z.string(),terms_url:z.string().url(),access_note:z.string(),enabled:z.boolean(),
  status:z.string(),last_attempt:text,last_success:text,detail:text,item_count:count,stored_items:count
})
export const newsCoverage=z.object({
  total:count,categories:z.array(z.object({category:z.string(),count})),
  sources:z.array(newsSource),latest_publication:text,latest_retrieval:text
})
export type NewsItem=z.infer<typeof newsItem>
export type NewsSource=z.infer<typeof newsSource>

const incidentDatePrecision=z.enum(['day','month','year','range','unknown'])
const incidentEvidence=z.object({
  id:z.string(),source_organization:z.string(),source_title:z.string(),canonical_url:z.string().url(),
  published_at:text,modified_at:text,retrieved_at:z.string(),locator:z.string(),excerpt:text,
  verification_status:z.enum(['verified','reported','disputed'])
})
const incidentClaim=z.object({
  id:z.string(),kind:z.string(),claim_text:z.string(),
  verification_status:z.enum(['confirmed','reported','disputed','unknown','editorial']),
  numeric_value:text,currency:text,value_date:text,evidence:z.array(incidentEvidence)
})
const incidentEvent=z.object({
  id:z.string(),occurred_on:z.string(),ended_on:text,date_precision:z.enum(['day','month','year','range']),
  event_type:z.string(),title:z.string(),narrative:z.string(),
  verification_status:z.enum(['confirmed','reported','disputed','editorial']),position:count,
  evidence:z.array(incidentEvidence)
})
const relatedCve=z.object({
  id:z.string().regex(cveId),nvd_url:z.string().url(),indexed:z.boolean(),description:text,
  severity:text,score:z.number().nullable(),claim:z.string(),verification_status:z.string()
})
const technique=z.object({
  technique_id:z.string(),name:z.string(),relationship:z.string(),claim_text:z.string(),
  verification_status:z.string()
})
export const incidentSummary=z.object({
  id:z.string(),slug:z.string(),title:z.string(),category:z.string(),
  occurrence_start:text,occurrence_end:text,date_precision:incidentDatePrecision,disclosed_on:text,
  editorial_summary:z.string(),verification_status:z.enum(['reviewed','mixed','contested']),
  published_at:z.string(),revision:count,aliases:z.array(z.string()),related_cve_count:count,
  sources:z.array(z.object({organization:z.string(),url:z.string()})).optional(),
  chronology_date:text.optional(),chronology_basis:z.enum(['occurrence','first_documented','unknown']).optional()
})
export const incidentDetail=incidentSummary.extend({
  narrative:z.string(),status:z.literal('published'),created_at:z.string(),updated_at:z.string(),
  evidence:z.array(incidentEvidence),claims:z.array(incidentClaim),timeline:z.array(incidentEvent),
  related_cves:z.array(relatedCve),techniques:z.array(technique)
})
export const incidentResults=z.object({items:z.array(incidentSummary),total:count,page:count,limit:count})
export const incidentCoverage=z.object({
  published:count,by_year:z.array(z.object({year:text,incidents:count})),
  categories:z.array(z.object({category:z.string(),incidents:count})),earliest:text,latest:text
})
export type Incident=z.infer<typeof incidentDetail>
export type IncidentSummary=z.infer<typeof incidentSummary>
export type IncidentCoverage=z.infer<typeof incidentCoverage>
export type IncidentEvidence=z.infer<typeof incidentEvidence>
export type IncidentClaim=z.infer<typeof incidentClaim>
export type IncidentEvent=z.infer<typeof incidentEvent>

const aiEvidence=z.object({
  id:z.string(),source:z.string(),title:z.string(),url:z.string(),locator:z.string(),
  source_date:text,retrieved_at:text
})
const aiFinding=z.object({text:z.string(),evidence_ids:z.array(z.string())})
export const aiResearchResult=z.object({
  record_type:z.enum(['cve','incident']),record_id:z.string(),task:z.string(),
  explanation:z.string(),explanation_evidence_ids:z.array(z.string()),
  key_findings:z.array(aiFinding),limitations:z.array(z.string()),
  insufficient_evidence:z.boolean(),generated_at:z.string(),model:z.string(),
  source_revision:z.string(),classification:z.enum(['ai-generated','deterministic']),
  fallback_reason:text,evidence:z.array(aiEvidence),
  authoritative_facts:z.record(z.string(),z.unknown()),cache_hit:z.boolean()
})
export const aiAvailability=z.object({
  enabled:z.boolean(),provider:z.string().nullable(),model:z.string().nullable(),
  reason:text,local_daily_budget:count,local_daily_requests_used:count,
  cloudflare_account_neuron_usage_available:z.literal(false)
})
export type AIResearchResult=z.infer<typeof aiResearchResult>
export type AIResearchTask='simple'|'technical'|'why'|'defense'|'lessons'|'article'
export function useAIAvailability(){
  return useQuery({queryKey:['ai-availability'],queryFn:({signal})=>read('/api/ai/status',aiAvailability,signal),
    staleTime:60_000,refetchInterval:120_000,refetchIntervalInBackground:false})
}
export function useAIResearch(){
  return useMutation({
    mutationFn:async(input:{record_type:'cve'|'incident';record_id:string;task:AIResearchTask})=>{
      const response=await fetch('/api/ai/research',{
        method:'POST',headers:{'Content-Type':'application/json',Accept:'application/json'},
        body:JSON.stringify(input)
      })
      if(!response.ok){
        const body=await response.json().catch(()=>null)
        throw new Error(typeof body?.error==='string'?body.error:'Research request failed.')
      }
      const result=aiResearchResult.safeParse(await response.json())
      if(!result.success)throw new Error('The research endpoint returned an unreadable result.')
      return result.data
    }
  })
}
async function read<T>(path:string,schema:z.ZodType<T>,signal:AbortSignal){
  const response=await fetch(path,{signal,headers:{Accept:'application/json'}})
  if(!response.ok){
    const body=await response.json().catch(()=>null)
    throw new Error(typeof body?.error==='string'?body.error:'The local API is unavailable.')
  }
  const result=schema.safeParse(await response.json())
  if(!result.success) throw new Error('The API returned an unreadable record. Verify the backend version and retry.')
  return result.data
}
export function useOverview(){
  return useQuery({queryKey:['overview'],queryFn:({signal})=>read('/api/overview',overview,signal),
    staleTime:300_000,refetchInterval:600_000,refetchIntervalInBackground:false})
}
export function useCategories(){
  return useQuery({queryKey:['archive-categories'],queryFn:({signal})=>read('/api/categories',archiveCategories,signal),
    staleTime:300_000,refetchInterval:600_000,refetchIntervalInBackground:false})
}
export function useNews(params:URLSearchParams,enabled=true){
  const query=new URLSearchParams(params)
  query.sort()
  return useQuery({queryKey:['news',query.toString()],enabled,
    queryFn:({signal})=>read('/api/news?'+query,newsResults,signal),
    // News syncs every 30 minutes; re-read while open so new stories and their images appear.
    refetchInterval:300_000,refetchIntervalInBackground:false})
}
export function useNewsCoverage(){
  return useQuery({queryKey:['news-coverage'],queryFn:({signal})=>read('/api/news/coverage',newsCoverage,signal),
    staleTime:300_000,refetchInterval:600_000,refetchIntervalInBackground:false})
}
export function useRecords(params:URLSearchParams,enabled=true){
  const query=new URLSearchParams(params)
  query.delete('view')
  query.set('compact','1')
  query.sort()
  return useQuery({queryKey:['records',query.toString()],enabled,queryFn:({signal})=>read('/api/cves?'+query,results,signal)})
}
export function useCase(id:string, archived=false){
  return useQuery({queryKey:['case',id,archived],enabled:cveId.test(id),
    queryFn:({signal})=>read((archived?'/api/archive/cves/':'/api/cves/')+encodeURIComponent(id),caseFile,signal)})
}
export function useIncidents(params:URLSearchParams,enabled=true){
  const query=new URLSearchParams(params)
  query.sort()
  return useQuery({queryKey:['incidents',query.toString()],enabled,
    queryFn:({signal})=>read('/api/incidents?'+query,incidentResults,signal)})
}
export function useIncidentCoverage(){
  return useQuery({queryKey:['incident-coverage'],queryFn:({signal})=>read('/api/incidents/coverage',incidentCoverage,signal),
    staleTime:300_000,refetchInterval:600_000,refetchIntervalInBackground:false})
}
export function useIncident(slug:string){
  const valid=/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(slug)
  return useQuery({queryKey:['incident',slug],enabled:valid,
    queryFn:({signal})=>read('/api/incidents/'+encodeURIComponent(slug),incidentDetail,signal)})
}

const graphNode=z.object({kind:z.enum(['cve','incident','vendor','product','reference']),id:z.string(),label:z.string(),path:z.string().nullable()})
export type GraphNode=z.infer<typeof graphNode>
const graphPage=z.object({page:count,has_more:z.boolean()})
const entities=graphPage.extend({items:z.array(graphNode)})
const relationships=graphPage.extend({entity:graphNode,type:z.string(),items:z.array(z.object({
  target:graphNode,type:z.string(),claim:text,status:text,
  sources:z.array(z.object({id:z.string(),source:z.string(),title:z.string(),url:z.string()}))
}))})
const history=graphPage.extend({kind:z.enum(['publication','modification']),
  items:z.array(z.object({id:identifier,date:z.string(),severity:text,summary:text})),
  by_year:z.array(z.object({year:z.string(),indexed:count,scored:count,epss:count,kev:count})),
  coverage:z.object({earliest:text,latest:text})
})
const milestones=graphPage.extend({items:z.array(z.object({id:z.string(),occurred_on:z.string(),ended_on:text,
  date_precision:incidentDatePrecision,title:z.string(),narrative:z.string(),slug:z.string(),case_title:z.string(),
  evidence:z.array(z.object({id:z.string(),source:z.string(),title:z.string(),url:z.string()})),
}))})
export function useEntities(params:URLSearchParams){
  return useQuery({queryKey:['entities',params.toString()],queryFn:({signal})=>read('/api/entities?'+params,entities,signal)})
}
export function useRelationships(params:URLSearchParams,enabled:boolean){
  return useQuery({queryKey:['relationships',params.toString()],enabled,
    queryFn:({signal})=>read('/api/relationships?'+params,relationships,signal)})
}
export function useHistory(params:URLSearchParams,enabled:boolean){
  return useQuery({queryKey:['history',params.toString()],enabled,queryFn:({signal})=>read('/api/history?'+params,history,signal)})
}
export function useMilestones(params:URLSearchParams,enabled:boolean){
  return useQuery({queryKey:['milestones',params.toString()],enabled,queryFn:({signal})=>read('/api/history/milestones?'+params,milestones,signal)})
}
type ResearchQuestion={record_type:'cve'|'incident',record_id:string,question:string,
  prior_turns:{question:string,answer:string}[]}

/** Instant answer quoted from the stored record and its cited sources. No model is called. */
export async function askQuick(input:ResearchQuestion,signal:AbortSignal){
  const response=await fetch('/api/ai/quick',{method:'POST',headers:{'Content-Type':'application/json',Accept:'application/json'},
    body:JSON.stringify(input),signal})
  if(!response.ok){
    const body=await response.json().catch(()=>null)
    throw new Error(typeof body?.error==='string'?body.error:'research_unavailable')
  }
  return aiResearchResult.parse(await response.json())
}

export async function askResearch(input:ResearchQuestion,signal:AbortSignal){
  const response=await fetch('/api/ai/conversation',{method:'POST',headers:{'Content-Type':'application/json',Accept:'application/json'},
    body:JSON.stringify(input),signal})
  if(!response.ok){
    const body=await response.json().catch(()=>null)
    throw new Error(typeof body?.error==='string'?body.error:'research_unavailable')
  }
  const result=aiResearchResult.parse(await response.json())
  return result
}
