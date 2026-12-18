import {z} from 'zod'
import {useQuery} from '@tanstack/react-query'

const text=z.string().nullish()
const count=z.number().int().nonnegative()
const ranked=z.object({name:z.string(),count,cwe:z.string().optional()})

export const threatSource=z.object({
  id:z.string(),name:z.string(),url:z.string(),terms:z.string(),configured:z.boolean(),status:z.string(),
  detail:text,last_attempt:text,last_success:text,refresh_hours:z.number(),version:text
})
export const threatMapOverview=z.object({
  generated:z.string(),
  sources:z.array(threatSource),
  archive_sources:z.object({kev_last_success:text,epss_last_success:text}),
  vulnerabilities:z.object({
    window_days:count,since:z.string(),added:count,ransomware_known:count,
    items:z.array(z.object({cve:z.string(),vendor:text,product:text,name:text,date_added:text,ransomware:z.boolean(),
      epss:z.number().min(0).max(1).nullable(),epss_date:text}))
  }),
  malware:z.object({source:z.string(),basis:z.string(),since:z.string().optional(),items:z.array(ranked)}),
  labels:z.object({source:z.string(),basis:z.string(),items:z.array(ranked)}),
  countries:z.array(z.object({iso:z.string().regex(/^[A-Z]{2}$/),name:z.string(),groups:count,campaigns:count,
    incidents:count,documented:count,teams:count,national_team:z.boolean()}))
})
const evidence=z.object({title:z.string(),url:z.string(),publisher:text})
const claim=z.object({text:z.string(),status:z.string(),evidence:z.array(evidence)})
export const threatCountry=z.object({
  iso:z.string(),name:z.string(),
  incidents:z.array(z.object({slug:z.string(),title:z.string(),category:z.string(),occurred:text,summary:z.string(),
    geography:z.array(claim),attribution:z.array(claim),response:z.array(claim)})),
  campaigns:z.array(z.object({id:text,name:text,url:text,description:text,first_seen:text,last_seen:text,
    groups:z.array(z.object({name:text,id:text,url:text})),software:z.array(z.object({name:text,type:z.string()})),
    countries:z.array(z.string())})),
  groups:z.array(z.object({name:z.string(),uuid:text,synonyms:z.array(z.string()),origin:text,origin_name:text,sponsor:text,
    incident_type:text,target_categories:z.array(z.string()),victims:z.array(z.string()),description:text,refs:z.array(z.string())})),
  teams:z.array(z.object({iso:z.string(),id:text,team:z.string(),team_full:text,host:text,national:z.boolean(),type:text,
    membership:text,website:text,email:text,emergency_phone:text,constituency:text,directory_url:text})),
  sources:z.array(threatSource)
})
export type ThreatMapOverview=z.infer<typeof threatMapOverview>
export type ThreatCountry=z.infer<typeof threatCountry>
export type ThreatSource=z.infer<typeof threatSource>

async function read<T>(path:string,schema:z.ZodType<T>,signal:AbortSignal){
  const response=await fetch(path,{signal,headers:{Accept:'application/json'}})
  if(!response.ok){
    const body=await response.json().catch(()=>null)
    throw new Error(typeof body?.error==='string'?body.error:'The threat map API is unavailable.')
  }
  const result=schema.safeParse(await response.json())
  if(!result.success)throw new Error('The threat map API returned an unreadable record. Verify the backend version and retry.')
  return result.data
}

/** Re-reads the snapshot every five minutes; the server refreshes each source on its own schedule. */
export function useThreatMap(){
  return useQuery({queryKey:['threat-map'],queryFn:({signal})=>read('/api/threat-map',threatMapOverview,signal),
    staleTime:120_000,refetchInterval:300_000,refetchIntervalInBackground:false})
}
export function useThreatCountry(iso:string|null){
  return useQuery({queryKey:['threat-map-country',iso],enabled:!!iso&&/^[A-Z]{2}$/.test(iso),
    queryFn:({signal})=>read('/api/threat-map/countries/'+iso,threatCountry,signal),staleTime:300_000})
}

export type WorldShape={iso:string,name:string,d:string,cx:number,cy:number}
export type WorldMap={width:number,height:number,countries:WorldShape[]}
const worldMap=z.object({width:z.number(),height:z.number(),
  countries:z.array(z.object({iso:z.string(),name:z.string(),d:z.string(),cx:z.number(),cy:z.number()}))})
export function useWorldShapes(){
  return useQuery({queryKey:['world-110m'],queryFn:({signal})=>read('/geo/world-110m.json',worldMap,signal),staleTime:Infinity})
}

/** Share of a ranked list's top value, for bar widths. */
export function shareOf(value:number,max:number){
  return max>0?Math.max(2,Math.round(value/max*100)):0
}

/** Sequential bucket (0 = no documented record, 1-5 increasing) on a square-root scale. */
export function intensity(value:number,max:number){
  if(!value||max<=0)return 0
  return Math.min(5,Math.max(1,Math.ceil(Math.sqrt(value/max)*5)))
}
