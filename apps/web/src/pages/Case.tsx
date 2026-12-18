import {useEffect,useMemo,useRef,useState,type KeyboardEvent} from 'react'
import {Link,useParams} from 'react-router-dom'
import {useQuery,useQueryClient} from '@tanstack/react-query'
import {BookOpen,Bookmark,Check,ChevronDown,Download,ExternalLink,FileText,Link2,ShieldAlert,Skull} from 'lucide-react'
import {useCase,useIncidents,cveId,type CaseFile,type IncidentSummary} from '../services/api'
import {AIResearchPanel} from '../components/AIResearchPanel'
import {AnimatedDetails,Button,Failure,Loading,ReadingProgress} from '../components/ui'
import {SeverityPill} from '../components/Pills'
import {dateLabel,linksFor,probability,productsFor,titleFor} from '../lib/evidence'
import {entries,put,remove,download} from '../services/library'
import {SiteLogo} from '../components/Thumb'
import '../styles/case.css'

export type Format='essential'|'professional'|'detailed'

const DAY=86_400_000
function parseDay(value?:string|null){
  if(!value)return null
  const t=new Date(value.includes('T')&&!/(Z|[+-]\d\d:\d\d)$/i.test(value)?value+'Z':value).getTime()
  return Number.isNaN(t)?null:t
}
/** "3 days", "2 years": whole units, for gaps between two recorded dates. */
export function span(ms:number){
  const days=Math.round(Math.abs(ms)/DAY)
  if(days<1)return 'same day'
  if(days<60)return days+(days===1?' day':' days')
  const months=Math.round(days/30.44)
  if(months<24)return months+' months'
  return Math.round(days/365.25)+' years'
}

function relative(at:number,published:number){
  const gap=span(at-published)
  if(gap==='same day')return 'same day as publication'
  return gap+(at>=published?' after publication':' before publication')
}

type Tone='nvd'|'kev'|'due'|'epss'|'case'
export type TimelineEvent={key:string,at:number,date:string,label:string,source:string,detail:string,tone:Tone,href?:string}

/** Every event comes from a date field in the stored record or a published investigation. */
export function buildEvents(r:CaseFile,related:IncidentSummary[]):TimelineEvent[]{
  const out:TimelineEvent[]=[]
  const add=(key:string,date:string|null|undefined,e:Omit<TimelineEvent,'key'|'at'|'date'>)=>{
    const at=parseDay(date)
    if(at!==null&&date)out.push({key,at,date,...e})
  }
  add('published',r.published,{label:'Published to NVD',source:'National Vulnerability Database',detail:'The CVE record and its description appear in the NVD.',tone:'nvd',href:r.source_url})
  add('kev-added',r.kev?.dateAdded,{label:'Added to CISA KEV',source:'CISA Known Exploited Vulnerabilities',detail:'CISA lists this CVE as exploited in the wild.',tone:'kev',href:'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'})
  add('kev-due',r.kev?.dueDate,{label:'CISA remediation due',source:'CISA Known Exploited Vulnerabilities',detail:r.kev?.requiredAction||'Deadline set by CISA for U.S. federal agencies.',tone:'due'})
  related.forEach(item=>{
    add('case-'+item.id,item.occurrence_start,{label:item.title,source:'ThreatChronicle investigation',detail:item.editorial_summary,tone:'case',href:'/incidents/'+item.slug})
  })
  add('modified',r.modified,{label:'Last modified in NVD',source:'National Vulnerability Database',detail:'Latest change to the NVD record (scores, references or affected products).',tone:'nvd',href:r.source_url})
  add('epss',r.epss?.date,{label:'Latest EPSS score',source:'FIRST EPSS',detail:`Exploit probability ${probability(r.epss?.score)} over the next 30 days, percentile ${probability(r.epss?.percentile)}.`,tone:'epss',href:'https://www.first.org/epss/'})
  return out.sort((a,b)=>a.at-b.at||a.key.localeCompare(b.key))
}

function Timeline({events,published}:{events:TimelineEvent[],published:number|null}){
  const [active,setActive]=useState(0)
  const refs=useRef<(HTMLButtonElement|null)[]>([])
  if(!events.length)return <p className="hx-muted">No dated events are recorded for this CVE.</p>
  const pick=Math.min(active,events.length-1)
  const e=events[pick]
  function key(event:KeyboardEvent){
    const step=event.key==='ArrowRight'||event.key==='ArrowDown'?1:event.key==='ArrowLeft'||event.key==='ArrowUp'?-1:0
    if(!step)return
    event.preventDefault()
    const next=(pick+step+events.length)%events.length
    setActive(next);refs.current[next]?.focus()
  }
  const first=events[0],last=events[events.length-1]
  return <div className="cx-tl">
    <p className="cx-tl__span hx-mono">{dateLabel(first.date)} → {dateLabel(last.date)} · {span(last.at-first.at)}</p>
    <div className="cx-tl__rail" role="tablist" aria-label="Recorded events" onKeyDown={key}>
      {events.map((ev,i)=><button key={ev.key} ref={el=>{refs.current[i]=el}} role="tab" type="button" aria-selected={i===pick} tabIndex={i===pick?0:-1}
        aria-controls="cx-tl-panel" className={'cx-tl__step is-'+ev.tone+(i===pick?' is-active':'')} onClick={()=>setActive(i)} style={{animationDelay:i*70+'ms'}}>
        <i aria-hidden="true"/><span className="hx-mono">{dateLabel(ev.date)}</span><b>{ev.label}</b>
      </button>)}
    </div>
    <div id="cx-tl-panel" role="tabpanel" className={'cx-tl__panel is-'+e.tone} key={e.key}>
      <div className="cx-tl__meta hx-mono"><span>{dateLabel(e.date)}</span><span>{e.source}</span>
        {published!==null&&e.key!=='published'&&<span>{relative(e.at,published)}</span>}</div>
      <h3>{e.label}</h3><p>{e.detail}</p>
      {e.href&&(e.href.startsWith('/')?<Link to={e.href}>Open investigation →</Link>:<a href={e.href} target="_blank" rel="noopener noreferrer">View source <ExternalLink size={13} aria-hidden="true"/></a>)}
    </div>
  </div>
}

function Gauge({score}:{score:number|null}){
  const pct=score==null?0:score/10
  const C=2*Math.PI*26
  return <svg className="cx-gauge" viewBox="0 0 64 64" aria-hidden="true">
    <circle cx="32" cy="32" r="26" fill="none" stroke="var(--raised)" strokeWidth="6"/>
    <circle className="cx-gauge__arc" cx="32" cy="32" r="26" fill="none" strokeWidth="6" strokeLinecap="round"
      strokeDasharray={C} strokeDashoffset={C*(1-pct)} transform="rotate(-90 32 32)"/>
  </svg>
}

const FORMATS:Array<{value:Format,name:string,pages:string,detail:(refs:number,products:number)=>string}>=[
  {value:'essential',name:'One page',pages:'1 page',detail:()=>'Scores, KEV status, required action and 3 primary sources.'},
  {value:'professional',name:'Short',pages:'2 pages',detail:()=>'Adds every CVSS vector, the CWE and up to 8 references.'},
  {value:'detailed',name:'Full',pages:'Full file',detail:(refs,products)=>`All ${refs} references and ${products} affected product matches.`}
]

const REF_PREVIEW=8
const ADVICE_PREVIEW=5

export function CaseContent({record:r,snapshot=false}:{record:CaseFile,snapshot?:boolean}){
  const related=useIncidents(useMemo(()=>new URLSearchParams({cve:r.id,limit:'6'}),[r.id]),!snapshot)
  const client=useQueryClient()
  const library=useQuery({queryKey:['library','saved'],queryFn:()=>entries('saved')})
  const saved=library.data?.some(item=>item.id===r.id)
  const [format,setFormat]=useState<Format>('essential')
  const [busy,setBusy]=useState(false)
  const [saving,setSaving]=useState(false)
  const [reading,setReading]=useState(false)
  const [allRefs,setAllRefs]=useState(false)
  const [allAdvice,setAllAdvice]=useState(false)
  const [message,setMessage]=useState('')
  const links=linksFor(r)
  const advisories=links.filter(a=>a.tags.some(t=>t==='Patch'||t==='Vendor Advisory'||t==='Mitigation'))
  const products=productsFor(r)
  const events=buildEvents(r,related.data?.items??[])
  const published=parseDay(r.published)
  const added=parseDay(r.kev?.dateAdded)
  const due=parseDay(r.kev?.dueDate)
  const ransomware=r.kev?.knownRansomwareCampaignUse
  const ransomKnown=ransomware?.toLowerCase()==='known'
  const metric=r.metrics[0]
  const chosen=FORMATS.find(f=>f.value===format)??FORMATS[0]
  useEffect(()=>{
    if(!snapshot)put('history',r).then(()=>client.invalidateQueries({queryKey:['library','history']})).catch(()=>setMessage('Reading history could not be stored in this browser.'))
  },[r,client,snapshot])
  async function bookmark(){
    setSaving(true)
    try{
      if(saved)await remove('saved',r.id);else await put('saved',r)
      await client.invalidateQueries({queryKey:['library','saved']})
      setMessage(saved?'Bookmark removed.':'Case file saved in your reading library.')
    }catch{setMessage('Browser storage is unavailable. Check site storage permissions.')}
    finally{setSaving(false)}
  }
  async function brief(){
    setBusy(true)
    try{
      const {generateBrief}=await import('../features/brief')
      download(await generateBrief(r,format),r.id+'-'+format+'.pdf')
      setMessage(chosen.name+' PDF downloaded.')
    }catch(error){console.error('PDF generation failed.',error);setMessage('PDF generation failed. Retry the download.')}
    finally{setBusy(false)}
  }
  async function copy(){
    const url=new URL('/cve/'+r.id,location.origin).href
    try{await navigator.clipboard.writeText(url);setMessage('Case link copied.')}catch{setMessage('Share this link: '+url)}
  }
  const shownRefs=allRefs?links:links.slice(0,REF_PREVIEW)
  return <div className="cx">{reading&&<ReadingProgress/>}
    <header className="cx-head">
      <div className="hx-label">{snapshot?'Saved browser snapshot':'Source-attributed case file'}</div>
      <div className="cx-badges"><span className="cx-id hx-mono">{r.id}</span><SeverityPill record={r}/>
        {r.kev&&<span className="hx-pill cx-pill--kev"><ShieldAlert size={13} aria-hidden="true"/>Exploited · CISA KEV</span>}
        {ransomKnown&&<span className="hx-pill cx-pill--ransom"><Skull size={13} aria-hidden="true"/>Used in ransomware</span>}</div>
      <h1>{titleFor(r)}</h1>
      <p className="cx-meta">Published {dateLabel(r.published)} · Last modified {dateLabel(r.modified)}{r.kev?.vendorProject?<> · {r.kev.vendorProject} {r.kev.product}</>:null}</p>
      <div className="cx-actions">
        <Button aria-pressed={!!saved} disabled={saving||library.isLoading} onClick={bookmark}>{saved?<Check size={15}/>:<Bookmark size={15}/>} {saved?'Saved':'Save for later'}</Button>
        <Button onClick={copy}><Link2 size={15}/>Copy link</Button>
        <Button asChild><a href="#cx-pdf"><FileText size={15}/>Download PDF</a></Button>
      </div>
    </header>

    <div className="cx-tiles">
      <div className="hx-card cx-tile cx-tile--cvss" data-tilt="6"><div className="cx-tile__gauge"><Gauge score={r.score}/><strong className={'hx-sev-'+(r.severity||'').toLowerCase()}>{r.score??'—'}</strong></div>
        <div><small>CVSS base score</small><span>{metric?`CVSS ${metric.version||''} · ${metric.source||'source unavailable'}`:'Not scored by NVD yet'}</span></div></div>
      <div className="hx-card cx-tile" data-tilt="6"><small>Exploit chance (EPSS)</small><strong>{probability(r.epss?.score)}</strong>
        {r.epss&&<i className="cx-bar"><span style={{width:Math.max(2,r.epss.score*100)+'%'}}/></i>}
        <span>{r.epss?`Percentile ${probability(r.epss.percentile)} · ${dateLabel(r.epss.date)}`:'No FIRST score stored'}</span></div>
      <div className={'hx-card cx-tile'+(r.kev?' is-kev':'')} data-tilt="6"><small>CISA KEV</small><strong>{r.kev?'Listed':'Not listed'}</strong>
        <span>{r.kev?`Added ${dateLabel(r.kev.dateAdded)}${r.kev.dueDate?' · due '+dateLabel(r.kev.dueDate):''}`:'Not in the stored KEV catalog'}</span></div>
      <div className={'hx-card cx-tile'+(ransomKnown?' is-ransom':'')} data-tilt="6"><small>Ransomware use</small><strong>{r.kev?(ransomKnown?'Known':ransomware||'Unknown'):'—'}</strong>
        <span>{r.kev?'As recorded by CISA':'Only recorded for KEV entries'}</span></div>
    </div>

    {r.kev&&<section className="cx-kev" aria-labelledby="cx-kev-h">
      <ShieldAlert size={22} aria-hidden="true"/>
      <div><h2 id="cx-kev-h">CISA required action</h2><p>{r.kev.requiredAction||'No required action recorded.'}</p>
        {due!==null&&<p className="cx-kev__due hx-mono">Due {dateLabel(r.kev.dueDate)}{added!==null?` · ${span(due-added)} after it was listed`:''}</p>}</div>
    </section>}

    <section className="hx-card cx-timeline" id="case-timeline" aria-labelledby="cx-tl-h">
      <header className="hx-head"><div><span className="hx-label">From recorded dates only</span><h2 id="cx-tl-h">Event timeline</h2></div>
        <span className="cx-legend hx-mono"><i className="is-nvd"/>NVD<i className="is-kev"/>CISA<i className="is-epss"/>FIRST<i className="is-case"/>Investigation</span></header>
      <Timeline events={events} published={published}/>
    </section>

    <div role="status" aria-live="polite" className="feedback">{message}</div>
    <div className="case-toolbar"><span>Evidence and dates are shown as supplied by their cited sources.</span><Button aria-pressed={reading} onClick={()=>setReading(!reading)}><BookOpen size={15}/>{reading?'Exit reading mode':'Reading mode'}</Button></div>

    <div className={'columns case-body cx-body'+(reading?' reading':'')}><article className="prose">
      <section id="case-description"><h2>Source description</h2><p className="description">{r.description||'No English description supplied.'}</p><small>NVD record · {r.status||'Status unavailable'}</small></section>
      <section id="case-assessment"><h2>Assessment evidence</h2>{r.metrics.length?<ul className="cx-metrics">{r.metrics.map((m,i)=><li key={i}>
        <b>CVSS {m.version||'version unavailable'} · {m.score}</b><span>{m.source||'Source unavailable'} · {m.type||'Assessment type unavailable'}</span><code>{m.vector||'Vector unavailable'}</code></li>)}</ul>:<p>No CVSS assessment supplied.</p>}
        <h3>Weakness classification</h3>{r.weaknesses.length?<p className="cx-tags">{r.weaknesses.map(w=><span key={w} className="hx-mono">{w}</span>)}</p>:<p>No CWE supplied.</p>}</section>
      <section id="case-systems"><h2>Affected systems</h2>{r.kev?.product&&<p>{r.kev.vendorProject} · {r.kev.product} (CISA)</p>}{products.length?<><p>Vulnerable CPE matches from NVD. Consult the original configuration for combinations and prerequisites.</p><AnimatedDetails summary={'Product and version evidence ('+products.length+')'}><ul className="technical">{products.map((p,i)=><li key={i}>{p}</li>)}</ul></AnimatedDetails></>:<p>No vulnerable CPE match supplied.</p>}</section>
      <section id="case-remediation"><h2>Patch and mitigation evidence</h2>{!r.kev&&<p>No CISA required action supplied.</p>}{advisories.length?<><ul>{(allAdvice?advisories:advisories.slice(0,ADVICE_PREVIEW)).map(a=><li key={a.url} className="tc-titled"><SiteLogo site={a.url} name={a.host} size="sm"/><a href={a.url} target="_blank" rel="noopener noreferrer">{a.tags.join(' · ')} — {a.host}</a></li>)}</ul>
        {advisories.length>ADVICE_PREVIEW&&<button type="button" className="cx-more" aria-expanded={allAdvice} onClick={()=>setAllAdvice(!allAdvice)}><ChevronDown size={15} aria-hidden="true"/>{allAdvice?'Show fewer':`Show all ${advisories.length} advisories`}</button>}</>:<p>No tagged vendor advisory, patch or mitigation reference is available.</p>}</section>
      <section id="case-references"><h2>References <span className="hx-muted">({links.length})</span></h2><ol className="references">{shownRefs.map(a=><li key={a.url}><span className="tc-titled"><SiteLogo site={a.url} name={a.host} size="sm"/><a href={a.url} target="_blank" rel="noopener noreferrer">{a.url}</a></span><small>{a.tags.join(' · ')||'Source reference'}</small></li>)}</ol>
        {links.length>REF_PREVIEW&&<button type="button" className="cx-more" aria-expanded={allRefs} onClick={()=>setAllRefs(!allRefs)}><ChevronDown size={15} aria-hidden="true"/>{allRefs?'Show fewer':`Show all ${links.length} references`}</button>}</section>
      {!snapshot&&<section><h2>Related published investigations</h2>
        {related.isError?<p>Related investigations are unavailable. <button className="text-btn" onClick={()=>related.refetch()}>Retry relationships</button></p>:
          related.isPending?<p role="status">Checking published case evidence…</p>:
          related.data.items.length?<ul>{related.data.items.map(item=><li key={item.id}><Link to={'/incidents/'+item.slug}>{item.title}</Link></li>)}</ul>:
          <p>No reviewed case links are indexed for this CVE.</p>}
        <Link to={'/threat-dna?kind=cve&id='+r.id}>Open documented relationships →</Link>
      </section>}
    </article>
    <aside className="case-aside">
      <section className="side-panel cx-pdf" id="cx-pdf" aria-labelledby="cx-pdf-h"><div className="kicker">Report studio</div><h2 id="cx-pdf-h">Download a PDF brief</h2>
        <div className="cx-formats" role="radiogroup" aria-label="PDF length">{FORMATS.map(f=><label key={f.value} className={'cx-format'+(format===f.value?' is-on':'')}>
          <input type="radio" name="cx-format" value={f.value} checked={format===f.value} onChange={()=>setFormat(f.value)}/>
          <span className="cx-format__top"><b>{f.name}</b><span className="hx-mono">{f.pages}</span></span><span>{f.detail(links.length,products.length)}</span></label>)}</div>
        <Button variant="primary" disabled={busy} onClick={brief}><Download size={16}/>{busy?'Preparing PDF…':'Download '+chosen.name.toLowerCase()+' PDF'}</Button>
        <p className="cx-note">Built in your browser from the source record. No AI text is added.</p>
        {!snapshot&&<Link className="cx-note" to={'/studio?cve='+r.id}>Customise in PDF Studio →</Link>}
      </section>
      <nav className="side-panel case-toc" aria-label="On this page"><div className="kicker">Case navigation</div><h2>On this page</h2><a href="#case-timeline">Event timeline</a><a href="#case-description">Source description</a><a href="#case-assessment">Assessment evidence</a><a href="#case-systems">Affected systems</a><a href="#case-remediation">Patch and mitigation</a><a href="#case-references">References</a></nav>
      {!snapshot&&<AIResearchPanel recordType="cve" recordId={r.id}/>}
    </aside></div>
  </div>
}
export default function Case(){
  const id=(useParams().id||'').toUpperCase()
  const q=useCase(id)
  if(!cveId.test(id))return <div className="empty"><h1>Invalid CVE identifier</h1><Link to="/vulnerabilities">Open explorer</Link></div>
  if(q.data)return <CaseContent key={id} record={q.data}/>
  return q.error?<Failure error={q.error} retry={()=>q.refetch()}/>:<Loading/>
}
