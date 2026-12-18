import {useEffect,useState} from 'react'
import {Link,useParams} from 'react-router-dom'
import {useQuery,useQueryClient} from '@tanstack/react-query'
import {ArrowLeft,Bookmark,Check,Download,Link2,BookOpen} from 'lucide-react'
import {Button,Failure,Loading,ReadingProgress,AnimatedDetails} from '../components/ui'
import {useIncident,type IncidentClaim,type IncidentEvidence} from '../services/api'
import {download,removeIncident,savedIncidents,saveIncident} from '../services/library'
import {incidentDate,incidentDateRange,verificationLabel} from '../lib/incident'
import {nfmt,safeUrl} from '../lib/evidence'
import {AIResearchPanel} from '../components/AIResearchPanel'
import {SourceMasthead} from '../components/Thumb'

const impactKinds=new Set(['organization','sector','geography','operational_impact','financial_impact','response','recovery'])
const lessonKinds=new Set(['lesson'])
function Claim({claim}:{claim:IncidentClaim}){
  return <article className="incident-claim">
    <p>{claim.claim_text}</p><span className={'verification '+claim.verification_status}>{verificationLabel(claim.verification_status)}</span>
    {claim.numeric_value&&<span className="incident-financial">{claim.currency} {claim.numeric_value}{claim.value_date?' · '+claim.value_date:''}</span>}
    <EvidenceLinks evidence={claim.evidence}/>
  </article>
}
function EvidenceLinks({evidence}:{evidence:IncidentEvidence[]}){
  return <ul className="incident-evidence-links">{evidence.map((source,index)=><li key={source.id}>
    {safeUrl(source.canonical_url)?<a href={safeUrl(source.canonical_url)!} target="_blank" rel="noopener noreferrer">{source.source_organization}: {source.source_title}</a>:<span>{source.source_organization}: {source.source_title}</span>}
    {source.locator&&<small>{source.locator}</small>}
    {source.excerpt&&<blockquote>{source.excerpt}</blockquote>}
    <small>Source status: {source.verification_status} · retrieved {source.retrieved_at.slice(0,10)}{source.published_at?' · published '+source.published_at:''}</small>
    <span className="source-marker" aria-label={'Evidence source '+(index+1)}>{index+1}</span>
  </li>)}</ul>
}
export default function IncidentCase(){
  const slug=useParams().slug||''
  const incident=useIncident(slug)
  const client=useQueryClient()
  const savedQuery=useQuery({queryKey:['incident-library'],queryFn:savedIncidents,staleTime:0})
  const [busy,setBusy]=useState(false)
  const [reading,setReading]=useState(false)
  const [message,setMessage]=useState('')
  const loadedTitle=incident.data?.title
  const loadedSummary=incident.data?.editorial_summary
  useEffect(()=>{
    if(!loadedTitle)return
    document.title=loadedTitle+' · ThreatChronicle'
    document.head.querySelector('meta[name="description"]')?.setAttribute('content',(loadedSummary||'').slice(0,300))
  },[loadedTitle,loadedSummary])
  if(!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(slug))return <div className="empty"><h1>Invalid incident identifier</h1><Link to="/chronicle">Open the incident archive</Link></div>
  if(incident.error)return <Failure error={incident.error} retry={()=>incident.refetch()}/>
  if(!incident.data)return <Loading/>
  const item=incident.data
  const saved=!!savedQuery.data?.some(row=>row.id===item.id)
  const changeBookmark=async()=>{
    try{
      if(saved)await removeIncident(item.id);else await saveIncident(item)
      await client.invalidateQueries({queryKey:['incident-library']})
      setMessage(saved?'Removed from this browser’s saved incidents.':'Incident saved in this browser.')
    }catch{setMessage('Browser storage is unavailable; this incident was not saved.')}
  }
  const share=async()=>{
    const url=new URL('/incidents/'+item.slug,location.origin).href
    try{await navigator.clipboard.writeText(url);setMessage('Shareable incident URL copied.')}
    catch{setMessage('Share this incident URL: '+url)}
  }
  const makeBrief=async()=>{
    setBusy(true)
    try{
      const {generateIncidentBrief}=await import('../features/incident-brief')
      download(await generateIncidentBrief(item),item.slug+'-incident-brief.pdf')
      setMessage('Incident brief downloaded.')
    }catch(error){console.error('Incident PDF generation failed.',error);setMessage('PDF generation failed. Retry the download.')}
    finally{setBusy(false)}
  }
  const impact=item.claims.filter(claim=>impactKinds.has(claim.kind))
  const lessons=item.claims.filter(claim=>lessonKinds.has(claim.kind))
  const sources=item.evidence
  return <>{reading&&<ReadingProgress/>}
    <Link className="back" to="/chronicle"><ArrowLeft size={15}/>Cyberattack Chronicle</Link>
    <header className="incident-case-head">
      <div className="kicker">Evidence-backed incident investigation · revision {item.revision}</div>
      <div className="incident-case-meta"><span>{item.category}</span><span>{incidentDateRange(item.occurrence_start,item.occurrence_end,item.date_precision)}</span>
        <span>Public disclosure: {incidentDate(item.disclosed_on,'day')}</span></div>
      <h1>{item.title}</h1>
      <p>{item.editorial_summary}</p>
      <SourceMasthead variant="page" sources={item.evidence.filter(source=>source.verification_status!=='disputed').map(source=>({organization:source.source_organization,url:source.canonical_url}))}/>
      <div className="incident-case-actions">
        <Button asChild><Link to={'/threat-dna?incident='+slug}>Explore relationships</Link></Button>
        <Button asChild><Link to={'/studio?incident='+slug}>Open PDF Studio</Link></Button>
        <Button onClick={changeBookmark} aria-pressed={saved} disabled={savedQuery.isLoading}>{saved?<Check size={16}/>:<Bookmark size={16}/>}
          {saved?'Saved in this browser':'Save for later'}</Button>
        <Button onClick={share}><Link2 size={16}/>Copy share link</Button>
        <Button onClick={makeBrief} disabled={busy}><Download size={16}/>{busy?'Preparing PDF…':'Download incident brief'}</Button>
        <Button onClick={()=>setReading(!reading)} aria-pressed={reading}><BookOpen size={16}/>{reading?'Exit reading mode':'Reading mode'}</Button>
      </div>
      <div role="status" aria-live="polite" className="feedback">{message}</div>
    </header>
    <div className={'incident-layout'+(reading?' reading':'')}>
      <article className="incident-story">
        <section id="incident-story"><h2>Essential story</h2><p className="incident-narrative">{item.narrative}</p>
          {item.claims.filter(claim=>claim.kind==='editorial_summary'||claim.kind==='narrative').map(claim=><Claim key={claim.id} claim={claim}/>)}
        </section>
        <section id="incident-timeline"><h2>Documented timeline</h2>
          {!item.timeline.length?<p>No sourced timeline events are available.</p>:<ol className="incident-timeline">
            {item.timeline.map(event=><li key={event.id}>
              <span className="timeline-date">{incidentDateRange(event.occurred_on,event.ended_on,event.date_precision)}</span>
              <div><h3>{event.title}</h3><span className={'verification '+event.verification_status}>{verificationLabel(event.verification_status)}</span>
                <p>{event.narrative}</p><AnimatedDetails summary={'Evidence ('+event.evidence.length+')'}><EvidenceLinks evidence={event.evidence}/></AnimatedDetails>
              </div>
            </li>)}
          </ol>}
        </section>
        <section id="incident-impact"><h2>Impact, response and recovery</h2>
          {impact.length?impact.map(claim=><Claim key={claim.id} claim={claim}/>):<p>Documented impact is unavailable in this record.</p>}
        </section>
        <section id="incident-lessons"><h2>Defensive lessons</h2>
          {lessons.length?lessons.map(claim=><Claim key={claim.id} claim={claim}/>):<p>No sourced lessons are available.</p>}
        </section>
        {item.related_cves.length>0&&<section id="incident-vulnerabilities"><h2>Related vulnerabilities</h2><ul className="incident-related">
          {item.related_cves.map(cve=><li key={cve.id}><div>
            {cve.indexed?<Link className="code" to={'/cve/'+cve.id}>{cve.id}</Link>:<a className="code" href={cve.nvd_url} target="_blank" rel="noopener noreferrer">{cve.id} ↗</a>}
            <p>{cve.claim}</p><small>{cve.indexed?`Local archive · ${cve.severity||'severity unavailable'} · ${cve.score===null?'CVSS unavailable':'CVSS '+cve.score}`:'Not indexed in this local CVE archive'} · {verificationLabel(cve.verification_status)}</small>
          </div></li>)}
        </ul></section>}
        {item.techniques.length>0&&<section id="incident-attack"><h2>MITRE ATT&amp;CK relationships</h2><ul className="incident-related">
          {item.techniques.map(technique=><li key={technique.technique_id}><div><a className="code" href={'https://attack.mitre.org/techniques/'+technique.technique_id.replace('.','/')+'/'} target="_blank" rel="noopener noreferrer">{technique.technique_id} · {technique.name} ↗</a>
            <p>{technique.relationship}</p><small>{verificationLabel(technique.verification_status)}: {technique.claim_text}</small></div></li>)}
        </ul></section>}
        <section id="incident-sources"><h2>Source evidence</h2>
          <p>Source records are attributed and linked to claims. Publication dates are not treated as incident occurrence dates.</p>
          <EvidenceLinks evidence={sources}/>
        </section>
      </article>
      <aside className="incident-sidebar">
        <nav className="side-panel case-toc" aria-label="Incident sections"><div className="kicker">Case navigation</div><h2>Investigation index</h2>
          <a href="#incident-story">Essential story</a><a href="#incident-timeline">Documented timeline</a>
          <a href="#incident-impact">Impact and response</a><a href="#incident-lessons">Defensive lessons</a>
          {item.related_cves.length>0&&<a href="#incident-vulnerabilities">Related CVEs</a>}
          {item.techniques.length>0&&<a href="#incident-attack">ATT&amp;CK relationships</a>}<a href="#incident-sources">Source evidence</a>
        </nav>
        <AIResearchPanel recordType="incident" recordId={item.slug}/>
        <section className="side-panel incident-source-summary"><div className="kicker">Record status</div><h2>{item.verification_status} editorial review</h2>
          <p>Published {item.published_at.slice(0,10)} · Source revision {item.revision} · {nfmt(sources.length)} evidence sources.</p>
          <p>No CVSS score is assigned to this incident. CVSS applies only to related vulnerabilities.</p>
        </section>
      </aside>
    </div>
  </>
}
