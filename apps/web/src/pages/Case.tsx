import {useEffect,useState} from 'react'
import {Link,useParams} from 'react-router-dom'
import {useQuery,useQueryClient} from '@tanstack/react-query'
import {BookOpen,Bookmark,Check,ChevronLeft,Download,Link2} from 'lucide-react'
import {useCase,useIncidents,cveId,type CaseFile} from '../services/api'
import {AIResearchPanel} from '../components/AIResearchPanel'
import {AnimatedDetails,Button,Failure,Loading,SeverityBadge,ReadingProgress} from '../components/ui'
import {dateLabel,linksFor,probability,productsFor,titleFor} from '../lib/evidence'
import {entries,put,remove,download} from '../services/library'

export type Format='essential'|'professional'|'detailed'
export function CaseContent({record:r,snapshot=false}:{record:CaseFile,snapshot?:boolean}){
  const related=useIncidents(new URLSearchParams({cve:r.id,limit:'6'}),!snapshot)
  const client=useQueryClient()
  const library=useQuery({queryKey:['library','saved'],queryFn:()=>entries('saved')})
  const saved=library.data?.some(item=>item.id===r.id)
  const [format,setFormat]=useState<Format>('essential')
  const [busy,setBusy]=useState(false)
  const [saving,setSaving]=useState(false)
  const [reading,setReading]=useState(false)
  const [message,setMessage]=useState('')
  const links=linksFor(r)
  const advisories=links.filter(a=>a.tags.some(t=>t==='Patch'||t==='Vendor Advisory'||t==='Mitigation'))
  const products=productsFor(r)
  const milestones:Array<[string,string]>=[]
  if(r.published)milestones.push([r.published,'NVD publication date'])
  if(r.modified)milestones.push([r.modified,'NVD last modified'])
  if(r.kev?.dateAdded)milestones.push([r.kev.dateAdded,'CISA KEV catalog addition'])
  const verifiedMilestones=milestones.filter(([stamp])=>dateLabel(stamp)!=='Unavailable').sort((a,b)=>a[0].localeCompare(b[0]))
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
      setMessage('Intelligence brief downloaded.')
    }catch(error){console.error('PDF generation failed.',error);setMessage('PDF generation failed. Retry the download.')}
    finally{setBusy(false)}
  }
  return <>{reading&&<ReadingProgress/>}<header className="case-head"><div className="kicker">{snapshot?'Saved browser snapshot':'Source-attributed case file'}</div><div className="case-id"><span>{r.id}</span><SeverityBadge value={r.severity}/></div><h1>{titleFor(r)}</h1><p>Published {dateLabel(r.published)} · Last modified {dateLabel(r.modified)}</p>
      <div className="actions"><Button aria-pressed={!!saved} disabled={saving||library.isLoading} onClick={bookmark}>{saved?<Check size={15}/>:<Bookmark size={15}/>} {saved?'Remove bookmark':'Save for later'}</Button>
      <Button asChild><Link to={'/studio?cve='+r.id}>Open PDF Studio</Link></Button>
    <Button onClick={async()=>{try{await navigator.clipboard.writeText(new URL('/cve/'+r.id,location.origin).href);setMessage('Case link copied.')}catch{setMessage('Share this link: '+new URL('/cve/'+r.id,location.origin).href)}}}><Link2 size={15}/>Copy link</Button></div></header>
      <div className="case-stats"><div><small>CVSS base score</small><strong>{r.score??'Unavailable'}</strong><span>{r.metrics[0]?.version?'Version '+r.metrics[0].version:'Version unavailable'}</span></div><div><small>EPSS probability</small><strong>{probability(r.epss?.score)}</strong><span>Percentile rank {probability(r.epss?.percentile)} · {dateLabel(r.epss?.date)}</span></div><div><small>CISA KEV</small><strong>{r.kev?'Listed':'Not listed'}</strong><span>{r.kev?'Catalog addition '+dateLabel(r.kev.dateAdded):'Not present in the local catalog'}</span></div></div>
      <div role="status" aria-live="polite" className="feedback">{message}</div>
      <div className="case-toolbar"><span>Evidence and dates are shown as supplied by their cited sources.</span><Button aria-pressed={reading} onClick={()=>setReading(!reading)}><BookOpen size={15}/>{reading?'Exit reading mode':'Reading mode'}</Button></div>
      <div className={'columns case-body'+(reading?' reading':'')}><article className="prose">
        <section id="case-description"><h2>Source description</h2><p className="description">{r.description||'No English description supplied.'}</p><small>NVD record · {r.status||'Status unavailable'}</small></section>
        <section id="case-assessment"><h2>Assessment evidence</h2>{r.metrics.length?r.metrics.map((m,i)=><p key={i}><b>CVSS {m.version||'version unavailable'} · {m.score}</b><br/>{m.source||'Source unavailable'} · {m.type||'Assessment type unavailable'}<br/><code>{m.vector||'Vector unavailable'}</code></p>):<p>No CVSS assessment supplied.</p>}<h3>Weakness classification</h3><p>{r.weaknesses.join(', ')||'No CWE supplied.'}</p></section>
        <section id="case-systems"><h2>Affected systems</h2>{r.kev?.product&&<p>{r.kev.vendorProject} · {r.kev.product} (CISA)</p>}{products.length?<><p>Vulnerable CPE matches from NVD. Consult the original configuration for combinations and prerequisites.</p><AnimatedDetails summary={'Product and version evidence ('+products.length+')'}><ul className="technical">{products.map((p,i)=><li key={i}>{p}</li>)}</ul></AnimatedDetails></>:<p>No vulnerable CPE match supplied.</p>}</section>
        <section id="case-remediation"><h2>Patch and mitigation evidence</h2><p>{r.kev?.requiredAction||'No CISA required action supplied.'}</p>{advisories.length?<ul>{advisories.map(a=><li key={a.url}><a href={a.url} target="_blank" rel="noopener noreferrer">{a.tags.join(' · ')} — {a.host}</a></li>)}</ul>:<p>No tagged vendor advisory, patch or mitigation reference is available.</p>}</section>
        <section id="case-references"><h2>References</h2><ol className="references">{links.map(a=><li key={a.url}><a href={a.url} target="_blank" rel="noopener noreferrer">{a.url}</a><small>{a.tags.join(' · ')||'Source reference'}</small></li>)}</ol></section>
        {!snapshot&&<section><h2>Related published investigations</h2>
          {related.isError?<p>Related investigations are unavailable. <button className="text-btn" onClick={()=>related.refetch()}>Retry relationships</button></p>:
            related.isPending?<p role="status">Checking published case evidence…</p>:
            related.data.items.length?<ul>{related.data.items.map(item=><li key={item.id}><Link to={'/incidents/'+item.slug}>{item.title}</Link></li>)}</ul>:
            <p>No reviewed case links are indexed for this CVE.</p>}
          <Link to={'/threat-dna?kind=cve&id='+r.id}>Open documented relationships →</Link>
        </section>}
      </article>
      <aside className="case-aside">
        <nav className="side-panel case-toc" aria-label="On this page"><div className="kicker">Case navigation</div><h2>Evidence index</h2><a href="#case-description">Source description</a><a href="#case-assessment">Assessment evidence</a><a href="#case-systems">Affected systems</a><a href="#case-remediation">Patch and mitigation</a><a href="#case-references">References</a></nav>
        {!snapshot&&<AIResearchPanel recordType="cve" recordId={r.id}/>}
        <section className="side-panel"><div className="kicker">Report studio</div><h2>Intelligence brief</h2><p>Generate a source-attributed PDF locally. No AI-generated analysis is included.</p><label>Report format<select aria-label="Report format" value={format} onChange={e=>setFormat(e.target.value as Format)}><option value="essential">Essential · one page</option><option value="professional">Professional · two pages</option><option value="detailed">Detailed case file</option></select></label><Button variant="primary" disabled={busy} onClick={brief}><Download size={16}/>{busy?'Preparing PDF…':'Download brief'}</Button></section>
        <section className="side-panel"><div className="kicker">Source-recorded dates</div><h2>Disclosure timeline</h2>{verifiedMilestones.length?<dl className="timeline">{verifiedMilestones.map(([stamp,label])=><div key={label}><dt>{dateLabel(stamp)}</dt><dd>{label}</dd></div>)}</dl>:<p>No verified disclosure dates are available in this record.</p>}</section>
      </aside></div></>
}
export default function Case(){
  const id=(useParams().id||'').toUpperCase()
  const q=useCase(id)
  if(!cveId.test(id))return <div className="empty"><h1>Invalid CVE identifier</h1><Link to="/vulnerabilities">Open explorer</Link></div>
  if(q.data)return <CaseContent key={id} record={q.data}/>
  return q.error?<Failure error={q.error} retry={()=>q.refetch()}/>:<Loading/>
}
