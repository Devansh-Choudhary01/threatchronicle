import {useSearchParams,Link} from 'react-router-dom'
import {motion,useReducedMotion} from 'motion/react'
import {ArrowRight,Search} from 'lucide-react'
import {Loading,ErrorState,EmptyState} from '../components/ui'
import {useCategories,useIncidentCoverage,useIncidents} from '../services/api'
import {incidentDate,incidentDateRange} from '../lib/incident'
import {nfmt} from '../lib/evidence'
import {ResearchHeader} from '../components/ResearchDesign'
import {SourceMasthead} from '../components/Thumb'

export default function IncidentArchive(){
  const [params,setParams]=useSearchParams()
  const reduceMotion=useReducedMotion()
  const q=params.get('q')||''
  const category=params.get('category')||''
  const year=params.get('year')||''
  const sector=params.get('sector')||''
  const after=params.get('after')||''
  const order=params.get('order')==='oldest'?'oldest':'newest'
  const page=Math.max(1,Number(params.get('page')||'1')||1)
  const coverage=useIncidentCoverage()
  const categories=useCategories()
  const request=new URLSearchParams({page:String(page),limit:'12'})
  if(q.trim())request.set('q',q.trim())
  if(category)request.set('category',category)
  if(year)request.set('year',year)
  if(sector.trim())request.set('sector',sector.trim())
  if(after)request.set('after',after)
  if(order==='oldest')request.set('order','oldest')
  const records=useIncidents(request)
  const update=(key:string,value:string)=>{
    const next=new URLSearchParams(params)
    if(value)next.set(key,value);else next.delete(key)
    if(key!=='page')next.delete('page')
    setParams(next)
  }
  const total=records.data?.total||0
  const pages=records.data?Math.max(1,Math.ceil(total/records.data.limit)):1
  return <>
    <ResearchHeader label="Cyberattacks" title="Incidents, evidence and response">
      A source-attributed archive of documented cyber incidents. Dates, impact and attribution retain the uncertainty recorded by their sources.
    </ResearchHeader>
    <section className="incident-archive-summary" aria-label="Archive coverage">
      {coverage.error?<p role="alert">Incident coverage is currently unavailable.</p>:coverage.data&&<>
        <strong>{nfmt(coverage.data.published)}</strong><span>published case files in this archive</span>
        <span className="mono">Coverage: {coverage.data.earliest||'Unavailable'} — {coverage.data.latest||'Unavailable'}</span>
      </>}
    </section>
    <section className="incident-filters" aria-label="Filter incident archive">
      <label className="incident-search"><span className="visually-hidden">Search incidents</span><Search size={17}/>
        <input type="search" value={q} maxLength={150} onChange={event=>update('q',event.target.value)} placeholder="Search cases, aliases or summaries"/>
      </label>
      <label>Category<select value={category} onChange={event=>update('category',event.target.value)}>
        <option value="">All categories</option>{categories.data?.incidents.map(row=><option key={row.category}>{row.category}</option>)}
      </select></label>
      <label>Occurrence year<select value={year} onChange={event=>update('year',event.target.value)}>
        <option value="">All years</option>{coverage.data?.by_year.map(row=>row.year&&<option key={row.year} value={row.year}>{row.year}</option>)}
      </select></label>
      <label>Sector<input type="search" maxLength={100} value={sector} onChange={event=>update('sector',event.target.value)} placeholder="e.g. healthcare"/></label>
      <label>Order<select value={order} onChange={event=>update('order',event.target.value==='oldest'?'oldest':'')}>
        <option value="newest">Newest first</option><option value="oldest">Oldest first</option>
      </select></label>
      <label>Occurrence from<input type="date" value={after} onChange={event=>update('after',event.target.value)}/></label>
    </section>
    {records.error?<ErrorState error={records.error} retry={()=>records.refetch()}/>:!records.data?<Loading/>:
      !records.data.items.length?<EmptyState title="No incident case files match">Change the search or filters to broaden the archive query.</EmptyState>:
      <div className="incident-card-grid" aria-live="polite">
        {records.data.items.map((item,index)=><motion.article key={item.id} data-tilt="4" className={'incident-card'+(index===0&&page===1?' lead-case':'')}
          initial={reduceMotion?false:{opacity:0}} animate={{opacity:1}}
          transition={{duration:reduceMotion?0:.18,delay:reduceMotion?0:Math.min(index*.025,.15)}}>
          <SourceMasthead sources={item.sources||[]} variant={index===0&&page===1?'lead':'card'}/>
          <div className="incident-card-meta"><span>{index===0&&page===1?(order==='oldest'?'Earliest case · ':'Most recent case · '):''}{item.category}</span><span>{item.chronology_basis==='first_documented'&&item.chronology_date?'Occurrence date unknown · first documented '+incidentDate(item.chronology_date,'day'):incidentDateRange(item.occurrence_start,item.occurrence_end,item.date_precision)}</span></div>
          <h2><Link to={'/incidents/'+item.slug}>{item.title}</Link></h2>
          <p>{item.editorial_summary}</p>
          <div className="incident-card-footer">
            <span>{item.related_cve_count===1?'1 related CVE':`${item.related_cve_count} related CVEs`} · {item.verification_status==='reviewed'?'Evidence reviewed':item.verification_status==='mixed'?'Mixed evidence':'Contested evidence'}</span>
            <Link aria-label={'Read '+item.title} to={'/incidents/'+item.slug}><ArrowRight size={17}/></Link>
          </div>
        </motion.article>)}
      </div>}
    {records.data&&pages>1&&<nav className="incident-pager" aria-label="Incident pages">
      <button disabled={page<=1} onClick={()=>update('page',String(page-1))}>Previous</button>
      <span>Page {page} of {pages} · {nfmt(total)} published cases</span>
      <button disabled={page>=pages} onClick={()=>update('page',String(page+1))}>Next</button>
    </nav>}
    <aside className="incident-archive-note">
      <span className="kicker">Editorial standard</span>
      <p>Advisory discovery does not establish that a real-world incident occurred. Candidate advisories require independent evidence review before a case can be published.</p>
    </aside>
  </>
}
