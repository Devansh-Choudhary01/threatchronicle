import {Link,useSearchParams} from 'react-router-dom'
import {useOverview,useIncidentCoverage,useIncidents,useHistory,useMilestones,useCategories} from '../services/api'
import {ResearchHeader} from '../components/ResearchDesign'
import {Button,EmptyState,ErrorState,Loading} from '../components/ui'
import AnnualCoverageChart from '../components/AnnualCoverageChart'
import {incidentDateRange} from '../lib/incident'
import {dateLabel,nfmt,safeUrl} from '../lib/evidence'

export default function TimeMachine(){
  const [params,setParams]=useSearchParams()
  const archive=useOverview()
  const coverage=useIncidentCoverage()
  const categories=useCategories()
  const kind=params.get('kind')||'occurrence'
  const occurrence=kind==='occurrence'
  const events=kind==='milestones'
  const year=params.get('year')||''
  const after=params.get('after')||''
  const before=params.get('before')||''
  const page=Number(params.get('page')||1)
  const dates=new URLSearchParams({limit:'12',page:String(page)})
  const caseParams=new URLSearchParams(dates)
  if(year)caseParams.set('year',year)
  if(after)caseParams.set('after',after)
  if(before)caseParams.set('before',before)
  const category=params.get('category')||''
  if(category)caseParams.set('category',category)
  const start=[after,year?year+'-01-01':''].filter(Boolean).sort().at(-1)
  const end=[before,year?year+'-12-31':''].filter(Boolean).sort()[0]
  if(start)dates.set('start',start)
  if(end)dates.set('end',end)
  const records=useIncidents(caseParams,occurrence)
  const history=useHistory(new URLSearchParams([...dates,['kind',kind]]),!occurrence&&!events)
  const milestones=useMilestones(dates,events)
  const years=[...new Set([...(archive.data?.coverage.by_year.map(row=>row.year)||[]),
    ...(coverage.data?.by_year.map(row=>row.year).filter((value):value is string=>Boolean(value))||[])])].sort().reverse()
  const active=occurrence?records:events?milestones:history
  const annual=occurrence||events?archive.data?.coverage.by_year.filter(row=>!year||row.year===year):history.data?.by_year
  const more=occurrence?!!records.data&&records.data.total>page*records.data.limit:
    events?milestones.data?.has_more:history.data?.has_more
  function setPage(number:number){
    const next=new URLSearchParams(params)
    next.set('page',String(number))
    setParams(next)
  }
  return <><ResearchHeader label="Historical research" title="Time Machine">Explore documented occurrence dates, confirmed milestones and archived vulnerability dates.</ResearchHeader>
    <section className="workspace-panel timeline-workspace"><h2>{occurrence?'Published milestones':events?'Confirmed case events':'Vulnerability timeline'}</h2>
      <form className="workspace-actions range-form" key={params.toString()} onSubmit={event=>{
        event.preventDefault()
        const next=new URLSearchParams()
        for(const [key,value] of new FormData(event.currentTarget))if(value)next.set(key,String(value))
        setParams(next)
      }}>
        <label>Date basis<select name="kind" value={kind} onChange={event=>{
          const next=new URLSearchParams(params)
          next.set('kind',event.target.value)
          next.delete('page')
          setParams(next)
        }}><option value="occurrence">Investigation occurrence</option><option value="milestones">Confirmed case events</option>
          <option value="publication">CVE publication</option><option value="modification">CVE last modification</option></select></label>
        <label>Year<select name="year" defaultValue={year}><option value="">All archive years</option>
          {year&&!years.includes(year)&&<option>{year}</option>}{years.map(value=><option key={value}>{value}</option>)}</select></label>
        <label>From<input type="date" name="after" defaultValue={after}/></label>
        <label>Through<input type="date" name="before" defaultValue={before}/></label>
        {occurrence&&<label>Category<select name="category" defaultValue={category}><option value="">All investigations</option>
          {categories.data?.incidents.map(row=><option key={row.category}>{row.category}</option>)}</select></label>}
        <Button variant="primary">Apply range</Button>{params.size>0&&<Button type="button" onClick={()=>setParams({})}>Reset</Button>}
      </form>
      <p className="workspace-note">Dates are inclusive. The archive has gaps and covers only indexed records and published cases.</p>
      {active.isError?<ErrorState error={active.error} retry={()=>active.refetch()}/>:active.isPending?<Loading/>:!active.data?.items.length?
        <EmptyState title="No archived records in this selection"/>:
        <ol className="history-chronology">{occurrence?records.data?.items.map(item=><li key={item.id}>
          <time>{incidentDateRange(item.occurrence_start,item.occurrence_end,item.date_precision)}</time>
          <div><span className="kicker">{item.category}</span><h3><Link to={'/incidents/'+item.slug}>{item.title}</Link></h3><p>{item.editorial_summary}</p></div>
        </li>):events?milestones.data?.items.map(item=><li key={item.id}>
          <time>{incidentDateRange(item.occurred_on,item.ended_on,item.date_precision)}</time>
          <div><Link to={'/incidents/'+item.slug}>{item.case_title}</Link><h3>{item.title}</h3><p>{item.narrative}</p>
            <ul>{item.evidence.map(source=><li key={source.id}>{safeUrl(source.url)?
              <a href={safeUrl(source.url)!} target="_blank" rel="noreferrer">{source.source}: {source.title}</a>:source.title}</li>)}</ul></div>
        </li>):history.data?.items.map(item=><li key={item.id}>
          <time>{dateLabel(item.date)}</time><div><h3><Link to={'/cve/'+item.id}>{item.id}</Link></h3><p>{item.summary||'Description unavailable.'}</p></div>
        </li>)}</ol>}
      {(page>1||more)&&<nav className="pager" aria-label="Timeline pages"><Button disabled={page<=1} onClick={()=>setPage(page-1)}>Previous</Button>
        <span>Page {page}</span><Button disabled={!more} onClick={()=>setPage(page+1)}>Next</Button></nav>}
    </section>
    <section className="workspace-panel timeline-coverage"><h2>Historical coverage</h2>
      <p>{occurrence||events?'Annual CVE publication coverage is shown independently of the occurrence dates above.':
        'The annual buckets below use the selected CVE date basis and range. EPSS, CVSS and KEV reflect the archive’s current stored fields.'}</p>
      {!occurrence&&!events&&history.data&&<p>Archive date extent {dateLabel(history.data.coverage.earliest)} through {dateLabel(history.data.coverage.latest)}.</p>}
      {annual?.length?<><AnnualCoverageChart rows={annual}/>
        <details><summary>Exact annual counts</summary><div className="table-scroll" role="region" aria-label="Annual coverage counts" tabIndex={0}>
          <table><thead><tr><th>Year</th><th>Indexed</th><th>CVSS</th><th>EPSS</th><th>KEV</th></tr></thead><tbody>
            {annual.map(row=><tr key={row.year}><th scope="row">{row.year}</th><td>{nfmt(row.indexed)}</td><td>{nfmt(row.scored)}</td><td>{nfmt(row.epss)}</td><td>{nfmt(row.kev)}</td></tr>)}
          </tbody></table></div></details></>:<p>Annual counts are unavailable for this selection.</p>}
    </section>
  </>
}
