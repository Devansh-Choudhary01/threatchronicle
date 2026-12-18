import {lazy,Suspense,useEffect,useMemo,useRef,useState,type FormEvent,type KeyboardEvent} from 'react'
import {Link,useNavigate} from 'react-router-dom'
import {ArrowRight,ArrowUpRight,Search,ShieldAlert} from 'lucide-react'
import {useIncident,useIncidents,useNews,useNewsCoverage,useOverview,useRecords,cveId,type IncidentSummary,type Summary} from '../services/api'
import {EmptyState,ErrorState,LoadingSkeleton} from '../components/ui'
import {dateLabel,excerpt,nfmt,safeUrl} from '../lib/evidence'
import {incidentDateRange} from '../lib/incident'
import {relativeTime} from '../components/LiveTicker'
import {ChartUnfold} from '../components/ChartUnfold'
// Charts load only when a chart is opened, so the Home page stays light.
const TrendPanel=lazy(()=>import('../components/HomeChartPanels').then(m=>({default:m.TrendPanel})))
const SeverityPanel=lazy(()=>import('../components/HomeChartPanels').then(m=>({default:m.SeverityPanel})))
import {NewsThumb} from '../components/Thumb'
import {Epss,SeverityPill} from '../components/Pills'

const SEVERITIES=[
  ['CRITICAL','Critical'],['HIGH','High'],['MEDIUM','Medium'],['LOW','Low'],['UNSCORED','Not scored']
] as const

function useDebounced<T>(value:T,delay:number){
  const [state,setState]=useState(value)
  useEffect(()=>{const id=window.setTimeout(()=>setState(value),delay);return ()=>window.clearTimeout(id)},[value,delay])
  return state
}

function useInView<T extends Element>(){
  const ref=useRef<T>(null)
  const [seen,setSeen]=useState(false)
  useEffect(()=>{
    const el=ref.current
    if(!el||seen)return
    if(!('IntersectionObserver' in window)){setSeen(true);return}
    const io=new IntersectionObserver(entries=>{if(entries.some(e=>e.isIntersecting)){setSeen(true);io.disconnect()}},{threshold:.2})
    io.observe(el)
    return ()=>io.disconnect()
  })
  return [ref,seen] as const
}

function CountUp({value}:{value:number}){
  const [shown,setShown]=useState(0)
  useEffect(()=>{
    if(window.matchMedia('(prefers-reduced-motion: reduce)').matches){setShown(value);return}
    let frame=0
    const start=performance.now()
    const tick=(time:number)=>{
      const p=Math.min(1,(time-start)/1100)
      setShown(Math.round(value*(1-(1-p)**3)))
      if(p<1)frame=requestAnimationFrame(tick)
    }
    frame=requestAnimationFrame(tick)
    return ()=>cancelAnimationFrame(frame)
  },[value])
  return <>{nfmt(shown)}</>
}

function HeroSearch(){
  const nav=useNavigate()
  const [term,setTerm]=useState('')
  const [open,setOpen]=useState(false)
  const [active,setActive]=useState(-1)
  const q=useDebounced(term.trim(),220)
  const params=useMemo(()=>new URLSearchParams({q,limit:'6',page:'1',sort:'score'}),[q])
  const results=useRecords(params,q.length>=2)
  const items=q.length>=2?results.data?.items??[]:[]
  const box=useRef<HTMLDivElement>(null)
  useEffect(()=>{
    const close=(event:MouseEvent)=>{if(!box.current?.contains(event.target as Node))setOpen(false)}
    document.addEventListener('mousedown',close)
    return ()=>document.removeEventListener('mousedown',close)
  },[])
  useEffect(()=>setActive(-1),[q])
  function submit(event:FormEvent){
    event.preventDefault()
    if(active>=0&&items[active]){nav('/cve/'+items[active].id);return}
    const query=term.trim()
    nav(cveId.test(query.toUpperCase())?'/cve/'+query.toUpperCase():'/vulnerabilities'+(query?'?q='+encodeURIComponent(query):''))
  }
  function keys(event:KeyboardEvent){
    if(event.key==='Escape'){setOpen(false);return}
    if(!items.length)return
    if(event.key==='ArrowDown'||event.key==='ArrowUp'){
      event.preventDefault();setOpen(true)
      setActive(i=>(i+(event.key==='ArrowDown'?1:-1)+items.length)%items.length)
    }
  }
  const show=open&&q.length>=2
  return <div className="hx-search" ref={box}>
    <form role="search" aria-label="Search vulnerabilities" onSubmit={submit}>
      <Search size={19} aria-hidden="true"/>
      <input aria-label="Search a CVE ID, product or vendor" placeholder="Search a CVE ID, product or vendor" maxLength={150}
        value={term} onChange={e=>{setTerm(e.target.value);setOpen(true)}} onFocus={()=>setOpen(true)} onKeyDown={keys}
        role="combobox" aria-expanded={show} aria-controls="hx-suggestions" aria-autocomplete="list"
        aria-activedescendant={active>=0?'hx-opt-'+active:undefined}/>
      <button type="submit" aria-label="Search"><ArrowRight size={19} aria-hidden="true"/></button>
    </form>
    {show&&<div className="hx-suggest" id="hx-suggestions" role="listbox">
      {results.isFetching&&!items.length?<p className="hx-suggest__note">Searching the archive…</p>:
        results.isError?<p className="hx-suggest__note">Search is unavailable right now.</p>:
        !items.length?<p className="hx-suggest__note">No indexed CVE matches. Press Enter to open the explorer.</p>:
        items.map((item,i)=><Link key={item.id} id={'hx-opt-'+i} role="option" aria-selected={i===active}
          className={i===active?'is-active':''} to={'/cve/'+item.id} onMouseEnter={()=>setActive(i)}>
          <span className="hx-mono hx-accent">{item.id}</span>
          <span className="hx-suggest__text">{excerpt(item.description,90)}</span>
          <SeverityPill record={item}/>
        </Link>)}
    </div>}
  </div>
}

/** Short display names for long publisher names; the full name stays in the tooltip. */
function sourceLabel(name:string){
  const n=name.toLowerCase()
  const parts:string[]=[]
  if(n.includes('cybersecurity and infrastructure security agency'))parts.push('CISA')
  if(n.includes('federal bureau of investigation'))parts.push('FBI')
  if(n.includes('national vulnerability database'))parts.push('NVD')
  if(n.includes('national security agency'))parts.push('NSA')
  return parts.length?parts.join(' + '):name
}

/** Animated relationship map built from the lead investigation's real related CVEs. */
function HeroMap({lead}:{lead?:IncidentSummary}){
  const detail=useIncident(lead?.slug??'')
  const related=(detail.data?.related_cves??[]).slice(0,5)
  const sources=[...new Map((detail.data?.evidence??[]).map(e=>[sourceLabel(e.source_organization),e])).values()]
    .slice(0,Math.max(0,5-related.length))
  const nodes=[
    ...related.map(cve=>({key:cve.id,label:cve.id,to:'/cve/'+cve.id,href:'',title:cve.id,kind:cve.severity==='CRITICAL'?' is-hot':' is-cve'})),
    ...sources.map(e=>({key:e.id,label:sourceLabel(e.source_organization),title:e.source_organization,to:'',href:safeUrl(e.canonical_url)??'',kind:' is-source'}))
  ]
  const spots=[[20,20],[80,18],[84,76],[18,80],[50,92]]
  return <figure className="hx-map" data-tilt="9" aria-label={lead?`How ${lead.title} links to its CVEs`:'Investigation map'}>
    <svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
      <defs><pattern id="hxgrid" width="6.25" height="6.25" patternUnits="userSpaceOnUse"><path d="M6.25 0H0V6.25" fill="none" stroke="var(--line)" strokeWidth=".15"/></pattern></defs>
      <rect width="100" height="100" fill="url(#hxgrid)"/>
      <g className="hx-map__rings" fill="none" stroke="var(--accent)" opacity=".45">
        <ellipse cx="50" cy="50" rx="38" ry="38" vectorEffect="non-scaling-stroke"/>
        <ellipse cx="50" cy="50" rx="26" ry="26" strokeDasharray="2 4" vectorEffect="non-scaling-stroke"/>
        <ellipse cx="50" cy="50" rx="13" ry="13" vectorEffect="non-scaling-stroke"/>
      </g>
      <path className="hx-map__sweep" d="M50 12 A38 38 0 0 1 86 38" fill="none" stroke="var(--warning-text)" strokeWidth="2.5" vectorEffect="non-scaling-stroke"/>
      {nodes.map((_,i)=><line key={i} className="hx-map__edge" x1="50" y1="50" x2={spots[i][0]} y2={spots[i][1]}
        stroke="var(--accent)" strokeWidth="1.4" vectorEffect="non-scaling-stroke" style={{animationDelay:i*.18+'s'}}/>)}
    </svg>
    {lead?<Link className="hx-map__core" to={'/incidents/'+lead.slug}><small>{lead.category}</small>{lead.title}</Link>:
      <span className="hx-map__core"><small>Investigations</small>{detail.isPending?'Loading…':'No published investigation'}</span>}
    {nodes.map((node,i)=>{
      const style={left:spots[i][0]+'%',top:spots[i][1]+'%',animationDelay:.3+i*.15+'s'}
      if(!node.to&&!node.href)return <span key={node.key} className={'hx-map__node'+node.kind} title={node.title} style={style}>{node.label}</span>
      return node.to?<Link key={node.key} className={'hx-map__node'+node.kind} to={node.to} style={style}>{node.label}</Link>:
        <a key={node.key} className={'hx-map__node'+node.kind} title={node.title} href={node.href} target="_blank" rel="noreferrer noopener" style={style}>{node.label}</a>
    })}
    {lead&&<figcaption>Linked CVEs and cited sources from the investigation</figcaption>}
  </figure>
}

function Kpis(){
  const overview=useOverview()
  const s=overview.data?.stats
  const tiles=s?[
    {label:'CVEs indexed',value:s.indexed,note:'records from the NVD',to:'/vulnerabilities',tone:''},
    {label:'Critical',value:s.critical,note:'CVSS 9.0 and above',to:'/vulnerabilities?severity=CRITICAL',tone:'crit'},
    {label:'Known exploited',value:s.known_indexed,note:`indexed, of ${nfmt(s.kev_catalog)} in CISA KEV`,to:'/vulnerabilities?known=1',tone:'hot'},
    {label:'Exploit chance scored',value:s.epss_scored,note:'FIRST EPSS scores stored',to:'/vulnerabilities',tone:''}
  ]:[]
  return <section className="hx-kpis" aria-label="Archive totals">
    {overview.isError?<ErrorState error={overview.error} retry={()=>overview.refetch()}/>:
      !s?[0,1,2,3].map(i=><div className="hx-kpi is-loading" key={i}><span/><b/><span/></div>):
      tiles.map(t=><Link className={'hx-kpi'+(t.tone?' hx-kpi--'+t.tone:'')} to={t.to} key={t.label} data-tilt="8">
        <span className="hx-label">{t.label}</span><b><CountUp value={t.value}/></b><small>{t.note}</small>
      </Link>)}
  </section>
}

function ExploitedTable(){
  const nav=useNavigate()
  const records=useRecords(useMemo(()=>new URLSearchParams({known:'1',limit:'6',page:'1',sort:'modified'}),[]))
  return <section className="hx-card hx-exploited" aria-labelledby="hx-exploited">
    <header className="hx-head"><div><span className="hx-label hx-hot"><ShieldAlert size={14} aria-hidden="true"/> CISA KEV</span>
      <h2 id="hx-exploited">Exploited in the wild</h2></div>
      <Link to="/vulnerabilities?known=1">All exploited CVEs <ArrowRight size={15} aria-hidden="true"/></Link></header>
    {records.isError?<ErrorState error={records.error} retry={()=>records.refetch()}/>:!records.data?<LoadingSkeleton lines={5}/>:
      !records.data.items.length?<EmptyState title="No known-exploited CVEs are indexed yet"/>:
      <div className="hx-table-wrap"><table className="hx-table">
        <caption className="sr-only">Recently updated CVEs listed in the CISA KEV catalog</caption>
        <thead><tr><th scope="col">CVE</th><th scope="col">What it is</th><th scope="col">Severity</th><th scope="col">EPSS</th><th scope="col">Updated</th></tr></thead>
        <tbody>{records.data.items.map(r=><tr key={r.id} onClick={e=>{if(!(e.target as HTMLElement).closest('a'))nav('/cve/'+r.id)}}>
          <td data-label="CVE"><Link className="hx-mono" to={'/cve/'+r.id}>{r.id}</Link></td>
          <td data-label="What it is" className="hx-desc"><span>{excerpt(r.description,160)}</span></td>
          <td data-label="Severity"><SeverityPill record={r}/></td>
          <td data-label="EPSS"><Epss record={r}/></td>
          <td data-label="Updated" className="hx-mono hx-muted">{dateLabel(r.modified)}</td>
        </tr>)}</tbody>
      </table></div>}
  </section>
}

function SeverityMix(){
  const overview=useOverview()
  const [ref,seen]=useInView<HTMLDivElement>()
  const sev=overview.data?.severity
  const rows=sev?SEVERITIES.map(([key,label])=>({key,label,value:(sev[key]??0)+(key==='UNSCORED'?(sev.NONE??0):0)})):[]
  const max=Math.max(1,...rows.map(r=>r.value))
  return <ChartUnfold title="Severity mix" subtitle={sev?`Whole archive · ${nfmt(rows.reduce((a,r)=>a+r.value,0))} CVEs`:'Whole archive'}
    panel={()=><Suspense fallback={<LoadingSkeleton lines={6}/>}><SeverityPanel rows={rows}/></Suspense>}>
  <section className="hx-card" aria-labelledby="hx-severity">
    <header className="hx-head"><div><span className="hx-label">Whole archive</span><h2 id="hx-severity">Severity mix</h2></div></header>
    {overview.isError?<ErrorState error={overview.error} retry={()=>overview.refetch()}/>:!sev?<LoadingSkeleton lines={5}/>:
      <div className="hx-bars" ref={ref}>{rows.map(r=><Link key={r.key} className="hx-bar" to={r.key==='UNSCORED'?'/vulnerabilities':'/vulnerabilities?severity='+r.key}>
        <span>{r.label}</span><i><span className={'hx-sev-bg-'+r.key.toLowerCase()} style={{width:seen?(r.value/max*100)+'%':0}}/></i><b className="hx-mono">{nfmt(r.value)}</b>
      </Link>)}</div>}
  </section></ChartUnfold>
}

function Trend(){
  const overview=useOverview()
  const [ref,seen]=useInView<HTMLDivElement>()
  const [hover,setHover]=useState<number|null>(null)
  const trend=overview.data?.trend??[]
  const max=Math.max(1,...trend.map(t=>t.count))
  const total=trend.reduce((a,t)=>a+t.count,0)
  const pick=hover!==null?trend[hover]:null
  return <ChartUnfold title="CVE disclosures over time" subtitle="NVD publication dates" panel={()=><Suspense fallback={<LoadingSkeleton lines={6}/>}><TrendPanel/></Suspense>}>
  <section className="hx-card" aria-labelledby="hx-trend">
    <header className="hx-head"><div><span className="hx-label">NVD publication dates</span><h2 id="hx-trend">Last {trend.length||30} days of disclosures</h2></div>
      <p className="hx-readout" aria-live="polite">{pick?<><b>{nfmt(pick.count)}</b> CVEs on {dateLabel(pick.date)}</>:trend.length?<><b>{nfmt(total)}</b> CVEs indexed</>:null}</p></header>
    {overview.isError?<ErrorState error={overview.error} retry={()=>overview.refetch()}/>:!trend.length?<LoadingSkeleton lines={4}/>:<>
      <div className="hx-trend" ref={ref} role="img" aria-label={`Daily indexed CVEs over ${trend.length} days, ${nfmt(total)} in total`} onMouseLeave={()=>setHover(null)}>
        {trend.map((t,i)=><span key={t.date} className={hover===i?'is-active':''} onMouseEnter={()=>setHover(i)} onClick={()=>setHover(i)}
          style={{height:seen?Math.max(2,t.count/max*100)+'%':'0%',transitionDelay:i*14+'ms'}}/>)}
      </div>
      <div className="hx-axis hx-mono"><span>{dateLabel(trend[0].date)}</span><span>{dateLabel(trend[trend.length-1].date)}</span></div>
    </>}
  </section></ChartUnfold>
}

function Investigations(){
  const incidents=useIncidents(useMemo(()=>new URLSearchParams({limit:'3',page:'1'}),[]))
  return <section aria-labelledby="hx-investigations">
    <header className="hx-head"><div><span className="hx-label">Cyberattack chronicle</span><h2 id="hx-investigations">Investigations</h2></div>
      <Link to="/chronicle">All case files <ArrowRight size={15} aria-hidden="true"/></Link></header>
    {incidents.isError?<ErrorState error={incidents.error} retry={()=>incidents.refetch()}/>:!incidents.data?<LoadingSkeleton lines={4}/>:
      !incidents.data.items.length?<EmptyState title="No published investigations yet"/>:
      <div className="hx-cases">{incidents.data.items.map(item=><Link key={item.id} className="hx-card hx-case" to={'/incidents/'+item.slug} data-tilt="6">
        <span className="hx-case__art" aria-hidden="true"><svg viewBox="0 0 300 64" preserveAspectRatio="none"><path d="M0 46 L60 28 L120 40 L190 12 L250 34 L300 18" fill="none" stroke="var(--accent)" strokeWidth="1.5" vectorEffect="non-scaling-stroke"/><circle cx="190" cy="12" r="4" fill="var(--warning-text)"/></svg></span>
        <span className="hx-label hx-hot">{item.category} · {incidentDateRange(item.occurrence_start,item.occurrence_end,item.date_precision)}</span>
        <h3>{item.title}</h3>
        <p>{excerpt(item.editorial_summary,140)}</p>
        <small className="hx-mono hx-muted">{item.related_cve_count} linked CVE{item.related_cve_count===1?'':'s'}</small>
      </Link>)}</div>}
  </section>
}

function LatestNews(){
  const news=useNews(useMemo(()=>new URLSearchParams({limit:'5',page:'1',sort:'newest'}),[]))
  const now=Date.now()
  return <section aria-labelledby="hx-news">
    <header className="hx-head"><div><span className="hx-label">Public feeds</span><h2 id="hx-news">Latest news</h2></div>
      <Link to="/news">All news <ArrowRight size={15} aria-hidden="true"/></Link></header>
    {news.isError?<ErrorState error={news.error} retry={()=>news.refetch()}/>:!news.data?<LoadingSkeleton lines={5}/>:
      !news.data.items.length?<EmptyState title="No headlines stored yet"/>:
      <ul className="hx-news">{news.data.items.map(item=>{
        const href=safeUrl(item.canonical_url)
        const cves=[...new Set(item.title.toUpperCase().match(/CVE-\d{4}-\d{4,}/g)??[])]
        return <li key={item.id} className="hx-news__item">
          <NewsThumb image={item.image_url} site={item.canonical_url} publisher={item.publisher} variant="mini"/>
          <div className="hx-news__body">
          <span className="hx-mono hx-muted">{item.publisher} · {item.published_at?relativeTime(item.published_at,now):dateLabel(item.retrieved_at)}</span>
          {href?<a href={href} target="_blank" rel="noreferrer noopener">{item.title}<ArrowUpRight size={14} aria-hidden="true"/></a>:<span>{item.title}</span>}
          {cves.length>0&&<span className="hx-tags">{cves.map(id=><Link key={id} to={'/cve/'+id} className="hx-mono">{id}</Link>)}</span>}
          </div>
        </li>})}</ul>}
  </section>
}

export default function Home(){
  const incidents=useIncidents(useMemo(()=>new URLSearchParams({limit:'1',page:'1'}),[]))
  const news=useNewsCoverage()
  const lead=incidents.data?.items[0]
  return <div className="hx">
    <section className="hx-hero" aria-labelledby="hx-title">
      <div className="hx-hero__copy">
        <span className="hx-label"><i className="hx-live" aria-hidden="true"/>Live archive{news.data?.latest_retrieval?' · news retrieved '+relativeTime(news.data.latest_retrieval,Date.now()):''}</span>
        <h1 id="hx-title">Every CVE, every attack, every headline. <em>On one timeline.</em></h1>
        <p>Search NVD records, see what CISA confirms attackers are exploiting, and follow each vulnerability from disclosure to patch.</p>
        <HeroSearch/>
        <nav className="hx-chips" aria-label="Quick filters">
          <Link to="/vulnerabilities?known=1">Exploited in the wild</Link>
          <Link to="/vulnerabilities?severity=CRITICAL">Critical only</Link>
          <Link to="/vulnerabilities?important=1">Critical or exploited</Link>
          <Link to="/chronicle">Cyberattacks</Link>
        </nav>
      </div>
      <HeroMap lead={lead}/>
    </section>
    <Kpis/>
    <div className="hx-grid hx-grid--main"><ExploitedTable/><SeverityMix/></div>
    <Trend/>
    <div className="hx-grid hx-grid--split"><Investigations/><LatestNews/></div>
  </div>
}
