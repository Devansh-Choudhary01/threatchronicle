import {useState,type FormEvent} from 'react'
import {Link,useNavigate} from 'react-router-dom'
import {ArrowRight,ArrowUpRight,Bookmark,Clock3,Search} from 'lucide-react'
import {useMutation,useQuery,useQueryClient} from '@tanstack/react-query'
import {useCategories,useIncident,useIncidents,useNews,useNewsCoverage,useOverview,useRecords,cveId,type IncidentSummary,type NewsItem,type Summary} from '../services/api'
import {removeIncident,savedIncidents,saveIncident} from '../services/library'
import {Button,CategoryCard,EditorialCard,EmptyState,ErrorState,Loading,SectionHeading,SourceStatus,VulnerabilityCard} from '../components/ui'
import {BentoGrid,BentoGridItem} from '../components/BentoGrid'
import {IntelligenceSummary} from '../components/IntelligenceSummary'
import {Spotlight} from '../components/Spotlight'
import {TextEffect} from '../components/TextEffect'
import {dateLabel,excerpt,nfmt,safeUrl} from '../lib/evidence'
import {incidentDateRange} from '../lib/incident'
import {sourceStatus} from '../lib/presentation'
import {CoverArt,ResearchLinks} from '../components/ResearchDesign'

const archiveLink='/chronicle'
const watchLink='/vulnerabilities?important=1'

function ViewAll({to,children}:{to:string,children:string}){
  return <Link to={to}>{children}<ArrowRight size={15} aria-hidden="true"/></Link>
}

function HeadlineList({items}:{items:NewsItem[]}){
  if(!items.length)return <EmptyState title="No public-feed headlines yet">See Data Sources for feed availability.</EmptyState>
  const headlines=items.map(item=>({item,age:sourceStatus({status:'ok',last_success:item.retrieved_at}).tone}))
  const allArchived=headlines.every(({age})=>age==='stale')
  return <div className="brief-headlines">{headlines.map(({item,age},index)=>{
    const href=safeUrl(item.canonical_url)
    const publication=dateLabel(item.published_at)
    const retrieval=allArchived?(index===0?'Archived headlines · Retrieved over 24h ago':''):
      age==='stale'?'Archived headline':age==='current'?'Retrieved within 24h':'Retrieval date unavailable'
    const note=[retrieval,!href?'Publisher link unavailable':''].filter(Boolean).join(' · ')
    return <EditorialCard key={item.id} variant={index===0?'card':'row'} className="brief-headline" index={index}
      eyebrow={item.publisher||'Publisher unavailable'}
      meta={publication==='Unavailable'?'Publication date unavailable':publication}
      title={<>{item.title}{href&&<ArrowUpRight size={14} aria-hidden="true"/>}</>}
      href={href??undefined} footer={note&&<small>{note}</small>}/>
  })}</div>
}

function VulnerabilityList({items}:{items:Summary[]}){
  if(!items.length)return <EmptyState title="No critical or KEV-matched vulnerabilities">No matching records are available in this archive.</EmptyState>
  return <div className="brief-watch">{items.map((item,index)=>
    <VulnerabilityCard key={item.id} record={item} index={index} excerptLength={index===0?155:95}/>)}</div>
}

function occurrenceLabel(item:IncidentSummary,cutoff:string){
  const occurrence=item.occurrence_end||item.occurrence_start
  const latestPossibleDate=occurrence?.length===4?occurrence+'-12-31':occurrence?.length===7?occurrence+'-31':occurrence
  return item.date_precision!=='unknown'&&latestPossibleDate&&latestPossibleDate<cutoff?'Historical investigation':'Published investigation'
}

function FeaturedInvestigation({item,cutoff}:{item:IncidentSummary,cutoff:string}){
  const detail=useIncident(item.slug)
  const library=useQuery({queryKey:['incident-library'],queryFn:savedIncidents,staleTime:0})
  const client=useQueryClient()
  const saved=library.data?.some(row=>row.id===item.id)??false
  const bookmark=useMutation({
    mutationFn:async()=>{
      if(saved)await removeIncident(item.id)
      else if(detail.data)await saveIncident(detail.data)
      await client.invalidateQueries({queryKey:['incident-library']})
    }
  })
  const evidence=detail.data?.evidence
  const organizations=[...new Set(evidence?.map(source=>source.source_organization).filter(Boolean))]
  const to='/incidents/'+item.slug
  return <EditorialCard variant="card" className="brief-featured"
    title={<span className="brief-case-cover">
      <CoverArt/>
      <span className="brief-case-date">Occurrence · {incidentDateRange(item.occurrence_start,item.occurrence_end,item.date_precision)}</span>
      <span className="brief-case-title">{item.title}</span>
      <span className="brief-case-category">{item.category}</span>
    </span>}
    eyebrow={occurrenceLabel(item,cutoff)}
    to={to}
    summary={excerpt(item.editorial_summary,285)}
    footer={<>
      <p className="brief-evidence">{evidence?.length
        ?<>{nfmt(evidence.length)} evidence {evidence.length===1?'source':'sources'}{organizations.length>0&&' · '+organizations.slice(0,2).join(', ')}</>
        :detail.isPending?'Loading evidence sources…':'Evidence sources unavailable'}</p>
      <div className="brief-featured-actions">
        <Button asChild variant="primary"><Link to={to}>Read investigation <ArrowRight size={16} aria-hidden="true"/></Link></Button>
        {library.isSuccess&&(saved||detail.isSuccess)&&<Button onClick={()=>bookmark.mutate()} disabled={bookmark.isPending} aria-pressed={saved}>
          <Bookmark size={16} aria-hidden="true"/>{saved?'Saved':'Save investigation'}
        </Button>}
      </div>
      {bookmark.isError&&<p role="alert" className="brief-evidence">Could not update this browser’s bookmarks. Try again.</p>}
    </>}/>
}

export default function Home(){
  const [term,setTerm]=useState('')
  const nav=useNavigate()
  const overview=useOverview()
  const newsCoverage=useNewsCoverage()
  const categories=useCategories()
  const latestNews=useNews(new URLSearchParams({limit:'4',page:'1',sort:'newest'}))
  const important=useRecords(new URLSearchParams({limit:'3',page:'1',important:'1',sort:'modified'}))
  const investigations=useIncidents(new URLSearchParams({limit:'3',page:'1'}))
  const cutoff=new Date()
  cutoff.setUTCFullYear(cutoff.getUTCFullYear()-1)
  const cutoffDate=cutoff.toISOString().slice(0,10)
  const [lead,...supporting]=investigations.data?.items??[]
  const lastRetrieval=newsCoverage.data?.latest_retrieval
  const freshness=sourceStatus({status:'ok',last_success:lastRetrieval})
  const categoryCards=[
    ...(categories.data?.vulnerabilities.slice(0,3)||[]).map(row=>({...row,kind:'vulnerability'})),
    ...(categories.data?.incidents.slice(0,3)||[]).map(row=>({...row,kind:'incident'}))
  ]
  function search(event:FormEvent<HTMLFormElement>){
    event.preventDefault()
    const query=term.trim()
    nav(cveId.test(query.toUpperCase())?'/cve/'+query.toUpperCase():'/vulnerabilities'+(query?'?q='+encodeURIComponent(query):''))
  }
  return <div className="daily-briefing">
    <div className="brief-freshness">
      <Link to="/sources"><Clock3 size={15} aria-hidden="true"/>Archive freshness</Link>
      <span>News last retrieved {newsCoverage.isPending?'· Loading…':dateLabel(lastRetrieval,true)}</span>
      {freshness.age!==null&&<span className={'fresh source-status '+freshness.tone}><i aria-hidden="true"/>{freshness.label}</span>}
    </div>
    <section className="brief-intro" aria-label="ThreatChronicle Daily Briefing">
      <Spotlight className="brief-spotlight"/>
      <div className="kicker"><span className="short-rule"/>ThreatChronicle Daily Briefing</div>
      <TextEffect as="h1" per="word" speed={0} preset="fade">Cybersecurity, with the evidence in view.</TextEffect>
      <p>Follow the reporting, research vulnerabilities and read evidence-backed investigations.</p>
      <div className="brief-intro-tools">
        <form className="searchbar" role="search" aria-label="Vulnerability search" onSubmit={search}>
          <Search size={18} aria-hidden="true"/>
          <input aria-label="Search a vulnerability or CVE" maxLength={150} placeholder="Search a CVE ID or vulnerability" value={term} onChange={event=>setTerm(event.target.value)}/>
          <button type="submit" aria-label="Search vulnerabilities"><ArrowRight size={18} aria-hidden="true"/></button>
        </form>
        <nav aria-label="Briefing sections">
          <a href="#brief-investigations">Investigations</a>
          <a href="#brief-news">News</a>
          <a href="#brief-watch">Vulnerability watch</a>
        </nav>
      </div>
    </section>

    <div className="brief-editorial-grid">
      <section className="brief-investigations" aria-labelledby="brief-investigations">
        <SectionHeading id="brief-investigations" title="Featured investigation" action={<ViewAll to={archiveLink}>Browse case files</ViewAll>}/>
        {investigations.error?<ErrorState error={investigations.error} retry={()=>investigations.refetch()}/>:investigations.isPending?<Loading/>:
          lead?<FeaturedInvestigation key={lead.id} item={lead} cutoff={cutoffDate}/>:<EmptyState title="No published investigations to show"/>}
        {supporting.length>0&&<section className="brief-history" aria-labelledby="brief-history">
          <h3 id="brief-history">From the cyberattack archive</h3>
          <div className="brief-history-grid">{supporting.map((item,index)=><EditorialCard key={item.id} variant="card" index={index}
            headingLevel={4}
            eyebrow={occurrenceLabel(item,cutoffDate)}
            meta={incidentDateRange(item.occurrence_start,item.occurrence_end,item.date_precision)}
            title={item.title} to={'/incidents/'+item.slug}
            summary={excerpt(item.editorial_summary,145)}
            footer={<small>{item.category}</small>}/>)}</div>
        </section>}
      </section>
      <div className="brief-rail">
        <section aria-labelledby="brief-news">
          <SectionHeading id="brief-news" title="Latest Cybersecurity News" action={<ViewAll to="/news">View all news</ViewAll>}/>
          {latestNews.error?<ErrorState error={latestNews.error} retry={()=>latestNews.refetch()}/>:latestNews.data?<HeadlineList items={latestNews.data.items}/>:<Loading/>}
        </section>
        <section aria-labelledby="brief-watch">
          <SectionHeading id="brief-watch" title="Important Vulnerabilities" action={<ViewAll to={watchLink}>View all vulnerabilities</ViewAll>}/>
          {important.error?<ErrorState error={important.error} retry={()=>important.refetch()}/>:important.data?<VulnerabilityList items={important.data.items}/>:<Loading/>}
        </section>
      </div>
    </div>

    <section className="brief-section" aria-labelledby="brief-snapshot">
      <SectionHeading id="brief-snapshot" title="Archive snapshot"/>
      <IntelligenceSummary metrics={[
        {label:'Indexed CVEs',value:overview.data?.stats.indexed,pending:overview.isPending,to:'/vulnerabilities'},
        {label:'Known exploited vulnerabilities',value:overview.data?.stats.kev_catalog,pending:overview.isPending,to:'/sources'},
        {label:'Stored news headlines',value:newsCoverage.data?.total,pending:newsCoverage.isPending,to:'/news'},
        {label:'Published investigations',value:investigations.data?.total,pending:investigations.isPending,to:'/chronicle'}
      ]}/>
      <p className="brief-note">{overview.data?.scope||'Counts describe the local archive and its source catalogs.'}</p>
    </section>

    <section className="brief-section" aria-labelledby="brief-categories">
      <SectionHeading id="brief-categories" title="Explore by Category" action={<ViewAll to="/categories">View all categories</ViewAll>}/>
      {categories.error?<ErrorState error={categories.error} retry={()=>categories.refetch()}/>:!categories.data?<Loading/>:
        categoryCards.length?<BentoGrid className="category-grid-brief">{categoryCards.map((row,index)=><BentoGridItem key={row.kind+row.category} featured={index===0||index===3} index={index}>
          <CategoryCard to={(row.kind==='vulnerability'?'/vulnerabilities?category=':'/chronicle?category=')+encodeURIComponent(row.category)}
            title={row.category} count={nfmt(row.count)} caption={row.kind==='vulnerability'?'vulnerabilities':'investigations'}/></BentoGridItem>)}</BentoGrid>:
        <EmptyState title="No category counts available"/>}
    </section>

    <section className="brief-section" aria-labelledby="brief-research">
      <SectionHeading id="brief-research" title="Research tools"/>
      <ResearchLinks/>
    </section>

    <section className="brief-section" aria-labelledby="brief-sources">
      <SectionHeading id="brief-sources" title="Source Status" action={<ViewAll to="/sources">Data Sources</ViewAll>}/>
      {overview.error?<ErrorState error={overview.error} retry={()=>overview.refetch()}/>:overview.data?
        <div className="brief-source-list">{overview.data.sources.map(source=><div className="source-line" key={source.name}><span>{source.name}</span><SourceStatus source={source}/></div>)}</div>:<Loading/>}
      <p className="brief-note">A headline or vulnerability advisory does not establish that a cyberattack occurred.</p>
    </section>
  </div>
}
