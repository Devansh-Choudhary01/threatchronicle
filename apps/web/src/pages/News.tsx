import {useEffect,useMemo,useState,type FormEvent} from 'react'
import {useQuery,useQueryClient} from '@tanstack/react-query'
import {Link,useSearchParams} from 'react-router-dom'
import {Bookmark,BookmarkCheck,ExternalLink,Search} from 'lucide-react'
import {ArticleCard,EmptyState,ErrorState,Loading} from '../components/ui'
import {Tooltip} from '../components/Tooltip'
import {useNews,useNewsCoverage,type NewsItem} from '../services/api'
import {dateLabel} from '../lib/evidence'
import {removeNews,savedNews,saveNews} from '../services/library'
import {ResearchHeader} from '../components/ResearchDesign'
import {NewsThumb} from '../components/Thumb'

function cleanExternalUrl(value:string){
  try{
    const url=new URL(value)
    if(url.protocol==='https:'&&url.username===''&&url.password==='')return url.href
  }catch{ /* Invalid publisher URL: render the headline without a link. */ }
  return ''
}

function NewsCard({item,saved,onToggle,index}:{item:NewsItem,saved:boolean,onToggle:()=>void,index:number}){
  const url=cleanExternalUrl(item.canonical_url)
  const action=<Tooltip label={saved?'Remove saved article':'Save article'}>
    <button type="button" className="icon news-save" aria-label={(saved?'Remove saved article ':'Save article ')+item.title}
      aria-pressed={saved} onClick={onToggle}>
      {saved?<BookmarkCheck aria-hidden="true"/>:<Bookmark aria-hidden="true"/>}
    </button>
  </Tooltip>
  return <div data-tilt="4" className={'news-item '+(index===0?'news-lead':'news-support')}><NewsThumb image={item.image_url} site={item.canonical_url} publisher={item.publisher} variant={index===0?'lead':'card'}/><div className="news-item__body"><ArticleCard index={index} publisher={item.publisher}
    published={item.published_at?dateLabel(item.published_at,true):undefined}
    categories={item.categories}
    href={url||undefined}
    action={action}
    title={url?<>{item.title}<ExternalLink size={15} aria-label="Opens publisher site"/></>:item.title}/>
    <small className="news-retrieval">Retrieved {dateLabel(item.retrieved_at,true)}</small></div></div>
}

export default function News(){
  const [params,setParams]=useSearchParams()
  const [search,setSearch]=useState(params.get('q')||'')
  const [yearDraft,setYearDraft]=useState(params.get('year')||'')
  const client=useQueryClient()
  const coverage=useNewsCoverage()
  const query=useMemo(()=>{
    const next=new URLSearchParams()
    for(const key of ['q','source','category','year','start','end'])if(params.get(key))next.set(key,params.get(key)!)
    next.set('page',params.get('page')||'1')
    next.set('limit','20')
    next.set('sort',params.get('sort')||'newest')
    return next
  },[params])
  const news=useNews(query)
  const savedQuery=useQuery({queryKey:['library','news-saved'],queryFn:savedNews})
  const savedIds=new Set((savedQuery.data||[]).map(row=>row.id))
  const [message,setMessage]=useState('')
  useEffect(()=>{
    setSearch(params.get('q')||'')
    setYearDraft(params.get('year')||'')
  },[params])
  async function toggle(item:NewsItem){
    try{
      if(savedIds.has(item.id))await removeNews(item.id)
      else await saveNews(item)
      await client.invalidateQueries({queryKey:['library','news-saved']})
      setMessage(savedIds.has(item.id)?'Removed from Saved Research.':'Added to Saved Research on this device.')
    }catch{
      setMessage('Browser storage is unavailable; this headline was not saved.')
    }
  }
  function update(key:string,value:string){
    const next=new URLSearchParams(params)
    if(value)next.set(key,value);else next.delete(key)
    if(key!=='page')next.delete('page')
    setParams(next)
  }
  function submit(event:FormEvent<HTMLFormElement>){
    event.preventDefault()
    update('q',search.trim())
  }
  const activeSources=(coverage.data?.sources||[]).filter(source=>source.enabled)
  const page=Number(params.get('page')||1)
  const pageCount=Math.max(1,Math.ceil((news.data?.total||0)/20))
  return <>
    <ResearchHeader label="Public-source reporting" title="Cybersecurity News">
      Browse publisher-attributed headlines, release dates and retrieval records from public feeds.
    </ResearchHeader>
    <section className="news-tools" aria-label="News search and filters">
      <form className="searchbar" onSubmit={submit}><label className="sr-only" htmlFor="news-search">Search cybersecurity news</label>
        <input id="news-search" maxLength={150} value={search} onChange={event=>setSearch(event.target.value)} placeholder="Search headlines"/>
        <button type="submit" aria-label="Search headlines"><Search size={17} aria-hidden="true"/></button>
      </form>
      <label>Publisher<select value={params.get('source')||''} onChange={event=>update('source',event.target.value)}>
        <option value="">All publishers</option>{activeSources.map(source=><option key={source.id} value={source.id}>{source.name}</option>)}
      </select></label>
      <label>Category<select value={params.get('category')||''} onChange={event=>update('category',event.target.value)}>
        <option value="">All categories</option>{(coverage.data?.categories||[]).map(row=><option key={row.category}>{row.category}</option>)}
      </select></label>
      <label>Year<input inputMode="numeric" pattern="[0-9]{4}" aria-label="Publication year" maxLength={4} value={yearDraft} onChange={event=>{
        const value=event.target.value.replace(/\D/g,'').slice(0,4)
        setYearDraft(value)
        if(value.length===4||!value)update('year',value)
      }}/></label>
      <label>Order<select value={params.get('sort')||'newest'} onChange={event=>update('sort',event.target.value)}>
        <option value="newest">Newest first</option><option value="oldest">Oldest first</option><option value="updated">Recently refreshed</option>
      </select></label>
      <details className="news-date-range"><summary>Publication date range</summary>
        <form className="workspace-actions" onSubmit={event=>{
          event.preventDefault()
          const fields=new FormData(event.currentTarget)
          const next=new URLSearchParams(params)
          for(const key of ['start','end']){
            const value=String(fields.get(key)||'')
            if(value)next.set(key,value);else next.delete(key)
          }
          next.delete('page')
          setParams(next)
        }} key={(params.get('start')||'')+'|'+(params.get('end')||'')}>
          <label>Published from<input name="start" type="date" defaultValue={params.get('start')||''}/></label>
          <label>Published through<input name="end" type="date" defaultValue={params.get('end')||''}/></label><button>Apply dates</button>
        </form>
      </details>
    </section>
    {news.error?<ErrorState error={news.error} retry={()=>news.refetch()}/>:!news.data?<Loading/>:
      news.data.items.length?<div className="news-list">{news.data.items.map((item,index)=><NewsCard key={item.id} index={index} item={item} saved={savedIds.has(item.id)} onToggle={()=>void toggle(item)}/>)}</div>:
      <EmptyState title="No news matches these filters">News coverage is limited to successfully retrieved public-feed metadata; an empty result does not mean there were no incidents.</EmptyState>}
    {savedQuery.error&&<p role="status">Saved-article status is unavailable in this browser.</p>}
    <div role="status" aria-live="polite">{message}</div>
    {news.data&&news.data.total>20&&<nav className="pager" aria-label="News pages">
      <button disabled={page<=1} onClick={()=>update('page',String(page-1))}>Previous</button>
      <span>Page {page} of {pageCount} · {news.data.total.toLocaleString()} headlines</span>
      <button disabled={page>=pageCount} onClick={()=>update('page',String(page+1))}>Next</button>
    </nav>}
    {coverage.error?<ErrorState error={coverage.error} retry={()=>coverage.refetch()}/>:coverage.data&&
      <section className="news-coverage" aria-label="News source availability">
        <div><strong>{coverage.data.total.toLocaleString()}</strong><span>headlines stored</span></div>
        <div><strong>{activeSources.length}</strong><span>enabled feeds</span></div>
        <div><strong>{dateLabel(coverage.data.latest_retrieval,true)||'Unknown'}</strong><span>latest retrieval</span></div>
        <details><summary>Source status and access notes</summary><ul>{coverage.data.sources.map(source=><li key={source.id}>
          <strong>{source.name}</strong> — {source.status}. {source.detail||source.access_note}
          <span> Attempted: {dateLabel(source.last_attempt,true)||'Never'}; last successful: {dateLabel(source.last_success,true)||'Never'}.</span>
          {source.terms_url&&<> <a href={cleanExternalUrl(source.terms_url)} target="_blank" rel="noopener noreferrer">Publisher terms</a></>}
        </li>)}</ul></details>
      </section>}
    <p className="news-disclaimer">ThreatChronicle stores limited feed metadata only. Publisher access, rights and feed availability can change; consult the original source for context.</p>
    <p><Link to="/chronicle">Browse verified cyberattack investigations →</Link></p>
  </>
}
