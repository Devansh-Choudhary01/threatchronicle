import {useEffect,useMemo,useRef,useState,type ReactNode} from 'react'
import {Link,useSearchParams} from 'react-router-dom'
import {flexRender,getCoreRowModel,useReactTable,type ColumnDef} from '@tanstack/react-table'
import {ChevronLeft,ChevronRight,LayoutList,Search,SlidersHorizontal,Table2} from 'lucide-react'
import * as Dialog from '@radix-ui/react-dialog'
import {useCategories,useOverview,useRecords,cveId,type Summary} from '../services/api'
import {Button,EmptyState,ErrorState,Loading,SeverityBadge,SourceStatus,VulnerabilityCard} from '../components/ui'
import {dateLabel,excerpt,nfmt,probability} from '../lib/evidence'
import {ResearchHeader} from '../components/ResearchDesign'
import SeverityDistribution from '../components/SeverityDistribution'
import Trend from '../components/Trend'

/** Wraps each case-insensitive match of the search term in <mark>. */
export function highlight(text:string,term:string):ReactNode{
  const t=term.trim()
  if(t.length<2)return text
  const parts=text.split(new RegExp('('+t.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')+')','ig'))
  return parts.map((part,i)=>i%2?<mark key={i}>{part}</mark>:part)
}
const columnsFor=(q:string):ColumnDef<Summary>[]=>[
  {header:'Identifier',accessorKey:'id',cell:({row:{original:r}})=><Link className="code" to={'/cve/'+r.id}>{highlight(r.id,q)}</Link>},
  {header:'Description',accessorKey:'description',cell:info=>highlight(excerpt(String(info.getValue()),120),q)||'Unavailable'},
  {header:'Severity',accessorKey:'severity',cell:info=><SeverityBadge value={String(info.getValue())}/>},
  {header:'CVSS',accessorKey:'score',cell:info=>info.getValue()===null?'Unavailable':String(info.getValue())},
  {header:'EPSS',id:'epss',cell:({row})=><span className="epss-value">{probability(row.original.epss?.score)}<small>{dateLabel(row.original.epss?.date)}</small></span>},
  {header:'KEV',accessorKey:'known',cell:info=>info.getValue()?'CISA KEV':'Not in local KEV'},
  {header:'Published',accessorKey:'published',cell:info=>dateLabel(info.getValue() as string)},
  {header:'Modified',accessorKey:'modified',cell:info=>dateLabel(info.getValue() as string)}
]
function RecordTable({items,q}:{items:Summary[],q:string}){
  const columns=useMemo(()=>columnsFor(q),[q])
  const table=useReactTable({data:items,columns,getCoreRowModel:getCoreRowModel()})
  return <div className="table-scroll" tabIndex={0} role="region" aria-label="Vulnerability results"><table><caption className="visually-hidden">Indexed vulnerability records and available source scores</caption><thead>{table.getHeaderGroups().map(group=><tr key={group.id}>{group.headers.map(h=><th scope="col" key={h.id}>{flexRender(h.column.columnDef.header,h.getContext())}</th>)}</tr>)}</thead>
  <tbody>{table.getRowModel().rows.map(row=><tr key={row.id}>{row.getVisibleCells().map(cell=><td key={cell.id}>{flexRender(cell.column.columnDef.cell,cell.getContext())}</td>)}</tr>)}</tbody></table></div>
}
function QueryInput({initial,onSearch}:{initial:string,onSearch:(v:string)=>void}){
  const [draft,setDraft]=useState(initial)
  const action=useRef(onSearch)
  action.current=onSearch
  useEffect(()=>{
    if(draft===initial)return
    const timer=setTimeout(()=>action.current(draft),300)
    return ()=>clearTimeout(timer)
  },[draft,initial])
  return <label className="search-field"><Search size={17}/><input aria-label="Search ID or description" placeholder="Search ID or description" maxLength={150} value={draft} onChange={e=>setDraft(e.target.value)}/></label>
}
export default function Explorer(){
  const [params,set]=useSearchParams()
  const update=(fields:Record<string,string>,replace=false)=>{
    const next=new URLSearchParams(params)
    if(fields.year){next.delete('start');next.delete('end')}
    if(fields.start||fields.end)next.delete('year')
    if(!('view' in fields)&&!('page'in fields))next.delete('page')
    for(const [k,v] of Object.entries(fields)){if(v)next.set(k,v);else next.delete(k)}
    set(next,{replace})
  }
  const term=params.get('q')||''
  const sort=params.get('sort')||(term?'relevance':'published')
  const query=useMemo(()=>{const next=new URLSearchParams(params);if(!next.get('sort')&&term)next.set('sort','relevance');return next},[params,term])
  const ranked=useRecords(query)
  // An API started before "relevance" existed rejects it; fall back to the default order instead of failing.
  const implicit=!params.get('sort')&&!!term
  const fallback=useRecords(params,implicit&&!!ranked.error)
  const records=implicit&&ranked.error?fallback:ranked
  const categories=useCategories()
  const overview=useOverview()
  const [showOverview,setShowOverview]=useState(()=>matchMedia('(min-width: 741px)').matches)
  const [narrow,setNarrow]=useState(()=>!matchMedia('(min-width: 741px)').matches)
  useEffect(()=>{
    const desktop=matchMedia('(min-width: 741px)')
    const resize=()=>{setShowOverview(desktop.matches);setNarrow(!desktop.matches)}
    desktop.addEventListener('change',resize)
    return ()=>desktop.removeEventListener('change',resize)
  },[])
  const p=params.get('q')||''
  // Phones get the card list by default; the wide table only when asked for.
  const list=params.get('view')?params.get('view')==='list':narrow
  const data=records.data
  const advanced=['start','end','vendor','product','cwe'] as const
  const stats=overview.data?.stats
  const nvd=overview.data?.sources.find(source=>source.name==='NVD')
  return <><ResearchHeader label="Vulnerability Explorer" title="Vulnerabilities">Search disclosures and filter indexed evidence by severity, exploitation status, date and affected product.</ResearchHeader>
    <section className="filter-panel" aria-label="Search filters"><div className="filter-row"><QueryInput key={p} initial={p} onSearch={q=>update({q},true)}/>
    <label>Severity<select value={params.get('severity')||''} onChange={e=>update({severity:e.target.value})}><option value="">All severities</option>{['CRITICAL','HIGH','MEDIUM','LOW','NONE','UNSCORED'].map(s=><option key={s}>{s}</option>)}</select></label>
    <label>Sort by<select value={sort} onChange={e=>update({sort:e.target.value})}>{[['relevance','Best match'],['published','Newest published'],['oldest','Oldest published'],['modified','Recently modified'],['score','Highest CVSS']].map(([v,t])=><option value={v} key={v}>{t}</option>)}</select></label>
    <label>Category<select value={params.get('category')||''} onChange={e=>update({category:e.target.value})}><option value="">All categories</option>{categories.data?.vulnerabilities.map(row=><option key={row.category}>{row.category}</option>)}</select></label>
    <label>Year<select value={params.get('year')||''} onChange={e=>update({year:e.target.value})}><option value="">All years</option>{overview.data?.coverage.by_year.map(row=><option key={row.year} value={row.year}>{row.year}</option>)}</select></label>
    <label className="check"><input type="checkbox" checked={params.get('known')==='1'} onChange={e=>update({known:e.target.checked?'1':''})}/> KEV only</label>
    <label className="check"><input type="checkbox" checked={params.get('important')==='1'} onChange={e=>update({important:e.target.checked?'1':''})}/> Important (KEV or critical)</label></div>
    <Dialog.Root><Dialog.Trigger asChild><Button><SlidersHorizontal size={14}/> Advanced filters</Button></Dialog.Trigger>
      <Dialog.Portal><Dialog.Overlay className="command-overlay"/><Dialog.Content className="filter-drawer">
        <Dialog.Title>Advanced filters</Dialog.Title><Dialog.Description>Filter by publication date, CPE or CWE.</Dialog.Description>
        <form className="advanced" key={advanced.map(k=>params.get(k)).join('|')} onSubmit={e=>{e.preventDefault();const form=new FormData(e.currentTarget);update(Object.fromEntries(advanced.map(k=>[k,String(form.get(k)||'').trim()])))}}>
          {advanced.map((k,i)=><label key={k}>{['Published from','Published through','CPE vendor (exact)','CPE product (exact)','CWE identifier'][i]}<input type={i<2?'date':'text'} maxLength={150} name={k} pattern={k==='cwe'?'[Cc][Ww][Ee]-[0-9]+':undefined} defaultValue={params.get(k)||''}/></label>)}
          <Button variant="primary">Apply filters</Button>
        </form><Dialog.Close asChild><Button>Close filters</Button></Dialog.Close>
      </Dialog.Content></Dialog.Portal>
    </Dialog.Root></section>
    <div className="results-bar" id="vulnerability-results"><span role="status">{data?nfmt(data.total)+' matching records':'Search results'}</span><div>{params.size>0&&<button className="text-btn" onClick={()=>set({})}>Reset</button>}<button className="icon" aria-label="Table view" aria-pressed={!list} onClick={()=>update({view:'table'})}><Table2/></button><button className="icon" aria-label="Editorial list view" aria-pressed={list} onClick={()=>update({view:'list'})}><LayoutList/></button></div></div>
    {records.error?<ErrorState error={records.error} retry={()=>records.refetch()}/>:!data?<Loading/>:!data.items.length?<EmptyState title="No matching records" action={cveId.test(p.toUpperCase())&&<Link to={'/cve/'+p.toUpperCase()}>Look up {p.toUpperCase()} at NVD →</Link>}>Adjust the filters or search another term.</EmptyState>:list?<div className="feed">{data.items.map((r,index)=><VulnerabilityCard key={r.id} record={r} index={index}/>)}</div>:<RecordTable items={data.items} q={p}/>}
    {data&&<div className="pager"><Button disabled={data.page<=1} onClick={()=>update({page:String(data.page-1)})}><ChevronLeft size={15}/>Previous</Button><span>Page {data.page} of {Math.max(1,Math.ceil(data.total/data.limit))}</span><Button disabled={data.page*data.limit>=data.total} onClick={()=>update({page:String(data.page+1)})}>Next<ChevronRight size={15}/></Button></div>}
    <details aria-label="Vulnerability archive overview" className="archive-overview" open={showOverview}
      onToggle={event=>setShowOverview(event.currentTarget.open)}>
      <summary>Archive overview and charts</summary>
      <div className="archive-readouts">
        <a href="#vulnerability-results"><span>Indexed CVEs</span><strong>{stats?nfmt(stats.indexed):'—'}</strong></a>
        <Link to="/vulnerabilities?severity=CRITICAL#vulnerability-results"><span>Critical severity</span><strong>{stats?nfmt(stats.critical):'—'}</strong></Link>
        <Link to="/vulnerabilities?known=1#vulnerability-results"><span>Indexed CISA KEV</span><strong>{stats?nfmt(stats.known_indexed):'—'}</strong></Link>
        <div><span>EPSS coverage</span><strong>{stats?nfmt(stats.epss_scored):'—'}</strong>
          {stats&&stats.indexed>0&&<progress max={stats.indexed} value={stats.epss_scored} aria-label="Indexed records with EPSS scores"/>}</div>
      </div>
      <div className="archive-source">{nvd&&<><span>NVD last successful refresh</span><SourceStatus source={nvd}/></>}<Link to="/sources">Coverage and sources</Link></div>
      {overview.error?<ErrorState error={overview.error} retry={()=>overview.refetch()}/>:overview.data?<div className="explorer-charts">
        <section className="trend"><div className="kicker">Archive-wide distribution</div><h2>Severity</h2>
          <SeverityDistribution counts={overview.data.severity} onSelect={severity=>update({severity})}/>
          <div className="severity-controls" aria-label="Filter by severity">{Object.entries(overview.data.severity).map(([severity,count])=>
            <button key={severity} className="text-btn" aria-pressed={params.get('severity')===severity} onClick={()=>update({severity})}>{severity} {nfmt(count)}</button>)}</div>
        </section>
        <Trend trend={overview.data.trend}/>
      </div>:<Loading/>}
    </details></>
}
