import {useRef,useState} from 'react'
import {Link,useSearchParams} from 'react-router-dom'
import {Minus,Plus,RotateCcw} from 'lucide-react'
import {ResearchHeader} from '../components/ResearchDesign'
import {Button,EmptyState,ErrorState,Loading} from '../components/ui'
import {useEntities,useRelationships,type GraphNode} from '../services/api'
import {QuickStart} from '../components/QuickStart'
import {safeUrl} from '../lib/evidence'

const labels={documented_case_link:'Documented case links',affected_product:'Affected product configurations',
  listed_vendor:'Vendors listed in NVD configurations',nvd_reference:'NVD record references'}
const types={
  incident:['documented_case_link'],cve:['affected_product','listed_vendor','documented_case_link','nvd_reference'],
  product:['affected_product'],vendor:['listed_vendor'],
} as const
type Kind=keyof typeof types

export default function ThreatDNA(){
  const [params,setParams]=useSearchParams()
  const id=params.get('id')||params.get('incident')||''
  const kind=(params.get('kind')|| (params.has('incident')?'incident':'cve')) as Kind
  const validKind=Object.hasOwn(types,kind)
  const [searchKind,setSearchKind]=useState<Kind>(validKind?kind:'cve')
  const [draft,setDraft]=useState('')
  const [search,setSearch]=useState('')
  const [searchPage,setSearchPage]=useState(1)
  const [selected,setSelected]=useState('')
  const [zoom,setZoom]=useState(1)
  const viewport=useRef<HTMLDivElement>(null)
  const type=params.get('type')||(validKind?types[kind][0]:'')
  const page=Number(params.get('page')||'1')
  const entities=useEntities(new URLSearchParams({kind:searchKind,q:search,page:String(searchPage)}))
  const graph=useRelationships(new URLSearchParams({kind,id,type,page:String(page)}),!!id&&validKind)
  const edges=graph.data?.items||[]
  const active=edges.find(item=>item.target.id===selected)
  const height=Math.max(345,edges.length*54+30)
  function navigate(node:GraphNode){
    setSelected('')
    setZoom(1)
    setParams({kind:node.kind,id:node.id})
  }
  function show(pageNumber:number,relation=type){
    setSelected('')
    setParams({kind,id,type:relation,page:String(pageNumber)})
  }
  return <><ResearchHeader label="Relationship explorer" title="Threat DNA">Follow relationships recorded by NVD and published investigations. Select an edge to inspect its source.</ResearchHeader>
    <div className="dna-workspace">
      <aside className="workspace-panel dna-search">
        <h2>Find an entity</h2>
        <form onSubmit={event=>{event.preventDefault();setSearch(draft.trim());setSearchPage(1)}}>
          <label>Entity type<select value={searchKind} onChange={event=>{setSearchKind(event.target.value as Kind);setSearchPage(1)}}>
            <option value="cve">Vulnerability</option><option value="incident">Published investigation</option>
            <option value="vendor">Vendor</option><option value="product">Product</option>
          </select></label>
          <label>Entity search<input type="search" value={draft} maxLength={100} onChange={event=>setDraft(event.target.value)}/></label>
          <Button>Search entities</Button>
        </form>
        {entities.isError?<ErrorState error={entities.error} retry={()=>entities.refetch()}/>:entities.isPending?<Loading/>:
          <ul>{entities.data.items.map(node=><li key={node.id}><button className="text-btn" onClick={()=>navigate(node)}>{node.label}</button></li>)}</ul>}
        {entities.data&&!entities.data.items.length&&<p>No entities match this search.</p>}
        <div className="workspace-actions"><Button disabled={searchPage<=1} onClick={()=>setSearchPage(searchPage-1)}>Previous</Button>
          <Button disabled={!entities.data?.has_more} onClick={()=>setSearchPage(searchPage+1)}>More entities</Button></div>
      </aside>
      {!validKind?<EmptyState title="Choose a supported entity type"/>:!id?<QuickStart title="Trace relationships from a real record" cveHref={cve=>"/threat-dna?kind=cve&id="+cve} incidentHref={slug=>"/threat-dna?incident="+slug}/>:graph.isError?<ErrorState error={graph.error} retry={()=>graph.refetch()}/>:
        graph.data?<div className="dna-graph">
          <section className="workspace-panel" aria-label="Relationship diagram">
            <div className="workspace-actions graph-controls"><label>Relationship type<select value={type} onChange={event=>show(1,event.target.value)}>
              {(types[kind]||[]).map(relation=><option key={relation} value={relation}>{labels[relation]}</option>)}
            </select></label>
              <div className="graph-buttons"><Button aria-label="Zoom out" disabled={zoom<=.8} onClick={()=>setZoom(value=>Math.max(.8,value-.2))}><Minus size={16}/></Button>
                <Button aria-label="Zoom in" disabled={zoom>=2} onClick={()=>setZoom(value=>Math.min(2,value+.2))}><Plus size={16}/></Button>
                <Button aria-label="Reset graph view" onClick={()=>{setZoom(1);viewport.current?.scrollTo(0,0)}}><RotateCcw size={16}/></Button></div>
            </div>
            {edges.length?<div className="graph-viewport" role="region" aria-label="Relationship graph. Scroll to pan." tabIndex={0} ref={viewport}>
              <div className="graph-plot" style={{width:Math.round(zoom*100)+'%',height:Math.round(height*zoom)}}>
                <svg aria-hidden="true" viewBox={`0 0 530 ${height}`} preserveAspectRatio="none">
                  {edges.map(({target},i)=><path key={target.id} className={target.id===selected?'graph-active':''}
                    d={`M206,${height/2} C274,${height/2} 274,${35+i*54} 344,${35+i*54}`}/>)}
                </svg>
                <button className="graph-node graph-root" aria-pressed={!active} onClick={()=>setSelected('')}>{graph.data.entity.label}</button>
                {edges.map(({target},i)=><button key={target.id} className="graph-node graph-cve" style={{top:(35+i*54)/height*100+'%'}}
                  aria-pressed={target.id===selected} onClick={()=>setSelected(target.id)}>{target.label}</button>)}
              </div>
            </div>:<EmptyState title="No documented links of this type"/>}
            {(page>1||graph.data.has_more)&&<div className="workspace-actions"><Button disabled={page<=1} onClick={()=>show(page-1)}>Previous edges</Button>
              <Button disabled={!graph.data.has_more} onClick={()=>show(page+1)}>More edges</Button></div>}
          </section>
          <aside className="workspace-panel graph-evidence" aria-live="polite"><h2>{active?.target.label||graph.data.entity.label}</h2>
            {active?<><p>{labels[active.type as keyof typeof labels]}{active.status?' · '+active.status:''}</p>
              {active.claim&&<p>{active.claim}</p>}
              {active.target.path&&<p><Link to={active.target.path}>Open archive record →</Link></p>}
              {active.target.kind==='cve'&&<p><a href={'https://nvd.nist.gov/vuln/detail/'+encodeURIComponent(active.target.id)} target="_blank" rel="noreferrer">NVD vulnerability record ↗</a></p>}
              {active.target.kind==='reference'&&safeUrl(active.target.id)&&<p><a href={safeUrl(active.target.id)!} target="_blank" rel="noreferrer">Open listed reference ↗</a></p>}
              {!['reference','cve'].includes(active.target.kind)||active.target.path?<Button onClick={()=>navigate(active.target)}>Expand this entity</Button>:null}
              <h3>Relationship evidence</h3><ul>{active.sources.map(source=><li key={source.id}>{safeUrl(source.url)?
                <a href={safeUrl(source.url)!} target="_blank" rel="noreferrer">{source.source}: {source.title}</a>:source.title}</li>)}</ul>
            </>:<><p>Select a connected node for the recorded relationship and its sources.</p>
              {graph.data.entity.path&&<Link to={graph.data.entity.path}>Open archive record →</Link>}</>}
          </aside>
        </div>:<Loading/>}
    </div>
  </>
}
