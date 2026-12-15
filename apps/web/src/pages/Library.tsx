import {useState} from 'react'
import {useQuery,useQueryClient} from '@tanstack/react-query'
import {Link,useSearchParams} from 'react-router-dom'
import {Database,Download,ExternalLink,Trash2} from 'lucide-react'
import {Button,EmptyState,ErrorState,Loading} from '../components/ui'
import {entries,clear,remove,download,savedIncidents,removeIncident,savedNews,removeNews,type Collection} from '../services/library'
import {dateLabel,safeUrl,titleFor} from '../lib/evidence'
import {CaseContent} from './Case'
import {ResearchHeader} from '../components/ResearchDesign'

function filterEntries<T extends {time:string}>(rows:T[]|undefined,label:(row:T)=>string,term:string,sort:string){
  return (rows||[]).filter(row=>label(row).toLowerCase().includes(term.trim().toLowerCase())).sort((a,b)=>
    sort==='title'?label(a).localeCompare(label(b)):sort==='oldest'?a.time.localeCompare(b.time):b.time.localeCompare(a.time))
}

export default function Library(){
  const [params,set]=useSearchParams()
  const incidentMode=params.get('tab')==='incidents'
  const newsMode=params.get('tab')==='news'
  const name:Collection=params.get('tab')==='history'?'history':'saved'
  const client=useQueryClient()
  const q=useQuery({queryKey:['library',name],queryFn:()=>entries(name),enabled:!incidentMode&&!newsMode})
  const incidentQuery=useQuery({queryKey:['incident-library'],queryFn:savedIncidents,enabled:incidentMode})
  const newsQuery=useQuery({queryKey:['library','news-saved'],queryFn:savedNews,enabled:newsMode})
  const [message,setMessage]=useState('')
  const [term,setTerm]=useState('')
  const [sort,setSort]=useState('newest')
  async function change(id?:string){
    if(!id&&!window.confirm('Clear all '+name+' entries on this browser?'))return
    try{
      if(id)await remove(name,id);else await clear(name)
      await client.invalidateQueries({queryKey:['library',name]})
      setMessage('Library updated.')
    }catch{setMessage('Changes could not be written to browser storage.')}
  }
  async function changeIncident(id?:string){
    if(!id&&!window.confirm('Clear saved incidents from this browser?'))return
    try{
      if(id)await removeIncident(id)
      else for(const row of incidentQuery.data||[])await removeIncident(row.id)
      await client.invalidateQueries({queryKey:['incident-library']})
      setMessage('Saved incidents updated.')
    }catch{setMessage('Saved incidents could not be changed in browser storage.')}
  }
  async function changeNews(id:string){
    try{
      await removeNews(id)
      await client.invalidateQueries({queryKey:['library','news-saved']})
      setMessage('Saved article removed.')
    }catch{setMessage('Saved article could not be removed from browser storage.')}
  }
  async function clearNews(){
    if(!window.confirm('Clear saved news headlines from this browser?'))return
    try{
      for(const row of newsQuery.data||[])await removeNews(row.id)
      await client.invalidateQueries({queryKey:['library','news-saved']})
      setMessage('Saved headlines cleared.')
    }catch{setMessage('Saved headlines could not be cleared from browser storage.')}
  }
  const snapshot=!incidentMode&&!newsMode&&q.data?.find(row=>row.id===params.get('case'))
  if(snapshot)return <><Link className="back" to={'/library?tab='+name}>← Return to library</Link><CaseContent record={snapshot.record} snapshot/></>
  const itemCount=incidentMode?incidentQuery.data?.length:newsMode?newsQuery.data?.length:q.data?.length
  const exportEntries=incidentMode?incidentQuery.data:newsMode?newsQuery.data:q.data
  const collection=incidentMode?'incidents':newsMode?'news':name
  const newsRows=filterEntries(newsQuery.data,row=>row.record.title+' '+row.record.publisher,term,sort)
  const incidentRows=filterEntries(incidentQuery.data,row=>row.record.title,term,sort)
  const vulnerabilityRows=filterEntries(q.data,row=>row.id+' '+titleFor(row.record),term,sort)
  const displayed=incidentMode?incidentRows:newsMode?newsRows:vulnerabilityRows
  return <><ResearchHeader label="Personal archive" title="Saved Research">Browse, search and export the vulnerabilities, publisher headlines and investigations saved on this device.</ResearchHeader>
    <aside className="library-note"><Database size={16} aria-hidden="true"/><span><strong>Browser-local storage.</strong> Entries stay on this device and are not backed up or synchronized to an account.</span></aside>
    <div className="results-bar"><div className="tabs">{(['saved','news','history','incidents'] as const).map(key=><button aria-pressed={incidentMode?key==='incidents':newsMode?key==='news':name===key} key={key} onClick={()=>set({tab:key})}>
      {key==='saved'?'Saved vulnerabilities':key==='news'?'Cybersecurity news':key==='history'?'Reading history':'Saved cyberattacks'}</button>)}</div>
      <div><Button disabled={!itemCount} onClick={()=>download(new Blob([JSON.stringify({collection,exported:new Date().toISOString(),entries:exportEntries},null,2)],{type:'application/json'}),'threatchronicle-'+collection+'.json')}><Download size={14}/>Export</Button>
        <Button disabled={!itemCount} onClick={()=>incidentMode?changeIncident():newsMode?clearNews():change()}>Clear</Button></div></div>
    <div className="workspace-actions library-tools"><label>Search saved research<input type="search" value={term} onChange={event=>setTerm(event.target.value)}/></label>
      <label>Order<select value={sort} onChange={event=>setSort(event.target.value)}><option value="newest">Recently saved</option><option value="oldest">Oldest saved</option><option value="title">Title or identifier</option></select></label></div>
    {itemCount&&!displayed.length?<EmptyState title="No matching saved research"/>:newsMode?
      newsQuery.error?<ErrorState error={newsQuery.error} retry={()=>newsQuery.refetch()}/>:!newsQuery.data?<Loading/>:!newsQuery.data.length?
        <EmptyState title="No saved news headlines" action={<Link to="/news">Browse Cybersecurity News →</Link>}>Save a headline from the Cybersecurity News archive to keep it on this device.</EmptyState>:
        <div className="feed">{newsRows.map(row=><article key={row.id}><div className="feed-top">{safeUrl(row.record.canonical_url)?<a href={safeUrl(row.record.canonical_url)!} target="_blank" rel="noopener noreferrer">{row.record.title}<ExternalLink size={14}/></a>:<span>{row.record.title}</span>}
          <button className="icon" aria-label={'Remove '+row.record.title} onClick={()=>changeNews(row.id)}><Trash2/></button></div>
          <small>{row.record.publisher} · {dateLabel(row.record.published_at)} · Saved {dateLabel(row.time,true)}</small></article>)}</div>:
      incidentMode?
      incidentQuery.error?<ErrorState error={incidentQuery.error} retry={()=>incidentQuery.refetch()}/>:!incidentQuery.data?<Loading/>:!incidentQuery.data.length?
        <EmptyState title="No saved incidents" action={<Link to="/chronicle">Browse the incident archive →</Link>}>Use “Save for later” on a Cyberattack investigation.</EmptyState>:
        <div className="feed">{incidentRows.map(row=><article key={row.id}><div className="feed-top"><Link to={'/incidents/'+row.record.slug} className="code">{row.record.title}</Link>
          <button className="icon" aria-label={'Remove '+row.record.title} onClick={()=>changeIncident(row.id)}><Trash2/></button></div>
          <p>{row.record.editorial_summary}</p><small>Saved snapshot · {dateLabel(row.time,true)}</small></article>)}</div>:
      q.error?<ErrorState error={q.error} retry={()=>q.refetch()}/>:!q.data?<Loading/>:!q.data.length?
        <EmptyState title={name==='saved'?'No saved vulnerabilities':'No reading history yet'} action={<Link to="/vulnerabilities">Browse vulnerabilities →</Link>}>{name==='saved'?'Choose “Save for later” on a vulnerability to keep a snapshot.':'Open a vulnerability to start a reading history.'}</EmptyState>:
        <div className="feed">{vulnerabilityRows.map(row=><article key={row.id}><div className="feed-top"><Link to={'/library?tab='+name+'&case='+row.id} className="code">{row.id}</Link>
          <button className="icon" aria-label={'Remove '+row.id} onClick={()=>change(row.id)}><Trash2/></button></div>
          <p>{titleFor(row.record)}</p><small>Snapshot · {dateLabel(row.time,true)}</small></article>)}</div>}
    <div role="status">{message}</div>
  </>
}
