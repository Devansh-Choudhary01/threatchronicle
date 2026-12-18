import {useMemo} from 'react'
import {Link} from 'react-router-dom'
import {ArrowRight,FileSearch,ShieldAlert} from 'lucide-react'
import {useIncidents,useRecords} from '../services/api'
import {SeverityPill} from './Pills'

/* Starting points for the research tools: the newest CVEs CISA lists as exploited and the
   published case files. Every chip is a real archive record. */
export function QuickStart({title,cveHref,incidentHref}:{title:string,cveHref:(id:string)=>string,incidentHref:(slug:string)=>string}){
  const exploited=useRecords(useMemo(()=>new URLSearchParams({known:'1',sort:'published',limit:'6',page:'1',compact:'1'}),[]))
  const cases=useIncidents(useMemo(()=>new URLSearchParams({limit:'6',page:'1'}),[]))
  const cves=exploited.data?.items??[]
  const incidents=cases.data?.items??[]
  if(!cves.length&&!incidents.length)return null
  return <section className="quickstart" aria-labelledby="quickstart-title">
    <h2 id="quickstart-title">{title}</h2>
    <div className="quickstart__cols">
      {cves.length>0&&<div>
        <h3><ShieldAlert size={15} aria-hidden="true"/>Recently exploited (CISA KEV)</h3>
        <ul>{cves.map(record=><li key={record.id}><Link to={cveHref(record.id)} data-tilt="5">
          <span className="quickstart__id">{record.id}</span><SeverityPill record={record}/>
          <ArrowRight size={14} aria-hidden="true"/></Link></li>)}</ul>
      </div>}
      {incidents.length>0&&<div>
        <h3><FileSearch size={15} aria-hidden="true"/>Published case files</h3>
        <ul>{incidents.map(item=><li key={item.slug}><Link to={incidentHref(item.slug)} data-tilt="5">
          <span className="quickstart__title">{item.title.split(':')[0]}</span><span className="quickstart__meta">{item.category}</span>
          <ArrowRight size={14} aria-hidden="true"/></Link></li>)}</ul>
      </div>}
    </div>
  </section>
}
