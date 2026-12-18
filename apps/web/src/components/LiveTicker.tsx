import {useEffect,useState} from 'react'
import {Link} from 'react-router-dom'
import {useNewsCoverage,useOverview} from '../services/api'
import {sourceStatus} from '../lib/presentation'
import {nfmt} from '../lib/evidence'

export function relativeTime(iso:string|null|undefined,now:number){
  const time=iso?Date.parse(iso):NaN
  if(!Number.isFinite(time))return 'not yet'
  const minutes=Math.max(0,Math.round((now-time)/60000))
  if(minutes<1)return 'just now'
  if(minutes<60)return minutes+' min ago'
  const hours=Math.round(minutes/60)
  if(hours<48)return hours+' h ago'
  return Math.round(hours/24)+' days ago'
}

const LABELS:Record<string,string>={'NVD':'NVD','CISA KEV':'CISA KEV','FIRST EPSS':'FIRST EPSS'}

/** Live strip of real source freshness, read from /api/overview and /api/news/coverage. */
export function LiveTicker(){
  const overview=useOverview()
  const news=useNewsCoverage()
  const [now,setNow]=useState(()=>Date.now())
  useEffect(()=>{const id=window.setInterval(()=>setNow(Date.now()),30_000);return ()=>window.clearInterval(id)},[])
  const sources=(overview.data?.sources??[]).filter(source=>LABELS[source.name])
  const items=sources.map(source=>{
    const state=sourceStatus(source,now)
    const extra=source.name==='CISA KEV'&&overview.data?` · ${nfmt(overview.data.stats.kev_catalog)} entries`:''
    return {key:source.name,tone:state.tone,text:`${LABELS[source.name]} updated ${relativeTime(source.last_success,now)}${extra}`}
  })
  if(news.data)items.push({key:'news',tone:sourceStatus({status:'ok',last_success:news.data.latest_retrieval},now).tone,
    text:`News ${nfmt(news.data.total)} headlines · retrieved ${relativeTime(news.data.latest_retrieval,now)}`})
  const content=overview.isPending?<span className="live-ticker__item"><i className="tone-pending" aria-hidden="true"/>Checking sources…</span>:
    overview.isError?<span className="live-ticker__item"><i className="tone-failed" aria-hidden="true"/>Source status unavailable</span>:
    items.map(item=><span className="live-ticker__item" key={item.key}><i className={'tone-'+item.tone} aria-hidden="true"/>{item.text}</span>)
  return <div className="live-ticker" role="status" aria-label="Data source freshness">
    <div className="shell live-ticker__row">
      <div className="live-ticker__track"><div className="live-ticker__strip">
        <span className="live-ticker__group">{content}</span>
        {/* Copy used only by the light theme's looping tape; hidden from assistive technology. */}
        <span className="live-ticker__group live-ticker__copy" aria-hidden="true">{content}</span>
      </div></div>
      <Link className="live-ticker__link" to="/sources">Source status</Link>
    </div>
  </div>
}
