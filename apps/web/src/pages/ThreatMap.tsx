import {useEffect,useMemo,useRef,useState} from 'react'
import type {EChartsOption} from 'echarts'
import {Link} from 'react-router-dom'
import {ExternalLink,RefreshCw,ShieldCheck} from 'lucide-react'
import {Button,ErrorState,Heading,LoadingSkeleton} from '../components/ui'
import {EChart,usePalette} from '../components/LiveCharts'
import {WorldThreatMap,type CountryCount} from '../components/WorldThreatMap'
import {dateLabel,nfmt,safeUrl} from '../lib/evidence'
import {shareOf,useThreatCountry,useThreatMap,useWorldShapes,type ThreatCountry,type ThreatMapOverview,type ThreatSource} from '../services/threatMap'
import '../styles/threatmap.css'

const ROSE=['#F87171','#C084FC','#F472B6','#A78BFA','#60A5FA','#38BDF8','#2DD4BF','#94A3B8','#4ADE80','#FACC15']

function Ext({href,children}:{href:string|null|undefined,children:React.ReactNode}){
  const url=href?safeUrl(href):null
  return url?<a href={url} target="_blank" rel="noopener noreferrer">{children}<ExternalLink size={12} aria-hidden="true"/></a>:<>{children}</>
}

function NotDocumented({children='Not documented in the cited sources.'}:{children?:React.ReactNode}){
  return <span className="tm-unknown">{children}</span>
}

function MalwarePanel({data}:{data:ThreatMapOverview['malware']}){
  const palette=usePalette()
  const varied=data.items.some(i=>i.count>1)
  const option=useMemo<EChartsOption>(()=>({
    tooltip:{trigger:'item',backgroundColor:palette.panel,borderColor:palette.line,textStyle:{color:palette.ink},
      formatter:(p:unknown)=>{const v=p as {name:string,value:number};return `${v.name}: ${nfmt(v.value)}`}},
    legend:{bottom:0,textStyle:{color:palette.soft,fontSize:11},itemWidth:10,itemHeight:10,icon:'circle'},
    series:[{type:'pie',roseType:'area',radius:['8%','68%'],center:['50%','42%'],
      itemStyle:{borderColor:palette.panel,borderWidth:1,borderRadius:3},label:{show:false},
      data:data.items.map((item,i)=>({name:item.name,value:item.count,itemStyle:{color:ROSE[i%ROSE.length]+'CC'}}))}]
  }),[data,palette])
  return <section className="tm-card" aria-labelledby="tm-malware">
    <h2 id="tm-malware">Most active malware</h2>
    <p className="tm-basis">{data.basis}</p>
    {!data.items.length?<NotDocumented>No malware records are available from this source yet.</NotDocumented>
      :varied?<EChart option={option} className="tm-rose" label={'Rose chart: '+data.items.map(i=>`${i.name} ${i.count}`).join(', ')}/>
      :<ol className="tm-ranked">{data.items.map(i=><li key={i.name}><span>{i.name}</span><b>{nfmt(i.count)}</b></li>)}</ol>}
    {data.source!=='threatfox'&&<p className="tm-note">Live 7-day malware activity from abuse.ch ThreatFox appears here once the operator adds a free ThreatFox Auth-Key.</p>}
  </section>
}

function VulnerabilityPanel({data}:{data:ThreatMapOverview['vulnerabilities']}){
  return <section className="tm-card" aria-labelledby="tm-vulns">
    <h2 id="tm-vulns">Most exploited vulnerabilities</h2>
    <p className="tm-basis">{nfmt(data.added)} CVEs added to CISA KEV since {dateLabel(data.since)} ({nfmt(data.ransomware_known)} with known ransomware use), ranked by FIRST EPSS exploitation probability.</p>
    {data.items.length?<ol className="tm-vulns">{data.items.map(v=><li key={v.cve}>
      <Link to={'/cve/'+v.cve}><strong>{v.cve}</strong><small>{[v.vendor,v.product].filter(Boolean).join(' · ')||'Vendor not documented'} · added {dateLabel(v.date_added)}{v.ransomware?' · ransomware':''}</small></Link>
      <b title="EPSS probability of exploitation in the next 30 days">{v.epss==null?'n/a':v.epss>=0.9995?'>99.9%':(v.epss*100).toFixed(1)+'%'}</b>
    </li>)}</ol>:<NotDocumented>No CVEs were added to the local KEV catalog in this window.</NotDocumented>}
  </section>
}

function LabelsPanel({data}:{data:ThreatMapOverview['labels']}){
  const max=Math.max(0,...data.items.map(i=>i.count))
  return <section className="tm-card" aria-labelledby="tm-labels">
    <h2 id="tm-labels">{data.source==='threatfox'?'Most active labels':'Most exploited weakness types'}</h2>
    <p className="tm-basis">{data.basis}</p>
    {data.items.length?<ul className="tm-bars">{data.items.map((item,i)=><li key={item.name}>
      <span>{item.name}{item.cwe&&<small> {item.cwe}</small>}</span>
      <i style={{width:shareOf(item.count,max)+'%',background:ROSE[i%ROSE.length]}}/><b>{nfmt(item.count)}</b>
    </li>)}</ul>:<NotDocumented>No labels are available from this source yet.</NotDocumented>}
  </section>
}

function Claims({items,empty}:{items:ThreatCountry['incidents'][number]['response'],empty:string}){
  if(!items.length)return <NotDocumented>{empty}</NotDocumented>
  return <ul className="tm-claims">{items.map(c=><li key={c.text}>{c.text} <span className={'tm-status tm-'+c.status}>{c.status}</span>
    {c.evidence.map(e=><span key={e.url} className="tm-cite"><Ext href={e.url}>{e.publisher||e.title}</Ext></span>)}</li>)}</ul>
}

function CountryPanel({iso,summary,pinned,onUnpin}:{iso:string|null,summary:CountryCount|null,pinned:boolean,onUnpin:()=>void}){
  const query=useThreatCountry(iso)
  const c=query.data
  const [showAllGroups,setShowAllGroups]=useState(false)
  const [showAllTeams,setShowAllTeams]=useState(false)
  useEffect(()=>{setShowAllGroups(false);setShowAllTeams(false)},[iso])
  if(!iso)return <aside className="tm-panel tm-panel-empty" aria-live="polite">
    <h2>Hover over a country</h2>
    <p>The country grows and this panel lists the attacks documented against it: what happened, who the sources say was behind it, how it was handled, and the response teams that handle incidents there.</p>
    <p>Click a country to keep it open, or choose one from the list.</p>
  </aside>
  const national=c?.teams.filter(t=>t.national)||[]
  const otherTeams=c?.teams.filter(t=>!t.national)||[]
  const groups=c?(showAllGroups?c.groups:c.groups.slice(0,8)):[]
  return <aside className="tm-panel" aria-live="polite" aria-busy={query.isFetching}>
    <header><div><p className="tm-kicker">{pinned?'Pinned country':'Country under cursor'}</p><h2>{c?.name||summary?.name||iso}</h2></div>
      {pinned&&<Button onClick={onUnpin}>Unpin</Button>}</header>
    {summary&&<dl className="tm-counts"><div><dt>Case files</dt><dd>{summary.incidents}</dd></div><div><dt>ATT&CK campaigns</dt><dd>{summary.campaigns}</dd></div>
      <div><dt>Reported groups</dt><dd>{summary.groups}</dd></div><div><dt>Response teams</dt><dd>{summary.teams}</dd></div></dl>}
    {query.error&&<ErrorState error={query.error} retry={()=>query.refetch()}/>}
    {!c&&!query.error&&<LoadingSkeleton label="Loading country records…" lines={4}/>}
    {c&&<>
      <section><h3>Investigated attacks</h3>
        {c.incidents.length?c.incidents.map(i=><article key={i.slug} className="tm-item">
          <h4><Link to={'/incidents/'+i.slug}>{i.title}</Link></h4>
          <p className="tm-meta">{i.category}{i.occurred?' · '+dateLabel(i.occurred):''} · ThreatChronicle case file</p>
          <p><b>What happened.</b> {i.summary}</p>
          <div><b>Who was behind it.</b> <Claims items={i.attribution} empty="Attribution is not documented in this case file."/></div>
          <div><b>How it was handled.</b> <Claims items={i.response} empty="The response is not documented in this case file."/></div>
        </article>):<NotDocumented>No published ThreatChronicle case file names this country.</NotDocumented>}
      </section>
      <section><h3>Campaigns documented by MITRE ATT&CK</h3>
        {c.campaigns.length?c.campaigns.map(k=><article key={k.id||k.name} className="tm-item">
          <h4><Ext href={k.url}>{k.name} {k.id&&<small>{k.id}</small>}</Ext></h4>
          <p className="tm-meta">{k.first_seen||k.last_seen?`Active ${dateLabel(k.first_seen)} to ${dateLabel(k.last_seen)}`:'Dates not documented'}</p>
          <p><b>What happened.</b> {k.description||<NotDocumented/>}</p>
          <p><b>Who was behind it.</b> {k.groups.length?k.groups.map((g,n)=><span key={g.id||g.name}>{n>0&&', '}<Ext href={g.url}>{g.name}</Ext></span>):<NotDocumented>ATT&CK does not attribute this campaign to a group.</NotDocumented>}</p>
          {k.software.length>0&&<p><b>Malware and tools.</b> {k.software.map(s=>s.name).join(', ')}</p>}
          <p><b>How it was handled.</b> <NotDocumented>ATT&CK does not record the response.</NotDocumented></p>
        </article>):<NotDocumented>No ATT&CK campaign description names this country as a target.</NotDocumented>}
      </section>
      <section><h3>Threat groups reported to target {c.name}</h3>
        <p className="tm-basis">Suspected victim countries from the CFR Cyber Operations Tracker, as published in the MISP galaxy. These are reported suspicions, not confirmed attributions.</p>
        {c.groups.length?<><ul className="tm-groups">{groups.map(g=><li key={g.uuid||g.name}>
          <strong>{g.name}</strong>{g.synonyms.length>0&&<small> also {g.synonyms.slice(0,3).join(', ')}</small>}
          <p className="tm-meta">{g.incident_type||'Activity type not documented'} · suspected sponsor or origin: {g.sponsor||g.origin_name||'not documented'}{g.target_categories.length?' · targets '+g.target_categories.join(', ').toLowerCase():''}</p>
          {g.description&&<p>{g.description}</p>}
          {g.refs.length>0&&<p className="tm-refs">{g.refs.slice(0,3).map(r=><span key={r} className="tm-cite"><Ext href={r}>{new URL(r).hostname.replace(/^www\./,'')}</Ext></span>)}</p>}
        </li>)}</ul>
        {c.groups.length>8&&<Button onClick={()=>setShowAllGroups(v=>!v)}>{showAllGroups?'Show fewer groups':`Show all ${c.groups.length} groups`}</Button>}</>
        :<NotDocumented>No group in the MISP galaxy lists this country as a suspected victim.</NotDocumented>}
      </section>
      <section><h3><ShieldCheck size={16} aria-hidden="true"/> Cybersecurity response teams</h3>
        <p className="tm-basis">Members of FIRST, the global forum of incident response teams. A team is marked national only when its own FIRST listing names a national or government role; FIRST does not certify this.</p>
        {national.map(t=><article key={t.team} className="tm-team is-national">
          <h4><Ext href={t.website}>{t.team_full||t.team}</Ext> <span className="tm-badge">National or government role</span></h4>
          {t.host&&<p className="tm-meta">{t.host}</p>}
          {t.constituency&&<p>{t.constituency}</p>}
          <p className="tm-contact">{t.email&&<a href={'mailto:'+t.email}>{t.email}</a>}{t.emergency_phone&&<span>Emergency: {t.emergency_phone}</span>}<Ext href={t.directory_url}>FIRST listing</Ext></p>
        </article>)}
        {!national.length&&<NotDocumented>No FIRST listing for {c.name} names a national or government CSIRT role. The country may still have a national team that is not a FIRST member.</NotDocumented>}
        {otherTeams.length>0&&<><p className="tm-meta">{otherTeams.length} other FIRST member team{otherTeams.length===1?'':'s'} in {c.name} (sector, company, university or product teams).</p>
          {showAllTeams&&<ul className="tm-team-list">{otherTeams.map(t=><li key={t.team}><Ext href={t.website||t.directory_url}>{t.team_full||t.team}</Ext>{t.type&&<small> {t.type}</small>}</li>)}</ul>}
          <Button onClick={()=>setShowAllTeams(v=>!v)}>{showAllTeams?'Hide other teams':'Show other teams'}</Button></>}
      </section>
    </>}
  </aside>
}

function SourceLedger({sources,archive}:{sources:ThreatSource[],archive:ThreatMapOverview['archive_sources']}){
  return <section className="tm-sources" aria-labelledby="tm-sources"><h2 id="tm-sources">Sources and freshness</h2>
    <p>This page refreshes every five minutes. Each source is re-downloaded on its own schedule; a failed download keeps the previous snapshot, so dates below show how current each part is. These are documented reports, not live network telemetry: the map shows where sources record targeting, not every attack that happened.</p>
    <ul>
      {sources.map(s=><li key={s.id}><Ext href={s.url}>{s.name}</Ext>
        <span className={'tm-state tm-state-'+s.status}>{s.status==='not_configured'?'Not configured':s.status==='ok'?'Current':s.status==='failed'?'Last update failed':'Waiting for first download'}</span>
        <small>{s.last_success?'Updated '+dateLabel(s.last_success,true):'Never downloaded'} · checked every {s.refresh_hours<24?s.refresh_hours+' h':s.refresh_hours/24+' days'}{s.version?' · version '+s.version:''}{s.detail?' · '+s.detail:''} · {s.terms}</small></li>)}
      <li><Link to="/sources">CISA KEV and FIRST EPSS</Link><span className="tm-state tm-state-ok">Archive</span>
        <small>KEV updated {dateLabel(archive.kev_last_success,true)} · EPSS updated {dateLabel(archive.epss_last_success,true)}</small></li>
      <li><Link to="/chronicle">ThreatChronicle case files</Link><span className="tm-state tm-state-ok">Archive</span><small>Published investigations with cited evidence for each claim.</small></li>
    </ul>
    <p className="tm-note">Map shapes: Natural Earth (public domain). Country borders and names are shown for orientation and do not imply a position on disputed territories.</p>
  </section>
}

export default function ThreatMap(){
  const overview=useThreatMap()
  const shapes=useWorldShapes()
  const [hovered,setHovered]=useState<string|null>(null)
  const [pinned,setPinned]=useState<string|null>(null)
  const [shown,setShown]=useState<string|null>(null)
  const timer=useRef<number>(0)
  // Wait briefly before loading a hovered country so sweeping the cursor does not request every country it crosses.
  useEffect(()=>{
    window.clearTimeout(timer.current)
    const next=hovered||pinned
    timer.current=window.setTimeout(()=>setShown(next),hovered?180:0)
    return ()=>window.clearTimeout(timer.current)
  },[hovered,pinned])
  const data=overview.data
  const counts=useMemo<Record<string,CountryCount>>(()=>Object.fromEntries((data?.countries||[]).map(c=>[c.iso,c])),[data])
  const listed=useMemo(()=>[...(shapes.data?.countries||[])].sort((a,b)=>(counts[a.iso]?.name||a.name).localeCompare(counts[b.iso]?.name||b.name)),[shapes.data,counts])
  const top=data?.countries.filter(c=>c.documented>0).slice(0,8)||[]
  return <div className="tm-page">
    <Heading label="Threat map" title="Global attack activity">Exploited vulnerabilities, active malware and the countries that public sources document as targets, with the groups behind attacks, how they were handled and the teams that respond.</Heading>
    <div className="tm-toolbar">
      <p>{data?<>Snapshot built {dateLabel(data.generated,true)}. Updates automatically.</>:'Loading the latest snapshot…'}</p>
      <Button disabled={overview.isFetching} onClick={()=>overview.refetch()}><RefreshCw size={14} aria-hidden="true"/>Refresh</Button>
    </div>
    {overview.error&&<ErrorState error={overview.error} retry={()=>overview.refetch()}/>}
    {data&&<div className="tm-grid">
      <MalwarePanel data={data.malware}/>
      <VulnerabilityPanel data={data.vulnerabilities}/>
      <LabelsPanel data={data.labels}/>
    </div>}
    {!data&&!overview.error&&<LoadingSkeleton label="Loading threat data…" lines={6}/>}
    <section className="tm-world" aria-labelledby="tm-world-title">
      <div className="tm-world-head"><h2 id="tm-world-title">Targeted countries</h2>
        <label>Choose a country <select value={pinned||''} onChange={e=>setPinned(e.target.value||null)}>
          <option value="">None selected</option>
          {listed.map(c=><option key={c.iso} value={c.iso}>{counts[c.iso]?.name||c.name}{counts[c.iso]?.documented?` (${counts[c.iso].documented})`:''}</option>)}
        </select></label></div>
      <p className="tm-basis">Shading counts documented records per country: published case files, MITRE ATT&CK campaigns whose description names the country as a target, and groups the CFR tracker lists as targeting it. It reflects public reporting, which is uneven across countries.</p>
      <div className="tm-world-body">
        {shapes.data?<WorldThreatMap map={shapes.data} counts={counts} active={hovered||pinned} pinned={pinned}
          ready={!!data} onHover={setHovered} onSelect={iso=>setPinned(p=>p===iso?null:iso)}/>
          :shapes.error?<ErrorState error={shapes.error} retry={()=>shapes.refetch()} title="The map could not load"/>:<LoadingSkeleton label="Loading map…"/>}
        <CountryPanel iso={shown} summary={shown?counts[shown]||null:null} pinned={!!pinned&&shown===pinned} onUnpin={()=>setPinned(null)}/>
      </div>
      {top.length>0&&<div className="tm-top"><h3>Most documented</h3><ol>{top.map(c=><li key={c.iso}><button type="button" onClick={()=>setPinned(c.iso)}>{c.name}<b>{c.documented}</b></button></li>)}</ol></div>}
    </section>
    {data&&<SourceLedger sources={data.sources} archive={data.archive_sources}/>}
  </div>
}
