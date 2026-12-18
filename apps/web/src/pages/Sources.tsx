import {RefreshCw} from 'lucide-react'
import {Link} from 'react-router-dom'
import {Button,ErrorState,Heading,Loading,SourceStatus} from '../components/ui'
import AnnualCoverageChart from '../components/AnnualCoverageChart'
import {TextShimmer} from '../components/TextShimmer'
import {useOverview} from '../services/api'
import {dateLabel,nfmt} from '../lib/evidence'
import {SiteLogo} from '../components/Thumb'

const providers:Record<string,[string,string]>={
  NVD:['NIST National Vulnerability Database','https://nvd.nist.gov/'],
  'NVD historical':['NIST National Vulnerability Database · historical imports','https://nvd.nist.gov/'],
  'CISA KEV':['CISA Known Exploited Vulnerabilities','https://www.cisa.gov/known-exploited-vulnerabilities-catalog'],
  'FIRST EPSS':['FIRST Exploit Prediction Scoring System','https://www.first.org/epss/']
}
function bytesLabel(bytes:number){
  if(bytes<1024)return bytes+' B'
  const units=['KiB','MiB','GiB','TiB']
  let value=bytes/1024,index=0
  while(value>=1024&&index<units.length-1){value/=1024;index++}
  return value.toLocaleString('en-US',{maximumFractionDigits:1})+' '+units[index]
}
export default function Sources(){
  const query=useOverview()
  const o=query.data
  return <><Heading label="Provenance" title="Data transparency">Provider status, synchronization history and the boundaries of local coverage.</Heading>
    <div className="section-title"><h2>Source ledger</h2><Button disabled={query.isFetching} onClick={()=>query.refetch()}><RefreshCw size={14}/>Refresh status</Button></div>
    {query.error&&<ErrorState error={query.error} retry={()=>query.refetch()}/>}
    {o?<><p>{o.syncing?<TextShimmer>Recent synchronization is running.</TextShimmer>:'Showing the last committed source data.'}</p><div className="ledger">{o.sources.map(s=><article key={s.name}><div className="feed-top"><h3 className="tc-titled"><SiteLogo site={providers[s.name]?.[1]} name={s.name}/>{s.name}</h3><SourceStatus source={s}/></div>
      <a href={providers[s.name]?.[1]} target="_blank" rel="noopener noreferrer">{providers[s.name]?.[0]||s.name} ↗</a>
      <dl><dt>Last attempt</dt><dd>{dateLabel(s.last_attempt,true)}</dd><dt>Last success</dt><dd>{dateLabel(s.last_success,true)}</dd><dt>Last successful count</dt><dd>{s.processed==null?'Unavailable':nfmt(s.processed)}</dd></dl><p>{s.detail}</p></article>)}</div>
    <section className="prose"><h2>Local coverage</h2><p>{nfmt(o.stats.indexed)} indexed records, {nfmt(o.stats.cvss_scored)} with CVSS scores, {nfmt(o.stats.epss_scored)} with EPSS scores, and {nfmt(o.stats.known_indexed)} matching the local KEV catalog. Publication dates span {dateLabel(o.coverage.earliest)} to {dateLabel(o.coverage.latest)}. {o.scope} These local counts are not global vulnerability totals.</p>
    <h3>Indexed records by publication year</h3>{o.coverage.by_year.length?<><AnnualCoverageChart rows={o.coverage.by_year}/><div className="table-scroll" tabIndex={0} role="region" aria-label="Indexed coverage by publication year"><table><thead><tr><th>Year</th><th>Indexed CVEs</th><th>CVSS scored</th><th>EPSS scored</th><th>KEV matches</th></tr></thead><tbody>{o.coverage.by_year.map(y=><tr key={y.year}><th scope="row">{y.year}</th><td>{nfmt(y.indexed)}</td><td>{nfmt(y.scored)}</td><td>{nfmt(y.epss)}</td><td>{nfmt(y.kev)}</td></tr>)}</tbody></table></div></>:<p>Year-level coverage is unavailable because no records have a valid publication year.</p>}
    <h3>Database storage</h3><p>Total local storage: {bytesLabel(o.coverage.storage.total_bytes)} (database {bytesLabel(o.coverage.storage.database_bytes)}, WAL {bytesLabel(o.coverage.storage.wal_bytes)}, shared memory {bytesLabel(o.coverage.storage.shm_bytes)}).</p>
    <h3>Historical imports</h3>{o.coverage.imports.length?<ul>{o.coverage.imports.map(i=><li key={i.start+i.end}><b>{i.start} through {i.end}</b> · {i.status==='complete'||i.completed?'Complete':i.status==='paused'?'Paused':i.status==='failed'?'Failed; resumable':i.status==='interrupted'?'Interrupted; resumable':i.status==='running'?'Running':'Pending'} · {nfmt(i.processed)} provider records processed{!i.completed&&' · '+i.window+' at NVD page offset '+nfmt(i.offset)+'; total results unavailable'} · {nfmt(i.attempts)} attempts{ i.last_attempt&&' · Last attempt '+dateLabel(i.last_attempt,true)}{i.last_error&&<p>{i.last_error}</p>}</li>)}</ul>:<p>No historical date ranges have been imported. Individual case lookups can still contribute older records.</p>}
    {o.coverage.runs.length>0&&<><h3>Recent historical import attempts</h3><ul>{o.coverage.runs.map(r=><li key={r.id}>{r.start} through {r.end} · {r.status} · {nfmt(r.records)} provider records · Started {dateLabel(r.started,true)}{r.finished&&' · Finished '+dateLabel(r.finished,true)}{r.error&&<p>{r.error}</p>}</li>)}</ul></>}
    {o.coverage.failed_attempts.length>0&&<><h3>Recent failed synchronization attempts</h3><ul>{o.coverage.failed_attempts.map(a=><li key={a.id}>{a.name} · {dateLabel(a.attempted,true)} · {a.detail||'Failure details unavailable.'}</li>)}</ul></>}
    <h2>Synchronization methodology</h2><p>The initial recent import uses publication dates. Later runs follow NVD modification timestamps with a five-minute overlap. Historical publication-date imports run separately and can resume from their last committed page. The scheduler runs every two hours while enabled. Each verified KEV catalog replaces the previous snapshot in a transaction. FIRST EPSS is checked in batches of up to 50 indexed CVEs; scores refresh after 24 hours, while records without a returned score remain unavailable.</p>
    <p>Freshness labels use the last successful local fetch. EPSS score dates and provider publication dates appear on each case file. A failed source update leaves previously committed evidence available.</p>
    <p>This product uses data from the NVD API but is not endorsed or certified by the NVD. Catalog attribution belongs to CISA. EPSS scores are provided by FIRST under its published terms. <Link to="/methodology">Read the methodology →</Link></p></section></>:!query.error&&<Loading/>}</>
}
