import type {Summary} from '../services/api'

/** Severity chip with the CVSS score, or "Not scored" when NVD has not assessed the CVE yet. */
export function SeverityPill({record}:{record:Pick<Summary,'severity'|'score'>}){
  const sev=(record.severity||'UNSCORED').toUpperCase()
  return <span className={'hx-pill hx-sev-'+sev.toLowerCase()}>{sev==='UNSCORED'||record.score==null?'Not scored':`${sev} ${record.score.toFixed(1)}`}</span>
}

/** FIRST EPSS probability as a number plus a small bar. */
export function Epss({record}:{record:Pick<Summary,'epss'>}){
  if(!record.epss)return <span className="hx-muted">Not scored</span>
  const pct=record.epss.score*100
  return <span className="hx-epss" title={`EPSS ${pct.toFixed(2)}% · percentile ${(record.epss.percentile*100).toFixed(1)}%`}>
    <b>{pct>=10?pct.toFixed(0):pct.toFixed(1)}%</b><i><span style={{width:Math.max(2,pct)+'%'}}/></i>
  </span>
}
