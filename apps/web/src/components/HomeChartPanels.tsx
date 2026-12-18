import {useState} from 'react'
import {useNavigate} from 'react-router-dom'
import {useOverview} from '../services/api'
import {EChart,severityOption,trendOption,usePalette,yearOption} from './LiveCharts'

export function TrendPanel(){
  const overview=useOverview()
  const palette=usePalette()
  const [view,setView]=useState<'days'|'years'>('days')
  const data=overview.data
  if(!data)return null
  return <div className="unfold__tabs-wrap">
    <div className="unfold__tabs" role="tablist" aria-label="Time range">
      <button type="button" role="tab" aria-selected={view==='days'} onClick={()=>setView('days')}>Last {data.trend.length} days</button>
      <button type="button" role="tab" aria-selected={view==='years'} onClick={()=>setView('years')}>By year</button>
    </div>
    {view==='days'?<EChart className="unfold__chart" label="CVEs published per day with a 7-day average" option={trendOption(palette,data.trend)}/>:
      <EChart className="unfold__chart" label="Indexed CVEs per year, with scored and CISA KEV counts" option={yearOption(palette,data.coverage.by_year)}/>}
    <p className="unfold__note">{view==='days'
      ?'Columns are NVD publication counts in your archive; the line is a 7-day average of those counts. Scroll or drag the slider to zoom.'
      :'Columns are indexed CVEs per publication year; the blue line counts those with a CVSS score, the amber line (right axis) those in CISA KEV.'}</p>
  </div>
}


export function SeverityPanel({rows}:{rows:{key:string,label:string,value:number}[]}){
  const palette=usePalette()
  const nav=useNavigate()
  return <div className="unfold__tabs-wrap unfold__tabs-wrap--single">
    <EChart className="unfold__chart" label="Severity mix of every indexed CVE" option={severityOption(palette,rows)}
      onPick={name=>{const row=rows.find(r=>r.label===name);if(row)nav(row.key==='UNSCORED'?'/vulnerabilities':'/vulnerabilities?severity='+row.key)}}/>
    <p className="unfold__note">Every indexed CVE by NVD severity. Hover a slice for its count, click it to open those CVEs.</p>
  </div>
}
