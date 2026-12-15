import {lazy,Suspense} from 'react'
import type {Overview} from '../services/api'

const Chart=lazy(()=>import('./AnalyticsCharts').then(module=>({default:module.SeverityDistribution})))

export default function SeverityDistribution({counts,onSelect}:{counts:Overview['severity'],onSelect:(severity:string)=>void}){
  return <Suspense fallback={<div className="chart-loading" role="status">Loading severity visualization…</div>}>
    <Chart counts={counts} onSelect={onSelect}/>
  </Suspense>
}
