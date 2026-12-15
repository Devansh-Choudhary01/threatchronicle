import {lazy,Suspense} from 'react'
import type {Overview} from '../services/api'

const Chart=lazy(()=>import('./AnalyticsCharts').then(module=>({default:module.AnnualCoverageChart})))

export default function AnnualCoverageChart({rows}:{rows:Overview['coverage']['by_year']}){
  return <Suspense fallback={<div className="chart-loading" role="status">Loading coverage visualization…</div>}>
    <Chart rows={rows}/>
  </Suspense>
}
