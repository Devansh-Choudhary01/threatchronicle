import {lazy,Suspense} from 'react'
import type {Overview} from '../services/api'

const TrendChart=lazy(()=>import('./AnalyticsCharts').then(module=>({default:module.TrendChart})))

export default function Trend({trend}:{trend:Overview['trend']}){
  return <Suspense fallback={<div className="trend chart-loading" role="status">Loading publication chart…</div>}>
    <TrendChart trend={trend}/>
  </Suspense>
}
