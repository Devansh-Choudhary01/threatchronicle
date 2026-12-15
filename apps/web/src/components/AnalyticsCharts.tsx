import {useEffect,useMemo,useRef,useState} from 'react'
import {init,use} from 'echarts/core'
import type {EChartsOption,EChartsType} from 'echarts'
import {BarChart,LineChart} from 'echarts/charts'
import {AriaComponent,GridComponent,LegendComponent,TooltipComponent} from 'echarts/components'
import {CanvasRenderer} from 'echarts/renderers'
import {useReducedMotion} from 'motion/react'
import {AnimatedDetails} from './ui'
import type {Overview} from '../services/api'
import {dateLabel,nfmt} from '../lib/evidence'

use([BarChart,LineChart,AriaComponent,GridComponent,LegendComponent,TooltipComponent,CanvasRenderer])

type Palette={ink:string,muted:string,grid:string,accent:string,warning:string,critical:string,slate:string}
function usePalette():Palette{
  const [theme,setTheme]=useState(()=>document.documentElement.dataset.theme==='light'?'light':'dark')
  useEffect(()=>{
    const observer=new MutationObserver(()=>setTheme(document.documentElement.dataset.theme==='light'?'light':'dark'))
    observer.observe(document.documentElement,{attributes:true,attributeFilter:['data-theme']})
    return ()=>observer.disconnect()
  },[])
  return theme==='light'
    ?{ink:'#101418',muted:'#50606A',grid:'#CBD2CE',accent:'#176E5C',warning:'#8A5000',critical:'#B42320',slate:'#65758B'}
    :{ink:'#F5F4EF',muted:'#B2BEC2',grid:'#36434A',accent:'#53D6BE',warning:'#F2BB74',critical:'#FF928F',slate:'#82939A'}
}
function shortDate(value:string){
  return new Intl.DateTimeFormat(undefined,{day:'2-digit',month:'short',timeZone:'UTC'}).format(new Date(value+'T00:00:00Z'))
}

function ChartCanvas({option,label,onSelect}:{option:EChartsOption,label:string,onSelect?:(name:string)=>void}){
  const element=useRef<HTMLDivElement>(null)
  const instance=useRef<EChartsType|null>(null)
  const reduceMotion=useReducedMotion()
  useEffect(()=>{
    const node=element.current
    if(!node)return
    const chart=init(node,undefined,{renderer:'canvas'})
    instance.current=chart
    const observer=new ResizeObserver(()=>chart.resize())
    observer.observe(node)
    return ()=>{
      observer.disconnect()
      chart.dispose()
      instance.current=null
    }
  },[])
  useEffect(()=>{
    instance.current?.setOption({...option,animation:!reduceMotion,animationDuration:reduceMotion?0:320},{notMerge:true})
  },[option,reduceMotion])
  useEffect(()=>{
    const chart=instance.current
    if(!chart||!onSelect)return
    const listener=(event:{name?:string})=>{if(typeof event.name==='string')onSelect(event.name)}
    chart.on('click',listener)
    return ()=>{chart.off('click',listener)}
  },[onSelect])
  return <div ref={element} className="analytics-chart" role="img" aria-label={label}/>
}

export function TrendChart({trend}:{trend:Overview['trend']}){
  const palette=usePalette()
  const total=trend.reduce((sum,item)=>sum+item.count,0)
  const description=`Daily CVE publication counts in this local archive from ${dateLabel(trend[0]?.date)} through ${dateLabel(trend.at(-1)?.date)}. ${nfmt(total)} records in this 30-day window.`
  const option=useMemo<EChartsOption>(()=>({
    aria:{enabled:true,description},
    grid:{left:36,right:14,top:18,bottom:34,containLabel:true},
    tooltip:{trigger:'axis',backgroundColor:palette.ink,borderColor:palette.grid,textStyle:{color:palette.grid}},
    xAxis:{type:'category',data:trend.map(item=>shortDate(item.date)),axisLabel:{color:palette.muted,interval:Math.max(0,Math.ceil(trend.length/7)-1),fontSize:10},axisLine:{lineStyle:{color:palette.grid}},axisTick:{show:false}},
    yAxis:{type:'value',min:0,splitLine:{lineStyle:{color:palette.grid}},axisLabel:{color:palette.muted,fontSize:10}},
    series:[{name:'Indexed records',type:'bar',data:trend.map(item=>item.count),barMaxWidth:18,itemStyle:{color:palette.accent,borderRadius:[2,2,0,0]}}]
  }),[description,palette,trend])
  return <section className="trend" aria-labelledby="trend-heading">
    <div className="kicker"><span className="trend-rule"/>Indexed publication activity</div>
    <h2 id="trend-heading">Local disclosures</h2>
    <div className="trend-number">{nfmt(total)}<span>indexed records<br/>in the last 30 days</span></div>
    {trend.length?<ChartCanvas option={option} label={description}/>:<p className="empty-note">Publication trend unavailable.</p>}
    <p className="visually-hidden">{description} The chart plots one daily count per date.</p>
    <AnimatedDetails summary="Daily counts · UTC"><div className="daily">{trend.map(item=><div key={item.date}><span>{item.date}</span><b>{nfmt(item.count)}</b></div>)}</div></AnimatedDetails>
  </section>
}

const severityColors:Record<string,(palette:Palette)=>string>={
  CRITICAL:palette=>palette.critical,HIGH:palette=>palette.warning,MEDIUM:palette=>palette.warning,
  LOW:palette=>palette.accent,NONE:palette=>palette.muted,UNSCORED:palette=>palette.slate
}

export function SeverityDistribution({counts,onSelect}:{counts:Overview['severity'],onSelect:(severity:string)=>void}){
  const palette=usePalette()
  const categories=['CRITICAL','HIGH','MEDIUM','LOW','NONE','UNSCORED']
  const values=categories.map(name=>counts[name]||0)
  const description='Local archive records grouped by CVSS severity: '+categories.map((name,index)=>`${name.toLowerCase()} ${nfmt(values[index])}`).join(', ')+'.'
  const option=useMemo<EChartsOption>(()=>({
    aria:{enabled:true,description},
    grid:{left:4,right:12,top:8,bottom:14,containLabel:true},
    tooltip:{trigger:'axis',axisPointer:{type:'shadow'},backgroundColor:palette.ink,borderColor:palette.grid,textStyle:{color:palette.grid}},
    xAxis:{type:'value',min:0,splitNumber:3,splitLine:{lineStyle:{color:palette.grid}},
      axisLabel:{hideOverlap:true,color:palette.muted,fontSize:10}},
    yAxis:{type:'category',inverse:true,data:categories,axisLabel:{interval:0,color:palette.muted,fontSize:10},axisLine:{show:false},axisTick:{show:false}},
    series:[{name:'Indexed records',type:'bar',data:values,barMaxWidth:18,itemStyle:{color:(params:{dataIndex:number})=>severityColors[categories[params.dataIndex]](palette),borderRadius:[0,2,2,0]}}]
  }),[categories,description,palette,values])
  return <div className="severity-visualization">
    <ChartCanvas option={option} label={description} onSelect={onSelect}/>
    <p className="visually-hidden">{description} Select a category in the chart to filter the Explorer.</p>
  </div>
}

export function AnnualCoverageChart({rows}:{rows:Overview['coverage']['by_year']}) {
  const palette=usePalette()
  const orderedRows=useMemo(()=>[...rows].sort((a,b)=>a.year.localeCompare(b.year)),[rows])
  const years=orderedRows.map(row=>row.year)
  const description=`Yearly local archive coverage from ${years[0]||'unavailable'} through ${years.at(-1)||'unavailable'}: indexed records, CVSS-scored records, EPSS-scored records and KEV matches.`
  const option=useMemo<EChartsOption>(()=>({
    aria:{enabled:true,description},
    color:[palette.accent,palette.warning,palette.critical,palette.slate],
    grid:{left:42,right:18,top:42,bottom:36,containLabel:true},
    legend:{top:4,textStyle:{color:palette.muted,fontSize:10},itemWidth:12,itemHeight:8},
    tooltip:{trigger:'axis',backgroundColor:palette.ink,borderColor:palette.grid,textStyle:{color:palette.grid}},
    xAxis:{type:'category',data:years,axisLabel:{color:palette.muted},axisLine:{lineStyle:{color:palette.grid}},axisTick:{show:false}},
    yAxis:{type:'value',min:0,splitLine:{lineStyle:{color:palette.grid}},axisLabel:{color:palette.muted,fontSize:10}},
    series:[
      {name:'Indexed CVEs',type:'bar',data:orderedRows.map(row=>row.indexed),barMaxWidth:22},
      {name:'CVSS scored',type:'line',data:orderedRows.map(row=>row.scored),showSymbol:false,smooth:false},
      {name:'EPSS scored',type:'line',data:orderedRows.map(row=>row.epss),showSymbol:false,smooth:false},
      {name:'KEV matches',type:'line',data:orderedRows.map(row=>row.kev),showSymbol:false,smooth:false}
    ]
  }),[description,palette,orderedRows,years])
  return <div className="coverage-visualization">
    <ChartCanvas option={option} label={description}/>
    <p className="visually-hidden">{description} Exact counts are also available in the table below.</p>
  </div>
}
