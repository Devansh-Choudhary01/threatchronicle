import {useEffect,useRef,useState} from 'react'
import {init,use} from 'echarts/core'
import type {EChartsOption,EChartsType} from 'echarts'
import {BarChart,CustomChart,LineChart,PieChart} from 'echarts/charts'
import {AriaComponent,DataZoomComponent,GridComponent,LegendComponent,MarkLineComponent,TooltipComponent} from 'echarts/components'
import {CanvasRenderer} from 'echarts/renderers'
import {dateLabel,nfmt} from '../lib/evidence'

use([BarChart,CustomChart,LineChart,PieChart,AriaComponent,DataZoomComponent,GridComponent,LegendComponent,MarkLineComponent,TooltipComponent,CanvasRenderer])

/** Colours read from the live CSS theme, so charts follow dark and light. */
export type Palette={ink:string,soft:string,line:string,panel:string,raised:string,accent:string,hot:string,light:boolean,
  sev:Record<string,string>}
function readPalette():Palette{
  const s=getComputedStyle(document.documentElement)
  const v=(name:string,fallback:string)=>s.getPropertyValue(name).trim()||fallback
  return {ink:v('--ink','#F5F4EF'),soft:v('--soft','#B2BEC2'),line:v('--line','#36434A'),panel:v('--panel','#161E22'),raised:v('--raised','#20292D'),
    accent:v('--accent','#53D6BE'),hot:v('--warning-text','#F2BB74'),light:document.documentElement.dataset.theme==='light',
    sev:{CRITICAL:v('--sev-critical','#F87171'),HIGH:v('--sev-high','#F2BB74'),MEDIUM:v('--sev-medium','#E2CF6E'),LOW:v('--sev-low','#7FB6E8'),UNSCORED:v('--sev-none','#6B7A82')}}
}
export function usePalette(){
  const [palette,setPalette]=useState(readPalette)
  useEffect(()=>{
    const observer=new MutationObserver(()=>setPalette(readPalette()))
    observer.observe(document.documentElement,{attributes:true,attributeFilter:['data-theme']})
    return ()=>observer.disconnect()
  },[])
  return palette
}

/** Mixes a hex colour toward black (amount<0) or white (amount>0). */
export function shade(hex:string,amount:number){
  const m=/^#?([0-9a-f]{6})$/i.exec(hex.trim())
  if(!m)return hex
  const n=parseInt(m[1],16)
  const ch=[n>>16,(n>>8)&255,n&255].map(c=>Math.round(amount<0?c*(1+amount):c+(255-c)*amount))
  return '#'+ch.map(c=>Math.max(0,Math.min(255,c)).toString(16).padStart(2,'0')).join('')
}

/** Trailing mean over up to `size` points, computed from the real daily counts. */
export function rolling(values:number[],size:number){
  return values.map((_,i)=>{
    const part=values.slice(Math.max(0,i-size+1),i+1)
    return Math.round(part.reduce((a,b)=>a+b,0)/part.length*10)/10
  })
}

export function EChart({option,label,onPick,className}:{option:EChartsOption,label:string,onPick?:(name:string)=>void,className?:string}){
  const el=useRef<HTMLDivElement>(null)
  const chart=useRef<EChartsType|null>(null)
  const pick=useRef(onPick)
  pick.current=onPick
  useEffect(()=>{
    const node=el.current
    if(!node)return
    const instance=init(node,undefined,{renderer:'canvas'})
    chart.current=instance
    instance.on('click',params=>{if(params.name)pick.current?.(String(params.name))})
    const observer=new ResizeObserver(()=>instance.resize())
    observer.observe(node)
    return ()=>{observer.disconnect();instance.dispose();chart.current=null}
  },[])
  useEffect(()=>{chart.current?.setOption(option,true)},[option])
  return <div ref={el} className={'live-chart '+(className||'')} role="img" aria-label={label}/>
}

const reduced=()=>window.matchMedia('(prefers-reduced-motion: reduce)').matches

function baseOption(p:Palette):EChartsOption{
  return {
    animation:!reduced(),animationDuration:900,animationEasing:'cubicOut',
    textStyle:{color:p.soft,fontFamily:'Inter, system-ui, sans-serif'},
    tooltip:{backgroundColor:p.panel,borderColor:p.line,textStyle:{color:p.ink,fontSize:12},extraCssText:'border-radius:8px;box-shadow:0 12px 32px rgba(0,0,0,.25);'},
    aria:{enabled:true}
  }
}

/**
 * Isometric 3D columns drawn with a custom series: a front face, a darker side face and a lighter top.
 * Encodes [categoryIndex, value].
 */
function columns3d(name:string,data:number[],color:string,yAxisIndex=0){
  return {
    type:'custom' as const,name,yAxisIndex,itemStyle:{color},data:data.map((v,i)=>[i,v]),encode:{x:0,y:1,tooltip:1},
    renderItem:(_params:unknown,api:any)=>{
      const value=api.value(1) as number
      const base=api.coord([api.value(0),0]) as number[]
      const top=api.coord([api.value(0),value]) as number[]
      const w=Math.max(3,(api.size([1,0]) as number[])[0]*.56)
      const d=Math.min(9,w*.45)
      const x0=base[0]-w/2-d/3,x1=x0+w,yb=base[1],yt=Math.min(top[1],yb-1)
      return {type:'group',originX:0,originY:yb,enterFrom:{scaleY:0},children:[
        {type:'polygon',shape:{points:[[x1,yt],[x1+d,yt-d],[x1+d,yb-d],[x1,yb]]},style:{fill:shade(color,-.38)}},
        {type:'polygon',shape:{points:[[x0,yt],[x1,yt],[x1+d,yt-d],[x0+d,yt-d]]},style:{fill:shade(color,.35)}},
        {type:'polygon',shape:{points:[[x0,yt],[x1,yt],[x1,yb],[x0,yb]]},
          style:{fill:{type:'linear',x:0,y:0,x2:0,y2:1,colorStops:[{offset:0,color},{offset:1,color:shade(color,-.25)}]}}}
      ]}
    }
  }
}

export function trendOption(p:Palette,trend:{date:string,count:number}[]):EChartsOption{
  const counts=trend.map(t=>t.count)
  const avg=rolling(counts,7)
  const labels=trend.map(t=>dateLabel(t.date).slice(0,6))
  return {...baseOption(p),
    grid:{left:48,right:24,top:44,bottom:70},
    legend:{top:6,right:8,textStyle:{color:p.soft},itemWidth:14,itemHeight:8,data:['CVEs published','7-day average']},
    tooltip:{...(baseOption(p).tooltip as object),trigger:'axis',axisPointer:{type:'shadow',shadowStyle:{color:p.light?'rgba(23,110,92,.08)':'rgba(83,214,190,.08)'}},
      formatter:(items:any)=>{
        const list=Array.isArray(items)?items:[items]
        const i=list[0].dataIndex
        return `<b>${dateLabel(trend[i].date)}</b><br/>${nfmt(counts[i])} CVEs published<br/><span style="opacity:.75">7-day average ${avg[i]}</span>`
      }},
    xAxis:{type:'category',data:labels,axisLine:{lineStyle:{color:p.line}},axisTick:{show:false},axisLabel:{color:p.soft,fontSize:11}},
    yAxis:{type:'value',splitLine:{lineStyle:{color:p.line,type:'dashed',opacity:.6}},axisLabel:{color:p.soft}},
    dataZoom:[{type:'inside'},{type:'slider',height:18,bottom:16,borderColor:p.line,fillerColor:p.light?'rgba(23,110,92,.12)':'rgba(83,214,190,.15)',
      handleStyle:{color:p.accent},textStyle:{color:p.soft},dataBackground:{lineStyle:{color:p.line},areaStyle:{color:p.raised}}}],
    series:[
      {...columns3d('CVEs published',counts,p.accent),markLine:{silent:true,symbol:'none',lineStyle:{color:p.hot,type:'dashed'},
        label:{color:p.hot,formatter:'busiest day',position:'insideEndTop'},data:[{yAxis:Math.max(...counts)}]}},
      {type:'line',name:'7-day average',data:avg,smooth:true,showSymbol:false,z:5,
        lineStyle:{width:3,color:p.hot,shadowBlur:p.light?0:14,shadowColor:p.hot},
        areaStyle:{color:{type:'linear',x:0,y:0,x2:0,y2:1,colorStops:[{offset:0,color:p.hot+'33'},{offset:1,color:p.hot+'00'}]}}}
    ] as any}
}

export function yearOption(p:Palette,input:{year:string,indexed:number,scored:number,epss:number,kev:number}[]):EChartsOption{
  const years=[...input].sort((a,b)=>a.year.localeCompare(b.year))
  return {...baseOption(p),
    grid:{left:56,right:48,top:48,bottom:70},
    legend:{top:6,left:8,textStyle:{color:p.soft},itemWidth:14,itemHeight:8},
    tooltip:{...(baseOption(p).tooltip as object),trigger:'axis',axisPointer:{type:'shadow'}},
    xAxis:{type:'category',data:years.map(y=>y.year),axisLine:{lineStyle:{color:p.line}},axisTick:{show:false},axisLabel:{color:p.soft}},
    yAxis:[{type:'value',splitLine:{lineStyle:{color:p.line,type:'dashed',opacity:.6}},axisLabel:{color:p.soft}},
      {type:'value',splitLine:{show:false},axisLabel:{color:p.hot}}],
    dataZoom:[{type:'inside'},{type:'slider',height:18,bottom:16,borderColor:p.line,handleStyle:{color:p.accent},textStyle:{color:p.soft}}],
    series:[
      columns3d('Indexed',years.map(y=>y.indexed),p.accent),
      {type:'line',name:'With CVSS score',data:years.map(y=>y.scored),smooth:true,showSymbol:false,lineStyle:{width:2,color:p.sev.LOW}},
      {type:'line',name:'In CISA KEV',yAxisIndex:1,data:years.map(y=>y.kev),smooth:true,symbolSize:6,
        lineStyle:{width:3,color:p.hot,shadowBlur:p.light?0:12,shadowColor:p.hot},itemStyle:{color:p.hot}}
    ] as any}
}

export function severityOption(p:Palette,rows:{key:string,label:string,value:number}[]):EChartsOption{
  const total=rows.reduce((a,r)=>a+r.value,0)||1
  const data=rows.map(r=>({name:r.label,value:r.value,itemStyle:{color:p.sev[r.key]??p.sev.UNSCORED}}))
  return {...baseOption(p),
    tooltip:{...(baseOption(p).tooltip as object),trigger:'item',formatter:(i:any)=>`<b>${i.name}</b><br/>${nfmt(i.value)} CVEs · ${(i.value/total*100).toFixed(1)}%`},
    legend:{bottom:6,textStyle:{color:p.soft},itemWidth:12,itemHeight:12,data:rows.map(r=>r.label)},
    series:[
      // A darker copy a few pixels lower gives the ring its extruded, 3D edge.
      {type:'pie',name:'Severity',radius:['38%','68%'],center:['50%','46%'],roseType:'radius',
        itemStyle:{borderRadius:8,borderColor:p.panel,borderWidth:2},
        label:{color:p.ink,formatter:(i:any)=>`{n|${i.name}}\n{v|${nfmt(i.value)} · ${(i.value/total*100).toFixed(0)}%}`,
          rich:{n:{fontWeight:600,color:p.ink,fontSize:12},v:{color:p.soft,fontSize:11,lineHeight:16}}},
        labelLine:{lineStyle:{color:p.line}},
        emphasis:{scale:true,scaleSize:12,itemStyle:{shadowBlur:24,shadowColor:p.light?'rgba(0,0,0,.25)':'rgba(0,0,0,.6)'}},
        animationType:'scale',animationEasing:'elasticOut',z:3,data},
      // A darker copy a few pixels lower gives the ring its extruded, 3D edge.
      {type:'pie',silent:true,z:1,radius:['38%','68%'],center:['50%','49%'],roseType:'radius',label:{show:false},labelLine:{show:false},
        itemStyle:{borderRadius:8},data:data.map(d=>({...d,name:d.name+' ',itemStyle:{color:shade(d.itemStyle.color,-.45)}}))}
    ] as any}
}
