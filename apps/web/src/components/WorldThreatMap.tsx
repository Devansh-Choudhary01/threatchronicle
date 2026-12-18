import {useMemo,useRef,useState} from 'react'
import type {MouseEvent as ReactMouseEvent} from 'react'
import {intensity,type WorldMap} from '../services/threatMap'

export type CountryCount={name:string,documented:number,groups:number,campaigns:number,incidents:number,teams:number}

type Props={
  map:WorldMap
  counts:Record<string,CountryCount>
  active:string|null
  pinned:string|null
  onHover:(iso:string|null)=>void
  onSelect:(iso:string)=>void
  /** False while the country counts have not loaded, so the tooltip never reports an absence it has not checked. */
  ready:boolean
}

/** Grows a hovered country so small states stay readable: about 110 map units across, between 1.5x and 3x. */
export function hoverScale(width:number,height:number){
  const size=Math.max(width,height,1)
  return Math.min(3,Math.max(1.5,110/size))
}

export function WorldThreatMap({map,counts,active,pinned,onHover,onSelect,ready}:Props){
  const wrap=useRef<HTMLDivElement>(null)
  const [tip,setTip]=useState<{x:number,y:number}|null>(null)
  const [scale,setScale]=useState(1.6)
  const max=useMemo(()=>Math.max(0,...Object.values(counts).map(c=>c.documented)),[counts])
  const byIso=useMemo(()=>Object.fromEntries(map.countries.map(c=>[c.iso,c])),[map])
  const focus=active&&byIso[active]
  const pin=pinned&&pinned!==active?byIso[pinned]:null

  const isoAt=(event:ReactMouseEvent)=>(event.target as Element).closest('[data-iso]')?.getAttribute('data-iso')||null
  const move=(event:ReactMouseEvent)=>{
    const iso=isoAt(event)
    const box=wrap.current?.getBoundingClientRect()
    if(box)setTip({x:event.clientX-box.left,y:event.clientY-box.top})
    if(iso!==active){
      const path=(event.target as Element).closest('path')
      if(iso&&path instanceof SVGGraphicsElement){
        const b=path.getBBox()
        setScale(hoverScale(b.width,b.height))
      }
      onHover(iso)
    }
  }
  const info=active?counts[active]:null
  const name=active?(info?.name||byIso[active]?.name):null

  return <div className="tm-map" ref={wrap} onMouseLeave={()=>{setTip(null);onHover(null)}}>
    <svg viewBox={`0 0 ${map.width} ${map.height}`} role="img"
      aria-label="World map shaded by the number of documented targeting records per country. Use the country list to choose a country with the keyboard."
      onMouseMove={move} onClick={event=>{const iso=isoAt(event);if(iso)onSelect(iso)}}>
      <g className="tm-countries">
        {map.countries.map(c=><path key={c.iso} data-iso={c.iso} d={c.d}
          className={'tm-country tm-i'+intensity(counts[c.iso]?.documented||0,max)+(c.iso===active?' is-under':'')}/>)}
      </g>
      {pin&&<path className="tm-country tm-pinned" d={pin.d} aria-hidden="true"/>}
      {focus&&<g key={focus.iso} className="tm-lift" aria-hidden="true" style={{transformOrigin:`${focus.cx}px ${focus.cy}px`,['--tm-scale' as string]:scale}}>
        <path data-iso={focus.iso} d={focus.d} className={'tm-country tm-raised tm-i'+intensity(counts[focus.iso]?.documented||0,max)}/>
      </g>}
    </svg>
    {tip&&name&&<div className="tm-tip" style={{left:tip.x,top:tip.y}} role="status">
      <strong>{name}</strong>
      {!ready?<span>Threat data has not loaded yet</span>:<>
        {info&&info.documented>0?<span>{info.incidents} case files · {info.campaigns} ATT&CK campaigns · {info.groups} reported groups</span>
          :<span>No documented targeting records in these sources</span>}
        <span>{info?.teams?`${info.teams} FIRST response team${info.teams===1?'':'s'}`:'No FIRST member team listed'}</span></>}
      <em>Click to keep this country open</em>
    </div>}
    <div className="tm-legend" aria-hidden="true"><span>Fewer</span>{[1,2,3,4,5].map(i=><i key={i} className={'tm-i'+i}/>)}<span>More documented records</span><i className="tm-i0"/><span>None documented</span></div>
  </div>
}
