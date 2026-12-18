import {useCallback,useEffect,useId,useRef,useState,type ReactNode} from 'react'
import {createPortal} from 'react-dom'
import {Maximize2,X} from 'lucide-react'

type Box={left:number,top:number,width:number,height:number,originX:number,originY:number}

/**
 * Wraps a compact chart card. Resting the mouse on it for a moment (or pressing its
 * "Open chart" button, which is how touch and keyboard users open it) unfolds a large,
 * interactive chart in 3D over the page. Leaving the panel, Escape or the close button folds it back.
 */
export function ChartUnfold({title,subtitle,children,panel}:{title:string,subtitle?:string,children:ReactNode,panel:()=>ReactNode}){
  const wrap=useRef<HTMLDivElement>(null)
  const button=useRef<HTMLButtonElement>(null)
  const openTimer=useRef(0),closeTimer=useRef(0)
  const [box,setBox]=useState<Box|null>(null)
  const [closing,setClosing]=useState(false)
  const id=useId()
  const place=useCallback(()=>{
    const el=wrap.current
    if(!el)return
    const r=el.getBoundingClientRect()
    const vw=window.innerWidth,vh=window.innerHeight
    const width=Math.min(980,vw-24),height=Math.min(600,vh-24)
    const left=Math.min(Math.max(12,r.left+r.width/2-width/2),vw-width-12)
    const top=Math.min(Math.max(12,r.top+r.height/2-height/2),vh-height-12)
    setBox({left,top,width,height,originX:r.left+r.width/2-left,originY:r.top+r.height/2-top})
  },[])
  const open=useCallback(()=>{window.clearTimeout(closeTimer.current);setClosing(false);place()},[place])
  const close=useCallback((focus=false)=>{
    window.clearTimeout(openTimer.current)
    setClosing(true)
    closeTimer.current=window.setTimeout(()=>{setBox(null);setClosing(false);if(focus)button.current?.focus()},260)
  },[])
  useEffect(()=>{
    if(!box)return
    const key=(e:KeyboardEvent)=>{if(e.key==='Escape')close(true)}
    const scroll=()=>close()
    window.addEventListener('keydown',key)
    window.addEventListener('resize',scroll)
    window.addEventListener('scroll',scroll,{passive:true})
    return ()=>{window.removeEventListener('keydown',key);window.removeEventListener('resize',scroll);window.removeEventListener('scroll',scroll)}
  },[box,close])
  useEffect(()=>()=>{window.clearTimeout(openTimer.current);window.clearTimeout(closeTimer.current)},[])
  const hoverable=()=>window.matchMedia('(hover: hover) and (pointer: fine)').matches
  return <div ref={wrap} className="unfold" onMouseEnter={()=>{if(!hoverable()||box)return;openTimer.current=window.setTimeout(open,420)}}
    onMouseLeave={()=>window.clearTimeout(openTimer.current)}>
    {children}
    <button ref={button} type="button" className="unfold__open" aria-haspopup="dialog" aria-expanded={!!box} aria-controls={box?id:undefined} onClick={open}>
      <Maximize2 size={14} aria-hidden="true"/>Open chart</button>
    {box&&createPortal(<>
      <div className={'unfold__veil'+(closing?' is-closing':'')} onClick={()=>close(true)} aria-hidden="true"
        onMouseMove={()=>{if(hoverable()&&!closing){window.clearTimeout(closeTimer.current);closeTimer.current=window.setTimeout(()=>close(),500)}}}/>
      <div id={id} role="dialog" aria-modal="false" aria-label={title} className={'unfold__panel'+(closing?' is-closing':'')}
        style={{left:box.left,top:box.top,width:box.width,height:box.height,transformOrigin:`${box.originX}px ${box.originY}px`}}
        onMouseEnter={()=>window.clearTimeout(closeTimer.current)} onMouseLeave={()=>{if(hoverable())close()}}>
        <header><div><span className="hx-label">{subtitle}</span><h2>{title}</h2></div>
          <button type="button" className="unfold__close" onClick={()=>close(true)} aria-label="Close chart" autoFocus><X size={18}/></button></header>
        <div className="unfold__body">{panel()}</div>
      </div></>,document.body)}
  </div>
}
