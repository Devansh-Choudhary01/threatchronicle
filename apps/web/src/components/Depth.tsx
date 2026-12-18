import {useEffect} from 'react'

/**
 * One pointer listener gives every element marked data-tilt a 3D tilt toward the cursor.
 * It writes CSS variables (--rx, --ry rotation; --gx, --gy glare position) that depth.css uses.
 * data-tilt="12" sets the maximum angle in degrees (default 7).
 * Off for touch-only pointers and when reduced motion is requested.
 */
export function DepthLayer(){
  useEffect(()=>{
    const fine=window.matchMedia('(hover: hover) and (pointer: fine)')
    const reduce=window.matchMedia('(prefers-reduced-motion: reduce)')
    let current:HTMLElement|null=null
    let frame=0
    let pending:{el:HTMLElement,x:number,y:number}|null=null
    const reset=(el:HTMLElement)=>{
      el.style.setProperty('--rx','0deg');el.style.setProperty('--ry','0deg')
      el.removeAttribute('data-tilting')
    }
    const apply=()=>{
      frame=0
      if(!pending)return
      const {el,x,y}=pending;pending=null
      const box=el.getBoundingClientRect()
      const px=Math.min(1,Math.max(0,(x-box.left)/box.width)),py=Math.min(1,Math.max(0,(y-box.top)/box.height))
      const max=Number(el.dataset.tilt)||7
      el.style.setProperty('--ry',((px-.5)*2*max).toFixed(2)+'deg')
      el.style.setProperty('--rx',((.5-py)*2*max).toFixed(2)+'deg')
      el.style.setProperty('--gx',(px*100).toFixed(1)+'%')
      el.style.setProperty('--gy',(py*100).toFixed(1)+'%')
      el.setAttribute('data-tilting','')
    }
    const move=(event:PointerEvent)=>{
      if(!fine.matches||reduce.matches||event.pointerType!=='mouse')return
      const el=(event.target as Element|null)?.closest?.('[data-tilt]') as HTMLElement|null
      if(current&&current!==el)reset(current)
      current=el
      if(!el)return
      pending={el,x:event.clientX,y:event.clientY}
      if(!frame)frame=requestAnimationFrame(apply)
    }
    const leave=()=>{if(current)reset(current);current=null}
    document.addEventListener('pointermove',move,{passive:true})
    document.documentElement.addEventListener('pointerleave',leave)
    return ()=>{
      cancelAnimationFrame(frame)
      document.removeEventListener('pointermove',move)
      document.documentElement.removeEventListener('pointerleave',leave)
    }
  },[])
  return null
}
