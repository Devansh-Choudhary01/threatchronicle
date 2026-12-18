import {useEffect,useRef} from 'react'

/**
 * Decorative background drawn behind every page, with a different scene per theme.
 * Dark: a "threat network" where nodes drift, nearby nodes link and pulses travel along links.
 * Light: a "survey chart" of ink contour lines that flow slowly, bend around the pointer,
 * a survey line that sweeps down the page and survey pins that drop and fade.
 * It carries no data, is hidden from assistive technology, pauses when the tab
 * is hidden and draws a single still frame when reduced motion is requested.
 */
type Node={x:number,y:number,vx:number,vy:number,r:number,hot:boolean}
type Pulse={a:number,b:number,t:number,speed:number,hot:boolean}
type Pin={x:number,y:number,born:number,hot:boolean}

function readColors(){
  const style=getComputedStyle(document.documentElement)
  const value=(name:string,fallback:string)=>style.getPropertyValue(name).trim()||fallback
  return {
    accent:value('--accent','#53D6BE'),
    hot:value('--warning-text','#F2BB74'),
    line:value('--line','#36434A'),
    light:document.documentElement.dataset.theme==='light'
  }
}

export function LiveBackground(){
  const canvas=useRef<HTMLCanvasElement>(null)
  useEffect(()=>{
    const el=canvas.current
    if(!el)return
    const ctx=el.getContext('2d')
    if(!ctx)return
    const reduce=window.matchMedia('(prefers-reduced-motion: reduce)')
    let colors=readColors()
    let width=0,height=0,ratio=1
    let nodes:Node[]=[]
    const pulses:Pulse[]=[]
    const pins:Pin[]=[]
    let clock=0
    let frame=0,last=0,running=true
    const pointer={x:-9999,y:-9999}

    const seed=()=>{
      const count=Math.round(Math.min(90,Math.max(28,width*height/26000)))
      nodes=Array.from({length:count},()=>({
        x:Math.random()*width,y:Math.random()*height,
        vx:(Math.random()-.5)*.14,vy:(Math.random()-.5)*.14,
        r:Math.random()*1.4+1,hot:Math.random()<.12
      }))
    }
    const resize=()=>{
      ratio=Math.min(window.devicePixelRatio||1,2)
      const widthChanged=window.innerWidth!==width
      width=window.innerWidth;height=window.innerHeight
      el.width=Math.round(width*ratio);el.height=Math.round(height*ratio)
      el.style.width=width+'px';el.style.height=height+'px'
      ctx.setTransform(ratio,0,0,ratio,0,0)
      if(widthChanged||!nodes.length)seed()
      if(!running)draw(performance.now(),false)
    }
    const linkDistance=()=>Math.min(170,Math.max(110,width/9))

    const draw=(time:number,animate:boolean)=>{
      const dt=last?Math.min(48,time-last):16
      last=time
      if(animate)clock+=dt
      ctx.clearRect(0,0,width,height)
      if(colors.light)drawLight(dt,animate)
      else drawDark(dt,animate)
      ctx.globalAlpha=1
    }

    const drawLight=(dt:number,animate:boolean)=>{
      const t=clock
      // Registration marks: a quiet grid of small crosses, like a printed chart.
      ctx.globalAlpha=.5;ctx.strokeStyle=colors.line;ctx.lineWidth=1
      const cell=96
      ctx.beginPath()
      for(let x=cell/2;x<width;x+=cell)for(let y=cell/2;y<height;y+=cell){
        ctx.moveTo(x-3,y);ctx.lineTo(x+3,y);ctx.moveTo(x,y-3);ctx.lineTo(x,y+3)
      }
      ctx.stroke()
      // Contour lines that flow sideways and bulge away from the pointer.
      const gap=54,step=22,lens=130
      const lines=Math.ceil(height/gap)+4
      for(let k=0;k<lines;k++){
        const base=k*gap-gap*2
        const index=k%5===0
        ctx.globalAlpha=index?.3:.16
        ctx.lineWidth=index?1.4:1
        ctx.strokeStyle=colors.accent
        ctx.beginPath()
        for(let x=-step;x<=width+step;x+=step){
          let y=base+18*Math.sin(x*.0042+t*.00011+k*.62)+11*Math.sin(x*.011-t*.00008+k*1.3)+7*Math.sin((x+base)*.0021+t*.00005)
          const dx=x-pointer.x,dy=y-pointer.y,d2=dx*dx+dy*dy
          if(d2<lens*lens*4)y+=Math.sign(dy||1)*28*Math.exp(-d2/(2*lens*lens))
          if(x===-step)ctx.moveTo(x,y);else ctx.lineTo(x,y)
        }
        ctx.stroke()
      }
      // Survey line: a thin amber rule with a soft band, sweeping down every ~25 seconds.
      const travel=height+240
      const sy=((t*.0098)%travel)-120
      const band=ctx.createLinearGradient(0,sy-90,0,sy)
      band.addColorStop(0,'transparent');band.addColorStop(1,colors.hot)
      ctx.globalAlpha=.07;ctx.fillStyle=band;ctx.fillRect(0,sy-90,width,90)
      ctx.globalAlpha=.45;ctx.strokeStyle=colors.hot;ctx.lineWidth=1
      ctx.setLineDash([2,6]);ctx.beginPath();ctx.moveTo(0,sy);ctx.lineTo(width,sy);ctx.stroke();ctx.setLineDash([])
      // Survey pins: drop where the survey line passes, ring outward, then fade.
      if(animate&&pins.length<5&&Math.random()<.0009*dt)pins.push({x:Math.random()*width,y:sy,born:t,hot:Math.random()<.3})
      for(let k=pins.length-1;k>=0;k--){
        const pin=pins[k],age=(t-pin.born)/4200
        if(age>=1){pins.splice(k,1);continue}
        const color=pin.hot?colors.hot:colors.accent
        ctx.globalAlpha=(1-age)*.55;ctx.strokeStyle=color;ctx.lineWidth=1.2
        ctx.beginPath();ctx.arc(pin.x,pin.y,4+age*34,0,Math.PI*2);ctx.stroke()
        ctx.globalAlpha=(1-age)*.8;ctx.fillStyle=color
        ctx.beginPath();ctx.arc(pin.x,pin.y,2.6,0,Math.PI*2);ctx.fill()
      }
    }

    const drawDark=(dt:number,animate:boolean)=>{
      const alpha=1
      const max=linkDistance()
      if(animate)for(const n of nodes){
        n.x+=n.vx*dt*.06;n.y+=n.vy*dt*.06
        if(n.x<-20)n.x=width+20;if(n.x>width+20)n.x=-20
        if(n.y<-20)n.y=height+20;if(n.y>height+20)n.y=-20
      }
      ctx.lineWidth=1
      for(let i=0;i<nodes.length;i++){
        const a=nodes[i]
        for(let j=i+1;j<nodes.length;j++){
          const b=nodes[j],dx=a.x-b.x,dy=a.y-b.y,d=Math.hypot(dx,dy)
          if(d>max)continue
          const near=Math.hypot((a.x+b.x)/2-pointer.x,(a.y+b.y)/2-pointer.y)<160
          ctx.globalAlpha=(1-d/max)*(near?.55:.22)*alpha
          ctx.strokeStyle=colors.accent
          ctx.beginPath();ctx.moveTo(a.x,a.y);ctx.lineTo(b.x,b.y);ctx.stroke()
          if(animate&&pulses.length<14&&Math.random()<.00035*dt)pulses.push({a:i,b:j,t:0,speed:.00035+Math.random()*.00045,hot:a.hot||b.hot})
        }
      }
      for(const n of nodes){
        const near=Math.hypot(n.x-pointer.x,n.y-pointer.y)<140
        ctx.globalAlpha=(near?.95:.55)*alpha
        ctx.fillStyle=n.hot?colors.hot:colors.accent
        ctx.beginPath();ctx.arc(n.x,n.y,n.r+(near?1:0),0,Math.PI*2);ctx.fill()
      }
      for(let k=pulses.length-1;k>=0;k--){
        const p=pulses[k],a=nodes[p.a],b=nodes[p.b]
        if(animate)p.t+=p.speed*dt
        if(!a||!b||p.t>=1||Math.hypot(a.x-b.x,a.y-b.y)>max){pulses.splice(k,1);continue}
        const x=a.x+(b.x-a.x)*p.t,y=a.y+(b.y-a.y)*p.t
        const glow=ctx.createRadialGradient(x,y,0,x,y,9)
        glow.addColorStop(0,p.hot?colors.hot:colors.accent);glow.addColorStop(1,'transparent')
        ctx.globalAlpha=.9*alpha;ctx.fillStyle=glow
        ctx.beginPath();ctx.arc(x,y,9,0,Math.PI*2);ctx.fill()
      }
      ctx.globalAlpha=1
    }
    const loop=(time:number)=>{
      if(!running)return
      if(time-last>=30)draw(time,true)
      frame=requestAnimationFrame(loop)
    }
    const start=()=>{
      cancelAnimationFrame(frame)
      if(reduce.matches||document.hidden){running=false;draw(performance.now(),false);return}
      running=true;last=0;frame=requestAnimationFrame(loop)
    }
    const onMove=(event:PointerEvent)=>{pointer.x=event.clientX;pointer.y=event.clientY}
    const onLeave=()=>{pointer.x=-9999;pointer.y=-9999}
    const theme=new MutationObserver(()=>{colors=readColors();if(!running)draw(performance.now(),false)})
    resize();start()
    theme.observe(document.documentElement,{attributes:true,attributeFilter:['data-theme']})
    window.addEventListener('resize',resize)
    window.addEventListener('pointermove',onMove,{passive:true})
    document.addEventListener('pointerleave',onLeave)
    document.addEventListener('visibilitychange',start)
    reduce.addEventListener('change',start)
    return ()=>{
      running=false;cancelAnimationFrame(frame);theme.disconnect()
      window.removeEventListener('resize',resize)
      window.removeEventListener('pointermove',onMove)
      document.removeEventListener('pointerleave',onLeave)
      document.removeEventListener('visibilitychange',start)
      reduce.removeEventListener('change',start)
    }
  },[])
  return <canvas ref={canvas} className="live-background" aria-hidden="true"/>
}
