import {useState,type CSSProperties} from 'react'
import {siteFor} from '../lib/sites'

/* Real images only: a publisher's own article image, or an organization's official logo
   from its own website. When neither can be shown we draw a plain monogram, never a stock
   or decorative picture. */

const MIN_ARTICLE_WIDTH=240

export function publicHost(value:string|null|undefined){
  if(!value)return null
  try{
    const url=new URL(value)
    if(url.protocol!=='https:'&&url.protocol!=='http:')return null
    if(url.username||url.password)return null
    const host=url.hostname.toLowerCase()
    if(!host.includes('.')||host==='localhost'||host.endsWith('.localhost'))return null
    if(/^\d+\.\d+\.\d+\.\d+$/.test(host)||host.startsWith('['))return null
    return host
  }catch{return null}
}

export function httpsImage(value:string|null|undefined){
  if(!value)return null
  try{
    const url=new URL(value)
    return url.protocol==='https:'&&publicHost(url.href)?url.href:null
  }catch{return null}
}

export function iconUrl(site:string|null|undefined){
  const host=publicHost(site)
  return host?`https://${host}/favicon.ico`:null
}

/* Known organizations use their verified official logo; any other site tries its own favicon. */
export function iconCandidates(site:string|null|undefined,org?:string|null){
  const known=siteFor(org,site)
  if(known)return known.icons
  const icon=iconUrl(site)
  return icon?[icon]:[]
}

const SMALL=new Set(['and','of','the','for','on','in','a','an','&','u.s.','uk'])
export function monogram(name:string){
  const words=name.replace(/^www\./i,'').split(/[\s._\-·/]+/).filter(word=>word&&!SMALL.has(word.toLowerCase()))
  if(!words.length)return '?'
  if(words.length===1)return words[0].slice(0,2).toUpperCase()
  return (words[0][0]+words[1][0]).toUpperCase()
}

/* Stable hue per name, so each organization keeps the same tint everywhere. */
export function hue(name:string){
  let total=0
  for(const char of name.toLowerCase())total=(total*31+char.charCodeAt(0))%360
  return total
}

type Size='sm'|'md'|'lg'|'fill'

export function Monogram({name,label,size='md'}:{name:string,label?:string,size?:Size}){
  return <span className={'tc-mono tc-mono--'+size} style={{'--mono-h':hue(name)} as CSSProperties} aria-hidden="true">{label||monogram(name)}</span>
}

export function SiteLogo({site,name,org,size='md'}:{site:string|null|undefined,name:string,org?:string|null,size?:Size}){
  const known=siteFor(org,site)
  const candidates=iconCandidates(site,org)
  const [attempt,setAttempt]=useState(0)
  const [sharp,setSharp]=useState(false)
  const src=candidates[attempt]
  if(!src)return <Monogram name={known?.short||name} label={known?.mono||(known&&known.short.length<=4?known.short:undefined)} size={size}/>
  const next=()=>setAttempt(value=>value+1)
  return <span className={'tc-logo tc-logo--'+size+(sharp?' is-sharp':'')} aria-hidden="true">
    <img key={src} src={src} alt="" loading="lazy" decoding="async" referrerPolicy="no-referrer"
      onError={next} onLoad={event=>{
        const width=event.currentTarget.naturalWidth
        if(width<8)next();else setSharp(width>=96)
      }}/>
  </span>
}

/* Publisher plate: the publisher's official logo and name on its own tint, filling the frame. */
function PublisherPlate({site,publisher,compact}:{site:string,publisher:string,compact:boolean}){
  const known=siteFor(publisher,site)
  return <span className="tc-plate">
    <SiteLogo site={site} name={publisher} org={publisher} size={compact?'fill':'lg'}/>
    {!compact&&<span className="tc-plate__name">{known?.short||publisher}</span>}
  </span>
}

/* Article image in a fixed 16:9 frame. Tiny images (tracking pixels, square logos used as
   share images) and broken links fall back to the publisher plate. */
export function NewsThumb({image,site,publisher,variant='card'}:{image:string|null|undefined,site:string,publisher:string,variant?:'lead'|'card'|'mini'}){
  const src=httpsImage(image)
  const [failed,setFailed]=useState(false)
  const real=src&&!failed
  return <figure className={'tc-thumb tc-thumb--'+variant+(real?'':' tc-thumb--fallback')} style={{'--mono-h':hue(publisher)} as CSSProperties}>
    {real?<img src={src} alt="" loading="lazy" decoding="async" referrerPolicy="no-referrer"
      onError={()=>setFailed(true)}
      onLoad={event=>{if(event.currentTarget.naturalWidth<MIN_ARTICLE_WIDTH&&variant!=='mini')setFailed(true)}}/>:
      <PublisherPlate site={site} publisher={publisher} compact={variant==='mini'}/>}
    {real&&variant!=='mini'&&<figcaption className="tc-thumb__credit">Image: {publisher}</figcaption>}
  </figure>
}

/* "Documented by": the official logos of the organizations whose evidence supports a case. */
export function SourceMasthead({sources,variant='card'}:{sources:{organization:string,url:string}[],variant?:'card'|'lead'|'page'}){
  const seen=new Set<string>()
  const unique=sources.filter(source=>{
    const key=siteFor(source.organization,source.url)?.key||source.organization
    if(seen.has(key))return false
    seen.add(key);return true
  }).slice(0,variant==='page'?6:4)
  if(!unique.length)return null
  return <div className={'tc-masthead tc-masthead--'+variant}>
    <span className="tc-masthead__label">Documented by</span>
    <ul>{unique.map(source=>{
      const known=siteFor(source.organization,source.url)
      return <li key={source.organization} title={source.organization}>
        <SiteLogo site={source.url} name={source.organization} org={source.organization} size="lg"/>
        <span>{known?.short||source.organization}</span>
      </li>})}</ul>
  </div>
}
