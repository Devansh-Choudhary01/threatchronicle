import {ArrowUpRight, History, Network, ScanLine, Sparkles} from 'lucide-react'
import {Link} from 'react-router-dom'
import type {ReactNode} from 'react'
import {Heading} from './ui'

export const researchLinks=[
  {to:'/ai',label:'Chronicle AI',icon:Sparkles,summary:'Research a CVE or published investigation'},
  {to:'/threat-dna',label:'Threat DNA',icon:Network,summary:'Trace documented case-to-CVE relationships'},
  {to:'/time-machine',label:'Time Machine',icon:History,summary:'Browse the archive by occurrence and publication'},
  {to:'/studio',label:'PDF Intelligence Studio',icon:ScanLine,summary:'Prepare a source-attributed brief'},
] as const

export function ResearchHeader({label,title,children}:{label:string,title:string,children:ReactNode}){
  return <div className="research-head"><Heading label={label} title={title}>{children}</Heading></div>
}

export function ResearchLinks(){
  return <div className="research-links">{researchLinks.map(({to,label,icon:Icon,summary})=>
    <Link key={to} to={to}><Icon size={20} aria-hidden="true"/><span><strong>{label}</strong><small>{summary}</small></span><ArrowUpRight size={16} aria-hidden="true"/></Link>)}</div>
}

export function CoverArt({variant='case',className=''}:{variant?:'case'|'news'|'report'|'case-signal'|'case-ledger'|'case-relay',className?:string}){
  return <div aria-hidden="true" className={'cover-art cover-art-'+variant+' '+className}/>
}

export function caseCover(category:string){
  if(category==='Ransomware')return 'case-signal'
  if(category==='Data theft'||category==='Data Breaches')return 'case-ledger'
  return 'case-relay'
}

