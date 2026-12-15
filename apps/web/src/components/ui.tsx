import {Slot} from '@radix-ui/react-slot'
import {useState,type ButtonHTMLAttributes,type ReactNode} from 'react'
import {Link} from 'react-router-dom'
import {cva,type VariantProps} from 'class-variance-authority'
import {motion,useMotionTemplate,useMotionValue,useReducedMotion} from 'motion/react'
import {AlertCircle,RefreshCw} from 'lucide-react'
import {dateLabel,excerpt,probability} from '../lib/evidence'
import {easeStandard,useMotionPresets} from '../lib/motion'
import {severityLabel,severityTone,sourceStatus} from '../lib/presentation'
import {cn} from '../lib/utils'
import {Skeleton} from './ui/skeleton'
import {ScrollProgress} from './ScrollProgress'
import {TextShimmer} from './TextShimmer'
import type {Source,Summary} from '../services/api'

const buttonVariants=cva('button inline-flex items-center justify-center gap-2 transition-colors focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 disabled:pointer-events-none disabled:opacity-50',{
  variants:{variant:{default:'',primary:'primary'}},
  defaultVariants:{variant:'default'}
})

/* Motion's drag/animation handlers are typed differently from React's HTML
 * handlers; omitting them keeps the public props compatible with both. */
type MotionButtonConflicts='onAnimationStart'|'onAnimationEnd'|'onAnimationIteration'|'onDrag'|'onDragStart'|'onDragEnd'|'onDragEnter'|'onDragExit'|'onDragLeave'|'onDragOver'|'onDrop'

type ButtonProps=Omit<ButtonHTMLAttributes<HTMLButtonElement>,MotionButtonConflicts>&VariantProps<typeof buttonVariants>&{asChild?:boolean}

export function Button({asChild=false,className,variant,...props}:ButtonProps){
  const reduceMotion=useReducedMotion()??false
  const classes=cn(buttonVariants({variant}),className)
  if(asChild)return <Slot className={classes} {...props}/>
  return <motion.button className={classes} {...props}
    whileHover={reduceMotion?undefined:{y:-1}}
    whileTap={reduceMotion?undefined:{scale:0.985}}
    transition={{duration:reduceMotion?0:0.12,ease:easeStandard}}/>
}

/** Constrains page content to the archive shell width with responsive gutters. */
export function PageContainer({children,className,size='default'}:{children:ReactNode,className?:string,size?:'default'|'wide'|'narrow'}){
  return <div className={cn('page-container',size!=='default'&&'page-container--'+size,className)}>{children}</div>
}

/** Section-level heading used inside a page, with an optional trailing action. */
export function SectionHeading({label,title,description,action,id,className}:{
  label?:ReactNode,title:ReactNode,description?:ReactNode,action?:ReactNode,id?:string,className?:string
}){
  return <header className={cn('section-title section-heading',className)}>
    <div className="section-heading-copy">
      {label&&<div className="kicker">{label}</div>}
      <h2 id={id}>{title}</h2>
      {description&&<p className="section-description">{description}</p>}
    </div>
    {action&&<div className="section-heading-action">{action}</div>}
  </header>
}

export type EditorialCardProps={
  title:ReactNode
  eyebrow?:ReactNode
  meta?:ReactNode
  summary?:ReactNode
  footer?:ReactNode
  children?:ReactNode
  to?:string
  href?:string
  variant?:'card'|'row'
  headingLevel?:2|3|4
  index?:number
  className?:string
}

/** Editorial card for headlines, investigations and other attributed records. */
export function EditorialCard({title,eyebrow,meta,summary,footer,children,to,href,variant='card',headingLevel=3,index=0,className}:EditorialCardProps){
  const motionPresets=useMotionPresets()
  const reduceMotion=useReducedMotion()??false
  const entrance=motionPresets.entrance(index)
  const glowX=useMotionValue(0)
  const glowY=useMotionValue(0)
  const glow=useMotionTemplate`radial-gradient(280px circle at ${glowX}px ${glowY}px, color-mix(in srgb, var(--accent) 14%, transparent), transparent 72%)`
  const linked=to?<Link to={to}>{title}</Link>:href?<a href={href} target="_blank" rel="noopener noreferrer">{title}</a>:title
  const HeadingTag=headingLevel===2?'h2':headingLevel===4?'h4':'h3'
  return <motion.article className={cn('editorial-card','editorial-card--'+variant,className)}
    initial={entrance.initial} animate={entrance.animate} transition={entrance.transition}
    onMouseMove={event=>{
      const rect=event.currentTarget.getBoundingClientRect()
      glowX.set(event.clientX-rect.left)
      glowY.set(event.clientY-rect.top)
    }}
    whileHover={motionPresets.hoverLift.whileHover?{y:motionPresets.hoverLift.whileHover.y,transition:motionPresets.hoverLift.transition}:undefined}
    whileTap={motionPresets.hoverLift.whileTap?{y:motionPresets.hoverLift.whileTap.y,transition:motionPresets.hoverLift.transition}:undefined}>
    {variant==='card'&&!reduceMotion&&<motion.div className="card-spotlight" aria-hidden="true" style={{background:glow}}/>}
    {(eyebrow||meta)&&<div className="editorial-card-meta brief-meta">{eyebrow}<span className="editorial-card-detail">{meta}</span></div>}
    <HeadingTag className="editorial-card-title">{linked}</HeadingTag>
    {summary&&<p className="editorial-card-summary">{summary}</p>}
    {children}
    {footer&&<div className="editorial-card-footer">{footer}</div>}
  </motion.article>
}

export function SeverityBadge({value,className}:{value:string|null|undefined,className?:string}){
  const tone=severityTone(value)
  return <span className={cn('badge severity-badge',tone,'severity-'+tone,className)}><i aria-hidden="true"/>{severityLabel(value)}</span>
}

export function SourceStatus({source,className}:{source:Source,className?:string}){
  const state=sourceStatus(source)
  const detail=source.detail||('Last successful fetch: '+dateLabel(source.last_success,true))
  return <span className={cn('fresh source-status',state.tone,className)} title={detail}>
    <i aria-hidden="true"/>{state.label}
  </span>
}

export function CategoryCard({to,title,count,caption,className}:{
  to:string,title:ReactNode,count?:ReactNode,caption?:ReactNode,className?:string
}){
  return <Link className={cn('category-card hover-lift',className)} to={to}>
    <span>{title}</span>
    {count!==undefined&&<strong>{count}</strong>}
    {caption&&<small>{caption}</small>}
  </Link>
}

export type ArticleCardProps={
  title:ReactNode
  publisher?:ReactNode
  /** Preformatted publication label; callers must not substitute a retrieval date. */
  published?:ReactNode
  categories?:readonly string[]
  href?:string
  to?:string
  action?:ReactNode
  index?:number
  className?:string
}

/**
 * Reusable attributed headline card. Titles link only to a sanitized
 * publisher URL (or an internal route); missing publishers and dates stay
 * visibly unavailable rather than being replaced with retrieval metadata.
 */
export function ArticleCard({title,publisher,published,categories=[],href,to,action,index=0,className}:ArticleCardProps){
  const motionPresets=useMotionPresets()
  const entrance=motionPresets.entrance(index)
  const linked=to?<Link to={to}>{title}</Link>:href?<a href={href} target="_blank" rel="noopener noreferrer">{title}</a>:title
  return <motion.article className={cn('news-card article-card',className)}
    initial={entrance.initial} animate={entrance.animate} transition={entrance.transition}>
    <div className="news-card-top">
      <span>{publisher||'Publisher unavailable'}</span>
      {action}
    </div>
    <h2 className="article-card-title">{linked}</h2>
    <div className="news-meta">
      <span>{published||'Publication date unavailable'}</span>
      {categories.map(category=><span className="news-category" key={category}>{category}</span>)}
    </div>
  </motion.article>
}

export type VulnerabilityCardProps={
  record:Summary
  index?:number
  /** Description excerpt length; the full record remains available on the case page. */
  excerptLength?:number
  className?:string
}

/**
 * Reusable vulnerability summary card. Scores, EPSS and KEV membership come
 * only from the record; absent values are labelled unavailable and the source
 * description is never embellished.
 */
export function VulnerabilityCard({record,index=0,excerptLength=240,className}:VulnerabilityCardProps){
  const motionPresets=useMotionPresets()
  const entrance=motionPresets.entrance(index)
  return <motion.article className={cn('vulnerability-card',className)}
    initial={entrance.initial} animate={entrance.animate} transition={entrance.transition}>
    <div className="brief-meta">
      <Link className="code" to={'/cve/'+record.id}>{record.id}</Link>
      <SeverityBadge value={record.severity}/>
    </div>
    <p>{excerpt(record.description,excerptLength)||'Description unavailable.'}</p>
    <div className="record-meta">
      <span>CVSS {record.score===null?'Unavailable':record.score}</span>
      <span>EPSS {probability(record.epss?.score)}</span>
      <span>{record.known?'Listed in local KEV':'Not in local KEV'}</span>
      <span>Published {dateLabel(record.published)} · Modified {dateLabel(record.modified)}</span>
    </div>
  </motion.article>
}

export function LoadingSkeleton({label='Loading records…',lines=3,className}:{label?:string,lines?:number,className?:string}){
  const reduceMotion=useReducedMotion()??false
  const count=Math.max(1,lines)
  return <motion.div className={cn('loading loading-skeleton',className)} role="status" aria-live="polite"
    initial={reduceMotion?false:{opacity:0}} animate={{opacity:1}} transition={{duration:reduceMotion?0:.2}}>
    <TextShimmer className="loading-label">{label}</TextShimmer>
    <div className="skeleton-bars" aria-hidden="true">
      {Array.from({length:count},(_,index)=><Skeleton key={index} style={{width:index===count-1?'52%':`${100-index*12}%`}}/>)}
    </div>
  </motion.div>
}

export function EmptyState({title,children,action,className}:{title:ReactNode,children?:ReactNode,action?:ReactNode,className?:string}){
  return <div className={cn('empty','empty-state',className)}>
    <h2>{title}</h2>
    {children&&<p>{children}</p>}
    {action&&<div className="empty-action">{action}</div>}
  </div>
}

export function ErrorState({error,retry,title='Unable to load this view',className}:{error:Error,retry:()=>void,title?:string,className?:string}){
  return <div className={cn('notice','error-state',className)} role="alert">
    <AlertCircle size={18} aria-hidden="true"/>
    <div><strong>{title}</strong><p>{error.message}</p><Button onClick={retry}><RefreshCw size={14}/>Retry</Button></div>
  </div>
}

/** Backwards-compatible alias for the shared loading skeleton. */
export function Loading(){
  return <LoadingSkeleton/>
}

export function AnimatedDetails({summary,children}:{summary:ReactNode,children:ReactNode}){
  const [open,setOpen]=useState(false)
  const motionPresets=useMotionPresets()
  return <details open={open} onToggle={event=>setOpen(event.currentTarget.open)}>
    <summary>{summary}</summary>
    {open&&<motion.div initial={motionPresets.reduce?false:{opacity:0,y:-4}} animate={{opacity:1,y:0}} transition={{duration:motionPresets.reduce?0:.14,ease:'easeOut'}}>{children}</motion.div>}
  </details>
}

/** Reading-mode progress bar; the implementation lives in ScrollProgress. */
export function ReadingProgress(){
  return <ScrollProgress/>
}

/** Backwards-compatible alias for the shared error state. */
export function Failure({error,retry}:{error:Error,retry:()=>void}){
  return <ErrorState error={error} retry={retry}/>
}

export function Heading({label,title,children}:{label:string,title:string,children?:ReactNode}){
  return <header className="page-head"><div className="kicker">{label}</div><h1>{title}</h1>{children&&<p>{children}</p>}</header>
}

/** Backwards-compatible alias for the shared severity badge. */
export function Badge({value}:{value:string}){
  return <SeverityBadge value={value}/>
}

/** Backwards-compatible alias for the shared source status. */
export function Freshness({source}:{source:Source}){
  return <SourceStatus source={source}/>
}
