import {motion,useReducedMotion} from 'motion/react'
import {cn} from '../lib/utils'

type TextEffectTag='h1'|'h2'|'h3'|'p'|'span'|'div'
type TextEffectPreset='fade'|'fade-in-blur'

type TextEffectProps={
  children:string
  as?:TextEffectTag
  per?:'word'|'char'
  preset?:TextEffectPreset
  className?:string
  segmentClassName?:string
  /** Seconds before the first segment starts. */
  delay?:number
  /** Seconds between segments. */
  speed?:number
}

/**
 * Per-segment text reveal adapted from the free Motion Primitives
 * "Text Effect" component (https://motion-primitives.com/docs/text-effect).
 *
 * The heading keeps its real text for search engines and exposes a single
 * accessible name; the animated segments are hidden from assistive technology
 * so screen readers do not announce them one by one. Reduced motion renders
 * the plain element with no blur, transform or delay.
 */
export function TextEffect({children,as:Tag='p',per='word',preset='fade-in-blur',className,segmentClassName,delay=0,speed=0.035}:TextEffectProps){
  const reduceMotion=useReducedMotion()??false
  if(reduceMotion)return <Tag className={className}>{children}</Tag>
  const segments=per==='word'?children.split(/(\s+)/):Array.from(children)
  const hidden=preset==='fade-in-blur'?{opacity:0,y:6,filter:'blur(6px)'}:{opacity:0}
  const shown=preset==='fade-in-blur'?{opacity:1,y:0,filter:'blur(0px)'}:{opacity:1}
  return <Tag className={cn('text-effect',className)} aria-label={children}>
    <span aria-hidden="true">
      {segments.map((segment,index)=>segment.trim()===''
        ?' '
        :<motion.span key={index} className={cn('text-effect-segment',segmentClassName)}
          initial={hidden} animate={shown}
          transition={{duration:.5,delay:delay+index*speed,ease:'easeOut'}}>
          {segment}
        </motion.span>)}
    </span>
  </Tag>
}
