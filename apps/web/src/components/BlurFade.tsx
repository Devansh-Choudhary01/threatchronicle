import {useRef,type ReactNode} from 'react'
import {motion,useInView,useReducedMotion} from 'motion/react'
import {cn} from '../lib/utils'

type BlurFadeProps={
  children:ReactNode
  className?:string
  /** Seconds to wait before revealing. */
  delay?:number
  /** Seconds the reveal takes. */
  duration?:number
  /** Pixels the content lifts from. */
  yOffset?:number
  /** Starting blur radius. */
  blur?:string
  /** Reveal when the wrapper enters the viewport instead of on mount. */
  inView?:boolean
}

/**
 * Blur-and-fade reveal adapted from the free Magic UI "Blur Fade" component
 * (https://magicui.design/docs/components/blur-fade).
 *
 * The wrapper is layout-neutral (`display: contents` outside the animated
 * state is not used because focus order is easier to reason about with a real
 * element). Reduced motion renders the plain wrapper, so content is never
 * hidden or blurred for visitors who ask for less motion.
 */
export function BlurFade({children,className,delay=0,duration=0.4,yOffset=8,blur='5px',inView=true}:BlurFadeProps){
  const reduceMotion=useReducedMotion()??false
  const ref=useRef<HTMLDivElement>(null)
  const visible=useInView(ref,{once:true,margin:'0px 0px -40px 0px'})
  if(reduceMotion)return <div ref={ref} className={cn('blur-fade',className)}>{children}</div>
  const hidden={opacity:0,y:yOffset,filter:'blur('+blur+')'}
  return <motion.div ref={ref} className={cn('blur-fade',className)}
    initial={hidden} animate={!inView||visible?{opacity:1,y:0,filter:'blur(0px)'}:hidden}
    transition={{duration,delay,ease:'easeOut'}}>
    {children}
  </motion.div>
}
