import type {ReactNode} from 'react'
import {motion} from 'motion/react'
import {useMotionPresets} from '../lib/motion'
import {cn} from '../lib/utils'

/**
 * Bento grid layout adapted from the free Aceternity UI "Bento Grid"
 * component (https://ui.aceternity.com/components/bento-grid).
 *
 * No copy, artwork or placeholder content is carried over: the grid only
 * re-arranges records that are already fetched from the archive. Featured
 * cells span two columns on wide screens and collapse cleanly on narrow ones.
 */
export function BentoGrid({children,className}:{children:ReactNode,className?:string}){
  return <div className={cn('bento-grid',className)}>{children}</div>
}

export function BentoGridItem({children,className,featured=false,index=0}:{
  children:ReactNode
  className?:string
  /** Wider cell used to give the leading records more room. */
  featured?:boolean
  index?:number
}){
  const {entrance}=useMotionPresets()
  return <motion.div className={cn('bento-cell',featured&&'bento-cell--featured',className)} {...entrance(index)}>{children}</motion.div>
}
