import type {ReactNode} from 'react'
import {cn} from '../lib/utils'

/**
 * Shimmering status label adapted from the free Magic UI "Text Shimmer"
 * component (https://magicui.design/docs/components/text-shimmer).
 *
 * Used only for text that describes a genuinely live state, such as a local
 * synchronization in progress or a pending record load. The animation is
 * purely decorative and is replaced by plain text under reduced motion.
 */
export function TextShimmer({children,className}:{children:ReactNode,className?:string}){
  return <span className={cn('text-shimmer',className)}>{children}</span>
}
