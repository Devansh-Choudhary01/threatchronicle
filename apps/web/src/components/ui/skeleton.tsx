import type {ComponentProps} from 'react'
import {cn} from '../../lib/utils'

/**
 * shadcn/ui Skeleton primitive.
 *
 * The shimmer itself is defined in `site.css` so it uses the existing theme
 * tokens and is disabled by the global reduced-motion rule.
 */
export function Skeleton({className,...props}:ComponentProps<'div'>){
  return <div data-slot="skeleton" className={cn('skeleton',className)} {...props}/>
}
