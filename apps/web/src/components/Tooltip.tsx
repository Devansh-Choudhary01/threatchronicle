import * as TooltipPrimitive from '@radix-ui/react-tooltip'
import type {ReactNode} from 'react'
import {cn} from '../lib/utils'

type TooltipSide='top'|'right'|'bottom'|'left'

type TooltipProps={
  /** Short visual hint. The trigger must still carry its own accessible name. */
  label:ReactNode
  children:ReactNode
  side?:TooltipSide
  className?:string
}

/**
 * Accessible tooltip built on Radix, following the shadcn/ui composition
 * pattern. Radix handles hover/focus timing, Escape dismissal, collision
 * avoidance and the `aria-describedby` relationship; this wrapper only
 * supplies ThreatChronicle styling and a shared delay.
 */
export function Tooltip({label,children,side='bottom',className}:TooltipProps){
  return <TooltipPrimitive.Provider delayDuration={260} skipDelayDuration={120}>
    <TooltipPrimitive.Root>
      <TooltipPrimitive.Trigger asChild>{children}</TooltipPrimitive.Trigger>
      <TooltipPrimitive.Portal>
        <TooltipPrimitive.Content className={cn('tooltip-content',className)} side={side} sideOffset={8}
          collisionPadding={10}>
          {label}
          <TooltipPrimitive.Arrow className="tooltip-arrow"/>
        </TooltipPrimitive.Content>
      </TooltipPrimitive.Portal>
    </TooltipPrimitive.Root>
  </TooltipPrimitive.Provider>
}
