import {useMemo} from 'react'
import {useReducedMotion,type Transition,type Variants} from 'motion/react'

/**
 * Shared motion system for ThreatChronicle.
 *
 * Every preset is derived from one reduced-motion flag so that decorative
 * movement can be switched off without losing content or focus behaviour.
 * Transform and opacity are preferred; height is only animated for panels that
 * need to expand in place.
 */

export const easeStandard:[number,number,number,number]=[0.2,0.7,0.2,1]

export type EntranceProps={
  initial:false|{opacity:number,y:number}
  animate:{opacity:number,y:number}
  transition:Transition
}

export type HoverLiftProps={
  whileHover?:{y:number}
  whileTap?:{y:number}
  transition:Transition
}

export type MotionPresets={
  reduce:boolean
  /** Fade and lift content into view. */
  fadeIn:Variants
  /** Parent variant that staggers its children. */
  stagger:(staggerChildren?:number,delayChildren?:number)=>Variants
  /** Child variant used inside a stagger parent. */
  staggerItem:Variants
  /** Props for a subtle interactive lift on cards and controls. */
  hoverLift:HoverLiftProps
  /** Transition shared by navigation active-state indicators. */
  navIndicator:Transition
  /** Expandable panel variants; height animates from 0 to auto. */
  expandPanel:Variants
  /** Fade used when a loading skeleton is replaced by content. */
  skeleton:Variants
  /** Ready-to-spread entrance props with an optional stagger index. */
  entrance:(index?:number)=>EntranceProps
}

export function createMotionPresets(reduce:boolean):MotionPresets{
  const quick=reduce?0:0.18
  const standard=reduce?0:0.26
  return {
    reduce,
    fadeIn:{
      hidden:{opacity:0,y:reduce?0:8},
      show:{opacity:1,y:0,transition:{duration:standard,ease:easeStandard}}
    },
    stagger:(staggerChildren=0.05,delayChildren=0)=>({
      hidden:{},
      show:{transition:{staggerChildren:reduce?0:staggerChildren,delayChildren:reduce?0:delayChildren}}
    }),
    staggerItem:{
      hidden:{opacity:0,y:reduce?0:10},
      show:{opacity:1,y:0,transition:{duration:standard,ease:easeStandard}}
    },
    hoverLift:{
      whileHover:reduce?undefined:{y:-3},
      whileTap:reduce?undefined:{y:-1},
      transition:{duration:quick,ease:easeStandard}
    },
    navIndicator:{duration:quick,ease:easeStandard},
    expandPanel:{
      collapsed:{height:0,opacity:0,transition:{duration:quick,ease:easeStandard}},
      expanded:{height:'auto',opacity:1,transition:{duration:reduce?0:0.2,ease:easeStandard}}
    },
    skeleton:{hidden:{opacity:0},show:{opacity:1,transition:{duration:reduce?0:0.2,ease:easeStandard}}},
    entrance:(index=0)=>({
      initial:reduce?false:{opacity:0,y:10},
      animate:{opacity:1,y:0},
      transition:{duration:standard,ease:easeStandard,delay:reduce?0:Math.min(index*0.035,0.25)}
    })
  }
}

export function useMotionPresets(){
  const reduce=useReducedMotion()??false
  return useMemo(()=>createMotionPresets(reduce),[reduce])
}
