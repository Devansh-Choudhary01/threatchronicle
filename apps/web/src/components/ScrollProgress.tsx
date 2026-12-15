import {useEffect,useState} from 'react'
import {motion,useMotionValueEvent,useScroll,useSpring,useTransform} from 'motion/react'
import {useMotionPresets} from '../lib/motion'

/**
 * Scroll progress indicator inspired by the free Magic UI "Scroll Progress"
 * component (https://magicui.design/docs/components/scroll-progress).
 *
 * Magic UI drives the bar from Motion's `useScroll`; this version keeps the
 * archive's existing fixed bar, ARIA progressbar contract and reduced-motion
 * behaviour. The spring is bypassed when the visitor asks for less motion, so
 * the bar still reports progress without animating.
 */
export function ScrollProgress({label='Page reading progress'}:{label?:string}){
  const {scrollYProgress}=useScroll()
  const {reduce}=useMotionPresets()
  const spring=useSpring(scrollYProgress,{stiffness:180,damping:30,mass:0.4})
  const scaleX=useTransform(reduce?scrollYProgress:spring,value=>value)
  const [value,setValue]=useState(0)
  useMotionValueEvent(scrollYProgress,'change',latest=>setValue(Math.round(latest*100)))
  useEffect(()=>{setValue(Math.round(scrollYProgress.get()*100))},[scrollYProgress])
  return <motion.div className="reading-progress" role="progressbar" aria-label={label}
    aria-valuemin={0} aria-valuemax={100} aria-valuenow={value} style={{scaleX}}/>
}
