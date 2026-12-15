import {cn} from '../lib/utils'

/**
 * Spotlight background effect adapted from the free Aceternity UI
 * "Spotlight" component (https://ui.aceternity.com/components/spotlight).
 *
 * Only the decorative SVG and its one-shot entrance keyframe are used. The
 * layer is inert (`aria-hidden`, `pointer-events: none`) and CSS disables the
 * animation when the visitor requests reduced motion. No text or controls sit
 * inside it, so the effect never carries meaning by itself.
 */
export function Spotlight({className,fill}:{className?:string,fill?:string}){
  return <svg className={cn('spotlight',className)} aria-hidden="true" focusable="false"
    xmlns="http://www.w3.org/2000/svg" viewBox="0 0 3787 2842" fill="none">
    <g filter="url(#tc-spotlight-filter)">
      <ellipse cx="1924.71" cy="273.501" rx="1924.71" ry="273.501"
        transform="matrix(-0.822377 -0.568943 -0.568943 0.822377 3631.88 2291.09)"
        fill={fill||'currentColor'} fillOpacity="0.16"/>
    </g>
    <defs>
      <filter id="tc-spotlight-filter" x="0.860352" y="0.838989" width="3785.16" height="2840.26"
        filterUnits="userSpaceOnUse" colorInterpolationFilters="sRGB">
        <feFlood floodOpacity="0" result="BackgroundImageFix"/>
        <feBlend mode="normal" in="SourceGraphic" in2="BackgroundImageFix" result="shape"/>
        <feGaussianBlur stdDeviation="151" result="effect1_foregroundBlur"/>
      </filter>
    </defs>
  </svg>
}
