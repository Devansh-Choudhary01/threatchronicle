import {describe,expect,it} from 'vitest'
import {createMotionPresets} from './motion'

describe('createMotionPresets',()=>{
  it('collapses decorative motion when reduced motion is requested',()=>{
    const presets=createMotionPresets(true)
    expect(presets.reduce).toBe(true)
    expect(presets.hoverLift.whileHover).toBeUndefined()
    expect(presets.hoverLift.whileTap).toBeUndefined()
    expect(presets.entrance(3).initial).toBe(false)
    expect(Number(presets.entrance(3).transition.duration)).toBe(0)
    expect(Number(presets.navIndicator.duration)).toBe(0)
  })

  it('keeps entrances subtle and caps the stagger delay',()=>{
    const presets=createMotionPresets(false)
    expect(presets.entrance(0).initial).toEqual({opacity:0,y:10})
    expect(Number(presets.entrance(2).transition.delay)).toBeCloseTo(0.07)
    expect(Number(presets.entrance(99).transition.delay)).toBe(0.25)
    expect(presets.hoverLift.whileHover).toEqual({y:-3})
    expect(Number(presets.navIndicator.duration)).toBe(0.18)
  })
})
