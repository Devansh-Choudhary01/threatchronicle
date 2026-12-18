import {describe,expect,it} from 'vitest'
import {rolling,shade} from './LiveCharts'

describe('chart helpers',()=>{
  it('averages only the days that exist',()=>{
    expect(rolling([7,0,14],7)).toEqual([7,3.5,7])
    expect(rolling([1,2,3,4],2)).toEqual([1,1.5,2.5,3.5])
  })
  it('shades hex colours and leaves other values alone',()=>{
    expect(shade('#808080',-.5)).toBe('#404040')
    expect(shade('#000000',1)).toBe('#ffffff')
    expect(shade('rgb(1,2,3)',.2)).toBe('rgb(1,2,3)')
  })
})
