import {describe,it,expect} from 'vitest'
import {cn} from './utils'

describe('class composition',()=>{
  it('merges conflicting Tailwind utilities and preserves conditional classes',()=>{
    expect(cn('px-2 text-sm',false&&'hidden',true&&'px-4')).toBe('text-sm px-4')
  })
})
