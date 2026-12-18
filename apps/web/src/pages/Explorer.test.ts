import {describe,expect,it} from 'vitest'
import {isValidElement} from 'react'
import {highlight} from './Explorer'

describe('search highlight',()=>{
  it('marks every case-insensitive match and keeps the text',()=>{
    const parts=highlight('Log4j and LOG4J (log4j)','log4j') as unknown[]
    expect(parts.filter(isValidElement)).toHaveLength(3)
    expect(parts.filter(p=>typeof p==='string').join('')).toBe(' and  ()')
  })
  it('escapes regex characters and ignores one-letter terms',()=>{
    expect((highlight('a+b (c)','(c)') as unknown[]).filter(isValidElement)).toHaveLength(1)
    expect(highlight('abc','a')).toBe('abc')
  })
})
