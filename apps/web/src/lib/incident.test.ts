import {describe,expect,it} from 'vitest'
import {incidentDate,incidentDateRange,verificationLabel} from './incident'

describe('incident display helpers',()=>{
  it('preserves year and month precision without implying an exact day',()=>{
    expect(incidentDate('2020','year')).toBe('2020')
    expect(incidentDate('2019-08','month')).toBe('August 2019')
    expect(incidentDateRange('2019-08','2020-03','range')).toBe('August 2019 – March 2020')
  })

  it('renders missing dates and verification state honestly',()=>{
    expect(incidentDate(null,'unknown')).toBe('Date unavailable')
    expect(verificationLabel('unknown')).toBe('Unknown')
    expect(verificationLabel('editorial')).toBe('Editorial interpretation')
  })
})
