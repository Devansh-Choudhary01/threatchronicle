import {describe,expect,it} from 'vitest'
import {hue,httpsImage,iconCandidates,iconUrl,monogram,publicHost} from './Thumb'
import {siteFor} from '../lib/sites'

describe('real image helpers',()=>{
  it('only accepts public https images',()=>{
    expect(httpsImage('https://blogger.googleusercontent.com/img/a.jpg')).toBe('https://blogger.googleusercontent.com/img/a.jpg')
    for(const bad of ['http://cdn.example.org/a.jpg','javascript:alert(1)','data:image/png;base64,AA','https://u:p@cdn.example.org/a.jpg','https://127.0.0.1/a.jpg','https://localhost/a.jpg','not a url',null,undefined])
      expect(httpsImage(bad)).toBeNull()
  })
  it('uses the organization before the hosting domain',()=>{
    expect(siteFor('U.S. Cybersecurity and Infrastructure Security Agency','https://content.govdelivery.com/accounts/USDHSCISA/bulletins/1')?.key).toBe('cisa')
    expect(siteFor('U.S. Cybersecurity and Infrastructure Security Agency and Federal Bureau of Investigation','https://www.cisa.gov/a.pdf')?.key).toBe('cisa')
    expect(siteFor('PHP project on GitHub','https://github.com/php/php-src')?.key).toBe('github')
    expect(siteFor('PHP project','https://news-web.php.net/x')?.key).toBe('php')
    expect(siteFor(null,'https://msrc.microsoft.com/update-guide')?.key).toBe('msrc')
    expect(siteFor(null,'https://www.microsoft.com/en-us/security/blog/')?.key).toBe('microsoft')
    expect(siteFor('Somebody','https://unknown.example.org/')).toBeNull()
  })
  it('falls back to the site\'s own favicon, and NVD to a monogram',()=>{
    expect(iconUrl('http://lists.apache.org/thread/abc')).toBe('https://lists.apache.org/favicon.ico')
    expect(iconCandidates('https://lists.apache.org/thread/abc')).toEqual(['https://lists.apache.org/favicon.ico'])
    expect(iconCandidates('https://services.nvd.nist.gov/rest/json/cves/2.0','National Vulnerability Database')).toEqual([])
    expect(publicHost('https://10.0.0.1/a')).toBeNull()
    expect(iconUrl('')).toBeNull()
  })
  it('only lists https first-party logos',()=>{
    for(const url of ['https://www.bleepingcomputer.com/x','https://thehackernews.com/x','https://www.nao.org.uk/x'])
      for(const icon of iconCandidates(url))expect(icon.startsWith('https://')).toBe(true)
  })
  it('draws a stable monogram',()=>{
    expect(monogram('The Hacker News')).toBe('HN')
    expect(monogram('BleepingComputer')).toBe('BL')
    expect(hue('Krebs on Security')).toBe(hue('krebs on security'))
  })
})
