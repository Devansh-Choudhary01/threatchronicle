import {test,expect} from '@playwright/test'
import {mkdir,readFile} from 'node:fs/promises'
import {resolve} from 'node:path'

const screenshotDir=resolve(process.cwd(),process.env.TC_E2E_SCREENSHOT_DIR||'../../docs/screenshots/phase-4c')
const incidentScreenshotDir=screenshotDir

test('real archive dashboard, trends, search and case file',async({page,request},info)=>{
  const errors:string[]=[]
  page.on('pageerror',e=>errors.push(e.message))
  const overview=await (await request.get('/api/overview')).json()
  expect(overview.stats.indexed).toBeGreaterThan(0)
  await page.goto('/')
  await expect(page.getByRole('heading',{name:'Cybersecurity, with the evidence in view.'})).toBeVisible()
  await expect(page.getByRole('heading',{name:'Latest Cybersecurity News'})).toBeVisible()
  await expect(page.getByRole('link',{name:/View all/}).first()).toBeVisible()
  await page.screenshot({path:info.outputPath('homepage.png')})
  await page.getByRole('link',{name:'View all news'}).click()
  await expect(page).toHaveURL(/\/news/)
  await expect(page.getByRole('heading',{name:'Cybersecurity News'})).toBeVisible()
  await page.goto('/')
  await page.getByRole('button',{name:/Switch to .* theme/}).click()
  await page.screenshot({path:info.outputPath('alternate-theme.png')})
  await page.getByLabel('Search a vulnerability or CVE').fill('CVE-2021-44228')
  await page.getByRole('button',{name:'Search vulnerabilities'}).click()
  await expect(page).toHaveURL(/cve\/CVE-2021-44228$/)
  await expect(page.locator('h1')).toContainText(/Log4j/i)
  await expect(page.locator('.case-stats')).toContainText('Listed')
  await expect(page.getByRole('heading',{name:'References'})).toBeVisible()
  expect(errors).toEqual([])
})

test('real archive responsive research pages and keyboard search',async({page})=>{
  test.setTimeout(180_000)
  await mkdir(screenshotDir,{recursive:true})
  await page.addInitScript(()=>localStorage.setItem('tc-theme','light'))
  await page.setViewportSize({width:1440,height:1000})
  const requestedAssets:string[]=[]
  const searchRequests:string[]=[]
  page.on('request',request=>requestedAssets.push(request.url()))
  page.on('request',request=>{
    const url=new URL(request.url())
    if(url.pathname==='/api/cves'&&url.searchParams.has('q'))searchRequests.push(url.searchParams.get('q')||'')
  })

  await page.goto('/')
  await expect(page.getByRole('heading',{name:'Latest Cybersecurity News'})).toBeVisible()
  await expect(page.getByRole('heading',{name:'Important Vulnerabilities'})).toBeVisible()
  await expect(page.getByRole('region',{name:'Latest Cybersecurity News'}).locator('article')).toHaveCount(4)
  await expect(page.getByRole('region',{name:'Important Vulnerabilities'}).locator('article')).toHaveCount(3)
  await expect(page.getByRole('region',{name:'Featured investigation'}).locator('article')).toHaveCount(3)
  await expect(page.getByRole('region',{name:'Explore by Category'}).locator('.category-card')).toHaveCount(6,{timeout:60_000})
  expect(requestedAssets.some(url=>url.includes('/assets/brief-'))).toBe(false)
  await page.screenshot({path:resolve(screenshotDir,'homepage-light.png'),fullPage:true})

  await page.keyboard.press('Control+k')
  await expect(page.getByRole('dialog',{name:'Search ThreatChronicle'})).toBeVisible()
  const search=page.getByRole('combobox',{name:'Search records or pages'})
  await search.fill('CVE-2021-44228')
  const record=page.getByRole('option',{name:/CVE-2021-44228 Apache Log4j2/})
  await expect(record).toBeVisible()
  await expect.poll(()=>searchRequests).toEqual(['CVE-2021-44228'])
  await page.screenshot({path:resolve(screenshotDir,'command-palette.png')})
  await search.press('ArrowDown')
  await search.press('Enter')
  await expect(page).toHaveURL(/cve\/CVE-2021-44228$/)
  await page.waitForTimeout(300)
  expect(searchRequests).toEqual(['CVE-2021-44228'])

  await page.goto('/vulnerabilities')
  await expect(page.getByRole('heading',{name:'Vulnerabilities'})).toBeVisible()
  await expect(page.getByRole('columnheader',{name:'EPSS'})).toBeVisible()
  await page.screenshot({path:resolve(screenshotDir,'vulnerabilities.png'),fullPage:true})

  await page.goto('/news')
  await expect(page.getByRole('heading',{name:'Cybersecurity News'})).toBeVisible()
  await expect(page.locator('.news-tools select').first()).toBeVisible()
  if(process.env.TC_BROWSER_SYNC_NEWS==='1')await expect(page.locator('.news-card').first()).toBeVisible()
  await page.screenshot({path:resolve(screenshotDir,'news-archive.png'),fullPage:true})

  await page.goto('/categories')
  await expect(page.getByRole('heading',{name:'Explore by category'})).toBeVisible()
  await expect(page.locator('.category-grid .category-card')).toHaveCount(10,{timeout:60_000})
  await page.screenshot({path:resolve(screenshotDir,'categories.png'),fullPage:true})
  await page.getByRole('button',{name:'Cyberattacks'}).click()
  await expect(page.locator('.category-grid .category-card')).toHaveCount(12)
  await page.screenshot({path:resolve(screenshotDir,'incident-categories.png'),fullPage:true})
  await page.getByRole('link',{name:/Ransomware/}).click()
  await expect(page).toHaveURL(/\/chronicle\?category=Ransomware/)
  await expect(page.getByRole('combobox',{name:'Category'})).toHaveValue('Ransomware')

  await page.goto('/chronicle')
  await expect(page.getByRole('heading',{name:'Incidents, evidence and response'})).toBeVisible()
  await page.screenshot({path:resolve(screenshotDir,'cyberattack-archive.png'),fullPage:true})

  await page.goto('/incidents/php-git-server-compromise-2021')
  await expect(page.getByRole('heading',{name:"PHP's self-hosted Git server compromise"})).toBeVisible()
  await page.screenshot({path:resolve(screenshotDir,'php-git-investigation.png'),fullPage:true})

  await page.goto('/incidents/php-cgi-cve-2024-4577-exploitation-reports')
  await expect(page.getByRole('heading',{name:/CVE-2024-4577/})).toBeVisible()
  await page.screenshot({path:resolve(screenshotDir,'php-cgi-investigation.png'),fullPage:true})

  await page.goto('/cve/CVE-2021-44228')
  await expect(page.locator('h1')).toContainText(/Log4j/i)
  await page.screenshot({path:resolve(screenshotDir,'log4shell-investigation.png'),fullPage:true})
  await page.getByLabel('Report format').selectOption('professional')
  await page.screenshot({path:resolve(screenshotDir,'pdf-configuration.png'),fullPage:true})

  await page.goto('/sources')
  await expect(page.getByRole('heading',{name:'Data transparency'})).toBeVisible()
  await expect(page.locator('.coverage-visualization [role="img"] canvas')).toBeVisible()
  await page.locator('.coverage-visualization').screenshot({path:resolve(screenshotDir,'analytics.png')})
  await page.evaluate(()=>window.scrollTo(0,0))
  await page.screenshot({path:resolve(screenshotDir,'data-transparency.png'),fullPage:true})

  await page.setViewportSize({width:390,height:844})
  await page.goto('/')
  await expect(page.getByRole('heading',{level:1})).toBeVisible()
  await expect(page.getByRole('heading',{name:'Latest Cybersecurity News'})).toBeVisible()
  await expect(page.getByRole('region',{name:'Important Vulnerabilities'}).locator('article')).toHaveCount(3)
  await expect(page.getByRole('region',{name:'Featured investigation'}).locator('article')).toHaveCount(3)
  await page.screenshot({path:resolve(screenshotDir,'mobile-homepage.png'),fullPage:true})
  await page.getByRole('button',{name:'Navigation menu'}).click()
  const mobileNav=page.locator('#primary-nav')
  await expect(mobileNav).toHaveCSS('opacity','1')
  for(const name of ['Home','Vulnerabilities','Cyberattacks','Cybersecurity News','Chronicle AI','Saved Research'])
    await expect(mobileNav.getByRole('link',{name,exact:true})).toBeVisible()
  await page.screenshot({path:resolve(screenshotDir,'mobile-navigation.png')})
})

test('editorial homepage uses archive data and fits all requested widths',async({page,request,context})=>{
  test.setTimeout(180_000)
  const errors:string[]=[]
  page.on('pageerror',error=>errors.push(error.message))
  page.on('console',message=>{if(message.type()==='error')errors.push(message.text())})
  const [overview,news,coverage,incidents,categories]=await Promise.all([
    '/api/overview','/api/news?limit=4&page=1&sort=newest','/api/news/coverage',
    '/api/incidents?limit=3&page=1','/api/categories'
  ].map(async url=>(await request.get(url,{timeout:60_000})).json()))
  await page.emulateMedia({reducedMotion:'reduce',colorScheme:'dark'})
  await page.goto('/')
  const metrics=page.locator('.intelligence-summary dd')
  await expect(metrics).toHaveText([overview.stats.indexed,overview.stats.kev_catalog,coverage.total,incidents.total]
    .map(value=>value.toLocaleString('en-US')))
  const lead=page.locator('.brief-featured')
  const item=incidents.items[0]
  await expect(lead.getByRole('heading')).toContainText(item.title)
  await expect(lead).toContainText('Historical investigation')
  await expect(lead.locator('.brief-evidence')).toContainText(/\d+ evidence source/)
  const newsSection=page.getByRole('region',{name:'Latest Cybersecurity News'})
  const publisherLink=newsSection.getByRole('link',{name:news.items[0].title,exact:true})
  await expect(publisherLink).toHaveAttribute('href',news.items[0].canonical_url)
  await expect(publisherLink).toHaveAttribute('target','_blank')
  await expect(newsSection.locator('article').first()).toContainText(news.items[0].publisher)
  const oldItem=news.items.find((row:{retrieved_at:string})=>Date.now()-Date.parse(row.retrieved_at)>86_400_000)
  if(oldItem)await expect(newsSection).toContainText('Archived headline')

  for(const theme of ['dark','light']){
    if(theme==='light')await page.getByRole('button',{name:'Switch to light theme'}).click()
    await expect(page.locator('html')).toHaveAttribute('data-theme',theme)
    for(const width of [1440,1280,1024,768,390,320]){
      await page.setViewportSize({width,height:844})
      await expect.poll(()=>page.evaluate(()=>document.documentElement.scrollWidth),{message:theme+' at '+width}).toBeLessThanOrEqual(width)
      const submit=await page.getByRole('button',{name:'Search vulnerabilities'}).boundingBox()
      expect(submit&&submit.x>=0&&submit.x+submit.width<=width).toBe(true)
    }
  }
  const newsUrl=news.items[0].canonical_url
  await context.route(newsUrl,route=>route.fulfill({body:'Publisher navigation check'}))
  const opened=context.waitForEvent('page')
  await publisherLink.click()
  const publisher=await opened
  await publisher.waitForURL(newsUrl)
  await publisher.close()

  await lead.getByRole('button',{name:'Save investigation'}).click()
  await expect(lead.getByRole('button',{name:'Saved',exact:true})).toHaveAttribute('aria-pressed','true')
  await lead.getByRole('link',{name:'Read investigation'}).click()
  await expect(page).toHaveURL('/incidents/'+item.slug)
  await expect(page.getByRole('button',{name:'Saved in this browser'})).toHaveAttribute('aria-pressed','true')
  await page.goto('/')
  await page.locator('.brief-featured').getByRole('button',{name:'Saved',exact:true}).click()
  await expect(page.locator('.brief-featured').getByRole('button',{name:'Save investigation'})).toHaveAttribute('aria-pressed','false')

  const category=categories.incidents[0]
  await page.getByRole('region',{name:'Explore by Category'}).getByRole('link',{name:new RegExp(category.category)}).click()
  await expect(page.getByRole('combobox',{name:'Category'})).toHaveValue(category.category)
  expect(errors).toEqual([])
})

test('real incident archive and evidence-backed investigation',async({page,request})=>{
  await mkdir(incidentScreenshotDir,{recursive:true})
  const coverage=await (await request.get('/api/incidents/coverage')).json()
  expect(coverage.published).toBe(6)
  await page.goto('/chronicle')
  await expect(page.getByRole('heading',{name:'Incidents, evidence and response'})).toBeVisible()
  await expect(page.getByRole('link',{name:/WannaCry/}).first()).toBeVisible()
  await page.screenshot({path:resolve(incidentScreenshotDir,'incident-archive.png'),fullPage:true})

  await page.goto('/incidents/moveit-transfer-2023')
  await expect(page.getByRole('heading',{name:/MOVEit/})).toBeVisible()
  await expect(page.getByRole('heading',{name:'Documented timeline'})).toBeVisible()
  await expect(page.locator('.incident-evidence-links a').first()).toHaveAttribute('href',/^https:\/\/.*$/)
  await expect(page.getByRole('heading',{name:'Related vulnerabilities'})).toBeVisible()
  await page.screenshot({path:resolve(incidentScreenshotDir,'moveit-investigation.png'),fullPage:true})
  await page.getByRole('button',{name:/Switch to .* theme/}).click()
  await expect(page.locator('html')).toHaveAttribute('data-theme','dark')
  await page.screenshot({path:resolve(incidentScreenshotDir,'moveit-investigation-dark.png'),fullPage:true})
  await page.setViewportSize({width:390,height:844})
  await page.goto('/chronicle')
  await expect(page.getByRole('heading',{name:'Incidents, evidence and response'})).toBeVisible()
  await page.screenshot({path:resolve(incidentScreenshotDir,'incident-archive-mobile.png'),fullPage:true})
  await page.goto('/incidents/moveit-transfer-2023')
  await expect(page.locator('h1')).toContainText('MOVEit')
  await expect(page.locator('.incident-layout')).toBeVisible()

  await page.getByRole('button',{name:'Save for later'}).click()
  await expect(page.getByRole('status')).toContainText('Incident saved')
  await page.goto('/saved-articles?tab=incidents')
  await expect(page.getByRole('link',{name:/MOVEit/})).toBeVisible()
})

test('real archive AI actions use the copied published records and sourced fallback',async({page,request})=>{
  const coverage=await (await request.get('/api/incidents/coverage')).json()
  expect(coverage.published).toBe(6)
  await page.goto('/cve/CVE-2021-44228')
  await expect(page.getByRole('heading',{name:'Contextual explanation'})).toBeVisible()
  await page.getByRole('button',{name:'Generate explanation'}).click()
  await expect(page.locator('.ai-label')).toHaveText('Deterministic · source-based')
  await expect(page.locator('.ai-citations a').first()).toHaveAttribute('href',/^https:\/\/nvd\.nist\.gov\//)
  await page.goto('/incidents/moveit-transfer-2023')
  await expect(page.getByRole('heading',{name:'Contextual explanation'})).toBeVisible()
  await page.getByRole('button',{name:'Generate explanation'}).click()
  await expect(page.locator('.ai-label')).toHaveText('Deterministic · source-based')
  await expect(page.locator('.ai-citations a').first()).toHaveAttribute('href',/^https:\/\/.+/)
})

test('real incident PDF brief includes source links',async({page},info)=>{
  await page.goto('/incidents/colonial-pipeline-2021')
  await expect(page.locator('h1')).toContainText(/Colonial Pipeline/)
  const waiting=page.waitForEvent('download',{timeout:45_000})
  await page.getByRole('button',{name:'Download incident brief'}).click()
  const file=await waiting
  const path=info.outputPath('colonial-pipeline-incident.pdf')
  await file.saveAs(path)
  const bytes=await readFile(path)
  expect(bytes.subarray(0,5).toString()).toBe('%PDF-')
  expect(bytes.toString('latin1')).toContain('/URI')
})

for(const format of ['essential','professional','detailed']){
  test('real PDF '+format,async({page},info)=>{
    await page.goto('/cve/CVE-2021-44228')
    await page.getByLabel('Report format').selectOption(format)
    const waiting=page.waitForEvent('download',{timeout:45_000})
    await page.getByRole('button',{name:'Download brief'}).click()
    const file=await waiting
    const path=info.outputPath(format+'.pdf')
    await file.saveAs(path)
    const bytes=await readFile(path)
    expect(bytes.subarray(0,5).toString()).toBe('%PDF-')
    const raw=bytes.toString('latin1')
    const pages=(raw.match(/\/Type\s*\/Page\b/g)||[]).length
    if(format==='essential')expect(pages).toBe(1)
    else if(format==='professional')expect(pages).toBe(2)
    else expect(pages).toBeGreaterThan(2)
    expect(raw).toContain('/URI')
  })
}
