import {expect,test} from '@playwright/test'
import {mkdir,readFile} from 'node:fs/promises'
import {resolve} from 'node:path'
import {inflateSync} from 'node:zlib'

const changed=new Set(['explorer','vulnerability','investigations','investigation','news','chronicle-ai','threat-dna','time-machine','studio','saved-research'])
const screens=[
  ['home','/','Cybersecurity, with the evidence in view.','.brief-featured'],
  ['explorer','/vulnerabilities','Vulnerabilities','.analytics-chart canvas'],
  ['vulnerability','/cve/CVE-2021-44228',/Log4j/i,'.case-stats'],
  ['investigations','/chronicle','Incidents, evidence and response','.lead-case'],
  ['investigation','/incidents/moveit-transfer-2023',/MOVEit/,'.investigation-cover'],
  ['news','/news','Cybersecurity News','.news-lead'],
  ['chronicle-ai','/ai?cve=CVE-2021-44228','Chronicle AI','.ai-research'],
  ['threat-dna','/threat-dna?incident=moveit-transfer-2023','Threat DNA','.graph-cve'],
  ['time-machine','/time-machine','Time Machine','.history-chronology li'],
  ['studio','/studio?cve=CVE-2021-44228','PDF Intelligence Studio','.report-preview'],
  ['saved-research','/library','Saved Research','.library-tools'],
  ['categories','/categories','Explore by category','.category-card'],
  ['sources','/sources','Data transparency','.coverage-visualization canvas'],
  ['methodology','/methodology',/Methodology/i,'.page-head'],
] as const

test('premium routes fit six widths in both color themes',async({page})=>{
  test.setTimeout(240_000)
  const screenshots=process.env.TC_PREMIUM_SCREENSHOT_DIR
  if(screenshots)await mkdir(screenshots,{recursive:true})
  const errors:string[]=[]
  page.on('pageerror',error=>errors.push(error.message))
  await page.addInitScript(()=>localStorage.setItem('tc-theme','dark'))
  await page.emulateMedia({reducedMotion:'reduce'})
  for(const [name,url,title,content] of screens){
    await page.setViewportSize({width:1440,height:1000})
    expect((await page.goto(url))?.status(),url).toBe(200)
    await expect(page.getByRole('heading',{level:1,name:title})).toBeVisible()
    await expect(page.locator(content).first()).toBeVisible({timeout:60_000})
    if(name==='vulnerability')await page.getByRole('button',{name:'Save for later'}).click()
    if(name==='chronicle-ai'){
      await page.getByRole('button',{name:'Generate explanation'}).click()
      await expect(page.locator('.ai-result')).toBeVisible()
    }
    if(name==='saved-research')await expect(page.getByRole('link',{name:'CVE-2021-44228'})).toBeVisible()
    for(const theme of ['dark','light']){
      if(theme==='light')await page.getByRole('button',{name:'Switch to light theme'}).click()
      await expect(page.locator('html')).toHaveAttribute('data-theme',theme)
      for(const width of [1440,1280,1024,768,390,320]){
        await page.setViewportSize({width,height:width>768?1000:844})
        await expect.poll(()=>page.evaluate(()=>document.documentElement.scrollWidth),{message:`${name} ${theme} ${width}px`}).toBeLessThanOrEqual(width)
        if(screenshots&&(!process.env.TC_CAPTURE_STACK||changed.has(name))&&((width===1440&&theme==='dark')||(width===390&&theme==='light'))){
          await page.evaluate(()=>document.fonts.ready.then(()=>undefined))
          await page.screenshot({path:resolve(screenshots,`${name}-${width}-${theme}.png`),animations:'disabled'})
          if(process.env.TC_CAPTURE_STACK&&name==='explorer'&&width===390){
            const overview=page.locator('details.archive-overview')
            if(await overview.getAttribute('open')===null)await overview.getByText('Archive overview and charts',{exact:true}).click()
            const chart=page.locator('.severity-visualization')
            await expect(chart.locator('canvas')).toBeVisible()
            await chart.screenshot({path:resolve(screenshots,'explorer-severity-390-light.png'),animations:'disabled'})
          }
        }
      }
    }
  }
  expect(errors).toEqual([])
})

test('full-stack archive contracts and multi-record PDF contents',async({page,request})=>{
  const response=await request.get('/api/relationships?kind=incident&id=moveit-transfer-2023')
  expect(response.ok()).toBe(true)
  const graph=await response.json()
  expect(graph.items.find((item:{target:{id:string}})=>item.target.id==='CVE-2023-34362')?.sources[0]?.url).toMatch(/^https:/)
  const history=await (await request.get('/api/history?kind=publication&start=2021-12-10&end=2021-12-10')).json()
  expect(history.items.every((item:{date:string})=>item.date.startsWith('2021-12-10'))).toBe(true)
  expect(history.by_year[0].indexed).toBeGreaterThan(0)
  const milestones=await (await request.get('/api/history/milestones?start=2023-01-01&end=2023-12-31')).json()
  expect(milestones.items.length).toBeGreaterThan(0)
  expect(milestones.items.every((item:{evidence:unknown[]})=>item.evidence.length>0)).toBe(true)

  await page.goto('/')
  await expect(page.locator('.brief-featured')).toBeVisible()
  const capture=()=>page.evaluate(()=>performance.getEntriesByType('resource')
    .map(entry=>entry as PerformanceResourceTiming)
    .filter(entry=>/\/assets\/.*\.js$/.test(entry.name))
    .map(entry=>({file:new URL(entry.name).pathname.split('/').at(-1),bytes:entry.encodedBodySize,ms:Math.round(entry.duration)})))
  const home=await capture()
  expect(home.some(entry=>entry.file?.includes('react-pdf'))).toBe(false)
  await page.goto('/studio?cve=CVE-2021-44228')
  await page.getByRole('button',{name:'Keep in dossier'}).click()
  await page.getByLabel('Record type').selectOption('incident')
  await page.getByRole('combobox',{name:'Published investigation',exact:true}).selectOption('moveit-transfer-2023')
  await expect(page.getByRole('heading',{name:'Research dossier'})).toBeVisible()
  await expect(page.getByRole('article',{name:'Report content preview'})).toContainText('MOVEit')
  expect((await capture()).some(entry=>entry.file?.includes('react-pdf'))).toBe(false)
  const download=page.waitForEvent('download',{timeout:20_000})
  await page.getByRole('button',{name:'Export PDF'}).click()
  const file=await download
  expect(file.suggestedFilename()).toBe('threatchronicle-dossier-intelligence-report.pdf')
  const raw=(await readFile(await file.path())).toString('latin1')
  expect(raw.startsWith('%PDF-')).toBe(true)
  expect((raw.match(/\/Type\s*\/Page\b/g)||[]).length).toBeGreaterThanOrEqual(2)
  expect((raw.match(/\/URI/g)||[]).length).toBeGreaterThan(2)
  expect(raw).toContain('nvd.nist.gov')
  expect(raw).toContain('cisa.gov')
  const renderedText=[...raw.matchAll(/stream\r?\n([\s\S]*?)\r?\nendstream/g)].map(([,stream])=>{
    let decoded:string
    try{decoded=inflateSync(Buffer.from(stream,'latin1')).toString('latin1')}catch{return ''}
    return [...decoded.matchAll(/BT\b([\s\S]*?)\bET/g)].map(([,object])=>
      [...object.matchAll(/<([0-9a-f]+)>/gi)].map(([,hex])=>Buffer.from(hex,'hex').toString('latin1')).join('')).join(' ')
  }).join(' ')
  expect(renderedText).toContain('CVE-2021-44228')
  expect(renderedText).toContain('MOVEit Transfer')
  expect(renderedText).toMatch(/Generated\s+\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+UTC/)
  const cve=await (await request.get('/api/archive/cves/CVE-2021-44228')).json()
  if(cve.epss&&cve.epss.score<1)expect(renderedText).not.toMatch(/EPSS\s+100(?:\.0+)?%/)
  const pdf=(await capture()).find(entry=>entry.file?.includes('react-pdf'))
  expect(pdf?.bytes).toBeGreaterThan(0)
  console.log('Archive browser resource sample',JSON.stringify({home,pdf}))
  const unavailable=await request.post('/api/ai/conversation',{data:{
    record_type:'cve',record_id:'CVE-2021-44228',question:'Which source supports the assessment?',prior_turns:[],
  }})
  expect(unavailable.status()).toBe(503)
  expect((await unavailable.json()).error).toBe('ai_disabled')
})

test('research controls use existing data, preserve attribution and generate a PDF',async({page})=>{
  await page.goto('/vulnerabilities')
  await page.getByRole('button',{name:'Advanced filters'}).click()
  await expect(page.getByRole('dialog',{name:'Advanced filters'})).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(page.getByRole('button',{name:'Advanced filters'})).toBeFocused()
  await page.getByRole('combobox',{name:'Sort by'}).selectOption('oldest')
  await expect(page).toHaveURL(/sort=oldest/)
  await page.goto('/news')
  await page.getByRole('navigation',{name:'News pages'}).getByRole('button',{name:'Next'}).click()
  await expect(page).toHaveURL(/page=2/)
  await expect(page.locator('.news-retrieval').first()).toContainText('Retrieved')

  await page.goto('/ai?cve=CVE-2021-44228')
  await page.getByRole('button',{name:'Generate explanation'}).click()
  await expect(page.locator('.ai-label')).toHaveText('Deterministic · source-based')
  await expect(page.locator('.ai-citations a').first()).toHaveAttribute('href',/^https:\/\//)
  await page.getByRole('button',{name:'Clear response'}).click()
  await expect(page.locator('.ai-result')).toHaveCount(0)

  await page.goto('/threat-dna?incident=moveit-transfer-2023')
  await page.getByRole('button',{name:'CVE-2023-34362',exact:true}).click()
  await expect(page.locator('.graph-evidence')).toContainText('CVE-2023-34362')
  await expect(page.getByRole('link',{name:/NVD vulnerability record/})).toBeVisible()
  const originalWidth=await page.locator('.graph-plot').evaluate(element=>element.clientWidth)
  await page.getByRole('button',{name:'Zoom in'}).click()
  await expect.poll(()=>page.locator('.graph-plot').evaluate(element=>element.clientWidth)).toBeGreaterThan(originalWidth)

  await page.goto('/time-machine')
  await page.getByRole('combobox',{name:'Year',exact:true}).selectOption('2023')
  await page.getByRole('button',{name:'Apply range'}).click()
  await expect(page).toHaveURL(/year=2023/)
  await expect(page.locator('.history-chronology')).toContainText('MOVEit')
  await page.getByRole('combobox',{name:'Category',exact:true}).selectOption('Data Breaches')
  await page.getByRole('button',{name:'Apply range'}).click()
  await expect(page).toHaveURL(/category=Data\+Breaches/)
  await expect(page.locator('.history-chronology')).toContainText('MOVEit')

  await page.goto('/studio?cve=CVE-2021-44228')
  await page.getByRole('checkbox',{name:'Technical findings'}).uncheck()
  await expect(page.getByRole('heading',{name:'Technical findings'})).toHaveCount(0)
  const result=page.waitForEvent('download')
  await page.getByRole('button',{name:'Export PDF'}).click()
  const pdf=await result
  expect(pdf.suggestedFilename()).toBe('CVE-2021-44228-intelligence-report.pdf')
  expect((await readFile(await pdf.path())).subarray(0,5).toString()).toBe('%PDF-')
  await expect(page.getByRole('status')).toContainText('PDF prepared.')
})
