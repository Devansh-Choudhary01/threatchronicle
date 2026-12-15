// Read-only acceptance check against an explicitly started local application.
import {chromium} from 'playwright'
import {existsSync,mkdirSync} from 'node:fs'
const base='http://127.0.0.1:8000'
const browser=await chromium.launch({executablePath:process.env.TC_BROWSER||(existsSync('C:/Program Files/Google/Chrome/Application/chrome.exe')?'C:/Program Files/Google/Chrome/Application/chrome.exe':undefined)})
try{
  const page=await browser.newPage()
  const list=await (await page.request.get(base+'/api/incidents')).json()
  if(!list.total)throw new Error('No published investigations')
  await page.goto(base+'/chronicle')
  for(const record of list.items){
    await page.getByRole('link',{name:record.title,exact:false}).first().waitFor()
    const response=await page.request.get(base+'/api/incidents/'+record.slug)
    const data=await response.json()
    if(!response.ok()||data.status!=='published'||!data.evidence.length||!data.timeline.length)throw new Error('Missing evidence for '+record.slug)
    await page.goto(base+'/incidents/'+record.slug)
    await page.getByRole('heading',{name:record.title,exact:true}).waitFor()
    console.log(record.slug,data.evidence.length,'sources,',data.timeline.length,'events')
    if(record.slug==='moveit-transfer-2023'){
      mkdirSync('test-results/local',{recursive:true})
      const pending=page.waitForEvent('download')
      await page.getByRole('button',{name:/download.*pdf|download.*brief/i}).click()
      await (await pending).saveAs('test-results/local/incident.pdf')
    }
    await page.goto(base+'/chronicle')
  }
}finally{await browser.close()}
