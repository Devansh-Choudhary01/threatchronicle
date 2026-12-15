import {defineConfig} from '@playwright/test'
import {existsSync} from 'node:fs'
const chrome=process.env.TC_BROWSER || (process.platform==='win32' && existsSync('C:/Program Files/Google/Chrome/Application/chrome.exe')?'C:/Program Files/Google/Chrome/Application/chrome.exe':undefined)
const archive=process.env.TC_ARCHIVE_TEST==='1'
const port=(Number(process.env.TC_E2E_PORT)||18731)+(archive?1:0)
const baseURL='http://127.0.0.1:'+port
export default defineConfig({
  outputDir:archive?'./test-results/archive':'./test-results/fixtures',
  testDir:'./e2e',testMatch:archive?['**/archive.spec.ts','**/premium.spec.ts']:'**/fixture.spec.ts',workers:1,timeout:60_000,
  use:{baseURL,launchOptions:{executablePath:chrome},screenshot:'only-on-failure'},
  webServer:{
    command:'python ../../tests/browser_server.py '+(archive?'archive':'fixtures')+' '+port,
    url:baseURL,timeout:30_000,reuseExistingServer:process.env.TC_EXTERNAL_TEST_SERVER==='1',
    env:{TC_BROWSER_SYNC_NEWS:process.env.TC_BROWSER_SYNC_NEWS||'0'}
  }
})
