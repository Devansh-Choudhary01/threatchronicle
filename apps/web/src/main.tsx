import {lazy,Suspense,useEffect,useRef,useState} from 'react'
import {createRoot} from 'react-dom/client'
import {BrowserRouter,Link,Navigate,Route,Routes,useLocation} from 'react-router-dom'
import {QueryClient,QueryClientProvider} from '@tanstack/react-query'
import {AnimatePresence,motion,useReducedMotion} from 'motion/react'
import {PageContainer,Loading} from './components/ui'
import {ResponsiveNavigation} from './components/ResponsiveNavigation'
import {LiveBackground} from './components/LiveBackground'
import {DepthLayer} from './components/Depth'
import {LiveTicker} from './components/LiveTicker'
import {researchLinks} from './components/ResearchDesign'
import '@fontsource-variable/inter/wght.css'
import '@fontsource-variable/source-serif-4/wght.css'
import '@fontsource-variable/source-serif-4/wght-italic.css'
import '@fontsource/ibm-plex-mono/latin-400.css'
import './styles/site.css'
import './styles/research.css'
import './styles/live.css'
import './styles/depth.css'
import './styles/thumb.css'

const Home=lazy(()=>import('./pages/Home'))
const Explorer=lazy(()=>import('./pages/Explorer'))
const Case=lazy(()=>import('./pages/Case'))
const Sources=lazy(()=>import('./pages/Sources'))
const Library=lazy(()=>import('./pages/Library'))
const Method=lazy(()=>import('./pages/Method'))
const IncidentArchive=lazy(()=>import('./pages/IncidentArchive'))
const IncidentCase=lazy(()=>import('./pages/IncidentCase'))
const News=lazy(()=>import('./pages/News'))
const Categories=lazy(()=>import('./pages/Categories'))
const ResearchAI=lazy(()=>import('./pages/ResearchAI'))
const ThreatDNA=lazy(()=>import('./pages/ThreatDNA'))
const TimeMachine=lazy(()=>import('./pages/TimeMachine'))
const Studio=lazy(()=>import('./pages/Studio'))
const ThreatMap=lazy(()=>import('./pages/ThreatMap'))
const CommandPalette=lazy(()=>import('./components/CommandPalette').then(module=>({default:module.CommandPalette})))
const query=new QueryClient({defaultOptions:{queries:{staleTime:120_000,retry:false,refetchOnWindowFocus:true}}})

function initialTheme(){
  try{
    const stored=localStorage.getItem('tc-theme')
    if(stored==='light'||stored==='dark')return stored
    return matchMedia('(prefers-color-scheme: light)').matches?'light':'dark'
  }catch{return 'dark'}
}

function pageLabel(pathname:string){
  if(pathname==='/'||pathname==='/home'||pathname==='/overview')return 'Home'
  if(pathname==='/vulnerabilities'||pathname==='/explorer')return 'Vulnerabilities'
  if(pathname==='/sources')return 'Data Sources'
  if(pathname==='/methodology'||pathname==='/about')return 'About and Methodology'
  if(pathname==='/library'||pathname==='/saved-articles')return 'Saved Research'
  const research=researchLinks.find(link=>link.to===pathname)
  if(research)return research.label
  if(pathname==='/chronicle'||pathname==='/cyberattacks')return 'Cyberattacks'
  if(pathname==='/news')return 'Cybersecurity News'
  if(pathname==='/threat-map')return 'Threat Map'
  if(pathname==='/categories')return 'Categories'
  if(/^\/incidents\/[a-z0-9-]+$/.test(pathname))return 'Incident investigation'
  const cve=pathname.match(/^\/cve\/(CVE-[0-9]{4}-[0-9]{4,24})$/i)
  return cve?cve[1].toUpperCase():'Page unavailable'
}

const DESCRIPTIONS:Record<string,string>={
  'Home':'Search NVD vulnerability records, see which CVEs CISA confirms are exploited, read evidence-backed cyberattack case files and follow public security news.',
  'Vulnerabilities':'Search and filter NVD CVE records by severity, CISA exploitation status, EPSS probability, vendor, product and date.',
  'Cyberattacks':'Evidence-backed case files on real cyberattacks, each claim linked to the government or vendor source that documents it.',
  'Cybersecurity News':'Recent cybersecurity headlines from public publisher feeds, with links to every original article.',
  'Threat Map':'Exploited vulnerabilities, active malware and documented attacks by country, with the groups behind them, how they were handled and national response teams. Every record cites its source.',
  'Data Sources':'Where ThreatChronicle data comes from: NVD, the CISA KEV catalog and FIRST EPSS, with sync status and coverage.',
  'About and Methodology':'How ThreatChronicle collects, verifies and presents vulnerability and incident data.',
}

function setMeta(selector:string,attribute:string,value:string){
  const element=document.head.querySelector(selector)
  if(element)element.setAttribute(attribute,value)
}

function Breadcrumbs({pathname}:{pathname:string}){
  if(pathname==='/'||pathname==='/home'||pathname==='/overview')return null
  return <nav className="breadcrumbs shell" aria-label="Breadcrumb">
    <ol><li><Link to="/">Home</Link></li><li aria-hidden="true">/</li><li aria-current="page">{pageLabel(pathname)}</li></ol>
  </nav>
}

function App(){
  const {pathname}=useLocation()
  const reduceMotion=useReducedMotion()??false
  const [theme,setTheme]=useState(initialTheme)
  const [palette,setPalette]=useState<'idle'|'open'|'closed'>('idle')
  const main=useRef<HTMLElement>(null)
  const prior=useRef(pathname)
  useEffect(()=>{
    document.documentElement.dataset.theme=theme
    document.querySelector('meta[name="theme-color"]')?.setAttribute('content',theme==='light'?'#F5F4EF':'#101418')
    try{localStorage.setItem('tc-theme',theme)}catch{ /* Browser storage is optional. */ }
  },[theme])
  useEffect(()=>{
    if(prior.current!==pathname){main.current?.focus();window.scrollTo(0,0);prior.current=pathname}
    const label=pageLabel(pathname)
    document.title=label+' · ThreatChronicle'
    const description=DESCRIPTIONS[label]||(label.startsWith('CVE-')
      ?`${label}: NVD details, severity, CISA exploitation status, EPSS probability, timeline and references.`
      :DESCRIPTIONS.Home)
    setMeta('meta[name="description"]','content',description)
    setMeta('meta[property="og:description"]','content',description)
    setMeta('meta[property="og:title"]','content',document.title)
    let canonical=document.head.querySelector<HTMLLinkElement>('link[rel="canonical"]')
    if(!canonical){canonical=document.createElement('link');canonical.rel='canonical';document.head.append(canonical)}
    canonical.href=location.origin+pathname
  },[pathname])
  useEffect(()=>{
    const onKeyDown=(event:KeyboardEvent)=>{
      if((event.ctrlKey||event.metaKey)&&event.key.toLowerCase()==='k'){
        event.preventDefault()
        setPalette('open')
      }
    }
    window.addEventListener('keydown',onKeyDown)
    return ()=>window.removeEventListener('keydown',onKeyDown)
  },[])
  return <>
    <a className="skip" href="#content">Skip to content</a>
    <LiveBackground/><DepthLayer/>
    <LiveTicker/>
    <ResponsiveNavigation theme={theme==='light'?'light':'dark'}
      onToggleTheme={()=>setTheme(theme==='dark'?'light':'dark')}
      onSearch={()=>setPalette('open')}/>
    <Breadcrumbs pathname={pathname}/>
    <AnimatePresence mode="wait" initial={false}><motion.main key={pathname} ref={main} tabIndex={-1} id="content" className="min-h-[70vh]"
      initial={reduceMotion?false:{opacity:0,y:7}} animate={{opacity:1,y:0}} exit={{opacity:0,y:-4}}
      transition={{duration:reduceMotion?0:.16,ease:'easeOut'}}>
      <PageContainer className="page-content">
        <Suspense fallback={<Loading/>}><Routes>
          <Route index element={<Home/>}/><Route path="/home" element={<Navigate to="/" replace/>}/><Route path="/overview" element={<Navigate to="/" replace/>}/>
          <Route path="/explorer" element={<Navigate to="/vulnerabilities" replace/>}/><Route path="/saved-articles" element={<Library/>}/>
          <Route path="/vulnerabilities" element={<Explorer/>}/><Route path="/cve/:id" element={<Case/>}/>
          <Route path="/chronicle" element={<IncidentArchive/>}/><Route path="/incidents/:slug" element={<IncidentCase/>}/>
          <Route path="/cyberattacks" element={<Navigate to="/chronicle" replace/>}/><Route path="/incidents" element={<Navigate to="/chronicle" replace/>}/>
          <Route path="/news" element={<News/>}/><Route path="/threat-map" element={<ThreatMap/>}/><Route path="/categories" element={<Categories/>}/>
          <Route path="/ai" element={<ResearchAI/>}/><Route path="/threat-dna" element={<ThreatDNA/>}/>
          <Route path="/time-machine" element={<TimeMachine/>}/><Route path="/studio" element={<Studio/>}/>
          <Route path="/sources" element={<Sources/>}/><Route path="/library" element={<Library/>}/><Route path="/methodology" element={<Method/>}/>
          <Route path="/about" element={<Navigate to="/methodology" replace/>}/>
          <Route path="*" element={<section className="page-head"><h1>Page unavailable</h1><Link to="/">Return to Home</Link></section>}/>
        </Routes></Suspense>
      </PageContainer>
    </motion.main></AnimatePresence>
    <footer className="shell site-footer"><div><Link to="/"><strong>ThreatChronicle</strong></Link><span>Cybersecurity research and investigations</span></div>
      <p>Archive coverage is limited to indexed records and published investigations.</p>
      <nav aria-label="Research and data sources"><Link to="/sources">Source status</Link><Link to="/methodology">Methodology</Link><Link to="/library">Saved Research</Link></nav></footer>
    {palette!=='idle'&&<Suspense fallback={null}><CommandPalette open={palette==='open'} onClose={()=>setPalette('closed')}/></Suspense>}
  </>
}

createRoot(document.getElementById('root')!).render(<QueryClientProvider client={query}><BrowserRouter><App/></BrowserRouter></QueryClientProvider>)
