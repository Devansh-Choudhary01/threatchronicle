import {useEffect,useRef,useState} from 'react'
import {Link,NavLink,useLocation} from 'react-router-dom'
import {motion,useReducedMotion} from 'motion/react'
import {Layers3,Menu,Moon,Search,Sun,X} from 'lucide-react'
import {useMotionPresets} from '../lib/motion'
import {cn} from '../lib/utils'
import {NavigationMenu} from './DropdownMenu'
import {Tooltip} from './Tooltip'
import {researchLinks} from './ResearchDesign'

export const primaryLinks=[
  ['/','Home'],
  ['/vulnerabilities','Vulnerabilities'],
  ['/chronicle','Cyberattacks'],
  ['/news','News'],
  ['/threat-map','Threat Map'],
  ['/ai','Chronicle AI'],
  ['/saved-articles','Saved']
] as const

export const secondaryLinks=[
  ...researchLinks.filter(link=>link.to!=='/ai').map(({to,label})=>({to,label})),
  {to:'/categories',label:'Categories'},
  {to:'/sources',label:'Data Sources'},
  {to:'/methodology',label:'About and Methodology'}
] as const

type NavigationProps={
  theme:'dark'|'light'
  onToggleTheme:()=>void
  onSearch:()=>void
}

export function ResponsiveNavigation({theme,onToggleTheme,onSearch}:NavigationProps){
  const {pathname}=useLocation()
  const motionPresets=useMotionPresets()
  const reduceMotion=useReducedMotion()??false
  const [menu,setMenu]=useState(false)
  const [compact,setCompact]=useState(false)
  const toggle=useRef<HTMLButtonElement>(null)

  useEffect(()=>{
    const query=window.matchMedia('(max-width: 1080px)')
    const update=()=>setCompact(query.matches)
    update()
    query.addEventListener('change',update)
    return ()=>query.removeEventListener('change',update)
  },[])

  useEffect(()=>{setMenu(false)},[pathname])

  useEffect(()=>{
    if(!menu)return
    const onKeyDown=(event:KeyboardEvent)=>{
      if(event.key==='Escape'){
        setMenu(false)
        toggle.current?.focus()
      }
    }
    window.addEventListener('keydown',onKeyDown)
    return ()=>window.removeEventListener('keydown',onKeyDown)
  },[menu])

  return <header className="mast">
    <div className="shell bar">
      <Link to="/" className="brand" aria-label="ThreatChronicle home">
        <span className="brandmark" aria-hidden="true"><Layers3 size={21}/></span>
        <span className="brand-copy">ThreatChronicle<small>Evidence before inference</small></span>
      </Link>
      <motion.nav id="primary-nav" className={cn('desk-nav',menu&&'open')} aria-label="Primary"
        initial={false}
        animate={compact?(menu?{opacity:1,y:0}:{opacity:0,y:-6}):{opacity:1,y:0}}
        transition={{duration:reduceMotion?0:.16,ease:motionPresets.navIndicator.ease}}>
        {primaryLinks.map(([to,title])=><NavLink key={to} end={to==='/'} to={to} onClick={()=>setMenu(false)}
          className={({isActive})=>cn('nav-link',isActive&&'active')}>
          {({isActive})=><>
            <span className="nav-link-label">{title}</span>
            {isActive&&<motion.span className="nav-indicator" layoutId="tc-nav-indicator" aria-hidden="true"
              transition={motionPresets.navIndicator}/>}
          </>}
        </NavLink>)}
      </motion.nav>
      <div className="tools">
        <Tooltip label="Search the archive (Ctrl K)">
          <button type="button" className="command-trigger" onClick={onSearch} aria-label="Search ThreatChronicle" aria-keyshortcuts="Control+K Meta+K">
            <Search size={16} aria-hidden="true"/><span>Search</span><kbd>Ctrl K</kbd>
          </button>
        </Tooltip>
        <Tooltip label={'Switch to '+(theme==='dark'?'light':'dark')+' theme'}>
          <button type="button" className="icon" aria-label={'Switch to '+(theme==='dark'?'light':'dark')+' theme'}
            onClick={onToggleTheme}>
            {theme==='dark'?<Sun aria-hidden="true"/>:<Moon aria-hidden="true"/>}
          </button>
        </Tooltip>
        <NavigationMenu label="More destinations" items={secondaryLinks}/>
        <Tooltip label="Navigation menu">
          <button type="button" ref={toggle} className="icon hamburger" aria-label="Navigation menu"
            aria-expanded={menu} aria-controls="primary-nav" onClick={()=>setMenu(!menu)}>
            {menu?<X aria-hidden="true"/>:<Menu aria-hidden="true"/>}
          </button>
        </Tooltip>
      </div>
    </div>
  </header>
}
