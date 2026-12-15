import {useEffect,useState} from 'react'
import {useNavigate} from 'react-router-dom'
import * as Dialog from '@radix-ui/react-dialog'
import {Command} from 'cmdk'
import {AnimatePresence,motion,useReducedMotion} from 'motion/react'
import {Layers3,Search,X} from 'lucide-react'
import {SeverityBadge} from './ui'
import {cveId,useRecords,useIncidents,useNews} from '../services/api'
import {excerpt} from '../lib/evidence'
import {researchLinks} from './ResearchDesign'

const destinations=[
  {path:'/',label:'Home',hint:'Daily cybersecurity briefing'},
  {path:'/vulnerabilities',label:'Vulnerabilities',hint:'Search and filter the local CVE index'},
  {path:'/chronicle',label:'Cyberattacks',hint:'Evidence-backed incident investigations'},
  {path:'/news',label:'Cybersecurity News',hint:'Public-source headlines and feed status'},
  {path:'/categories',label:'Categories',hint:'Explore evidence-backed topics'},
  {path:'/saved-articles',label:'Saved Research',hint:'Browser-local bookmarks and reading history'},
  ...researchLinks.map(({to,label,summary})=>({path:to,label,hint:summary}))
]

export function CommandPalette({open,onClose}:{open:boolean,onClose:()=>void}){
  const navigate=useNavigate()
  const reduceMotion=useReducedMotion()
  const [term,setTerm]=useState('')
  const [searchTerm,setSearchTerm]=useState('')
  useEffect(()=>{
    const timer=setTimeout(()=>setSearchTerm(term.trim()),220)
    return ()=>clearTimeout(timer)
  },[term])
  const results=useRecords(new URLSearchParams({q:searchTerm,limit:'7'}),open&&searchTerm.length>=2)
  const cases=useIncidents(new URLSearchParams({q:searchTerm,limit:'4'}),open&&searchTerm.length>=2&&!cveId.test(searchTerm.toUpperCase()))
  const news=useNews(new URLSearchParams({q:searchTerm,limit:'4'}),open&&searchTerm.length>=2&&!cveId.test(searchTerm.toUpperCase()))
  const pages=destinations.filter(item=>!term.trim()||item.label.toLowerCase().includes(term.trim().toLowerCase())||item.hint.toLowerCase().includes(term.trim().toLowerCase()))
  const query=term.trim()
  const searchRoute=()=>{
    const normalized=query.toUpperCase()
    return cveId.test(normalized)?'/cve/'+normalized:'/vulnerabilities'+(query?'?q='+encodeURIComponent(query):'')
  }
  const choose=(path:string)=>{
    navigate(path)
    setTerm('')
    setSearchTerm('')
    onClose()
  }
  return <Dialog.Root open={open} onOpenChange={value=>{if(!value)onClose()}}>
    <Dialog.Portal>
      <AnimatePresence>
        {open&&<Dialog.Overlay asChild>
          <motion.div key="command-overlay" className="command-overlay" initial={reduceMotion?false:{opacity:0}} animate={{opacity:1}} exit={{opacity:0}} transition={{duration:reduceMotion?0:.14}}/>
        </Dialog.Overlay>}
      </AnimatePresence>
      {open&&<Dialog.Content asChild>
        <motion.div className="command-dialog" initial={reduceMotion?false:{opacity:0,y:-8,scale:.985}} animate={{opacity:1,y:0,scale:1}} transition={{duration:reduceMotion?0:.17,ease:'easeOut'}}>
          <Dialog.Title className="visually-hidden">Search ThreatChronicle</Dialog.Title>
          <Dialog.Description className="visually-hidden">Search indexed vulnerability records or navigate to an implemented page.</Dialog.Description>
          <Command label="Search records or pages" shouldFilter={false} className="command-root">
            <div className="command-search">
              <Search aria-hidden="true" size={18}/>
              <Command.Input value={term} onValueChange={setTerm} aria-label="Search records or pages"
                placeholder="Search a CVE, description or page…" maxLength={150} autoFocus/>
              <Dialog.Close asChild><button type="button" className="icon" aria-label="Close search"><X size={17}/></button></Dialog.Close>
            </div>
            <Command.List className="command-content">
              {query&&<Command.Item className="command-item command-result" value={'Search archive for '+query} onSelect={()=>choose(searchRoute())}>
                <span className="command-symbol"><Search size={16}/></span>
                <span><strong>Search archive for “{query}”</strong><small>{cveId.test(query.toUpperCase())?'Open this CVE case file':'View matching records in the local archive'}</small></span>
                <kbd>Enter</kbd>
              </Command.Item>}
              {searchTerm.length>=2&&<Command.Group heading="Vulnerability records">
                {results.data?.items.map(record=><Command.Item key={record.id} className="command-item" value={record.id} onSelect={()=>choose('/cve/'+record.id)}>
                  <span className="command-symbol"><Layers3 size={16}/></span>
                  <span><strong className="code">{record.id}</strong><small>{excerpt(record.description,110)||'Description unavailable.'}</small></span>
                  <SeverityBadge value={record.severity}/>
                </Command.Item>)}
              </Command.Group>}
              {!!cases.data?.items.length&&searchTerm.length>=2&&<Command.Group heading="Published investigations">
                {cases.data.items.map(item=><Command.Item key={item.id} className="command-item" value={item.title} onSelect={()=>choose('/incidents/'+item.slug)}>
                  <span className="command-symbol"><Layers3 size={16}/></span><span><strong>{item.title}</strong><small>{item.category}</small></span>
                </Command.Item>)}
              </Command.Group>}
              {!!news.data?.items.length&&searchTerm.length>=2&&<Command.Group heading="Cybersecurity news">
                <Command.Item className="command-item" value={'News matching '+searchTerm} onSelect={()=>choose('/news?q='+encodeURIComponent(searchTerm))}>
                  <span className="command-symbol"><Search size={16}/></span><span><strong>Read matching headlines</strong><small>{news.data.items[0].title}</small></span>
                </Command.Item>
              </Command.Group>}
              {pages.length>0&&<Command.Group heading={query?'Pages':'Go to'}>
                {pages.map(item=><Command.Item key={item.path} className="command-item" value={item.label+' '+item.hint} onSelect={()=>choose(item.path)}>
                  <span className="command-symbol"><Layers3 size={16}/></span>
                  <span><strong>{item.label}</strong><small>{item.hint}</small></span>
                  <span className="command-arrow">↵</span>
                </Command.Item>)}
              </Command.Group>}
              {searchTerm.length>=2&&results.isFetching&&<div className="command-status" role="status">Searching the local archive…</div>}
              {searchTerm.length>=2&&results.error&&<div className="command-status" role="alert">Local search failed: {results.error.message}</div>}
              {searchTerm.length>=2&&!results.isFetching&&!results.error&&!results.data?.items.length&&<div className="command-status" role="status">No matching records in the local archive.</div>}
              {!pages.length&&!query&&<Command.Empty className="command-empty">Type a CVE identifier, phrase, or page name.</Command.Empty>}
            </Command.List>
            <div className="command-hint"><span><kbd>Esc</kbd> close</span><span>Record matches come from this archive; exact CVE lookups may use NVD.</span></div>
          </Command>
        </motion.div>
      </Dialog.Content>}
    </Dialog.Portal>
  </Dialog.Root>
}
