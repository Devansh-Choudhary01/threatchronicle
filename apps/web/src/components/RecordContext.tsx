import {useState,type FormEvent} from 'react'
import {useSearchParams} from 'react-router-dom'
import {cveId,useIncidents} from '../services/api'
import {Button} from './ui'

export function RecordContext({incidentsOnly=false}:{incidentsOnly?:boolean}){
  const [params,setParams]=useSearchParams()
  const [type,setType]=useState(incidentsOnly||params.has('incident')?'incident':'cve')
  const [draft,setDraft]=useState(params.get('cve')||'')
  const [term,setTerm]=useState('')
  const [search,setSearch]=useState('')
  const [error,setError]=useState('')
  const cases=useIncidents(new URLSearchParams({q:search,limit:'12'}),type==='incident')
  const submitted=params.get('incident')
  function select(event:FormEvent){
    event.preventDefault()
    const id=draft.trim().toUpperCase()
    if(!cveId.test(id)){setError('Enter a valid CVE identifier.');return}
    setError('')
    setParams({cve:id})
  }
  return <div className="context-picker">
    {!incidentsOnly&&<label>Record type<select value={type} onChange={event=>{setType(event.target.value);setError('')}}>
      <option value="cve">Vulnerability</option><option value="incident">Published investigation</option>
    </select></label>}
    {type==='cve'?<form onSubmit={select}>
      <label>CVE identifier<input value={draft} maxLength={33} onChange={event=>setDraft(event.target.value)} placeholder="CVE identifier" required/></label>
      <Button variant="primary">Load record</Button>{error&&<p role="alert">{error}</p>}
    </form>:<>
      <form onSubmit={event=>{event.preventDefault();setSearch(term.trim())}}>
        <label>Find published investigation<input type="search" value={term} maxLength={150} onChange={event=>setTerm(event.target.value)}/></label>
        <Button>Search cases</Button>
      </form>
      {cases.isError?<p role="alert">Investigation search is unavailable. <button className="text-btn" onClick={()=>cases.refetch()}>Retry</button></p>:
        <label>Published investigation<select value={submitted||''} disabled={cases.isPending} onChange={event=>setParams(event.target.value?{incident:event.target.value}:{})}>
          <option value="">{cases.isPending?'Loading case files…':'Select an investigation'}</option>
          {submitted&&!cases.data?.items.some(item=>item.slug===submitted)&&<option value={submitted}>{submitted}</option>}
          {cases.data?.items.map(item=><option key={item.id} value={item.slug}>{item.title}</option>)}
        </select></label>}
      {cases.data&&cases.data.total>cases.data.items.length&&<small>Showing {cases.data.items.length} of {cases.data.total} matches. Refine your search to find more.</small>}
    </>}
  </div>
}
