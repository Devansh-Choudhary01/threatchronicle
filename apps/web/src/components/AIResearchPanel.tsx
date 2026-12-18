import {useMemo,useState} from 'react'
import {Check,Copy,Sparkles} from 'lucide-react'
import {Button} from './ui'
import {useAIAvailability,useAIResearch,type AIResearchTask} from '../services/api'
import {download} from '../services/library'
import {safeUrl} from '../lib/evidence'
import {Link} from 'react-router-dom'

const taskLabels:Record<AIResearchTask,string>={
  simple:'Explain in simple language',
  technical:'Technical summary',
  why:'Why this threat matters',
  defense:'Documented defensive recommendations',
  lessons:'Key lessons',
  article:'Concise article summary'
}
const statusReasons:Record<string,string>={
  ai_disabled:'No AI model is set up yet, so answers quote the stored sources directly. Turn on a local model (Ollama) or Cloudflare Workers AI for written explanations.',
  invalid_ollama_url:'The Ollama address must be on this computer (for example http://127.0.0.1:11434).',
  offline:'Offline mode is on, so the cloud model is not used. Answers quote the stored sources.',
  unsupported_provider:'The configured AI provider is unsupported. Stored evidence remains available.',
  unsupported_model:'The configured model is not on the supported model list.',
  free_plan_not_confirmed:'AI is off until the operator confirms the account uses Cloudflare Workers Free.',
  missing_or_invalid_account_id:'Cloudflare account ID is missing or invalid; sourced fallback remains available.',
  missing_or_invalid_api_token:'Cloudflare API token is missing or invalid; sourced fallback remains available.'
}
const fallbackReasons:Record<string,string>={
  provider_quota_exhausted:'Cloudflare reported an unavailable quota or rate limit.',
  provider_credentials_or_access:'Cloudflare rejected the configured credentials or account access.',
  provider_timeout:'The AI model took too long to answer.',
  provider_unavailable:'The AI model could not be reached. If you use Ollama, make sure it is running.',
  provider_model_missing:'The configured Ollama model is not installed. Run: ollama pull <model>.',
  provider_error:'The AI model returned an error.',
  provider_response_invalid:'The AI model returned an unsupported response.',
  provider_response_too_large:'The AI response exceeded the local size limit.',
  model_output_invalid:'The model response did not match the required validated format.',
  fabricated_citation:'The model cited an evidence identifier not supplied by the server.',
  uncited_model_claim:'The model returned a claim without a validated source.',
  local_daily_budget_exhausted:'The configured local daily inference budget is exhausted.',
  client_rate_limited:'The local per-client request limit was reached.',
  concurrency_limit:'The local concurrent inference limit was reached.',
  evidence_context_too_large:'Stored evidence exceeded the model input limit.',
  free_plan_not_confirmed:'Free-plan confirmation is required before inference.'
}

export function AIResearchPanel({recordType,recordId,workspace=false}:{recordType:'cve'|'incident';recordId:string;workspace?:boolean}){
  const [task,setTask]=useState<AIResearchTask>('simple')
  const [copyState,setCopyState]=useState('')
  const availability=useAIAvailability()
  const research=useAIResearch()
  const result=research.data
  const citations=useMemo(()=>{
    if(!result)return []
    const cited=new Set([...result.explanation_evidence_ids,...result.key_findings.flatMap(item=>item.evidence_ids)])
    return result.evidence.filter(item=>cited.has(item.id))
  },[result])
  async function copy(){
    if(!result)return
    const sources=citations.map(item=>`${item.source}: ${item.title}${item.url?` — ${item.url}`:''}`)
    try{
      await navigator.clipboard.writeText([result.explanation,...result.key_findings.map(item=>item.text),
        ...sources.map(source=>`Source: ${source}`)].join('\n\n'))
      setCopyState('Copied')
    }catch{setCopyState('Clipboard unavailable')}
  }
  function run(){
    setCopyState('')
    research.mutate({record_type:recordType,record_id:recordId,task})
  }
  const readiness=availability.data
  const cveId=result?.authoritative_facts.cve_id
  const context=(recordType==='cve'?'cve=':'incident=')+encodeURIComponent(recordId)
  return <section className="side-panel ai-research" aria-labelledby="ai-research-title">
    <div className="kicker">Evidence-grounded research</div>
    <h2 id="ai-research-title"><Sparkles size={17} aria-hidden="true"/> Contextual explanation</h2>
    <p>Research uses this record and its cited evidence. Official metrics come from the underlying sources.</p>
    {!workspace&&<Link to={'/ai?'+context}>Open research workspace →</Link>}
    {readiness&&!readiness.enabled&&<p className="ai-disclosure">{statusReasons[readiness.reason||'']||'AI inference is unavailable; the response will use stored source material.'}</p>}
    {availability.isError&&<p className="ai-disclosure">AI configuration could not be checked. The request will still return a clearly labeled source-based response if inference is unavailable.</p>}
    <label htmlFor={`ai-task-${recordType}-${recordId}`}>Research action
      <select id={`ai-task-${recordType}-${recordId}`} value={task} onChange={event=>{
        setTask(event.target.value as AIResearchTask)
        research.reset()
        setCopyState('')
      }}>
        {Object.entries(taskLabels).map(([value,label])=><option key={value} value={value}>{label}</option>)}
      </select>
    </label>
    <Button variant="primary" disabled={research.isPending} onClick={run}>
      <Sparkles size={15}/>{research.isPending?'Preparing evidence…':'Generate explanation'}
    </Button>
    {research.isPending&&<p role="status" aria-live="polite">{readiness?.enabled
      ?'Retrieving stored evidence and waiting for the configured provider…'
      :readiness
        ?'Retrieving stored evidence for a deterministic source-based response…'
        :'Checking availability and retrieving stored evidence…'}</p>}
    {research.error&&<p className="ai-disclosure" role="alert">{research.error.message}</p>}
    {result&&<div className="ai-result" aria-live="polite">
      <div className="ai-result-meta">
        <span className={'ai-label '+result.classification}>{result.classification==='ai-generated'?'AI-generated':'Deterministic · source-based'}</span>
        <small>{result.model} · {new Date(result.generated_at).toLocaleString()}</small>
        <small title={result.source_revision}>Evidence revision {result.source_revision.slice(0,12)}</small>
        {result.cache_hit&&<small>Validated cached response</small>}
      </div>
      {result.fallback_reason&&<p className="ai-disclosure">{fallbackReasons[result.fallback_reason]||'AI inference was unavailable; this response summarizes stored evidence only.'}</p>}
      {result.insufficient_evidence&&<p className="ai-disclosure">Insufficient evidence for a supported explanation.</p>}
      <p className="ai-explanation">{result.explanation}</p>
      {result.key_findings.length>0&&<ul className="ai-findings">{result.key_findings.map((item,index)=><li key={index}>{item.text}</li>)}</ul>}
      {citations.length>0&&<div className="ai-citations"><strong>Supporting evidence</strong><ul>{citations.map(item=><li key={item.id}>
        {safeUrl(item.url)?<a href={safeUrl(item.url)!} target="_blank" rel="noopener noreferrer">{item.source}: {item.title}</a>:<span>{item.source}: {item.title}</span>}
        <small>{item.locator}{item.retrieved_at?` · retrieved ${item.retrieved_at.slice(0,10)}`:''}</small>
      </li>)}</ul></div>}
      {result.limitations.length>0&&<ul className="ai-limitations">{result.limitations.map((item,index)=><li key={index}>{item}</li>)}</ul>}
      <Button onClick={copy}><Copy size={14}/>{copyState||'Copy response'}</Button>
      {workspace&&<div className="workspace-actions">
        <Button onClick={()=>download(new Blob([JSON.stringify(result,null,2)],{type:'application/json'}),recordId+'-research.json')}>Export response</Button>
        <Button onClick={()=>{research.reset();setCopyState('')}}>Clear response</Button>
        <Link to={'/studio?'+context}>Prepare a source brief →</Link>
      </div>}
      {typeof cveId==='string'&&<p className="ai-fact-note">Official CVSS, EPSS, KEV, and affected-product fields remain separate authoritative record data.</p>}
    </div>}
  </section>
}
