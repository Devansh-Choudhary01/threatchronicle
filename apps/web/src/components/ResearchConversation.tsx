import {useEffect,useRef,useState} from 'react'
import {z} from 'zod'
import {aiResearchResult,askResearch} from '../services/api'
import {safeUrl} from '../lib/evidence'
import {Button} from './ui'

const storageKey='tc-research-conversations-v1'
const savedTurn=z.object({question:z.string().max(500),answer:aiResearchResult})
const savedThreads=z.array(z.object({key:z.string(),turns:z.array(savedTurn).max(8)})).max(8)
type Turn=z.infer<typeof savedTurn>

function readThreads(){
  try{return savedThreads.parse(JSON.parse(localStorage.getItem(storageKey)||'[]'))}
  catch{return []}
}

const errors:Record<string,string>={
  client_rate_limited:'The research request limit was reached. Try again later.',
  local_daily_budget_exhausted:'The local daily inference budget is exhausted.',
  provider_quota_exhausted:'Cloudflare reported a quota limit.',
  provider_timeout:'Cloudflare timed out. You can retry the question.',
  evidence_context_too_large:'This record exceeds the inference evidence limit.',
  concurrency_limit:'The inference service is busy.',
}

export function ResearchConversation({type,id,ready}:{type:'cve'|'incident',id:string,ready:boolean}){
  const key=type+':'+id
  const [turns,setTurns]=useState<Turn[]>(()=>readThreads().find(thread=>thread.key===key)?.turns||[])
  const [question,setQuestion]=useState('')
  const [pending,setPending]=useState(false)
  const [notice,setNotice]=useState('')
  const request=useRef<AbortController|null>(null)
  useEffect(()=>()=>request.current?.abort(),[])
  function save(next:Turn[]){
    setTurns(next)
    try{localStorage.setItem(storageKey,JSON.stringify([
      ...(next.length?[{key,turns:next}]:[]),...readThreads().filter(thread=>thread.key!==key),
    ].slice(0,8)))}
    catch{setNotice('Browser storage is unavailable. This conversation is available for this session.')}
  }
  async function send(){
    const text=question.trim()
    if(request.current||!text||!ready)return
    const controller=new AbortController()
    request.current=controller
    const timer=window.setTimeout(()=>controller.abort(),40_000)
    setPending(true)
    setNotice('')
    try{
      const answer=await askResearch({record_type:type,record_id:id,question:text,
        prior_turns:turns.slice(-3).map(turn=>({question:turn.question,answer:turn.answer.explanation.slice(0,600)}))},controller.signal)
      if(!controller.signal.aborted){
        save([...turns,{question:text,answer:{...answer,authoritative_facts:{}}}].slice(-8))
        setQuestion('')
      }
    }catch(error){
      setNotice(controller.signal.aborted?'Stopped waiting for the response. A request already sent to Cloudflare can still consume quota.':
        errors[error instanceof Error?error.message:'']||'Inference is unavailable or the answer could not be validated.')
    }finally{window.clearTimeout(timer);request.current=null;setPending(false)}
  }
  return <section className="research-conversation" aria-labelledby="conversation-title">
    <div className="workspace-actions"><h2 id="conversation-title">Research conversation</h2>
      {turns.length>0&&<Button disabled={pending} onClick={()=>{save([]);setNotice('Conversation cleared from this browser.')}}>Clear conversation</Button>}</div>
    <p className="workspace-note">Saved history stays in this browser. Each request sends up to three recent turns and stored public evidence to the configured provider. Keep confidential details out of prompts.</p>
    {turns.map((turn,index)=>{
      const ids=new Set([...turn.answer.explanation_evidence_ids,...turn.answer.key_findings.flatMap(finding=>finding.evidence_ids)])
      return <article className="research-turn" key={index}><p className="research-question">{turn.question}</p>
        <small className="ai-label ai-generated">AI-generated · {turn.answer.model}</small><p>{turn.answer.explanation}</p>
        {turn.answer.key_findings.map((finding,i)=><p key={i}>{finding.text}</p>)}
        <ul>{turn.answer.evidence.filter(source=>ids.has(source.id)).map(source=><li key={source.id}>
          {safeUrl(source.url)?<a href={safeUrl(source.url)!} target="_blank" rel="noreferrer">{source.source}: {source.title}</a>:source.title}</li>)}</ul>
        {turn.answer.limitations.map((limit,i)=><small className="workspace-note" key={i}>{limit} </small>)}
      </article>
    })}
    <form onSubmit={event=>{event.preventDefault();void send()}}>
      <label>Question about this record<textarea value={question} maxLength={500} rows={3} onChange={event=>setQuestion(event.target.value)} required disabled={!ready||pending}/></label>
      <div className="workspace-actions">
        <Button variant="primary" disabled={!ready||pending||!question.trim()}>{pending?'Checking evidence…':'Send question'}</Button>
        {pending&&<Button type="button" onClick={()=>request.current?.abort()}>Stop waiting</Button>}
      </div>
    </form>
    {!ready&&<p className="workspace-note">Conversational inference is unavailable. The contextual tools below offer separately labeled source summaries.</p>}
    {notice&&<p role="status">{notice}</p>}
  </section>
}
