import {useEffect,useRef,useState} from 'react'
import {z} from 'zod'
import {aiResearchResult,askQuick,askResearch} from '../services/api'
import {safeUrl} from '../lib/evidence'
import {Button} from './ui'

const storageKey='tc-research-conversations-v1'
// answer: shown at once (from the sources, or the AI when there is no instant step). ai: the AI explanation added later.
const savedTurn=z.object({question:z.string().max(500),answer:aiResearchResult,ai:aiResearchResult.optional()})
const savedThreads=z.array(z.object({key:z.string(),turns:z.array(savedTurn).max(8)})).max(8)
type Turn=z.infer<typeof savedTurn>

function readThreads(){
  try{return savedThreads.parse(JSON.parse(localStorage.getItem(storageKey)||'[]'))}
  catch{return []}
}

const errors:Record<string,string>={
  client_rate_limited:'The research request limit was reached. Try again later.',
  local_daily_budget_exhausted:'The local daily inference budget is exhausted.',
  provider_quota_exhausted:'The AI provider reported a quota limit.',
  provider_timeout:'The AI model timed out. You can retry the question.',
  evidence_context_too_large:'This record exceeds the inference evidence limit.',
  concurrency_limit:'The inference service is busy.',
}

function Answer({answer,ready,secondary=false}:{answer:Turn['answer'],ready:boolean,secondary?:boolean}){
  const ids=new Set([...answer.explanation_evidence_ids,...answer.key_findings.flatMap(finding=>finding.evidence_ids)])
  const body=<>
    <p>{answer.explanation}</p>
    {answer.key_findings.map((finding,i)=><p key={i}>{finding.text}</p>)}
    <ul>{answer.evidence.filter(source=>ids.has(source.id)).map(source=><li key={source.id}>
      {safeUrl(source.url)?<a href={safeUrl(source.url)!} target="_blank" rel="noreferrer">{source.source}: {source.title}</a>:source.title}</li>)}</ul>
    {answer.limitations.map((limit,i)=><small className="workspace-note" key={i}>{limit} </small>)}
  </>
  if(secondary)return <details className="research-sources-answer"><summary>Answer quoted from the stored sources</summary>{body}</details>
  return <div className="research-answer">
    {answer.classification==='ai-generated'?<small className="ai-label ai-generated">AI-generated · {answer.model}</small>:
      <small className="ai-label">{ready?'Instant answer from the stored sources':'From the stored sources (no AI)'}</small>}
    {body}
  </div>
}

export function ResearchConversation({type,id,ready}:{type:'cve'|'incident',id:string,ready:boolean}){
  const key=type+':'+id
  const [turns,setTurns]=useState<Turn[]>(()=>readThreads().find(thread=>thread.key===key)?.turns||[])
  const [question,setQuestion]=useState('')
  const [pending,setPending]=useState(false)
  const [notice,setNotice]=useState('')
  const [upgrading,setUpgrading]=useState(false)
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
    if(request.current||!text)return
    const controller=new AbortController()
    request.current=controller
    const timer=window.setTimeout(()=>controller.abort(),ready?190_000:30_000)
    const body={record_type:type,record_id:id,question:text,
      prior_turns:turns.slice(-3).map(turn=>({question:turn.question,answer:(turn.ai??turn.answer).explanation.slice(0,600)}))}
    setPending(true)
    setNotice('')
    let base=turns
    let shown=false
    try{
      // Step 1: the instant answer from the stored sources appears straight away.
      try{
        const quick=await askQuick(body,controller.signal)
        if(controller.signal.aborted)return
        base=[...turns,{question:text,answer:{...quick,authoritative_facts:{}}}].slice(-8)
        save(base)
        setQuestion('')
        shown=true
      }catch(error){if(controller.signal.aborted)throw error}
      if(!ready){
        if(!shown)throw new Error('research_unavailable')
        return
      }
      // Step 2: the AI explanation, checked against the same sources, replaces it when ready.
      setUpgrading(true)
      const answer=await askResearch(body,controller.signal)
      if(controller.signal.aborted)return
      const ai={...answer,authoritative_facts:{}}
      // A model that could not be validated falls back to the same stored-source answer: nothing to add then.
      if(shown&&ai.classification!=='ai-generated')setNotice('The AI explanation could not be validated against the sources, so only the answer from the sources is shown.')
      else save(shown?[...base.slice(0,-1),{...base[base.length-1],ai}]:[...base,{question:text,answer:ai}].slice(-8))
      setQuestion('')
    }catch(error){
      const reason=error instanceof Error?error.message:''
      if(shown)setNotice(controller.signal.aborted?'Stopped waiting for the AI explanation. The answer from the sources is shown above.':
        (errors[reason]||'The AI explanation could not be validated')+' The answer from the sources is shown above.')
      else setNotice(controller.signal.aborted?'Stopped waiting for the response.':
        errors[reason]||'Inference is unavailable or the answer could not be validated.')
    }finally{window.clearTimeout(timer);request.current=null;setPending(false);setUpgrading(false)}
  }
  return <section className="research-conversation" aria-labelledby="conversation-title">
    <div className="workspace-actions"><h2 id="conversation-title">Research conversation</h2>
      {turns.length>0&&<Button disabled={pending} onClick={()=>{save([]);setNotice('Conversation cleared from this browser.')}}>Clear conversation</Button>}</div>
    <p className="workspace-note">Saved history stays in this browser. With an AI model on, each request sends up to three recent turns and stored public evidence to that model. Keep confidential details out of prompts.</p>
    {turns.map((turn,index)=><article className="research-turn" key={index}><p className="research-question">{turn.question}</p>
      {turn.ai&&<Answer answer={turn.ai} ready={ready}/>}
      <Answer answer={turn.answer} ready={ready} secondary={Boolean(turn.ai)}/>
      {upgrading&&index===turns.length-1&&<p className="research-upgrading" role="status"><span aria-hidden="true"/>Writing the AI explanation from these sources…</p>}
    </article>)}
    <form onSubmit={event=>{event.preventDefault();void send()}}>
      <label>Question about this record<textarea value={question} maxLength={500} rows={3} onChange={event=>setQuestion(event.target.value)} required disabled={pending}/></label>
      <div className="workspace-actions">
        <Button variant="primary" disabled={pending||!question.trim()}>{pending?(upgrading?'Writing AI explanation…':'Checking evidence…'):'Send question'}</Button>
        {pending&&<Button type="button" onClick={()=>request.current?.abort()}>Stop waiting</Button>}
      </div>
    </form>
    {!ready&&<p className="workspace-note">No AI model is set up, so answers quote the parts of the stored record that match your question, with their sources.</p>}
    {notice&&<p role="status">{notice}</p>}
  </section>
}
