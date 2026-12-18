import {useState} from 'react'
import {useSearchParams} from 'react-router-dom'
import {Download} from 'lucide-react'
import {RecordContext} from '../components/RecordContext'
import {ResearchHeader} from '../components/ResearchDesign'
import {Button,EmptyState,ErrorState,Loading} from '../components/ui'
import {cveId,useCase,useIncident,useAIAvailability,useAIResearch,type CaseFile,type Incident,type AIResearchResult} from '../services/api'
import {download} from '../services/library'
import {investigationReport,vulnerabilityReport} from '../lib/reportSections'
import {QuickStart} from '../components/QuickStart'
import {probability,safeUrl} from '../lib/evidence'

type RecordEntry={id:string,record:CaseFile|Incident}

function ReportEditor({records}:{records:RecordEntry[]}){
  const reports=records.map(({record})=>'slug' in record?investigationReport(record):vulnerabilityReport(record))
  const report=reports[0]
  const [format,setFormat]=useState('full')
  const [included,setIncluded]=useState<string[]|null>(null)
  const [analyses,setAnalyses]=useState<Record<string,AIResearchResult>>({})
  const [analyzing,setAnalyzing]=useState(false)
  const [analysisMessage,setAnalysisMessage]=useState('')
  const availability=useAIAvailability()
  const research=useAIResearch()
  const [working,setWorking]=useState(false)
  const [message,setMessage]=useState('')
  const [generated,setGenerated]=useState('')
  const options=[...new Map(reports.flatMap(item=>item.sections).map(section=>[section.id,section.title])).entries()]
  const selected=included||options.map(([id])=>id)
  const output=reports.map((item,index)=>{
    const result=analyses[records[index].id]
    const sections=item.sections.filter(section=>selected.includes(section.id))
    if(result){
      const used=new Set([...result.explanation_evidence_ids,...result.key_findings.flatMap(finding=>finding.evidence_ids)])
      sections.push({id:'ai',title:'AI-generated analysis',lines:[
        result.model+' · Generated '+result.generated_at+' · Evidence revision '+result.source_revision,
        result.explanation,...result.key_findings.map(finding=>finding.text),...result.limitations,
      ],links:result.evidence.flatMap(source=>{
        const url=safeUrl(source.url)
        return url&&used.has(source.id)?[{label:source.source+': '+source.title,url}]:[]
      })})
    }
    return {...item,sections}
  })
  async function analyze(){
    setAnalyzing(true)
    setAnalyses({})
    setAnalysisMessage('')
    const successes:Record<string,AIResearchResult>={}
    try{
      for(const {id,record} of records){
        const result=await research.mutateAsync({record_type:'slug' in record?'incident':'cve',record_id:id,task:'technical'})
        if(result.classification==='ai-generated')successes[id]=result
      }
    }catch{setAnalysisMessage('Analysis stopped after a research service error. Only successful responses are included.')}
    finally{
      setAnalyses(successes)
      setAnalysisMessage(previous=>previous||`Validated inference for ${Object.keys(successes).length} of ${records.length} records.`)
      setAnalyzing(false)
    }
  }
  async function exportReport(){
    setWorking(true)
    setMessage('')
    try{
      const {studioPdf}=await import('../features/studio-pdf')
      const stamp=new Date().toISOString()
      download(await studioPdf(output,stamp),(records.length===1?records[0].id:'threatchronicle-dossier')+'-intelligence-report.pdf')
      setGenerated(stamp)
      setMessage('PDF prepared.')
    }catch{setMessage('PDF generation failed. Try exporting again.')}
    finally{setWorking(false)}
  }
  return <div className="research-workspace studio-workspace">
    <aside className="workspace-panel"><h2>Report configuration</h2>
      <label>Report type<select value={format} onChange={event=>{
        const value=event.target.value
        setFormat(value)
        if(value!=='custom')setIncluded(value==='full'?null:options.map(([id])=>id).filter(id=>['summary','risk','impact','references'].includes(id)))
      }}><option value="full">Evidence dossier</option><option value="brief">Executive brief</option><option value="custom">Custom sections</option></select></label>
      <fieldset className="report-checks"><legend>Include sections</legend>{options.map(([id,title])=><label className="check" key={id}>
        <input type="checkbox" checked={selected.includes(id)} onChange={event=>{
          setFormat('custom')
          setIncluded(event.target.checked?[...selected,id]:selected.filter(value=>value!==id))
        }}/>{title}
      </label>)}</fieldset>
      <Button variant="primary" disabled={working||analyzing||!output.some(item=>item.sections.length)} onClick={()=>void exportReport()}><Download size={16}/>{working?'Preparing PDF…':'Export PDF'}</Button>
      <p className="workspace-note">{Object.keys(analyses).length?'Source sections plus labeled model analysis.':'Deterministic source report.'}</p>
      {availability.data?.enabled?<Button disabled={analyzing||working} onClick={()=>void analyze()}>{analyzing?'Checking inference…':'Add validated AI analysis'}</Button>:
        <small>Model analysis is unavailable.</small>}
      {Object.keys(analyses).length>0&&<Button onClick={()=>setAnalyses({})}>Remove AI analysis</Button>}
      {analysisMessage&&<p role="status">{analysisMessage}</p>}
      <p role="status">{message}</p>
    </aside>
    <article className="report-preview" aria-label="Report content preview">
      <header><div><span className="kicker">{records.length===1?report.label:`${records.length} archive records`}</span><h2>{records.length===1?report.title:'Research dossier'}</h2>
        <p>{generated?'Last export '+generated.slice(0,19).replace('T',' ')+' UTC':'Source-attributed report preview'}</p></div></header>
      {!output.some(item=>item.sections.length)&&<EmptyState title="Select a section to preview"/>}
      {output.map((item,index)=><div className="report-chapter" key={records[index].id}>
        {output.length>1&&<section><div className="kicker">{item.label}</div><h3>{item.title}</h3></section>}
      {item.sections.map(section=><section key={section.id}><h3>{section.title}</h3>
        {section.lines.map((line,index)=><p key={index}>{line}</p>)}
        {!!section.metrics?.length&&<div className="report-figures">{section.metrics.map(metric=><label key={metric.label}>
          {metric.label} {metric.max===1?probability(metric.value):metric.value+'/'+metric.max}
          <meter value={metric.value} max={metric.max}/>
        </label>)}</div>}
        {section.links?.map((link,index)=><p key={index}><a href={link.url} target="_blank" rel="noreferrer">{link.label} ↗</a></p>)}
        {!section.lines.length&&!section.links?.length&&<p>Source evidence unavailable.</p>}
      </section>)}</div>)}
    </article>
  </div>
}

export default function Studio(){
  const [params,setParams]=useSearchParams()
  const [pinned,setPinned]=useState<RecordEntry[]>([])
  const id=params.get('incident')||params.get('cve')||''
  const isIncident=params.has('incident')
  const incident=useIncident(isIncident?id:'')
  const vulnerability=useCase(isIncident?'':id,true)
  const selected=isIncident?incident:vulnerability
  const valid=isIncident?/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(id):cveId.test(id)
  const current=valid&&selected.data?{id,record:selected.data}:null
  const records=current&&pinned.length<6&&!pinned.some(item=>item.id===id)?[...pinned,current]:pinned
  return <><ResearchHeader label="Reporting workspace" title="PDF Intelligence Studio">Assemble and export a source-attributed dossier from up to six archive records.</ResearchHeader>
    <section className="workspace-panel workspace-selection"><RecordContext key={id}/></section>
    {records.length>0&&<section className="workspace-panel workspace-selection report-selection">
      <h2>Included records</h2>
      {records.map(item=><div key={item.id} className="workspace-actions"><span>{'slug' in item.record?item.record.title:item.id}</span>
        <Button onClick={()=>{setPinned(pinned.filter(record=>record.id!==item.id));if(item.id===id)setParams({})}}>Remove {item.id}</Button></div>)}
      {current&&!pinned.some(item=>item.id===id)&&<Button disabled={pinned.length>=6} onClick={()=>setPinned([...pinned,current])}>Keep in dossier</Button>}
      <small>Keep the current record before loading another to combine them into one PDF.</small>
    </section>}
    {valid&&(selected.isError?<ErrorState error={selected.error} retry={()=>selected.refetch()}/>:selected.isPending?<Loading/>:null)}
    {records.length?<ReportEditor key={JSON.stringify(records.map(item=>item.id))} records={records}/>:
      !valid&&(id?<EmptyState title="Invalid report record identifier"/>:<QuickStart title="Build a report from a real record" cveHref={cve=>'/studio?cve='+cve} incidentHref={slug=>'/studio?incident='+slug}/>)}
  </>
}
