import {Link,useSearchParams} from 'react-router-dom'
import {AIResearchPanel} from '../components/AIResearchPanel'
import {RecordContext} from '../components/RecordContext'
import {ResearchHeader} from '../components/ResearchDesign'
import {EmptyState,ErrorState,Loading} from '../components/ui'
import {useAIAvailability,useCase,useIncident} from '../services/api'
import {ResearchConversation} from '../components/ResearchConversation'

export default function ResearchAI(){
  const [params]=useSearchParams()
  const cve=params.get('cve')||''
  const slug=params.get('incident')||''
  const vulnerability=useCase(cve,true)
  const investigation=useIncident(slug)
  const status=useAIAvailability()
  const record=slug?investigation:vulnerability
  const linked=Boolean(cve||slug)
  const id=slug||cve
  return <><ResearchHeader label="Research workspace" title="Chronicle AI">Ask follow-up questions about an archived vulnerability or published investigation.</ResearchHeader>
    <div className="research-workspace">
      <aside className="workspace-panel"><h2>Research context</h2><RecordContext key={slug||cve}/>
        <p className="workspace-status" role="status">{status.isError?'Inference status unavailable':status.isPending?'Checking inference status…':status.data?.enabled?'Inference configured':'Source-based fallback available'}</p>
        {linked&&record.isSuccess&&<Link to={slug?'/incidents/'+slug:'/cve/'+cve}>Open source record →</Link>}
      </aside>
      <div className="workspace-panel">
        {!linked?<EmptyState title="Select a record to begin">Available prompts include a technical summary, why the threat matters, or documented defensive recommendations.</EmptyState>:
          record.isError?<ErrorState error={record.error} retry={()=>record.refetch()}/>:record.isPending?
            (slug?/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(slug):/^CVE-[0-9]{4}-[0-9]{4,24}$/.test(cve))?<Loading/>:<EmptyState title="Invalid research identifier"/>:
          <><ResearchConversation key={id} id={id} type={slug?'incident':'cve'} ready={status.data?.enabled===true}/>
          <AIResearchPanel key={id} recordType={slug?'incident':'cve'} recordId={id} workspace/></>}
      </div>
    </div>
  </>
}
