import {useState} from 'react'
import {Heading,CategoryCard,EmptyState,ErrorState,Loading} from '../components/ui'
import {BlurFade} from '../components/BlurFade'
import {useCategories} from '../services/api'

export default function Categories(){
  const [tab,setTab]=useState<'vulnerabilities'|'incidents'>('vulnerabilities')
  const query=useCategories()
  const categories=query.data?.[tab]||[]
  const destination=tab==='vulnerabilities'?'/vulnerabilities?category=':'/chronicle?category='
  return <>
    <Heading label="Evidence-backed discovery" title="Explore by category">
      Categories are derived from indexed product and weakness metadata or the reviewed classifications of published investigations. A category is not a severity or confirmation rating.
    </Heading>
    <div className="tabs" aria-label="Category collection">
      <button type="button" aria-pressed={tab==='vulnerabilities'} onClick={()=>setTab('vulnerabilities')}>Vulnerabilities</button>
      <button type="button" aria-pressed={tab==='incidents'} onClick={()=>setTab('incidents')}>Cyberattacks</button>
    </div>
    {query.error?<ErrorState error={query.error} retry={()=>query.refetch()}/>:!query.data?<Loading/>:
      <div className="category-grid">{categories.filter(row=>row.count>0).map((row,index)=><BlurFade key={row.category} delay={Math.min(index*0.025,0.2)}>
        <CategoryCard to={destination+encodeURIComponent(row.category)} title={row.category}
          count={row.count.toLocaleString()} caption={row.count===1?'record':'records'}/></BlurFade>)}</div>}
    {query.data&&!categories.some(row=>row.count>0)&&<EmptyState title="No categorized records yet">Categories are assigned only when supported by the available record evidence.</EmptyState>}
  </>
}
