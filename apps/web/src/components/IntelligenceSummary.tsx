import {motion} from 'motion/react'
import {nfmt} from '../lib/evidence'
import {useMotionPresets} from '../lib/motion'
import {Link} from 'react-router-dom'

type Metric={label:string,value:number|undefined,pending:boolean,to?:string}

export function IntelligenceSummary({metrics}:{metrics:readonly Metric[]}){
  const {entrance}=useMotionPresets()
  return <dl className="intelligence-summary">
    {metrics.map(({label,value,pending,to},index)=><div key={label}>
      <dt>{to?<Link to={to}>{label} ↗</Link>:label}</dt>
      <dd>{value===undefined
        ?<span className="intelligence-summary-state">{pending?'Loading…':'Unavailable'}</span>
        :<motion.span key={value} {...entrance(index)}>{nfmt(value)}</motion.span>}</dd>
    </div>)}
  </dl>
}
