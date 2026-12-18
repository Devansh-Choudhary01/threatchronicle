import {Document,Font,Link,Page,StyleSheet,Text,View,pdf} from '@react-pdf/renderer'
import type {ReactNode} from 'react'
import type {CaseFile} from '../services/api'
import type {Format} from '../pages/Case'
import {dateLabel,excerpt,linksFor,probability,productsFor,titleFor} from '../lib/evidence'
import mono from '@fontsource/ibm-plex-mono/files/ibm-plex-mono-latin-400-normal.woff?url'

Font.register({family:'Plex',src:mono})
Font.registerHyphenationCallback(word=>word.length>45?(word.match(/.{1,32}/gu)||[word]):[word])
const s=StyleSheet.create({
  page:{paddingTop:43,paddingHorizontal:45,paddingBottom:55,fontFamily:'Helvetica',fontSize:10,lineHeight:1.45,color:'#192c31'},
  header:{borderBottomWidth:1,borderColor:'#1a665b',paddingBottom:9,fontFamily:'Times-Bold',fontSize:17,marginBottom:18},
  label:{fontFamily:'Plex',fontSize:8,color:'#21685c',marginBottom:5},
  title:{fontFamily:'Times-Roman',fontSize:24,lineHeight:1.1,marginBottom:8},
  id:{fontFamily:'Plex',fontSize:11,marginBottom:8},section:{fontFamily:'Helvetica-Bold',fontSize:11,marginTop:12,marginBottom:3},
  metric:{backgroundColor:'#e9f2ed',padding:9,marginTop:5},link:{color:'#176758',fontSize:9,marginBottom:2},
  footer:{position:'absolute',bottom:23,left:45,right:45,borderTopWidth:1,borderColor:'#bac8c3',paddingTop:5,fontSize:8,color:'#495d61'},
  detail:{fontSize:9,marginBottom:3}
})
const H=({children}:{children:ReactNode})=><Text style={s.section} minPresenceAhead={22}>{children}</Text>

export async function generateBrief(r:CaseFile,format:Format){
  const detailed=format==='detailed'
  const links=linksFor(r)
  const products=productsFor(r)
  const generated=new Date().toISOString()
  const page=(children:ReactNode)=><Page size="A4" style={s.page}>
    <Text style={s.header} fixed>ThreatChronicle</Text>{children}
    <Text style={s.footer} fixed render={({pageNumber,totalPages})=>r.id+'   /   '+format.toUpperCase()+'   /   '+generated.slice(0,10)+' UTC     ·     '+pageNumber+' / '+totalPages}/>
  </Page>
  const references=(limit:number)=>links.slice(0,limit).map((a,i)=><Link style={s.link} key={a.url} src={a.url}>{i+1}. {excerpt(a.tags.join(', ')||'Reference',48)} · {excerpt(a.host+(detailed?new URL(a.url).pathname:''),detailed?110:42)}</Link>)
  const action=r.kev?.requiredAction||'Case-specific required action unavailable. Verify applicability and remediation against the cited vendor guidance.'
  const first=page(<><Text style={s.label}>{format.toUpperCase()} INTELLIGENCE BRIEF</Text><Text style={s.id}>{r.id}</Text><Text style={s.title}>{excerpt(titleFor(r),95)}</Text>
    <View style={s.metric}><Text>CVSS {r.score??'unavailable'} · {r.severity}     |     CISA KEV {r.kev?'listed':'unconfirmed'}{r.kev?.knownRansomwareCampaignUse?'     |     Ransomware use '+r.kev.knownRansomwareCampaignUse.toLowerCase():''}</Text>
    <Text>EPSS (30 days) {probability(r.epss?.score)} · Percentile {probability(r.epss?.percentile)} · {dateLabel(r.epss?.date)}</Text></View>
    <H>Source excerpt</H><Text>{excerpt(r.description,format==='essential'?440:760)||'No English description supplied.'}</Text>
    <H>Disclosure milestones</H><Text>Published {dateLabel(r.published)} · Modified {dateLabel(r.modified)}{r.kev?' · KEV addition '+dateLabel(r.kev.dateAdded):''}{r.kev?.dueDate?' · CISA due '+dateLabel(r.kev.dueDate):''}</Text>
    <H>Affected systems</H><Text>{excerpt([r.kev?.vendorProject,r.kev?.product].filter(Boolean).join(' · ')||products[0]||'No affected system supplied.',120)}{products.length?' · '+products.length+' NVD matches':''}</Text>
    <H>Defensive guidance</H><Text>{excerpt(action,265)}</Text><H>Primary sources</H>{references(3)}
    <Text style={s.label}>Generated {generated} · Deterministic source excerpts</Text></>)
  const second=format!=='essential'&&page(<><Text style={s.label}>ASSESSMENT AND PROVENANCE</Text><Text style={s.title}>Evidence notes</Text>
    <H>CVSS assessments</H>{r.metrics.length?r.metrics.slice(0,detailed?undefined:4).map((m,i)=><Text style={s.detail} key={i}>{m.version||'Unknown version'} · {m.score} · {excerpt(m.source||'Unknown source',80)} · {excerpt(m.vector||'Vector unavailable',150)}</Text>):<Text>No CVSS assessment supplied.</Text>}
    <H>Weakness classification</H><Text>{excerpt(r.weaknesses.join(', ')||'No CWE supplied.',360)}</Text>
    <H>Exploitation evidence</H><Text>{r.kev?'The local CISA catalog contains this CVE.':'Exploitation remains unconfirmed in the local catalog.'} FIRST estimates exploitation probability for a 30-day period. The percentile expresses relative rank among scored vulnerabilities.</Text>
    <H>Vendor and source references</H>{references(detailed?links.length:8)}
    {!detailed&&<Text style={s.detail}>{links.length} unique references in the full case file.</Text>}</>)
  const appendix=detailed&&page(<><Text style={s.label}>FULL CASE EVIDENCE</Text><Text style={s.title}>Source record</Text><Text>{r.description||'Description unavailable.'}</Text><H>Recorded defensive action</H><Text>{action}</Text><H>Affected product matches</H><Text>Read the linked NVD configurations for version and environment prerequisites.</Text>{products.length?products.map((p,i)=><Text key={i} style={s.detail}>{p}</Text>):<Text>No vulnerable CPE matches supplied.</Text>}</>)
  return pdf(<Document title={r.id+' · '+format+' brief'} author="ThreatChronicle">{first}{second}{appendix}</Document>).toBlob()
}
