import {Document,Link,Page,StyleSheet,Text,View,pdf} from '@react-pdf/renderer'
import type {ReactNode} from 'react'
import type {Incident} from '../services/api'
import {incidentDateRange,verificationLabel} from '../lib/incident'

const styles=StyleSheet.create({
  page:{paddingTop:42,paddingHorizontal:44,paddingBottom:54,fontFamily:'Helvetica',fontSize:10,lineHeight:1.45,color:'#192c31'},
  header:{borderBottomWidth:1,borderColor:'#176e5c',paddingBottom:8,marginBottom:15,fontFamily:'Times-Bold',fontSize:16},
  label:{fontSize:8,color:'#176e5c',marginBottom:5,letterSpacing:1},
  title:{fontFamily:'Times-Roman',fontSize:24,lineHeight:1.12,marginBottom:8},
  section:{fontFamily:'Helvetica-Bold',fontSize:12,marginTop:13,marginBottom:5},
  text:{marginBottom:7},
  note:{backgroundColor:'#edf3ef',padding:9,marginVertical:6},
  event:{borderLeftWidth:2,borderColor:'#176e5c',paddingLeft:8,marginBottom:9},
  source:{fontSize:8,color:'#176e5c',marginBottom:4},
  footer:{position:'absolute',bottom:22,left:44,right:44,borderTopWidth:1,borderColor:'#bac8c3',paddingTop:5,fontSize:8,color:'#495d61'}
})
const Section=({children}:{children:ReactNode})=><Text style={styles.section}>{children}</Text>

export async function generateIncidentBrief(incident:Incident){
  const generated=new Date().toISOString()
  const eventRows=incident.timeline.map((event,index)=><View key={event.id} style={styles.event} wrap={false}>
    <Text style={styles.label}>{incidentDateRange(event.occurred_on,event.ended_on,event.date_precision)} · {verificationLabel(event.verification_status)}</Text>
    <Text style={{fontFamily:'Helvetica-Bold'}}>{event.title}</Text><Text>{event.narrative}</Text>
    {event.evidence.map((source,sourceIndex)=><Link key={source.id} style={styles.source} src={source.canonical_url}>
      [{index+1}.{sourceIndex+1}] {source.source_organization} — {source.source_title}
    </Link>)}
  </View>)
  const impactKinds=new Set(['organization','sector','geography','operational_impact','financial_impact','response','recovery'])
  const claims=incident.claims.filter(claim=>impactKinds.has(claim.kind))
  const lessons=incident.claims.filter(claim=>claim.kind==='lesson')
  const pages=<Page size="A4" style={styles.page}>
    <Text style={styles.header} fixed>ThreatChronicle · Cyberattack Chronicle</Text>
    <Text style={styles.label}>SOURCE-ATTRIBUTED INCIDENT BRIEF</Text>
    <Text style={styles.title}>{incident.title}</Text>
    <Text style={styles.text}>Occurrence: {incidentDateRange(incident.occurrence_start,incident.occurrence_end,incident.date_precision)} ·
      {' '}Disclosure: {incident.disclosed_on||'Unavailable'} · Review: {incident.verification_status}</Text>
    <View style={styles.note}><Text>{incident.editorial_summary}</Text></View>
    <Section>Essential story</Section><Text style={styles.text}>{incident.narrative}</Text>
    <Section>Documented timeline</Section>{eventRows}
    <Section>Documented impact, response and recovery</Section>
    {claims.length?claims.map(claim=><View key={claim.id} style={{marginBottom:7}}>
      <Text>{claim.claim_text}</Text><Text style={styles.label}>{verificationLabel(claim.verification_status)}</Text>
      {claim.evidence.map(source=><Link key={source.id} style={styles.source} src={source.canonical_url}>
        {source.source_organization} — {source.source_title}
      </Link>)}
    </View>):<Text>Not documented in the available evidence.</Text>}
    <Section>Defensive lessons</Section>
    {lessons.length?lessons.map(claim=><View key={claim.id} style={{marginBottom:7}}>
      <Text>{claim.claim_text}</Text>
      {claim.evidence.map(source=><Link key={source.id} style={styles.source} src={source.canonical_url}>
        {source.source_organization} — {source.source_title}
      </Link>)}
    </View>):<Text>No sourced lessons are available.</Text>}
    <Section>Related vulnerabilities</Section>
    {incident.related_cves.length?incident.related_cves.map(cve=><Text key={cve.id} style={styles.text}>
      {cve.id} · {cve.claim} · {cve.indexed?'Indexed in local archive':'Not indexed locally'}.
    </Text>):<Text>No related CVEs are recorded.</Text>}
    <Section>Authoritative references</Section>
    {incident.evidence.map((source,index)=><Link key={source.id} style={styles.source} src={source.canonical_url}>
      [{index+1}] {source.source_organization} — {source.source_title} · {source.canonical_url}
    </Link>)}
    <Text style={styles.label}>Deterministic, source-attributed brief; not AI-generated. Generated {generated}. Source revision {incident.revision}.</Text>
    <Text style={styles.footer} fixed render={({pageNumber,totalPages})=>
      'ThreatChronicle · '+incident.slug+' · '+generated.slice(0,10)+' UTC · '+pageNumber+' / '+totalPages
    }/>
  </Page>
  return pdf(<Document title={incident.title+' · Incident brief'} author="ThreatChronicle">{pages}</Document>).toBlob()
}
