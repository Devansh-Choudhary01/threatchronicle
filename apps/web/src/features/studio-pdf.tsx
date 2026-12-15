import {Document,Link,Page,StyleSheet,Text,View,pdf} from '@react-pdf/renderer'
import type {ReportRecord,ReportSection} from '../lib/reportSections'
import {probability} from '../lib/evidence'

const s=StyleSheet.create({
  page:{backgroundColor:'#fffefa',color:'#192d2a',fontFamily:'Helvetica',fontSize:10,padding:48,lineHeight:1.5},
  brand:{fontFamily:'Times-Bold',fontSize:17,backgroundColor:'#e8f0e9',padding:10},
  cover:{marginTop:14,marginBottom:12,backgroundColor:'#edf3ed',padding:12},
  title:{fontFamily:'Times-Roman',fontSize:25,lineHeight:1.1,marginVertical:6},
  label:{color:'#256453',fontSize:9},
  section:{fontFamily:'Helvetica-Bold',fontSize:12,marginTop:6,marginBottom:4},
  line:{fontFamily:'Courier',marginBottom:1},
  link:{fontFamily:'Courier',color:'#256453',marginBottom:1},
  bar:{height:5,backgroundColor:'#dce8e1',marginBottom:6,width:155},
  barValue:{height:5,backgroundColor:'#25715f'},
  footer:{position:'absolute',left:48,right:48,bottom:24,fontSize:8,color:'#256453',paddingTop:4},
})

type Block={type:'heading'|'text'|'link',line:string,url?:string}|{type:'metric',value:NonNullable<ReportSection['metrics']>[number]}

function lines(value:string,width:number){
  const result:string[]=[]
  let line=''
  for(const word of value.split(/\s+/u).filter(Boolean)){
    for(let start=0;start<word.length;start+=width){
      const part=word.slice(start,start+width)
      if(line&&line.length+part.length+1>width){result.push(line);line=''}
      line+=(line?' ':'')+part
    }
  }
  if(line)result.push(line)
  return result
}

function paginate(report:ReportRecord){
  const blocks:Block[]=[]
  for(const section of report.sections){
    blocks.push({type:'heading',line:section.title})
    for(const paragraph of section.lines)for(const line of lines(paragraph,76))blocks.push({type:'text',line})
    for(const value of section.metrics||[])blocks.push({type:'metric',value})
    for(const link of section.links||[])for(const line of lines(link.label,76))blocks.push({type:'link',line,url:link.url})
    if(!section.lines.length&&!section.links?.length&&!section.metrics?.length)
      blocks.push({type:'text',line:'Source evidence unavailable.'})
  }
  const pages:Block[][]=[[]]
  let room=27
  for(const block of blocks){
    const height=block.type==='heading'||block.type==='metric'?2:1
    if(room<height+(block.type==='heading'?1:0)){
      pages.push([])
      room=41
    }
    pages[pages.length-1].push(block)
    room-=height
  }
  return pages
}

export function studioPdf(reports:ReportRecord[],generated:string){
  const containsAI=reports.some(report=>report.sections.some(section=>section.id==='ai'))
  return pdf(<Document title={reports.length===1?reports[0].title:'ThreatChronicle research dossier'} author="ThreatChronicle">
    {reports.flatMap((report,index)=>paginate(report).map((blocks,chapterPage)=><Page key={index+'-'+chapterPage} size="A4" style={s.page} wrap={false}>
      <Text style={s.brand} fixed>ThreatChronicle / Intelligence Studio</Text>
      {!chapterPage?<View style={s.cover}><Text style={s.label}>{report.label}</Text>
        <Text style={s.title}>{report.title}</Text>
        <Text style={s.label}>Source-attributed report · Generated {generated.slice(0,19).replace('T',' ')} UTC</Text></View>:
        <Text style={s.section}>{report.label} · Continued</Text>}
      {blocks.map((block,i)=>block.type==='metric'?<View key={i}>
        <Text style={s.label}>{block.value.label} {block.value.max===1?
          probability(block.value.value):block.value.value+'/'+block.value.max}</Text>
        <View style={s.bar}><View style={[s.barValue,{width:155*block.value.value/block.value.max}]}/></View>
      </View>:block.type==='link'?<Link key={i} src={block.url!} style={s.link}>{block.line}</Link>:
        <Text key={i} style={block.type==='heading'?s.section:s.line}>{block.line}</Text>)}
      <Text fixed style={s.footer} render={({pageNumber,totalPages})=>`ThreatChronicle / ${containsAI?'Source report with labeled AI analysis':'Deterministic source report'} / ${pageNumber} of ${totalPages}`}/>
    </Page>))}
  </Document>).toBlob()
}
