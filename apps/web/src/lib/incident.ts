import {dateLabel} from './evidence'

export function incidentDate(value:string|null|undefined,precision:string){
  if(!value||precision==='unknown')return 'Date unavailable'
  if(precision==='range'){
    const actualPrecision=/^[0-9]{4}$/.test(value)?'year':/^[0-9]{4}-[0-9]{2}$/.test(value)?'month':'day'
    return incidentDate(value,actualPrecision)
  }
  if(precision==='year')return value
  if(precision==='month'){
    const [year,month]=value.split('-').map(Number)
    if(!year||!month)return 'Date unavailable'
    return new Intl.DateTimeFormat('en-GB',{month:'long',year:'numeric',timeZone:'UTC'})
      .format(new Date(Date.UTC(year,month-1,1)))
  }
  return dateLabel(value)
}

export function incidentDateRange(start:string|null|undefined,end:string|null|undefined,precision:string){
  const first=incidentDate(start,precision)
  if(!end)return first
  const last=incidentDate(end,precision)
  return first===last?first:first+' – '+last
}

export function verificationLabel(status:string){
  return status==='confirmed'?'Confirmed':status==='reported'?'Reported by source':
    status==='disputed'?'Disputed':status==='editorial'?'Editorial interpretation':'Unknown'
}
