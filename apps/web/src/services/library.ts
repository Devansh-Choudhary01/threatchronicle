import {caseFile,incidentDetail,newsItem,type CaseFile,type Incident,type NewsItem} from './api'

export type Collection='saved'|'history'
export type Entry={id:string,time:string,record:CaseFile}
export type IncidentEntry={id:string,time:string,record:Incident}
export type NewsEntry={id:string,time:string,record:NewsItem}
let opened:Promise<IDBDatabase>|undefined
function database(){
  if(!opened)opened=new Promise<IDBDatabase>((resolve,reject)=>{
    const request=indexedDB.open('threatchronicle-library',3)
    request.onupgradeneeded=()=>{
      for(const name of ['saved','history','incident-saved','news-saved']){
        if(!request.result.objectStoreNames.contains(name))request.result.createObjectStore(name,{keyPath:'id'})
      }
    }
    request.onsuccess=()=>resolve(request.result)
    request.onerror=()=>reject(request.error)
  }).catch(error=>{opened=undefined; throw error})
  return opened
}
async function transact<T>(collection:Collection|'incident-saved'|'news-saved',mode:IDBTransactionMode,operation:(store:IDBObjectStore)=>IDBRequest<T>){
  const db=await database()
  return new Promise<T>((resolve,reject)=>{
    const tx=db.transaction(collection,mode)
    const request=operation(tx.objectStore(collection))
    tx.oncomplete=()=>resolve(request.result)
    tx.onerror=tx.onabort=()=>reject(tx.error||new Error('Local storage unavailable'))
  })
}
export async function entries(collection:Collection){
  const rows:Entry[]=await transact(collection,'readonly',store=>store.getAll())
  return rows.filter(row=>caseFile.safeParse(row.record).success).sort((a,b)=>b.time.localeCompare(a.time))
}
export const put=(collection:Collection,record:CaseFile)=>transact(collection,'readwrite',store=>store.put({id:record.id,time:new Date().toISOString(),record}))
export const remove=(collection:Collection,id:string)=>transact(collection,'readwrite',store=>store.delete(id))
export const clear=(collection:Collection)=>transact(collection,'readwrite',store=>store.clear())
export async function savedIncidents(){
  const rows:IncidentEntry[]=await transact('incident-saved','readonly',store=>store.getAll())
  return rows.filter(row=>incidentDetail.safeParse(row.record).success).sort((a,b)=>b.time.localeCompare(a.time))
}
export const saveIncident=(record:Incident)=>transact('incident-saved','readwrite',store=>store.put({
  id:record.id,time:new Date().toISOString(),record
}))
export const removeIncident=(id:string)=>transact('incident-saved','readwrite',store=>store.delete(id))
export async function savedNews(){
  const rows:NewsEntry[]=await transact('news-saved','readonly',store=>store.getAll())
  return rows.filter(row=>newsItem.safeParse(row.record).success).sort((a,b)=>b.time.localeCompare(a.time))
}
export const saveNews=(record:NewsItem)=>transact('news-saved','readwrite',store=>store.put({
  id:record.id,time:new Date().toISOString(),record
}))
export const removeNews=(id:string)=>transact('news-saved','readwrite',store=>store.delete(id))
export function download(blob:Blob,name:string){
  const url=URL.createObjectURL(blob)
  const a=document.createElement('a')
  a.href=url
  a.download=name
  a.click()
  setTimeout(()=>URL.revokeObjectURL(url),15_000)
}
