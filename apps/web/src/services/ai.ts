import {z} from 'zod'
import type {CaseFile} from './api'
import {linksFor} from '../lib/evidence'

export const researchOutput=z.object({
  kind:z.literal('source-excerpt'),
  statements:z.array(z.object({text:z.string(),evidenceUrls:z.array(z.url()).min(1)}))
})
export interface ResearchProvider {
  summarize(record:CaseFile, signal:AbortSignal):Promise<z.infer<typeof researchOutput>>
}
export const sourceExcerpt:ResearchProvider={
  async summarize(record,signal){
    signal.throwIfAborted()
    const primary=linksFor(record)[0]
    return researchOutput.parse({kind:'source-excerpt',statements:record.description && primary?[{text:record.description,evidenceUrls:[primary.url]}]:[]})
  }
}
