import { createApp, h, ref } from 'vue'
import AuthorizedClientsPanel from './AuthorizedClientsPanel.vue'
import type { AuthorizedClient, GrantFamily } from './authorized-clients-contract'
type Status='loading'|'ready'|'error'
export function mountAuthorizedClients(initial:string,translate:(key:string,values?:Record<string,unknown>)=>string,refresh:()=>void,revoke:(client:AuthorizedClient)=>Promise<void>,extend:(client:AuthorizedClient,family:GrantFamily,days:number)=>Promise<boolean>,pageClients:(direction:'previous'|'next',cursor:string)=>Promise<void>,pageFamilies:(client:AuthorizedClient,direction:'previous'|'next',cursor:string)=>Promise<void>){
 const locale=ref(initial),rows=ref<AuthorizedClient[]>([]),status=ref<Status>('loading'),epoch=ref(0),navigation=ref<{previous:string|null;next:string|null}>({previous:null,next:null})
 createApp({setup:()=>()=>h(AuthorizedClientsPanel,{rows:rows.value,locale:locale.value,status:status.value,epoch:epoch.value,translate,refresh,revoke,extend,pageClients,pageFamilies,navigation:navigation.value})}).mount('#authorized-client-rows')
 return {setLocale(value:string){locale.value=value},update(value:AuthorizedClient[],next:Status,current:number,page={previous:null,next:null} as {previous:string|null;next:string|null}){epoch.value=current;rows.value=value;status.value=next;navigation.value=page}}
}
