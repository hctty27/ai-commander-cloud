import { createApp,h,ref } from 'vue'
import SharedSpacesPanel from './SharedSpacesPanel.vue'
export function mountSharedSpaces(initial:string,request:(path:string,method?:string,body?:Record<string,unknown>)=>Promise<any>){
  const locale=ref(initial),active=ref(false),enabled=ref(false)
  createApp({setup:()=>()=>enabled.value?h(SharedSpacesPanel,{locale:locale.value,active:active.value,request}):null}).mount('#shared-spaces-root')
  return {setLocale(value:string){locale.value=value},show(value:boolean){active.value=value},enable(value:boolean){enabled.value=value;if(!value)active.value=false}}
}
