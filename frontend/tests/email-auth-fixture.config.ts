import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import { resolve } from 'node:path'

export default defineConfig({
  plugins: [vue()],
  define:{'process.env.NODE_ENV':JSON.stringify('production')},
  build:{
    outDir:resolve(import.meta.dirname,'../../.email-auth-fixture'),
    emptyOutDir:true,
    lib:{entry:resolve(import.meta.dirname,'email-auth-fixture.ts'),name:'AicEmailAuthSynthetic',formats:['iife'],fileName:()=> 'fixture.js',cssFileName:'fixture'},
    cssMinify:true,minify:true,target:'es2020'
  }
})
